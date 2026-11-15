package com.flarefitness.monitor.api;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class SiemApiClientTest {
    @Test void newEvidenceApiPreservesNativeJsonAndExactDecimalValues() throws Exception {
        server.createContext("/api/siem/evidence",exchange->respond(exchange,200,"""
            {"content":[{"elk_hit":{"_index":"logs-flare.security-lab","_id":"event-1","_score":null,
              "_source":{"user.name":"Tiếng Việt","large":123456789012345678901234567890,
              "decimal":0.123456789012345678901234567890,"nested":{"items":[true,null,{"value":"x"}]}}
              ,"sort":[1,2]},"association":null}],"next_cursor":"cursor-bound-to-filter","source_status":"AVAILABLE"}
            """,null));
        var client=new SiemApiClient(baseUrl);
        var page=client.evidence(LocalDateTime.of(2026,10,23,0,0),LocalDateTime.of(2026,10,24,0,0),null,null,null,null,null).get(3,TimeUnit.SECONDS);
        var hit=page.content().getFirst().elkHit();
        assertTrue(hit.get("_score").isNull());assertTrue(hit.path("_source").path("nested").path("items").get(1).isNull());
        assertEquals("0.123456789012345678901234567890",hit.path("_source").path("decimal").decimalValue().toPlainString());
        assertEquals("123456789012345678901234567890",hit.path("_source").path("large").bigIntegerValue().toString());
        assertEquals("Tiếng Việt",hit.path("_source").path("user.name").asText());
        assertEquals("cursor-bound-to-filter",page.nextCursor());
    }

    @Test void readsServerRecordedAuthenticationEvidenceForAnIncident() throws Exception {
        server.createContext("/api/siem/incidents/case-1/security-events", exchange -> {
            assertEquals("page=0&size=200", exchange.getRequestURI().getQuery());
            respond(exchange, 200, """
                    {"content":[{"id":"event-1","event_timestamp":"2026-09-26T09:05:00",
                    "event_type":"AUTH","action":"LOGIN","outcome":"FAILURE",
                    "source_ip":"203.0.113.55","route_group":"auth","http_status":401,
                    "trace_id":"trace-1"}],"page":0,"size":200,"total_elements":1,
                    "total_pages":1,"has_next":false}
                    """, null);
        });
        var evidence = new SiemApiClient(baseUrl).incidentSecurityEvents("case-1").get(3, TimeUnit.SECONDS);
        assertEquals(1, evidence.totalElements());
        assertEquals("FAILURE", evidence.content().getFirst().outcome());
        assertEquals(401, evidence.content().getFirst().httpStatus());
        assertEquals("trace-1", evidence.content().getFirst().traceId());
    }
    @Test void configuredOriginPrefersSystemPropertyAndRemoteHttpIsRejected() {
        String prior=System.getProperty("flare.soc.serverOrigin");
        try{System.setProperty("flare.soc.serverOrigin",baseUrl);assertEquals(baseUrl,SiemApiClient.configuredOrigin());}
        finally{if(prior==null)System.clearProperty("flare.soc.serverOrigin");else System.setProperty("flare.soc.serverOrigin",prior);}
        assertThrows(IllegalArgumentException.class,()->new SiemApiClient("http://example.org"));
        assertThrows(IllegalArgumentException.class,()->new SiemApiClient("https://user:secret@example.org"));
    }
    @Test void v2IpCreationWorksWithElkUnavailableAndFallsBackOnlyAfterAnExplicit404()throws Exception {
        var health=new java.util.concurrent.atomic.AtomicInteger();var modern=new java.util.concurrent.atomic.AtomicInteger();var legacy=new java.util.concurrent.atomic.AtomicInteger();
        server.createContext("/api/siem/v2/pipeline-health",exchange->{int n=health.incrementAndGet();respond(exchange,n==1?200:404,n==1?"{\"state\":\"ELK_UNREACHABLE\"}":"{\"message\":\"Not found\"}",null);});
        server.createContext("/api/siem/v2/ip-blocks",exchange->{modern.incrementAndGet();respond(exchange,200,"{\"id\":\"modern\",\"version\":0}",null);});
        server.createContext("/api/siem/ip-blocks",exchange->{legacy.incrementAndGet();respond(exchange,200,"{\"id\":\"legacy\",\"version\":0}",null);});
        var client=new SiemApiClient(baseUrl);client.v2Read("/pipeline-health").get(3,TimeUnit.SECONDS);
        assertEquals("modern",client.createIpBlock("203.0.113.7","Controlled manual response",10,null).get(3,TimeUnit.SECONDS).id());
        assertThrows(Exception.class,()->client.v2Read("/pipeline-health").get(3,TimeUnit.SECONDS));
        assertEquals("legacy",client.createIpBlock("203.0.113.7","Controlled manual response",10,null).get(3,TimeUnit.SECONDS).id());
        assertEquals(1,modern.get());assertEquals(1,legacy.get());
    }

    @Test void automationPreservesItsRequestIdForOperationRecovery() throws Exception {
        String request="automation-request-123";
        server.createContext("/api/siem/v2/automation/sessions",exchange->{var node=new com.fasterxml.jackson.databind.ObjectMapper().readTree(exchange.getRequestBody());assertEquals(request,node.path("request_id").asText());respond(exchange,200,"{\"id\":\"auto-demo-1\",\"version\":0}",null);});
        var client=new SiemApiClient(baseUrl);client.v2Write("/automation/sessions",java.util.Map.of("request_id",request,"mode","OBSERVE")).get(3,TimeUnit.SECONDS);
        assertTrue(client.pendingResponses().isEmpty());
    }

    private HttpServer server;
    private String baseUrl;
    private final AtomicReference<String> csrfValue = new AtomicReference<>("csrf-test");

    @BeforeEach
    void startServer() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
        csrfValue.set("csrf-test");
        server.createContext("/api/auth/csrf", exchange -> respond(exchange, 200,
                "{\"token\":\"" + csrfValue.get() + "\"}",
                "XSRF-TOKEN=" + csrfValue.get() + "; Path=/; SameSite=Strict"));
        server.createContext("/api/auth/login", exchange -> {
            assertEquals("csrf-test", exchange.getRequestHeaders().getFirst("X-XSRF-TOKEN"));
            csrfValue.set("csrf-rotated");
            respond(exchange, 200, """
                    {"access_token":null,"expires_in":3600,"user":{"id":"analyst-1",
                    "username":"analyst","role":"SOC","ho_ten":"SOC Analyst"}}
                    """, "access_token=jwt-test; Path=/; HttpOnly; SameSite=Strict");
        });
        server.createContext("/api/siem/overview", exchange -> {
            assertTrue(exchange.getRequestHeaders().getFirst("Cookie").contains("access_token=jwt-test"));
            respond(exchange, 200, """
                    {"open_incidents":2,"new_incidents":1,"in_progress_incidents":1,
                    "incidents_last24_hours":3,"by_severity":{},"by_classification":{},
                    "elasticsearch_available":true}
                    """, null);
        });
        server.start();
    }

    @AfterEach
    void stopServer() {
        server.stop(0);
    }

    @Test
    void keepsCsrfAndAuthenticationCookiesInTheInMemorySession() throws Exception {
        SiemApiClient client = new SiemApiClient(baseUrl);

        var login = client.login("analyst", "secret").get(3, TimeUnit.SECONDS);
        var overview = client.overview().get(3, TimeUnit.SECONDS);

        assertEquals("SOC", login.user().role());
        assertEquals(2, overview.openIncidents());
        assertTrue(overview.elasticsearchAvailable());
    }


    @Test
    void rejectsCleartextRemoteOrigins() {
        assertThrows(IllegalArgumentException.class, () -> new SiemApiClient("http://198.51.100.10:8080"));
    }


    @Test
    void logoutRevokesServerSessionAndClearsLocalCookies() throws Exception {
        server.createContext("/api/auth/logout", exchange -> {
            assertEquals("csrf-rotated", exchange.getRequestHeaders().getFirst("X-XSRF-TOKEN"));
            assertTrue(exchange.getRequestHeaders().getFirst("Cookie").contains("access_token=jwt-test"));
            exchange.sendResponseHeaders(204, -1);
            exchange.close();
        });
        AtomicReference<String> cookieAfterLogout = new AtomicReference<>();
        server.createContext("/api/siem/status", exchange -> {
            cookieAfterLogout.set(exchange.getRequestHeaders().getFirst("Cookie"));
            respond(exchange, 200, "{\"enabled\":true}", null);
        });
        SiemApiClient client = new SiemApiClient(baseUrl);
        client.login("analyst", "secret").get(3, TimeUnit.SECONDS);
        client.logout().get(3, TimeUnit.SECONDS);
        client.status().get(3, TimeUnit.SECONDS);
        assertTrue(cookieAfterLogout.get() == null
                || !cookieAfterLogout.get().contains("access_token=jwt-test"));
    }

    @Test
    void failedServerLogoutStillDiscardsLocalCookies() throws Exception {
        server.createContext("/api/auth/logout", exchange -> respond(exchange, 503,
                "{\"message\":\"Unavailable\"}", null));
        AtomicReference<String> cookieAfterLogout = new AtomicReference<>();
        server.createContext("/api/siem/status", exchange -> {
            cookieAfterLogout.set(exchange.getRequestHeaders().getFirst("Cookie"));
            respond(exchange, 200, "{\"enabled\":true}", null);
        });
        SiemApiClient client = new SiemApiClient(baseUrl);
        client.login("analyst", "secret").get(3, TimeUnit.SECONDS);
        assertThrows(ExecutionException.class, () -> client.logout().get(3, TimeUnit.SECONDS));
        client.status().get(3, TimeUnit.SECONDS);
        assertTrue(cookieAfterLogout.get() == null
                || !cookieAfterLogout.get().contains("access_token=jwt-test"));
    }

    @Test
    void sendsDashboardRangeAndServerSidePriorityFilters() throws Exception {
        AtomicReference<String> summaryQuery = new AtomicReference<>();
        AtomicReference<String> incidentQuery = new AtomicReference<>();
        server.createContext("/api/siem/dashboard-summary", exchange -> {
            summaryQuery.set(exchange.getRequestURI().getRawQuery());
            respond(exchange, 200, """
                    {"from":"2035-01-02T11:00:00","to":"2035-01-02T12:00:00",
                    "total_incidents":4,"investigate_incidents":3,"potential_noise_incidents":1,
                    "closed_incidents":1,"by_severity":{"URGENT":1},"by_status":{"NEW":2},
                    "by_classification":{"INVESTIGATE":3}}
                    """, null);
        });
        server.createContext("/api/siem/incidents", exchange -> {
            incidentQuery.set(exchange.getRequestURI().getRawQuery());
            respond(exchange, 200, """
                    {"content":[],"page":0,"size":10,"total_elements":0,"total_pages":0,"has_next":false}
                    """, null);
        });
        SiemApiClient client = new SiemApiClient(baseUrl);
        LocalDateTime to = LocalDateTime.of(2035, 1, 2, 12, 0);

        var summary = client.dashboardSummary(to.minusHours(1), to).get(3, TimeUnit.SECONDS);
        client.incidents(new com.flarefitness.monitor.model.SiemModels.IncidentQuery(
                0, 10, null, null, "URGENT", "INVESTIGATE",
                "OPEN", "PRIORITY", null, null)).get(3, TimeUnit.SECONDS);

        assertEquals(4, summary.totalIncidents());
        assertTrue(summaryQuery.get().contains("from=2035-01-02T11%3A00"));
        assertTrue(incidentQuery.get().contains("scope=OPEN"));
        assertTrue(incidentQuery.get().contains("sort=PRIORITY"));
        assertTrue(incidentQuery.get().contains("severity=URGENT"));
        assertTrue(incidentQuery.get().contains("classification=INVESTIGATE"));
    }



    private void respond(HttpExchange exchange, int status, String body, String cookie) throws IOException {
        if (cookie != null) exchange.getResponseHeaders().add("Set-Cookie", cookie);
        exchange.getResponseHeaders().add("Content-Type", "application/json");
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.sendResponseHeaders(status, bytes.length);
        exchange.getResponseBody().write(bytes);
        exchange.close();
    }
}
