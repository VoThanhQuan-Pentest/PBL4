package com.flarefitness.monitor;
import static org.junit.jupiter.api.Assertions.*;
import com.flarefitness.monitor.api.SiemApiClient;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
class SiemReadRetryTest {
    @Test void transientReadsRetryOnceButLoginDoesNotRetry()throws Exception {
        var reads=new AtomicInteger();var writes=new AtomicInteger();var server=HttpServer.create(new InetSocketAddress("127.0.0.1",0),0);
        server.createContext("/",exchange->{String path=exchange.getRequestURI().getPath();int code=200;String body="{\"token\":\"test-csrf\"}";
            if(path.endsWith("/status")){if(reads.incrementAndGet()==1){code=503;body="{}";}else body="{\"enabled\":true,\"elasticsearch_available\":true}";}
            if(path.endsWith("/login")){writes.incrementAndGet();code=503;body="{\"message\":\"Unavailable\"}";}
            byte[] data=body.getBytes(StandardCharsets.UTF_8);exchange.getRequestBody().readAllBytes();exchange.sendResponseHeaders(code,data.length);exchange.getResponseBody().write(data);exchange.close();
        });server.start();
        try{var api=new SiemApiClient("http://127.0.0.1:"+server.getAddress().getPort());assertTrue(api.status().get(5,TimeUnit.SECONDS).elasticsearchAvailable());assertEquals(2,reads.get());assertThrows(Exception.class,()->api.login("soc","invalid").get(5,TimeUnit.SECONDS));assertEquals(1,writes.get());}
        finally{server.stop(0);}
    }
}
