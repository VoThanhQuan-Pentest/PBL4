package main

import (
	"bytes"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestTLSForwardingUsesActualConnection(t *testing.T) {
	for _, secure := range []bool{false, true} {
		t.Run(map[bool]string{false: "plain", true: "tls"}[secure], func(t *testing.T) {
			var seen http.Header
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { seen = r.Header.Clone(); w.WriteHeader(200) }))
			defer upstream.Close()
			var events bytes.Buffer
			app, err := newServer(upstream.URL, "", "", &events)
			if err != nil {
				t.Fatal(err)
			}
			app.policy.Store(testPolicy(t, nil, nil))
			req := httptest.NewRequest("GET", "http://app.flarefitness.site/", nil)
			req.RemoteAddr = "198.51.100.20:1234"
			req.Header.Set("X-Forwarded-For", "203.0.113.99")
			req.Header.Set("X-Forwarded-Proto", "https")
			req.Header.Set("X-Forwarded-Host", "evil.invalid")
			req.Header.Set("X-Forwarded-Port", "444")
			if secure {
				req.TLS = &tls.ConnectionState{}
			}
			rec := httptest.NewRecorder()
			app.ServeHTTP(rec, req)
			want := "http"
			if secure {
				want = "https"
			}
			if rec.Code != 200 || seen.Get("X-Forwarded-Proto") != want || seen.Get("X-Forwarded-For") != "198.51.100.20" || seen.Get("X-Forwarded-Host") != "" || seen.Get("X-Forwarded-Port") != "" {
				t.Fatalf("status=%d headers=%v", rec.Code, seen)
			}
		})
	}
}
func TestPublicTLSListenerHidesSOC(t *testing.T) {
	for _, path := range []string{"/api/siem", "/api/siem/overview", "/api/siem/%6fverview", "/api/x/../siem/overview", "/api/siem;v=1/overview", "/api/siem%252foverview"} {
		reached := false
		h := publicHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached = true }), true)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		if reached || rec.Code != 404 {
			t.Fatalf("SOC exposed on %s", path)
		}
	}
}
func TestTLSHealthListenerDoesNotProxyBusinessPaths(t *testing.T) {
	reached := false
	h := healthHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached = true; w.WriteHeader(200) }))
	for _, path := range []string{"/api/auth/login", "/api/siem/overview", "/"} {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", path, nil))
	}
	if reached {
		t.Fatal("health listener reached business handler")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/healthz", nil))
	if !reached || rec.Code != 200 {
		t.Fatal("health unavailable")
	}
}
