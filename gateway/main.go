package main

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path"
	"strings"
	"syscall"
	"time"
)

func main() {
	certFile, keyFile := os.Getenv("PREVENTION_TLS_CERT_FILE"), os.Getenv("PREVENTION_TLS_KEY_FILE")
	tlsEnabled := certFile != "" || keyFile != ""
	if tlsEnabled {
		if _, err := tls.LoadX509KeyPair(certFile, keyFile); err != nil {
			slog.Error("Invalid TLS certificate configuration")
			os.Exit(1)
		}
	}

	if len(os.Args) == 2 && os.Args[1] == "healthcheck" {
		client := &http.Client{Timeout: 2 * time.Second}
		healthURL := "http://127.0.0.1:8082/healthz"
		if tlsEnabled {
			healthURL = "http://127.0.0.1:8081/healthz"
		}
		response, err := client.Get(healthURL)
		if err != nil || response.StatusCode != http.StatusOK {
			os.Exit(1)
		}
		response.Body.Close()
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	shutdownTracing, traceError := configureTracing(ctx)
	if traceError != nil {
		slog.Error("Invalid trace configuration")
		os.Exit(1)
	}
	defer func() {
		flush, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = shutdownTracing(flush)
	}()
	var eventOutput io.Writer = os.Stdout
	var rotating *rotatingWriter
	if filename := os.Getenv("PREVENTION_EVENT_FILE"); filename != "" {
		file, err := newRotatingWriter(filename, preventionLogMaxBytes)
		if err != nil {
			slog.Error("Cannot open prevention event file", "exception_type", "filesystem")
			os.Exit(1)
		}
		rotating = file
		defer rotating.Close()
		eventOutput = file
	}
	app, err := newServer(
		env("PREVENTION_UPSTREAM", "http://nginx:80"),
		env("PREVENTION_POLICY_URL", "http://app:8080/internal/v1/prevention/policy"),
		env("PREVENTION_TOKEN_FILE", "/run/flare-secrets/prevention.token"),
		eventOutput,
	)
	if err != nil {
		slog.Error("Invalid gateway configuration", "exception_type", "configuration")
		os.Exit(1)
	}
	app.policyCache = os.Getenv("PREVENTION_POLICY_CACHE")
	if err := app.loadPolicy(); err != nil {
		slog.Error("Cannot restore last-known-good policy", "exception_type", "policy_cache")
		os.Exit(1)
	}
	defer app.redis.close()
	go app.poll(ctx)
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case now := <-ticker.C:
				app.flushRateLimits(now)
			case <-ctx.Done():
				app.flushRateLimits(time.Now())
				return
			}
		}
	}()
	server := &http.Server{
		Addr:              env("PREVENTION_LISTEN", ":8082"),
		Handler:           publicHandler(app, tlsEnabled),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      35 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    32 * 1024,
	}
	management := &http.Server{
		Addr:              env("PREVENTION_MANAGEMENT_LISTEN", ":8089"),
		Handler:           http.HandlerFunc(app.ServeManagementHTTP),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      35 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    32 * 1024,
	}
	var health *http.Server
	if tlsEnabled {
		server.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		management.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		health = &http.Server{Addr: "127.0.0.1:8081", Handler: healthHandler(app), ReadHeaderTimeout: 2 * time.Second}
		go func() {
			if err := health.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
				slog.Error("Health listener stopped")
				stop()
			}
		}()
	}
	serve := func(s *http.Server) error {
		if tlsEnabled {
			return s.ListenAndServeTLS(certFile, keyFile)
		}
		return s.ListenAndServe()
	}
	go func() {
		if err := serve(management); !errors.Is(err, http.ErrServerClosed) {
			slog.Error("Management listener stopped", "exception_type", "listener")
			stop()
		}
	}()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if health != nil {
			_ = health.Shutdown(shutdown)
		}
		_ = management.Shutdown(shutdown)
		_ = server.Shutdown(shutdown)
	}()
	if err := serve(server); !errors.Is(err, http.ErrServerClosed) {
		slog.Error("Gateway stopped", "exception_type", "listener")
		os.Exit(1)
	}
}

func env(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

// TLS deployments expose SOC only through the separately bound management listener.
func publicHandler(app http.Handler, privateSOC bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		normalized := r.URL.Path
		for i := 0; i < 3; i++ {
			decoded, err := url.PathUnescape(normalized)
			if err != nil || decoded == normalized {
				break
			}
			normalized = decoded
		}
		parts := strings.Split(normalized, "/")
		for i := range parts {
			parts[i] = strings.SplitN(parts[i], ";", 2)[0]
		}
		normalized = path.Clean(strings.Join(parts, "/"))
		if privateSOC && (normalized == "/api/siem" || strings.HasPrefix(normalized, "/api/siem/")) {
			http.NotFound(w, r)
			return
		}
		app.ServeHTTP(w, r)
	})
}
func healthHandler(app http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/healthz" {
			http.NotFound(w, r)
			return
		}
		app.ServeHTTP(w, r)
	})
}
