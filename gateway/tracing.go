package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
)

var traceResourcesReady atomic.Bool

func refreshTraceResources() {
	file, err := os.Open("/run/resource-readiness/web.json")
	if err != nil {
		traceResourcesReady.Store(false)
		return
	}
	defer file.Close()
	bytes, err := io.ReadAll(io.LimitReader(file, 32769))
	if err != nil || len(bytes) > 32768 {
		traceResourcesReady.Store(false)
		return
	}
	var report struct {
		Profile  string    `json:"profile"`
		Phase    string    `json:"phase"`
		CanStart bool      `json:"can_start"`
		At       time.Time `json:"collected_at"`
	}
	err = json.Unmarshal(bytes, &report)
	age := time.Since(report.At)
	traceResourcesReady.Store(err == nil && report.Profile == "web-8" && report.Phase == "demo" && report.CanStart && age >= 0 && age <= 15*time.Second)
}
func watchTraceResources(ctx context.Context) {
	refreshTraceResources()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			refreshTraceResources()
		case <-ctx.Done():
			return
		}
	}
}

type boundedDemoSampler struct {
	base   sdktrace.Sampler
	mu     sync.Mutex
	window int64
	count  int
	demo   bool
}

func (s *boundedDemoSampler) ShouldSample(p sdktrace.SamplingParameters) sdktrace.SamplingResult {
	if !traceResourcesReady.Load() {
		return sdktrace.SamplingResult{Decision: sdktrace.Drop}
	}
	route := ""
	for _, a := range p.Attributes {
		if a.Key == "http.route" {
			route = a.Value.AsString()
		}
	}
	if s.demo && (route == "demo_decoy" || route == "validation_probe") {
		s.mu.Lock()
		now := time.Now().Unix()
		if s.window != now {
			s.window = now
			s.count = 0
		}
		allowed := s.count < 2
		s.count++
		s.mu.Unlock()
		if allowed {
			return sdktrace.SamplingResult{Decision: sdktrace.RecordAndSample}
		}
	}
	return s.base.ShouldSample(p)
}
func (s *boundedDemoSampler) Description() string { return "FlareBoundedDemoAndOnePercent" }
func configureTracing(ctx context.Context) (func(context.Context) error, error) {
	if os.Getenv("SOC_TRACING_ENABLED") != "true" {
		return func(context.Context) error { return nil }, nil
	}
	exporter, err := otlptracehttp.New(ctx, otlptracehttp.WithEndpoint("otel-collector:4318"), otlptracehttp.WithInsecure(),
		otlptracehttp.WithTimeout(2*time.Second), otlptracehttp.WithRetry(otlptracehttp.RetryConfig{Enabled: false}))
	if err != nil {
		return nil, err
	}
	go watchTraceResources(ctx)
	provider := sdktrace.NewTracerProvider(sdktrace.WithResource(resource.NewSchemaless(attribute.String("service.name", "flare-gateway"))),
		sdktrace.WithSampler(&boundedDemoSampler{base: sdktrace.TraceIDRatioBased(0.01), demo: os.Getenv("SOC_TRACING_DEMO_SAMPLE_ENABLED") == "true"}),
		sdktrace.WithBatcher(exporter, sdktrace.WithMaxQueueSize(512), sdktrace.WithMaxExportBatchSize(64), sdktrace.WithBatchTimeout(time.Second), sdktrace.WithExportTimeout(2*time.Second)))
	otel.SetTracerProvider(provider)
	return provider.Shutdown, nil
}
func spanRoute(path string) string {
	switch path {
	case "/api/demo/decoy-admin-backup":
		return "demo_decoy"
	case "/api/demo/validation-probe":
		return "validation_probe"
	case "/api/auth/login":
		return "auth_login"
	case "/api/auth/me":
		return "auth_me"
	default:
		return "api_other"
	}
}
func stripPublicTraceHeaders(header http.Header) {
	header.Del("traceparent")
	header.Del("tracestate")
	header.Del("baggage")
}
func injectGatewayTrace(request *http.Request) {
	stripPublicTraceHeaders(request.Header)
	propagation.TraceContext{}.Inject(request.Context(), propagation.HeaderCarrier(request.Header))
}

type traceResponse struct {
	http.ResponseWriter
	status int
}

func (w *traceResponse) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
		w.ResponseWriter.WriteHeader(status)
	}
}
func (w *traceResponse) Write(value []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(200)
	}
	return w.ResponseWriter.Write(value)
}
func (w *traceResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func beginRequestSpan(request *http.Request, writer http.ResponseWriter, id string) (*http.Request, http.ResponseWriter, func()) {
	return beginRequestSpanWithTracer(request, writer, id, otel.Tracer("flare-manual"))
}
func beginRequestSpanWithTracer(request *http.Request, writer http.ResponseWriter, id string, tracer trace.Tracer) (*http.Request, http.ResponseWriter, func()) {
	stripPublicTraceHeaders(request.Header)
	method := request.Method
	switch method {
	case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
	default:
		method = "OTHER"
	}
	ctx, span := tracer.Start(request.Context(), method+" "+spanRoute(request.URL.Path), trace.WithNewRoot(), trace.WithSpanKind(trace.SpanKindServer),
		trace.WithAttributes(attribute.String("http.route", spanRoute(request.URL.Path)), attribute.String("http.request.method", method), attribute.String("http.request.id", id)))
	capture := &traceResponse{ResponseWriter: writer}
	return request.WithContext(ctx), capture, func() {
		status := capture.status
		if status == 0 {
			status = 200
		}
		span.SetAttributes(attribute.Int("http.response.status_code", status))
		if status >= 500 {
			span.SetStatus(codes.Error, "")
		}
		span.End()
	}
}
