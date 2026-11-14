package main

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/attribute"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

func TestTraceHeadersCannotChooseTheGatewayRootAndSecretPathsAreNotRecorded(t *testing.T) {
	exporter := tracetest.NewInMemoryExporter()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter), sdktrace.WithSampler(sdktrace.AlwaysSample()))
	defer provider.Shutdown(context.Background())
	request := httptest.NewRequest("GET", "https://app.flarefitness.site/api/demo/decoy-admin-backup?password=SECRET_SENTINEL", nil)
	request.Header.Set("traceparent", "00-"+strings.Repeat("f", 32)+"-"+strings.Repeat("e", 16)+"-01")
	request.Header.Set("tracestate", "SECRET_SENTINEL")
	request.Header.Set("baggage", "SECRET_SENTINEL")
	request, writer, finish := beginRequestSpanWithTracer(request, httptest.NewRecorder(), "fixture-request-123", provider.Tracer("fixture"))
	if request.Header.Get("traceparent") != "" || request.Header.Get("tracestate") != "" || request.Header.Get("baggage") != "" {
		t.Fatal("Public trace context was retained")
	}
	injectGatewayTrace(request)
	context := trace.SpanContextFromContext(request.Context())
	if !context.IsValid() || strings.Contains(request.Header.Get("traceparent"), strings.Repeat("f", 32)) {
		t.Fatal("Caller chose root")
	}
	writer.WriteHeader(404)
	finish()
	spans := exporter.GetSpans()
	if len(spans) != 1 || spans[0].Parent.IsValid() {
		t.Fatal("Expected one new root span")
	}
	for _, value := range spans[0].Attributes {
		if strings.Contains(value.Value.Emit(), "SECRET_SENTINEL") {
			t.Fatal("Secret entered span attributes")
		}
	}
}
func TestResourcePressureDropsEvenOtherwiseSampledSpans(t *testing.T) {
	sampler := &boundedDemoSampler{base: sdktrace.AlwaysSample(), demo: false}
	params := sdktrace.SamplingParameters{ParentContext: context.Background(), Attributes: []attribute.KeyValue{attribute.String("http.route", "demo_decoy")}}
	traceResourcesReady.Store(false)
	if sampler.ShouldSample(params).Decision != sdktrace.Drop {
		t.Fatal("Pressure did not stop export")
	}
	traceResourcesReady.Store(true)
	defer traceResourcesReady.Store(false)
	if sampler.ShouldSample(params).Decision != sdktrace.RecordAndSample {
		t.Fatal("Healthy base sampler was ignored")
	}
}
