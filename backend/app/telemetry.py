"""Traces and metrics. Spans cover ingress, the OPA call and persistence; metrics are Prometheus-format."""

import os

from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from prometheus_client import Counter, Histogram

tracer = trace.get_tracer("p33-opa-authorization-service", "1.0.0")

decisions = Counter(
    "p33_authz_decisions", "Authorization decisions by effect and matched rule", ["effect", "matched_rule"]
)
dependency_failures = Counter("p33_dependency_failures", "Fail-closed outcomes by category", ["category"])
unknown_outcomes = Counter("p33_unknown_outcomes", "Decisions whose recording could not be confirmed")
cache_lookups = Counter("p33_decision_cache", "Decision cache lookups", ["result"])
opa_attempts = Counter("p33_opa_attempts", "OPA evaluation attempts by outcome", ["outcome"])
opa_duration = Histogram(
    "p33_opa_evaluation_seconds",
    "Latency of one OPA REST evaluation",
    buckets=(0.0005, 0.001, 0.002, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1),
)
authorize_duration = Histogram(
    "p33_authorize_seconds",
    "End-to-end authorization latency, including cache, OPA and persistence",
    buckets=(0.001, 0.002, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2),
)


def configure_tracing() -> TracerProvider:
    endpoint = os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT")
    provider = TracerProvider(resource=Resource.create({"service.name": "p33-opa-authorization-service"}))
    trace.set_tracer_provider(provider)
    if not endpoint:
        return provider
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
    from opentelemetry.sdk.trace.export import BatchSpanProcessor

    provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(endpoint=f"{endpoint.rstrip('/')}/v1/traces")))
    return provider
