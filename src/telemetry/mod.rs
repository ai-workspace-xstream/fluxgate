use pingora::http::RequestHeader;
use pingora::proxy::Session;
use std::sync::atomic::{AtomicBool, Ordering};

static TRACING_ENABLED: AtomicBool = AtomicBool::new(false);

pub fn is_enabled() -> bool {
    TRACING_ENABLED.load(Ordering::Relaxed)
}

#[cfg(any(feature = "apm", test))]
fn env_truthy(key: &str) -> Option<bool> {
    std::env::var(key)
        .ok()
        .and_then(|v| match v.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Some(true),
            "0" | "false" | "no" | "off" => Some(false),
            _ => None,
        })
}

#[cfg(any(feature = "apm", test))]
fn first_non_empty(keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Ok(v) = std::env::var(k) {
            let t = v.trim();
            if !t.is_empty() {
                return Some(t.to_string());
            }
        }
    }
    None
}

#[cfg(any(feature = "apm", test))]
fn resolve_runtime_enabled() -> bool {
    if env_truthy("OTEL_SDK_DISABLED") == Some(true) {
        return false;
    }
    if let Some(flag) =
        env_truthy("FLUXGATE_APM_ENABLED").or_else(|| env_truthy("DD_TRACE_ENABLED"))
    {
        if !flag {
            return false;
        }
    }
    first_non_empty(&[
        "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
        "OTEL_EXPORTER_OTLP_ENDPOINT",
    ])
    .is_some()
}

pub fn reload_from_env() -> bool {
    #[cfg(feature = "apm")]
    {
        let next = resolve_runtime_enabled();
        TRACING_ENABLED.store(next, Ordering::Relaxed);
        next
    }
    #[cfg(not(feature = "apm"))]
    {
        TRACING_ENABLED.store(false, Ordering::Relaxed);
        false
    }
}

#[cfg(feature = "apm")]
mod imp {
    use super::*;
    use opentelemetry::global;
    use opentelemetry::propagation::{Extractor, Injector, TextMapPropagator};
    use opentelemetry::trace::{Span, SpanKind, Status, TraceContextExt, Tracer};
    use opentelemetry::{Context, KeyValue};
    use opentelemetry_otlp::{SpanExporter, WithExportConfig};
    use opentelemetry_sdk::propagation::TraceContextPropagator;
    use opentelemetry_sdk::runtime::Tokio;
    use opentelemetry_sdk::trace::{Sampler, TracerProvider};
    use opentelemetry_sdk::Resource;
    use std::sync::OnceLock;

    static PROPAGATOR: OnceLock<TraceContextPropagator> = OnceLock::new();

    fn propagator() -> &'static TraceContextPropagator {
        PROPAGATOR.get_or_init(TraceContextPropagator::new)
    }

    struct HeaderExtractor<'a>(&'a http::HeaderMap);

    impl Extractor for HeaderExtractor<'_> {
        fn get(&self, key: &str) -> Option<&str> {
            self.0.get(key).and_then(|v| v.to_str().ok())
        }

        fn keys(&self) -> Vec<&str> {
            self.0.keys().map(|k| k.as_str()).collect()
        }
    }

    struct PingoraHeaderInjector<'a>(&'a mut RequestHeader);

    impl Injector for PingoraHeaderInjector<'_> {
        fn set(&mut self, key: &str, value: String) {
            let _ = self.0.insert_header(key.to_string(), value);
        }
    }

    pub struct TelemetryGuard {
        provider: Option<TracerProvider>,
    }

    impl Drop for TelemetryGuard {
        fn drop(&mut self) {
            if let Some(p) = self.provider.take() {
                let _ = p.shutdown();
            }
        }
    }

    #[derive(Default)]
    pub struct RequestSpan {
        cx: Option<Context>,
    }

    impl RequestSpan {
        pub fn noop() -> Self {
            Self::default()
        }
    }

    static TELEMETRY_RUNTIME: std::sync::OnceLock<Option<tokio::runtime::Runtime>> =
        std::sync::OnceLock::new();

    fn telemetry_runtime() -> Option<&'static tokio::runtime::Runtime> {
        TELEMETRY_RUNTIME
            .get_or_init(|| {
                tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(1)
                    .thread_name("fluxgate-otel")
                    .enable_all()
                    .build()
                    .ok()
            })
            .as_ref()
    }

    pub fn init_from_env() -> TelemetryGuard {
        global::set_text_map_propagator(TraceContextPropagator::new());
        let endpoint = match first_non_empty(&[
            "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
            "OTEL_EXPORTER_OTLP_ENDPOINT",
        ]) {
            Some(ep) => ep,
            None => {
                TRACING_ENABLED.store(false, Ordering::Relaxed);
                return TelemetryGuard { provider: None };
            }
        };

        let service = first_non_empty(&["OTEL_SERVICE_NAME", "DD_SERVICE"])
            .unwrap_or_else(|| "fluxgate".to_string());
        let env_name = first_non_empty(&["DD_ENV", "ENVIRONMENT"]);
        let sample_rate = first_non_empty(&["OTEL_TRACES_SAMPLER_ARG"])
            .and_then(|s| s.parse::<f64>().ok())
            .unwrap_or(1.0)
            .clamp(0.0, 1.0);

        let _rt_guard = if tokio::runtime::Handle::try_current().is_ok() {
            None
        } else {
            telemetry_runtime().map(|rt| rt.enter())
        };

        let exporter = match SpanExporter::builder()
            .with_http()
            .with_endpoint(endpoint.clone())
            .build()
        {
            Ok(exp) => exp,
            Err(err) => {
                tracing::warn!(error = %err, "Failed to initialize OTLP HTTP exporter; tracing disabled");
                TRACING_ENABLED.store(false, Ordering::Relaxed);
                return TelemetryGuard { provider: None };
            }
        };

        let mut attrs = vec![KeyValue::new("service.name", service.clone())];
        if let Some(env_val) = env_name {
            attrs.push(KeyValue::new("deployment.environment", env_val));
        }

        let provider = TracerProvider::builder()
            .with_batch_exporter(exporter, Tokio)
            .with_sampler(Sampler::ParentBased(Box::new(Sampler::TraceIdRatioBased(
                sample_rate,
            ))))
            .with_resource(Resource::new(attrs))
            .build();

        global::set_tracer_provider(provider.clone());
        let enabled = resolve_runtime_enabled();
        TRACING_ENABLED.store(enabled, Ordering::Relaxed);
        tracing::info!(
            service = %service,
            endpoint = %endpoint,
            sample_rate,
            enabled,
            "Initialized optional OTLP HTTP telemetry"
        );
        TelemetryGuard {
            provider: Some(provider),
        }
    }

    pub fn start_request_span(session: &Session) -> RequestSpan {
        if !is_enabled() {
            return RequestSpan::noop();
        }
        let req = session.req_header();
        let parent_cx = propagator().extract(&HeaderExtractor(&req.headers));
        let method = req.method.as_str().to_string();
        let path = req.uri.path().to_string();
        let host = req
            .headers
            .get("host")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let span_name = format!("HTTP {}", method);

        let tracer = global::tracer("fluxgate");
        let mut builder = tracer.span_builder(span_name);
        builder.span_kind = Some(SpanKind::Server);
        let mut span = tracer.build_with_context(builder, &parent_cx);
        span.set_attribute(KeyValue::new("http.request.method", method));
        span.set_attribute(KeyValue::new("url.path", path));
        if !host.is_empty() {
            span.set_attribute(KeyValue::new("server.address", host));
        }
        let cx = parent_cx.with_span(span);
        RequestSpan { cx: Some(cx) }
    }

    pub fn inject_upstream_headers(span: &RequestSpan, upstream_request: &mut RequestHeader) {
        if !is_enabled() {
            return;
        }
        if let Some(cx) = &span.cx {
            propagator().inject_context(cx, &mut PingoraHeaderInjector(upstream_request));
        }
    }

    pub fn finish_request_span(
        mut span: RequestSpan,
        status: u16,
        route_label: &str,
        err_msg: Option<&str>,
    ) {
        if let Some(cx) = span.cx.take() {
            let s = cx.span();
            s.set_attribute(KeyValue::new("http.response.status_code", status as i64));
            s.set_attribute(KeyValue::new("fluxgate.route", route_label.to_string()));
            if let Some(msg) = err_msg {
                s.set_status(Status::error(msg.to_string()));
            } else if status >= 500 {
                s.set_status(Status::error(format!("HTTP {}", status)));
            }
            s.end();
        }
    }
}

#[cfg(not(feature = "apm"))]
mod imp {
    use super::*;

    pub struct TelemetryGuard;

    #[derive(Default)]
    pub struct RequestSpan;

    impl RequestSpan {
        pub fn noop() -> Self {
            Self
        }
    }

    pub fn init_from_env() -> TelemetryGuard {
        TRACING_ENABLED.store(false, Ordering::Relaxed);
        TelemetryGuard
    }

    pub fn start_request_span(_session: &Session) -> RequestSpan {
        RequestSpan
    }

    pub fn inject_upstream_headers(_span: &RequestSpan, _upstream_request: &mut RequestHeader) {}

    pub fn finish_request_span(
        _span: RequestSpan,
        _status: u16,
        _route_label: &str,
        _err_msg: Option<&str>,
    ) {
    }
}

pub use imp::{
    finish_request_span, init_from_env, inject_upstream_headers, start_request_span, RequestSpan,
    TelemetryGuard,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[cfg(feature = "apm")]
    #[test]
    fn init_on_sync_thread_with_endpoint_does_not_panic() {
        let _guard = ENV_LOCK.lock().unwrap();
        std::env::set_var(
            "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
            "http://127.0.0.1:4318/v1/traces",
        );
        std::env::set_var("OTEL_SDK_DISABLED", "false");
        std::env::set_var("FLUXGATE_APM_ENABLED", "true");
        let guard = init_from_env();
        assert!(is_enabled());
        drop(guard);
        std::env::remove_var("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT");
        std::env::remove_var("OTEL_SDK_DISABLED");
        std::env::remove_var("FLUXGATE_APM_ENABLED");
    }

    #[test]
    fn runtime_disabled_when_endpoint_missing() {
        let _guard = ENV_LOCK.lock().unwrap();
        std::env::remove_var("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT");
        std::env::remove_var("OTEL_EXPORTER_OTLP_ENDPOINT");
        std::env::remove_var("OTEL_SDK_DISABLED");
        assert!(!resolve_runtime_enabled());
    }

    #[test]
    fn runtime_respects_otel_sdk_disabled() {
        let _guard = ENV_LOCK.lock().unwrap();
        std::env::set_var(
            "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
            "http://127.0.0.1:9529/otel/v1/traces",
        );
        std::env::set_var("OTEL_SDK_DISABLED", "true");
        assert!(!resolve_runtime_enabled());
        std::env::set_var("OTEL_SDK_DISABLED", "false");
        assert!(resolve_runtime_enabled());
        std::env::remove_var("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT");
        std::env::remove_var("OTEL_SDK_DISABLED");
    }
}
