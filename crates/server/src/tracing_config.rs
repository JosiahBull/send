//! Compact console logs and optional OTLP/gRPC export.

use std::time::Duration;

use opentelemetry::{global, trace::TracerProvider};
use opentelemetry_appender_tracing::layer::OpenTelemetryTracingBridge;
use opentelemetry_otlp::{LogExporter, SpanExporter};
use opentelemetry_sdk::{
    logs::SdkLoggerProvider, propagation::TraceContextPropagator, trace::SdkTracerProvider,
};
use tracing_subscriber::{EnvFilter, Layer, filter::Targets, fmt, prelude::*};

use crate::error::ServerResult;

/// OTLP providers retained until the server has stopped.
pub struct Telemetry {
    /// Span exporter and its batch processor.
    tracer: SdkTracerProvider,
    /// Log exporter and its batch processor.
    logger: SdkLoggerProvider,
}

impl Telemetry {
    /// Flush the providers while Tokio can still drive the gRPC connections.
    pub async fn shutdown(self) {
        if let Err(error) = tokio::task::spawn_blocking(move || {
            /// Maximum time allowed for each exporter to flush.
            const TIMEOUT: Duration = Duration::from_secs(5);
            if let Err(error) = self.tracer.shutdown_with_timeout(TIMEOUT) {
                tracing::warn!(%error, "Could not flush trace exporter");
            }
            if let Err(error) = self.logger.shutdown_with_timeout(TIMEOUT) {
                tracing::warn!(%error, "Could not flush log exporter");
            }
        })
        .await
        {
            tracing::warn!(%error, "Telemetry shutdown task failed");
        }
    }
}

/// Install console logging and enable OTLP when the shared endpoint is set.
pub fn init() -> ServerResult<Option<Telemetry>> {
    let telemetry = if std::env::var_os("OTEL_EXPORTER_OTLP_ENDPOINT")
        .is_some_and(|endpoint| !endpoint.is_empty())
    {
        let spans = SpanExporter::builder().with_tonic().build()?;
        let logs = LogExporter::builder().with_tonic().build()?;
        Some(Telemetry {
            tracer: SdkTracerProvider::builder()
                .with_batch_exporter(spans)
                .build(),
            logger: SdkLoggerProvider::builder()
                .with_batch_exporter(logs)
                .build(),
        })
    } else {
        None
    };

    let traces = telemetry.as_ref().map(|telemetry| {
        global::set_text_map_propagator(TraceContextPropagator::new());
        global::set_tracer_provider(telemetry.tracer.clone());
        tracing_opentelemetry::layer()
            .with_tracer(telemetry.tracer.tracer(env!("CARGO_PKG_NAME")))
            .with_filter(
                Targets::new()
                    .with_default(tracing::Level::INFO)
                    .with_target(env!("CARGO_PKG_NAME"), tracing::Level::TRACE)
                    .with_target("sqlx", tracing::Level::DEBUG)
                    .with_target("h2", tracing::Level::WARN),
            )
    });

    let logs = telemetry.as_ref().map(|telemetry| {
        // Keep exporter transport chatter out of the log pipeline that generated it.
        OpenTelemetryTracingBridge::new(&telemetry.logger).with_filter(EnvFilter::new(concat!(
            "info,backend=debug,",
            env!("CARGO_PKG_NAME"),
            "=debug,hyper=error,tonic=error,reqwest=error"
        )))
    });

    tracing_subscriber::registry()
        .with(logs)
        .with(traces)
        .with(
            fmt::layer()
                .compact()
                .with_filter(EnvFilter::from_default_env()),
        )
        .init();
    Ok(telemetry)
}
