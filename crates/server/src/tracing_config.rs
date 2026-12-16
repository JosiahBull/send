//! Tracing configuration, prometheus metrics, and other observaility configuration and testing is
//! handled here.

use opentelemetry::trace::TracerProvider;
use opentelemetry_otlp::{LogExporter, SpanExporter};
use opentelemetry_sdk::logs::SdkLoggerProvider;
use opentelemetry_sdk::{propagation::TraceContextPropagator, trace::SdkTracerProvider};
use std::time::Duration;
use tracing_subscriber::Layer;
use tracing_subscriber::layer::SubscriberExt;

use crate::error::ServerResult;

/// Initialize the logger provider for logs.
fn init_logger_provider() -> ServerResult<SdkLoggerProvider> {
    // Note Opentelemetry does not provide a global API to manage the logger provider.
    let provider = SdkLoggerProvider::builder()
        .with_batch_exporter(LogExporter::builder().with_tonic().build()?)
        .build();

    Ok(provider)
}

/// Providers owned by the application until all application tasks have stopped.
pub struct Telemetry {
    /// OTLP trace pipeline.
    tracer: SdkTracerProvider,
    /// OTLP log pipeline.
    logger: SdkLoggerProvider,
}

impl Telemetry {
    /// Flush the providers on a blocking thread while Tokio can still drive the exporters.
    pub async fn shutdown(self) {
        if let Err(error) = tokio::task::spawn_blocking(move || {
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

/// Initialize stdout logging and, when configured, OTLP tracing and logs.
pub fn init_tracing() -> Option<Telemetry> {
    if std::env::var_os("OTEL_EXPORTER_OTLP_ENDPOINT").is_none_or(|endpoint| endpoint.is_empty()) {
        tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .compact()
            .init();
        return None;
    }
    opentelemetry::global::set_text_map_propagator(TraceContextPropagator::new());

    // Tracing
    // Uses OTEL_EXPORTER_OTLP_TRACES_ENDPOINT
    // Assumes a GRPC endpoint (e.g port 4317)
    let exporter = SpanExporter::builder()
        .with_tonic()
        .build()
        .expect("Failed to create OTLP exporter");

    let tracer_provider = opentelemetry_sdk::trace::SdkTracerProvider::builder()
        .with_batch_exporter(exporter)
        //.with_resource(opentelemetry_sdk::Resource::default())
        .build();

    // Explicitly set the tracer provider globally
    opentelemetry::global::set_tracer_provider(tracer_provider.clone());

    // Filter the tracing layer - we can add custom filters that only impact the tracing layer
    let tracing_level_filter = tracing_subscriber::filter::Targets::new()
        .with_target(env!("CARGO_PKG_NAME"), tracing::Level::TRACE)
        .with_target("sqlx", tracing::Level::DEBUG)
        .with_target("tower_http", tracing::Level::INFO)
        .with_target("hyper_util", tracing::Level::INFO)
        .with_target("h2", tracing::Level::WARN)
        // Note an optional feature flag crate sets this most important trace from tracing to info level
        .with_target("otel::tracing", tracing::Level::INFO)
        .with_default(tracing::Level::INFO);

    // turn our OTLP pipeline into a tracing layer
    let tracing_opentelemetry_layer = tracing_opentelemetry::layer()
        .with_tracer(tracer_provider.tracer(env!("CARGO_PKG_NAME")))
        .with_filter(tracing_level_filter);

    // Configure the stdout fmt layer
    let format = tracing_subscriber::fmt::format()
        .with_level(true)
        .with_target(true)
        .with_thread_ids(false)
        .with_thread_names(false)
        .compact();

    let fmt_layer = tracing_subscriber::fmt::layer().event_format(format);

    // Logs to OTEL
    // Note this won't have trace context because that's only known about by the tracing system
    // not the opentelemetry system. https://github.com/open-telemetry/opentelemetry-rust/issues/1378
    let log_provider = init_logger_provider().expect("Failed to create logger provider");
    // Add a tracing filter to filter events from crates used by opentelemetry-otlp.
    // The filter levels are set as follows:
    // - Allow `info` level and above by default.
    // - Restrict `hyper`, `tonic`, and `reqwest` to `error` level logs only.
    // This ensures events generated from these crates within the OTLP Exporter are not looped back,
    // thus preventing infinite event generation.
    // Note: This will also drop events from these crates used outside the OTLP Exporter.
    // For more details, see: https://github.com/open-telemetry/opentelemetry-rust/issues/761
    let otel_log_filter = tracing_subscriber::EnvFilter::new(format!(
        "info,backend=debug,{}=debug,sqlx=info",
        env!("CARGO_PKG_NAME")
    ))
    .add_directive("hyper=error".parse().expect("Failed to parse directive"))
    .add_directive("tonic=error".parse().expect("Failed to parse directive"))
    .add_directive("reqwest=error".parse().expect("Failed to parse directive"));

    let otel_log_layer =
        opentelemetry_appender_tracing::layer::OpenTelemetryTracingBridge::new(&log_provider)
            .with_filter(otel_log_filter);

    // Build the subscriber by combining layers
    let subscriber = tracing_subscriber::Registry::default()
        // .with(
        //     console_subscriber::ConsoleLayer::builder()
        //         .with_default_env()
        //         .server_addr(([0, 0, 0, 0], 6669))
        //         .spawn(),
        // )
        .with(otel_log_layer)
        .with(tracing_opentelemetry_layer)
        .with(fmt_layer.with_filter(tracing_subscriber::EnvFilter::from_default_env()));

    // Set the subscriber as the global default
    tracing::subscriber::set_global_default(subscriber).expect("Failed to set subscriber");
    Some(Telemetry {
        tracer: tracer_provider,
        logger: log_provider,
    })
}
