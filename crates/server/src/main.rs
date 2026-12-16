#![doc = include_str!("../README.md")]

mod auth;
mod config;
mod error;
mod extractors;
mod http;
mod http_metrics;
mod routes;
mod template;
mod tracing_config;
mod uploads;

use std::{sync::Arc, time::Duration};

use tokio::{
    net::TcpListener,
    signal::unix::{SignalKind, signal},
    task::JoinSet,
};
use tokio_util::sync::CancellationToken;

use crate::error::{ServerError, ServerResult};

#[tokio::main]
async fn main() -> ServerResult<()> {
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let env = std::env::vars().collect();
    let config = config::Config::from_env(&env)?;
    let telemetry = tracing_config::init()?;
    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        commit = option_env!("VERGEN_GIT_SHA").unwrap_or("unknown"),
        target = env!("VERGEN_CARGO_TARGET_TRIPLE"),
        "Starting send"
    );

    let result = run(config, async {
        tokio::select! {
            _ = terminate.recv() => tracing::info!("Received SIGTERM"),
            _ = interrupt.recv() => tracing::info!("Received SIGINT"),
        }
    })
    .await;

    if let Some(telemetry) = telemetry {
        telemetry.shutdown().await;
    }
    result
}

/// Initialize and run the application, then close the database after all tasks have stopped.
async fn run(
    config: config::Config,
    shutdown_signal: impl Future<Output = ()>,
) -> ServerResult<()> {
    let listener = TcpListener::bind((config.server.host, config.server.port)).await?;
    let database_options = config
        .database
        .url
        .parse::<sqlx::sqlite::SqliteConnectOptions>()?
        .create_if_missing(true);
    let db_pool = sqlx::sqlite::SqlitePoolOptions::new()
        .acquire_timeout(Duration::from_secs(5))
        .connect_with(database_options)
        .await?;
    let result = async {
        database::migrate(&db_pool).await?;

        let github_keys = Arc::new(auth::GithubKeys::builder()
            .sources_to_check(config.auth.auth_keys.into_iter()
                .map(|(url, username)| auth::KeySource { url, username })
                .collect())
            .key_refresh_interval(config.auth.key_refresh_interval)
            .max_number_of_keys(config.auth.max_number_of_keys_per_user)
            .max_time_allowed_since_refresh(config.auth.max_time_allowed_since_refresh)
            .nonce_time_to_live(config.auth.nonce_max_time_to_live)
            .build());

        let uploads = Arc::new(uploads::Uploads::builder()
            .db_pool(db_pool.clone())
            .cache_directory(config.upload.cache_directory)
            .max_allowed_cache_size(config.upload.max_cache_size_bytes)
            .max_allowed_file_size(config.upload.max_file_size_bytes)
            .min_time_to_live(config.upload.min_file_time_to_live)
            .max_time_to_live(config.upload.max_file_time_to_live)
            .bookkeeping_interval(config.upload.book_keeping_interval)
            .build().await?);

        let cancel_workers = CancellationToken::new();
        let cancel_http = CancellationToken::new();
        let (app, prune_rate_limiter) = routes::router(routes::AppState {
            github_keys: Arc::clone(&github_keys),
            uploads: Arc::clone(&uploads),
            templates: Arc::new(template::Templates::new()),
            url_base: config.server.domain,
        }, config.rate_limit, cancel_workers.clone());

        tracing::info!(addr = %listener.local_addr()?, "Listening");
        let mut workers = JoinSet::new();
        workers.spawn({
            let cancel = cancel_workers.clone();
            async move { github_keys.maintain(cancel).await }
        });
        workers.spawn({
            let cancel = cancel_workers.clone();
            let uploads = Arc::clone(&uploads);
            async move { uploads.maintain(cancel).await }
        });
        workers.spawn(prune_rate_limiter);

        let shutdown = async {
            let result = tokio::select! {
                () = shutdown_signal => Ok(()),
                worker = workers.join_next() => match worker {
                    Some(Err(error)) => Err(error.into()),
                    Some(Ok(Err(error))) => Err(error),
                    Some(Ok(Ok(()))) | None => Err(ServerError::Internal("Background maintenance stopped unexpectedly".into())),
                },
            };
            cancel_http.cancel();
            result
        };

        let ((), result) = tokio::join!(http::serve(listener, app, cancel_http.clone()), shutdown);
        cancel_workers.cancel();
        let mut finalizers = uploads.take_finalizers();
        let (workers_result, uploads_result) = tokio::join!(stop_workers(&mut workers), stop_workers(&mut finalizers));
        result.and(workers_result).and(uploads_result)
    }.await;
    db_pool.close().await;
    tracing::info!("Server stopped");
    result
}

/// Join remaining maintenance tasks, aborting and reaping them at the deadline.
async fn stop_workers(workers: &mut JoinSet<ServerResult<()>>) -> ServerResult<()> {
    let mut result = Ok(());
    let drain = async {
        while let Some(worker) = workers.join_next().await {
            if let Err(error) = worker.map_err(ServerError::from).and_then(|inner| inner) {
                tracing::error!(%error, "Background maintenance failed");
                result = Err(error);
            }
        }
    };
    if let Err(error) = tokio::time::timeout(Duration::from_secs(10), drain).await {
        workers.shutdown().await;
        tracing::error!("Background maintenance did not stop before the deadline");
        return Err(error.into());
    }
    result
}
