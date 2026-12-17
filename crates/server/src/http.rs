//! HTTP connection limits, protocol settings, and connection draining.

use std::{future::Future, time::Duration};

use axum::{Router, extract::ConnectInfo};
use hyper::rt::Executor;
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    server::{conn::auto::Builder, graceful::GracefulShutdown},
    service::TowerToHyperService,
};
use tokio::{net::TcpListener, task::JoinSet};
use tokio_util::{sync::CancellationToken, task::TaskTracker};
use tower::ServiceExt;

/// Maximum open sockets before new connections wait in the kernel backlog.
const MAX_CONNECTIONS: usize = 512;
/// Limits both the initial protocol handshake and subsequent HTTP/1 request headers.
const HEADER_TIMEOUT: Duration = Duration::from_secs(15);
/// Maximum time for active requests to finish after a shutdown signal.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(15);

/// Track Hyper's HTTP/2 request tasks, which can outlive the connection future.
#[derive(Clone)]
struct StreamExecutor {
    /// All request tasks spawned by the HTTP/2 connection drivers.
    tasks: TaskTracker,
    /// Cancels streams left running after their connections close.
    stop: CancellationToken,
}

impl<F> Executor<F> for StreamExecutor
where
    F: Future<Output = ()> + Send + 'static,
{
    fn execute(&self, future: F) {
        let stop = self.stop.clone();
        self.tasks.spawn(async move {
            let _completed = stop.run_until_cancelled(future).await;
        });
    }
}

/// Serve HTTP/1.1 and HTTP/2 until cancellation, then join all connection and stream tasks.
pub async fn serve(listener: TcpListener, app: Router, cancel: CancellationToken) {
    serve_with_timeouts(listener, app, cancel, HEADER_TIMEOUT, DRAIN_TIMEOUT).await;
}

/// Separate deadlines allow the shutdown and timeout paths to be exercised with real sockets.
async fn serve_with_timeouts(
    listener: TcpListener,
    app: Router,
    cancel: CancellationToken,
    header_timeout: Duration,
    drain_timeout: Duration,
) {
    let executor = StreamExecutor {
        tasks: TaskTracker::new(),
        stop: CancellationToken::new(),
    };
    let mut builder = Builder::new(executor.clone());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(header_timeout)
        .max_buf_size(64 * 1024);
    builder
        .http2()
        .timer(TokioTimer::new())
        .max_concurrent_streams(128)
        .keep_alive_interval(Duration::from_secs(30))
        .keep_alive_timeout(Duration::from_secs(20));

    let graceful = GracefulShutdown::new();
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            Some(result) = connections.join_next(), if !connections.is_empty() => {
                if let Err(error) = result {
                    tracing::error!(%error, "HTTP connection task failed");
                }
            }
            accepted = listener.accept(), if connections.len() < MAX_CONNECTIONS => {
                let (socket, peer) = match accepted {
                    Ok(connection) => connection,
                    Err(error) => {
                        tracing::warn!(%error, "Failed to accept HTTP connection");
                        tokio::select! {
                            () = cancel.cancelled() => break,
                            () = tokio::time::sleep(Duration::from_millis(100)) => {}
                        }
                        continue;
                    }
                };
                if let Err(error) = socket.set_nodelay(true) {
                    tracing::debug!(%peer, %error, "Could not set TCP_NODELAY");
                }
                let first_request = CancellationToken::new();
                let service = TowerToHyperService::new(app.clone().map_request({
                    let first_request = first_request.clone();
                    move |mut request: axum::http::Request<hyper::body::Incoming>| {
                        request.extensions_mut().insert(ConnectInfo(peer));
                        first_request.cancel();
                        request
                    }
                }));
                let connection = builder.serve_connection(TokioIo::new(socket), service).into_owned();
                let watcher = graceful.watcher();
                connections.spawn(async move {
                    let mut connection = std::pin::pin!(watcher.watch(connection));
                    let result = tokio::select! {
                        result = &mut connection => result,
                        () = first_request.cancelled() => connection.await,
                        () = tokio::time::sleep(header_timeout) => {
                            tracing::debug!(%peer, "First HTTP request timed out");
                            return;
                        }
                    };
                    if let Err(error) = result {
                        tracing::debug!(%peer, %error, "HTTP connection ended with an error");
                    }
                });
            }
        }
    }

    drop(listener);
    tracing::info!(connections = connections.len(), "Draining HTTP connections");
    if tokio::time::timeout(drain_timeout, graceful.shutdown())
        .await
        .is_err()
    {
        tracing::warn!(connections = connections.len(), "HTTP drain timed out");
        connections.abort_all();
    }
    while let Some(result) = connections.join_next().await {
        if let Err(error) = result
            && !error.is_cancelled()
        {
            tracing::error!(%error, "HTTP connection task failed during shutdown");
        }
    }
    executor.stop.cancel();
    executor.tasks.close();
    executor.tasks.wait().await;
}

#[cfg(test)]
mod tests {
    use std::{future::pending, sync::Arc};

    use axum::routing::get;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
        sync::Notify,
        time::timeout,
    };

    use super::*;

    /// Checks that a connection stalled on an incomplete HTTP/2 preface is closed after the timeout.
    #[tokio::test]
    async fn incomplete_protocol_preface_is_closed() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("bound address");
        let cancel = CancellationToken::new();
        let app = Router::new().route("/", get(|| async { "OK" }));
        let server = tokio::spawn(serve_with_timeouts(
            listener,
            app,
            cancel.clone(),
            Duration::from_millis(100),
            Duration::from_secs(1),
        ));

        let mut socket = TcpStream::connect(address).await.expect("connect");
        socket
            .write_all(b"PRI *")
            .await
            .expect("write partial preface");
        let mut buffer = Vec::new();
        let read = timeout(Duration::from_secs(3), socket.read_to_end(&mut buffer))
            .await
            .expect("incomplete preface must time out");
        if let Err(error) = read {
            assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
        }
        cancel.cancel();
        server.await.expect("server stopped");
    }

    /// Checks that the shutdown drain timeout drops a stuck HTTP/2 handler and unblocks its client.
    #[tokio::test]
    async fn http2_request_tasks_are_dropped_after_drain_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("bound address");
        let cancel = CancellationToken::new();
        let started = Arc::new(Notify::new());
        let dropped = CancellationToken::new();
        let app = Router::new().route(
            "/",
            get({
                let started = Arc::clone(&started);
                let dropped = dropped.clone();
                move || async move {
                    let _on_drop = dropped.drop_guard();
                    started.notify_one();
                    pending::<&'static str>().await
                }
            }),
        );
        let server = tokio::spawn(serve_with_timeouts(
            listener,
            app,
            cancel.clone(),
            Duration::from_secs(3),
            Duration::from_millis(100),
        ));
        let client = reqwest::Client::builder()
            .http2_prior_knowledge()
            .build()
            .expect("client");
        let request =
            tokio::spawn(async move { client.get(format!("http://{address}/")).send().await });
        timeout(Duration::from_secs(3), started.notified())
            .await
            .expect("request entered handler");
        cancel.cancel();
        timeout(Duration::from_secs(3), server)
            .await
            .expect("server drained")
            .expect("server joined");
        assert!(
            dropped.is_cancelled(),
            "handler should drop before the server returns"
        );
        let response = timeout(Duration::from_secs(3), request)
            .await
            .expect("client unblocked")
            .expect("client joined");
        assert!(
            response.is_err(),
            "unfinished request should not get a response"
        );
    }
}
