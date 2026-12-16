//! Routing, middleware, and HTTP handlers.

use std::sync::Arc;

use crate::template::DownloadPageFields;
use crate::{
    auth, config,
    error::{ServerError, ServerResult},
    extractors, http_metrics, template, uploads,
};
use axum::{
    Json, Router,
    body::Body,
    extract::{self, FromRequestParts, State},
    response::{Html, IntoResponse, Response},
    routing::{any, get, post},
};
use axum_extra::{TypedHeader, headers};
use axum_tracing_opentelemetry::middleware::{OtelAxumLayer, OtelInResponseLayer};
use futures::TryStreamExt;
use human_friendly_ids::UploadId;
use reqwest::{
    Url,
    header::{CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_LENGTH, CONTENT_TYPE, EXPIRES},
};
use tokio_util::sync::CancellationToken;
use tower_governor::{GovernorLayer, governor::GovernorConfigBuilder};
use tower_http::{compression::CompressionLayer, timeout::RequestBodyTimeoutLayer};

/// Global state shared for all requests.
#[derive(Debug, Clone)]
pub struct AppState {
    /// AUthentication service which relies on ssh keys.
    pub github_keys: Arc<auth::GithubKeys>,
    /// Upload manager for abstracting file uploads/downloads.
    pub uploads: Arc<uploads::Uploads>,
    /// A templating engine for server-side rendering.
    pub templates: Arc<template::Templates>,
    /// What url the service is being hosted at, e.g. `https://www.uploads.google.com/`. Should be a
    /// full URL including the `https`, `www` and a trailing slash.
    pub url_base: Url,
}

// Handlers
/// Generate a new nonce for authenticating an upload request.
#[tracing::instrument(skip(state))]
#[axum::debug_handler]
async fn get_nonce(State(state): State<AppState>) -> axum::Json<String> {
    let nonce = state.github_keys.generate_nonce().await;
    axum::Json(nonce)
}

/// The username verified against the signed request nonce.
struct UploadUser(String);

impl FromRequestParts<AppState> for UploadUser {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let TypedHeader(headers::Authorization(token)) = TypedHeader::<
            headers::Authorization<auth::AuthenticatedUpload>,
        >::from_request_parts(parts, state)
        .await
        .map_err(IntoResponse::into_response)?;
        state
            .github_keys
            .get_user(token.nonce(), token.signature())
            .await
            .map(Self)
            .ok_or_else(|| ServerError::Unauthorized.into_response())
    }
}

/// Handle a file upload request authenticated via SSH signature.
#[tracing::instrument(skip_all)]
#[axum::debug_handler]
async fn upload(
    State(state): State<AppState>,
    UploadUser(username): UploadUser,
    mut upload_fields: extractors::UploadFields,
) -> ServerResult<Json<UploadId>> {
    let field = extractors::extract_field(&mut upload_fields.multipart, "file").await?;

    let key = state
        .uploads
        .preflight_upload()
        .uploader_username(username)
        .file_name(upload_fields.file_name)
        .file_size(upload_fields.file_size)
        .expiry(upload_fields.expiry)
        .call()
        .await?;

    let s = field.into_stream().map_err(ServerError::from);

    state
        .uploads
        // XXX: don't have to clone here, or could make this into a cheap clone by making Key Copy via a byte slice.
        .upload(key.clone(), upload_fields.file_size, s)
        .await?;

    Ok(Json(key))
}

/// Begin the download process for a given file.
#[tracing::instrument(skip(state))]
#[axum::debug_handler]
async fn download_stream(
    State(state): State<AppState>,
    upload_id: extract::Path<UploadId>,
) -> ServerResult<impl IntoResponse> {
    let upload_id = upload_id.0;
    let (upload, stream) = state.uploads.download(upload_id).await?;

    let headers = [
        (CONTENT_TYPE, "application/octet-stream".to_string()),
        (CONTENT_LENGTH, upload.file_size.to_string()),
        (
            CONTENT_DISPOSITION,
            format!("attachment; filename=\"{}\"", upload.file_name),
        ),
        (
            CACHE_CONTROL,
            "no-store, no-cache, max-age=0, must-revalidate".to_string(),
        ),
        (EXPIRES, "0".to_string()),
    ];

    Ok((headers, Body::from_stream(stream)))
}

/// Get the HTML for a given download page.
async fn download_html(
    State(state): State<AppState>,
    extract::Path(upload_id): extract::Path<UploadId>,
) -> ServerResult<impl IntoResponse> {
    let upload = state.uploads.info(upload_id.clone()).await?;

    let download_url = state
        .url_base
        .join(&format!("{}/", upload_id))
        .expect("upload_id was not URL safe")
        .join("file")
        .expect("Failed to join URL");

    let fields = DownloadPageFields {
        file_name: upload.file_name.clone(),
        username_source_url: "https://www.github.com/josiahbull"
            .to_string()
            .parse()
            .expect("msg"), // TODO
        username: upload.uploader_username.clone(),
        download_url,
        upload_date: upload.created_at,
        expiry_date: upload.expires_at,
        file_size_bytes: upload.file_size,
        base_url: state.url_base,
    };

    let html = state.templates.render_download_page(fields);

    let html = Html(html);
    let headers = [
        (CONTENT_TYPE, "text/html".to_string()),
        (CACHE_CONTROL, "private".to_string()),
        (
            CACHE_CONTROL,
            format!(
                "max-age={}",
                upload
                    .expires_at
                    .signed_duration_since(chrono::Utc::now())
                    .checked_sub(&chrono::Duration::seconds(10))
                    .unwrap_or_else(|| chrono::Duration::seconds(0))
                    .num_seconds()
                    .max(0)
            ),
        ),
        (EXPIRES, upload.expires_at.to_rfc2822()),
    ];
    Ok((headers, html))
}

/// Returns a 404 static HTML response.
async fn static_404() -> axum::http::Response<Body> {
    /// The static 404 response bytes.
    const RESPONSE_BYTES: &[u8] = include_bytes!("../static/404.html");

    // build a response from the bytes and headers, with 404 status.
    axum::http::Response::builder()
        .status(axum::http::StatusCode::NOT_FOUND)
        .header("Content-Type", "text/html")
        .header("Cache-Control", "public, max-age=1800, must-revalidate") // 30 minutes
        .body(RESPONSE_BYTES.into())
        .expect("Failed to create response")
}

/// Returns a static robots.txt response.
async fn static_robots_txt() -> axum::http::Response<Body> {
    /// The static robots.txt response bytes.
    const RESPONSE_BYTES: &str = "User-agent: *\nDisallow: /";

    // build a response from the bytes and headers.
    axum::http::Response::builder()
        .status(axum::http::StatusCode::OK)
        .header("Content-Type", "text/plain")
        .header("Cache-Control", "public, max-age=604800, must-revalidate") // 1 week
        .header("Expires", "604800")
        .body(RESPONSE_BYTES.into())
        .expect("Failed to create response")
}

/// Constructs a static response at compile time from constant data. Useful for embedding static
/// files into the binary at compile time.
const fn build_response_for_static_file(
    data: &'static [u8],
    content_type: &'static str,
) -> impl IntoResponse {
    (
        [
            (axum::http::header::CONTENT_TYPE, content_type),
            (
                axum::http::header::CACHE_CONTROL,
                "public, max-age=604800, must-revalidate",
            ),
            (axum::http::header::EXPIRES, "604800"),
        ],
        data,
    )
}

/// Build the HTTP routes and the maintenance future for the per-IP rate limiter.
pub fn router(
    app_state: AppState,
    rate_limit_config: config::RateLimitConfig,
    cancel: CancellationToken,
) -> (Router, impl Future<Output = ServerResult<()>> + use<>) {
    let rate_limiter = Arc::new(
        GovernorConfigBuilder::default()
            .period(rate_limit_config.duration_between_refill)
            .burst_size(rate_limit_config.bucket_size.get())
            .finish()
            .expect("To be valid config."),
    );
    let maintenance = {
        let rate_limiter = Arc::clone(&rate_limiter);
        async move {
            while cancel
                .run_until_cancelled(tokio::time::sleep(std::time::Duration::from_secs(60)))
                .await
                .is_some()
            {
                rate_limiter.limiter().retain_recent();
            }
            Ok(())
        }
    };
    let body_limit = app_state.uploads.request_body_limit();
    let app = Router::new()
        .nest("/api", {
            Router::new().nest("/v1", {
                Router::new().route("/nonce", get(get_nonce)).route(
                    "/upload",
                    post(upload).layer(extract::DefaultBodyLimit::max(body_limit)),
                )
            })
        })
        // Download Routes
        .route("/{upload_id}", get(download_html))
        .route("/{upload_id}/file", get(download_stream))
        .layer(GovernorLayer::new(rate_limiter))
        // Only routes before this point will be rate limited.
        .route("/api/health", get(|| async { "OK" }))
        // Static Resources
        .route("/robots.txt", get(static_robots_txt))
        .route(
            "/favicon-96x96.png",
            get(|| async {
                build_response_for_static_file(
                    include_bytes!("../static/favicon-96x96.png"),
                    "image/png",
                )
            }),
        )
        .route(
            "/favicon.svg",
            get(|| async {
                build_response_for_static_file(
                    include_bytes!("../static/favicon.svg"),
                    "image/svg+xml",
                )
            }),
        )
        .route(
            "/favicon.ico",
            get(|| async {
                build_response_for_static_file(
                    include_bytes!("../static/favicon.ico"),
                    "image/x-icon",
                )
            }),
        )
        .route(
            "/apple-touch-icon.png",
            get(|| async {
                build_response_for_static_file(
                    include_bytes!("../static/apple-touch-icon.png"),
                    "image/png",
                )
            }),
        )
        .route(
            "/site.webmanifest",
            get(|| async {
                build_response_for_static_file(
                    include_bytes!("../static/site.webmanifest"),
                    "application/manifest+json",
                )
            }),
        )
        .route(
            "/styles.css",
            get(|| async {
                build_response_for_static_file(include_bytes!("../static/styles.css"), "text/css")
            }),
        )
        .route(
            "/linkedin.svg",
            get(|| async {
                build_response_for_static_file(
                    include_bytes!("../static/linkedin.svg"),
                    "image/svg+xml",
                )
            }),
        )
        .route(
            "/github.svg",
            get(|| async {
                build_response_for_static_file(
                    include_bytes!("../static/github.svg"),
                    "image/svg+xml",
                )
            }),
        )
        // Fallback handlers
        .route("/404", get(static_404))
        .fallback(
            // Redirect to /404
            any(|| async {
                axum::http::Response::builder()
                    .status(axum::http::StatusCode::FOUND)
                    .header(axum::http::header::LOCATION, "/404")
                    .body(Body::empty())
                    .expect("Failed to create response")
            }),
        )
        // State and middleware
        .with_state(app_state)
        // include trace context as header into the response
        .layer(OtelInResponseLayer::default())
        // start OpenTelemetry trace on incoming request
        // as long as not filtered out!
        .layer(OtelAxumLayer::default())
        .layer(http_metrics::HttpMetricsLayer::new(
            &opentelemetry::global::meter(env!("CARGO_CRATE_NAME")),
        ))
        .layer(
            CompressionLayer::new()
                .br(true)
                .gzip(true)
                .no_deflate()
                .no_zstd(),
        )
        .layer(RequestBodyTimeoutLayer::new(
            std::time::Duration::from_secs(30),
        ));
    (app, maintenance)
}
