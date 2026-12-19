//! Routing, middleware, and HTTP handlers.

use std::{num::NonZeroU64, ops::Range, sync::Arc, time::Duration};

use crate::template::DownloadPageFields;
use crate::{
    auth, config,
    error::{ServerError, ServerResult},
    extractors, http_metrics, template, uploads,
};
use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::{self, FromRequest, FromRequestParts, Request, State},
    http::{HeaderMap, Method, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{any, get, patch},
};
use axum_extra::{TypedHeader, headers};
use axum_tracing_opentelemetry::middleware::{OtelAxumLayer, OtelInResponseLayer};
use futures::TryStreamExt;
use human_friendly_ids::UploadId;
use reqwest::{
    Url,
    header::{
        ACCEPT_RANGES, CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_LENGTH, CONTENT_RANGE,
        CONTENT_TYPE, ETAG, EXPIRES, IF_RANGE, RANGE,
    },
};
use tokio::io::{AsyncReadExt, AsyncSeekExt, SeekFrom};
use tokio_util::{io::ReaderStream, sync::CancellationToken};
use tower_governor::{GovernorLayer, governor::GovernorConfigBuilder};
use tower_http::{
    compression::{CompressionLayer, DefaultPredicate, Predicate, predicate::NotForContentType},
    timeout::RequestBodyTimeoutLayer,
};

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

/// Start an upload using JSON metadata or stream a one-shot multipart upload.
#[tracing::instrument(skip_all)]
#[axum::debug_handler]
async fn upload(
    State(state): State<AppState>,
    UploadUser(username): UploadUser,
    mut request: Request,
) -> Result<Response, Response> {
    let is_json = request
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|media_type| media_type.trim().eq_ignore_ascii_case("application/json"));
    if is_json {
        extract::DefaultBodyLimit::max(4096).apply(&mut request);
        let Json(metadata) = Json::from_request(request, &state)
            .await
            .map_err(IntoResponse::into_response)?;
        return create_resumable(&state, username, metadata)
            .await
            .map(IntoResponse::into_response)
            .map_err(IntoResponse::into_response);
    }

    extract::DefaultBodyLimit::max(state.uploads.request_body_limit()).apply(&mut request);
    let fields = extractors::UploadFields::from_request(request, &state)
        .await
        .map_err(IntoResponse::into_response)?;
    upload_multipart(&state, username, fields)
        .await
        .map(IntoResponse::into_response)
        .map_err(IntoResponse::into_response)
}

/// Stream a one-shot upload through the multipart extractor.
async fn upload_multipart(
    state: &AppState,
    username: String,
    mut upload_fields: extractors::UploadFields,
) -> ServerResult<Json<UploadId>> {
    let field = extractors::extract_field(&mut upload_fields.multipart, "file").await?;

    let stream = field.into_stream().map_err(ServerError::from);
    let key = state
        .uploads
        .upload(
            username,
            upload_fields.file_name,
            upload_fields.file_size,
            upload_fields.expiry,
            stream,
        )
        .await?;

    Ok(Json(key))
}

/// Maximum buffered size of one resumable upload chunk.
const RESUMABLE_CHUNK_LIMIT: usize = 8 * 1024 * 1024;

/// Metadata for a new resumable upload.
#[derive(serde::Deserialize)]
struct ResumeRequest {
    /// Filename used in the download.
    file_name: String,
    /// Total number of bytes that must be committed.
    file_size: NonZeroU64,
    /// Lifetime in seconds, measured from session creation.
    expiry_secs: u64,
}

/// Issue a private bearer credential to the authenticated uploader.
async fn create_resumable(
    state: &AppState,
    username: String,
    request: ResumeRequest,
) -> ServerResult<impl IntoResponse> {
    let token = uploads::resumable::create_resumable(
        &state.uploads,
        username,
        request.file_name,
        request.file_size,
        Duration::from_secs(request.expiry_secs),
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        [(CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({
            "token": token,
            "offset": 0,
            "chunk_limit": RESUMABLE_CHUNK_LIMIT,
        })),
    ))
}

/// An authenticated session and its last committed state.
struct ResumeSession(uuid::Uuid, uploads::resumable::ResumeStatus);

impl FromRequestParts<AppState> for ResumeSession {
    type Rejection = ServerError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let TypedHeader(headers::Authorization(token)) = TypedHeader::<
            headers::Authorization<headers::authorization::Bearer>,
        >::from_request_parts(parts, state)
        .await
        .map_err(|_| ServerError::Unauthorized)?;
        let token = token
            .token()
            .parse()
            .map_err(|_| ServerError::Unauthorized)?;
        let status = uploads::resumable::resumable_status(&state.uploads, token).await?;
        Ok(Self(token, status))
    }
}

/// Return the committed offset or the link key if the final response was lost.
fn resumable_status(
    ResumeSession(_, status): ResumeSession,
) -> impl Future<Output = impl IntoResponse> {
    std::future::ready(([(CACHE_CONTROL, "no-store")], Json(status)))
}

/// Receive one complete, bounded chunk before writing to the durable upload file.
async fn append_resumable(
    State(state): State<AppState>,
    ResumeSession(token, _): ResumeSession,
    headers: HeaderMap,
    chunk: Bytes,
) -> ServerResult<impl IntoResponse> {
    let offset = headers
        .get("upload-offset")
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| ServerError::BadRequest {
            reason: "Missing or invalid Upload-Offset".into(),
        })?
        .parse::<u64>()?;
    let status = uploads::resumable::append_resumable(&state.uploads, token, offset, chunk).await?;
    Ok(([(CACHE_CONTROL, "no-store")], Json(status)))
}

/// Resolve a single byte range to half-open offsets. An empty range is unsatisfiable.
fn download_range(value: &str, size: u64) -> Option<Range<u64>> {
    /// Accept decimal offsets larger than the representation without integer overflow.
    fn offset(value: &str) -> Option<u64> {
        (!value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()))
            .then(|| value.parse().unwrap_or(u64::MAX))
    }

    let (unit, range) = value.split_once('=')?;
    if !unit.eq_ignore_ascii_case("bytes") || range.contains(',') {
        return None;
    }
    let (start, end) = range.split_once('-')?;
    if start.is_empty() {
        return Some(size.saturating_sub(offset(end)?)..size);
    }

    let start = offset(start)?;
    let end = if end.is_empty() {
        size
    } else {
        let last = offset(end)?;
        if last < start {
            return None;
        }
        last.saturating_add(1).min(size)
    };
    Some(start.min(size)..end)
}

/// Serve the full file or one byte range of the same representation.
#[tracing::instrument(skip(state, headers))]
#[axum::debug_handler]
async fn download_stream(
    State(state): State<AppState>,
    extract::Path(upload_id): extract::Path<UploadId>,
    method: Method,
    headers: HeaderMap,
) -> ServerResult<Response> {
    let (upload, mut file) = state.uploads.open_download(upload_id).await?;
    let size = upload.file_size.get();
    let tag = format!("\"{}\"", upload.id);

    let range = if method == Method::GET
        && headers
            .get(IF_RANGE)
            .is_none_or(|validator| validator.as_bytes() == tag.as_bytes())
    {
        let mut ranges = headers.get_all(RANGE).iter();
        ranges
            .next()
            .filter(|_| ranges.next().is_none())
            .and_then(|value| value.to_str().ok())
            .and_then(|value| download_range(value, size))
    } else {
        None
    };

    let cache_control = "no-store, no-cache, max-age=0, must-revalidate, no-transform";
    let (status, interval, content_range) = match range {
        Some(interval) if interval.is_empty() => {
            return Ok((
                StatusCode::RANGE_NOT_SATISFIABLE,
                [
                    (ACCEPT_RANGES, "bytes".to_string()),
                    (CONTENT_RANGE, format!("bytes */{size}")),
                    (CACHE_CONTROL, cache_control.to_string()),
                    (ETAG, tag),
                ],
            )
                .into_response());
        }
        Some(interval) => {
            let last = interval.end.saturating_sub(1);
            let content_range = format!("bytes {}-{last}/{size}", interval.start);
            (StatusCode::PARTIAL_CONTENT, interval, Some(content_range))
        }
        None => (StatusCode::OK, 0..size, None),
    };

    let length = interval.end.saturating_sub(interval.start);
    let body = if method == Method::HEAD {
        Body::empty()
    } else {
        if interval.start != 0 {
            file.seek(SeekFrom::Start(interval.start)).await?;
        }
        Body::from_stream(ReaderStream::new(file.take(length)))
    };
    let headers = [
        (ACCEPT_RANGES, "bytes".to_string()),
        (CONTENT_TYPE, "application/octet-stream".to_string()),
        (CONTENT_LENGTH, length.to_string()),
        (
            CONTENT_DISPOSITION,
            format!("attachment; filename=\"{}\"", upload.file_name),
        ),
        (CACHE_CONTROL, cache_control.to_string()),
        (ETAG, tag),
        (EXPIRES, "0".to_string()),
    ];
    let mut response = (status, headers, body).into_response();
    if let Some(content_range) = content_range {
        response.headers_mut().insert(
            CONTENT_RANGE,
            content_range
                .parse()
                .expect("a byte range contains only ASCII"),
        );
    }
    Ok(response)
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
    let app = Router::new()
        .nest("/api", {
            Router::new().nest("/v1", {
                Router::new().route("/nonce", get(get_nonce)).route(
                    "/upload",
                    get(resumable_status).post(upload).merge(
                        patch(append_resumable)
                            .layer(extract::DefaultBodyLimit::max(RESUMABLE_CHUNK_LIMIT)),
                    ),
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
                .no_zstd()
                .compress_when(
                    DefaultPredicate::new()
                        .and(NotForContentType::const_new("application/octet-stream")),
                ),
        )
        .layer(RequestBodyTimeoutLayer::new(
            std::time::Duration::from_secs(30),
        ));
    (app, maintenance)
}
