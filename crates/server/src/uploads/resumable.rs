//! Durable, bounded chunks for resumable HTTP uploads.

use std::{num::NonZeroU64, sync::Arc, time::Duration};

use axum::body::Bytes;
use chrono::Utc;
use database::Upload;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncSeekExt, AsyncWriteExt, SeekFrom};
use uuid::Uuid;

use super::{CacheReservation, Uploads};
use crate::error::{ServerError, ServerResult};

/// Acknowledged bytes and the public key once all bytes have been committed.
#[derive(serde::Serialize)]
pub struct ResumeStatus {
    /// Offset at which the next chunk must start.
    pub offset: u64,
    /// Public download identifier after completion.
    pub upload_id: Option<String>,
}

/// Read the offset for a resumable row, including completed sessions.
pub(super) async fn committed_offset(
    pool: &sqlx::SqlitePool,
    id: Uuid,
) -> ServerResult<Option<u64>> {
    let offset = sqlx::query_scalar!("SELECT resumable_offset FROM uploads WHERE id = ?", id,)
        .fetch_optional(pool)
        .await?
        .flatten();
    offset
        .map(|offset| u64::try_from(offset).map_err(|_| ServerError::OverflowError))
        .transpose()
}

/// Restore outstanding reservations including sessions that have yet to send data.
pub(super) async fn reserved_bytes(pool: &sqlx::SqlitePool) -> ServerResult<u64> {
    let size = sqlx::query_scalar!(
        "SELECT SUM(file_size) AS size FROM uploads
         WHERE resumable_offset IS NOT NULL AND uploaded_at IS NULL AND deleted_at IS NULL",
    )
    .fetch_one(pool)
    .await?;
    u64::try_from(size.unwrap_or_default()).map_err(|_| ServerError::OverflowError)
}

/// Derive the stored upload ID so it can be shared in an ETag without leaking the token.
fn session_id(token: Uuid) -> Uuid {
    let digest = Sha256::digest(token.as_bytes());
    Uuid::from_bytes(
        *digest
            .first_chunk::<16>()
            .expect("SHA-256 produces 32 bytes"),
    )
}

/// Reserve storage and issue a private token scoped to one transfer.
pub async fn create_resumable(
    uploads: &Arc<Uploads>,
    username: String,
    file_name: String,
    size: NonZeroU64,
    expiry: Duration,
) -> ServerResult<Uuid> {
    let (_, mut upload) = uploads.prepare_upload(username, file_name, size, expiry)?;
    let token = Uuid::new_v4();
    upload.id = session_id(token);
    let id = upload.id;
    upload.file_name_on_disk = Some(Uuid::new_v4());
    let service = Arc::clone(uploads);
    uploads
        .finish(async move {
            let mut reservation = CacheReservation {
                used: Arc::clone(&service.size_of_files_on_disk),
                bytes: 0,
            };
            reservation.grow(size.get(), service.max_allowed_cache_size.get())?;
            let mut tx = service.db_pool.begin().await?;
            upload.insert(&mut *tx).await?;
            sqlx::query!("UPDATE uploads SET resumable_offset = 0 WHERE id = ?", id)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            reservation.bytes = 0;
            Ok(token)
        })
        .await
}

/// Read progress for a live resumable session.
pub async fn resumable_status(uploads: &Uploads, token: Uuid) -> ServerResult<ResumeStatus> {
    let _writes = uploads.resumable_writes.lock().await;
    let (upload, offset) = resumable_upload(uploads, token).await?;
    Ok(ResumeStatus {
        offset,
        upload_id: upload.uploaded_at.map(|_| upload.upload_key),
    })
}

/// Append a fully received chunk and acknowledge progress only after it is durable.
pub async fn append_resumable(
    uploads: &Arc<Uploads>,
    token: Uuid,
    offset: u64,
    chunk: Bytes,
) -> ServerResult<ResumeStatus> {
    let service = Arc::clone(uploads);
    uploads
        .finish(async move {
            let _writes = service.resumable_writes.lock().await;
            let (upload, committed) = resumable_upload(&service, token).await?;
            if offset != committed || upload.uploaded_at.is_some() {
                return Err(ServerError::UploadOffsetConflict);
            }
            let len = u64::try_from(chunk.len()).map_err(|_| ServerError::OverflowError)?;
            if len == 0 {
                return Err(ServerError::BadRequest {
                    reason: "Upload chunk is empty".into(),
                });
            }
            let next_offset = offset
                .checked_add(len)
                .filter(|next| *next <= upload.file_size.get())
                .ok_or(ServerError::FileTooBig)?;
            let file_id = upload.file_name_on_disk.ok_or(ServerError::NotFound)?;
            let path = service.cache_directory.join(file_id.to_string());
            let mut file = tokio::fs::OpenOptions::new()
                .write(true)
                .create(committed == 0)
                .truncate(false)
                .open(path)
                .await?;
            let disk_len = file.metadata().await?.len();
            if disk_len < committed {
                return Err(ServerError::Internal(
                    "Resumable file is shorter than its committed offset".into(),
                ));
            }
            // A crash between syncing the file and updating SQLite can leave an
            // unacknowledged suffix. Always overwrite it from the committed offset.
            if disk_len > committed {
                file.set_len(committed).await?;
            }
            file.seek(SeekFrom::Start(committed)).await?;
            file.write_all(&chunk).await?;
            file.flush().await?;
            file.sync_all().await?;
            if committed == 0 {
                // Make the newly created directory entry durable before acknowledging it.
                tokio::fs::File::open(&service.cache_directory)
                    .await?
                    .sync_all()
                    .await?;
            }
            let now = Utc::now();
            if upload.expires_at <= now {
                return Err(ServerError::UploadExpired);
            }
            let completed_at = (next_offset == upload.file_size.get()).then_some(now);
            let db_offset = i64::try_from(next_offset).map_err(|_| ServerError::OverflowError)?;
            let id = upload.id;
            sqlx::query!(
                "UPDATE uploads SET resumable_offset = ?, uploaded_at = ? WHERE id = ?",
                db_offset,
                completed_at,
                id,
            )
            .execute(&service.db_pool)
            .await?;
            Ok(ResumeStatus {
                offset: next_offset,
                upload_id: completed_at.map(|_| upload.upload_key),
            })
        })
        .await
}

/// Load a session by its private bearer token and reject expired or ordinary uploads.
async fn resumable_upload(uploads: &Uploads, token: Uuid) -> ServerResult<(Upload, u64)> {
    let id = session_id(token);
    let upload = Upload::select_by_id(&uploads.db_pool, id)
        .await?
        .filter(|upload| upload.deleted_at.is_none() && upload.expires_at > Utc::now())
        .ok_or(ServerError::NotFound)?;
    let offset = committed_offset(&uploads.db_pool, id)
        .await?
        .ok_or(ServerError::NotFound)?;
    Ok((upload, offset))
}
