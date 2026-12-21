//! Abstracts the file upload/downloads, including check if uploads exist and ensuring we don't
//! overrun the storage allocated to the service.

use std::{
    num::NonZeroU64,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use axum::body::Bytes;
use bon::bon;
use chrono::Utc;
use database::Upload;
use futures::{Stream, StreamExt};
use human_friendly_ids::{UploadId, UploadIdDist};
use rand::distr::Distribution;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncSeekExt, AsyncWriteExt, SeekFrom};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::error::{ServerError, ServerResult};

/// An abstraction for managing the lifetime of file uploads.
#[derive(Debug)]
pub struct Uploads {
    /// A persistant link to the database, useful for persisting information about uploads.
    db_pool: sqlx::SqlitePool,
    /// Cache bytes used by files or reserved for pending uploads.
    size_of_files_on_disk: Arc<AtomicU64>,
    /// The location of the cache directory on disk.
    cache_directory: PathBuf,
    /// The maximum size of a single upload.
    max_allowed_file_size: NonZeroU64,
    /// The total maximum size of all files on disk.
    max_allowed_cache_size: NonZeroU64,

    /// The minimum time an upload is allowed to live for.
    min_time_to_live: std::time::Duration,

    /// The maximum time an upload is allowed to live for.
    max_time_to_live: std::time::Duration,

    /// Delay between sweeps of expired files.
    bookkeeping_interval: Duration,
    /// Finalizers own their files even if the client disconnects during database publication.
    finalizers: Mutex<JoinSet<ServerResult<()>>>,
    /// Serializes committed resumable writes and expiry for this cache.
    resumable_writes: tokio::sync::Mutex<()>,
}

/// An in-progress upload's claim on the shared storage budget.
struct CacheReservation {
    /// Shared budget usage across active and finished uploads.
    used: Arc<AtomicU64>,
    /// Bytes that will be returned to the budget when this reservation drops.
    bytes: u64,
}

impl CacheReservation {
    /// Reserve bytes before writing a chunk.
    fn grow(&mut self, bytes: u64, limit: u64) -> ServerResult<()> {
        let total = self
            .bytes
            .checked_add(bytes)
            .ok_or(ServerError::OverflowError)?;
        self.used
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                used.checked_add(bytes).filter(|next| *next <= limit)
            })
            .map_err(|_| ServerError::FileTooBig)?;
        self.bytes = total;
        Ok(())
    }
}

impl Drop for CacheReservation {
    fn drop(&mut self) {
        self.used.fetch_sub(self.bytes, Ordering::Relaxed);
    }
}

/// Committed bytes and the download identifier once the upload is complete.
#[derive(serde::Serialize)]
pub struct ResumeStatus {
    /// Offset at which the next chunk must start.
    pub offset: u64,
    /// Public download identifier after completion.
    pub upload_id: Option<String>,
}

/// Read the offset for a resumable row, including completed sessions.
async fn committed_offset(pool: &sqlx::SqlitePool, id: Uuid) -> ServerResult<Option<u64>> {
    let offset = sqlx::query_scalar!("SELECT resumable_offset FROM uploads WHERE id = ?", id,)
        .fetch_optional(pool)
        .await?
        .flatten();
    offset
        .map(|offset| u64::try_from(offset).map_err(|_| ServerError::OverflowError))
        .transpose()
}

/// Restore outstanding reservations including sessions that have yet to send data.
async fn reserved_bytes(pool: &sqlx::SqlitePool) -> ServerResult<u64> {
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

/// Uploads use this prefix until the complete file is ready to be published.
const STAGING_PREFIX: &str = ".upload-";

#[bon]
impl Uploads {
    /// Creates a new instance of the `Uploads` service.
    ///
    /// # Arguments
    ///
    /// * `db_pool` - A connection pool to the database.
    /// * `cache_directory` - The directory where files will be stored.
    ///
    /// # Returns
    ///
    /// A new instance of the `Uploads` service.
    ///
    /// # Errors
    ///
    /// This function will return an error if the cache directory cannot be read or if the size of
    /// the files in the cache directory cannot be calculated.
    ///
    /// # Example
    /// # TODO
    /// ```rust
    /// ```
    #[builder]
    #[tracing::instrument(skip(db_pool), err)]
    pub async fn new(
        /// A connection pool to the database.
        db_pool: sqlx::SqlitePool,
        /// The directory where files will be stored.
        cache_directory: PathBuf,
        /// The maximum size of a single upload.
        max_allowed_file_size: NonZeroU64,
        /// The total maximum size of all files on disk.
        max_allowed_cache_size: NonZeroU64,
        /// The minimum time an upload is allowed to live for.
        min_time_to_live: std::time::Duration,
        /// The maximum time an upload is allowed to live for.
        max_time_to_live: std::time::Duration,
        /// The interval with which to perform bookkeeping tasks.
        bookkeeping_interval: std::time::Duration,
    ) -> ServerResult<Self> {
        tokio::fs::create_dir_all(&cache_directory).await?;
        let mut size_of_files_on_disk = reserved_bytes(&db_pool).await?;
        let mut entries = tokio::fs::read_dir(&cache_directory).await?;
        while let Some(entry) = entries.next_entry().await? {
            #[expect(
                clippy::filetype_is_file,
                reason = "Only regular files belong to the managed cache"
            )]
            if !entry.file_type().await?.is_file() {
                continue;
            }
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.starts_with(STAGING_PREFIX) {
                tokio::fs::remove_file(entry.path()).await?;
                continue;
            }

            let Ok(file_id) = uuid::Uuid::parse_str(&name) else {
                tracing::warn!(file = %name, "Ignoring unrecognized cache entry");
                continue;
            };
            let upload = Upload::select_by_file_name_on_disk(&db_pool, file_id).await?;
            if let Some(pending) = upload
                .as_ref()
                .filter(|upload| upload.uploaded_at.is_none() && upload.deleted_at.is_none())
                && committed_offset(&db_pool, pending.id).await?.is_some()
            {
                // The declared size of this pending transfer was already counted above.
                continue;
            }
            if upload
                .is_some_and(|upload| upload.uploaded_at.is_some() && upload.deleted_at.is_none())
            {
                size_of_files_on_disk = size_of_files_on_disk
                    .checked_add(entry.metadata().await?.len())
                    .ok_or(ServerError::OverflowError)?;
            } else {
                tracing::warn!(file = %file_id, "Removing orphaned upload file");
                tokio::fs::remove_file(entry.path()).await?;
            }
        }

        Ok(Self {
            db_pool,
            size_of_files_on_disk: Arc::new(AtomicU64::new(size_of_files_on_disk)),
            cache_directory,
            max_allowed_file_size,
            max_allowed_cache_size,
            min_time_to_live,
            max_time_to_live,
            bookkeeping_interval,
            finalizers: Mutex::new(JoinSet::new()),
            resumable_writes: tokio::sync::Mutex::new(()),
        })
    }

    /// Allow room for multipart metadata in addition to the configured file size.
    pub fn request_body_limit(&self) -> usize {
        usize::try_from(self.max_allowed_file_size.get())
            .unwrap_or(usize::MAX)
            .saturating_add(64 * 1024)
    }

    /// Run expiration sweeps until cancelled. An in-progress sweep finishes its work.
    pub async fn maintain(&self, cancel: CancellationToken) -> ServerResult<()> {
        while cancel
            .run_until_cancelled(tokio::time::sleep(self.bookkeeping_interval))
            .await
            .is_some()
        {
            if let Err(error) = self.bookkeeping().await {
                tracing::error!(%error, "Failed to clean up expired uploads");
            }
        }
        Ok(())
    }

    /// Remove expired files and release their cache usage or pending reservation.
    async fn bookkeeping(&self) -> ServerResult<()> {
        let _resumable_writes = self.resumable_writes.lock().await;
        let now = chrono::Utc::now();
        for mut upload in Upload::select_next_expiring(&self.db_pool, 0, 1000, now).await? {
            let pending = upload.uploaded_at.is_none()
                && committed_offset(&self.db_pool, upload.id).await?.is_some();
            let mut released = 0;
            if let Some(file_id) = upload.file_name_on_disk {
                let path = self.cache_directory.join(file_id.to_string());
                match tokio::fs::metadata(&path).await {
                    Ok(metadata) => {
                        if let Err(error) = tokio::fs::remove_file(&path).await {
                            tracing::warn!(%file_id, %error, "Failed to delete expired file");
                            continue;
                        }
                        released = metadata.len();
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => {
                        tracing::warn!(%file_id, %error, "Failed to inspect expired file");
                        continue;
                    }
                }
            }
            if pending {
                released = upload.file_size.get();
            }
            upload.file_name_on_disk = None;
            upload.deleted_at = Some(now);
            let updated = upload.update(&self.db_pool).await;
            // Pending reservations are computed from SQLite on restart. Keep the
            // reservation if clearing the pending row failed so it can be retried.
            if !pending || updated.is_ok() {
                let released = self.size_of_files_on_disk.try_update(
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                    |used| Some(used.saturating_sub(released)),
                );
                debug_assert!(released.is_ok(), "Saturating subtraction always succeeds");
            }
            updated?;
        }
        Ok(())
    }

    /// After HTTP has finished, take ownership of every remaining finalizer for shutdown.
    pub fn take_finalizers(&self) -> JoinSet<ServerResult<()>> {
        std::mem::take(
            &mut *self
                .finalizers
                .lock()
                .expect("Upload finalizer lock poisoned"),
        )
    }

    /// Validate metadata and prepare a database record in memory.
    fn prepare_upload(
        &self,
        uploader_username: String,
        file_name: String,
        file_size: NonZeroU64,
        expiry: Duration,
    ) -> ServerResult<(UploadId, Upload)> {
        let upload_id = UploadIdDist::<8>.sample(&mut rand::rng());

        if file_size > self.max_allowed_file_size {
            return Err(ServerError::FileTooBig);
        }

        if file_name.is_empty() || file_name.len() > 254 {
            return Err(ServerError::InvalidFileName);
        }

        if expiry < self.min_time_to_live || expiry > self.max_time_to_live {
            return Err(ServerError::InvalidExpiry {
                min: self.min_time_to_live,
                max: self.max_time_to_live,
            });
        }

        let now = chrono::Utc::now();
        let upload = Upload::builder()
            .uploader_username(uploader_username)?
            .upload_key(upload_id.clone())?
            .file_name(file_name)?
            .file_size(file_size)
            .now(now)
            .expires_at(
                now.checked_add_signed(chrono::Duration::from_std(expiry)?)
                    .ok_or(ServerError::OverflowError)?,
            )
            .build();
        Ok((upload_id, upload))
    }

    /// Stream into a staging file whose contents and reservation are dropped on cancellation.
    #[tracing::instrument(skip_all, err)]
    pub async fn upload<T>(
        self: &Arc<Self>,
        username: String,
        file_name: String,
        upload_size: NonZeroU64,
        expiry: Duration,
        mut upload_stream: T,
    ) -> ServerResult<UploadId>
    where
        T: Stream<Item = ServerResult<axum::body::Bytes>> + Unpin + Send,
    {
        let (key, upload) = self.prepare_upload(username, file_name, upload_size, expiry)?;
        let mut reservation = self.cache_reservation();
        let directory = self.cache_directory.clone();
        let (file, staging_path) = tokio::task::spawn_blocking(move || {
            tempfile::Builder::new()
                .prefix(STAGING_PREFIX)
                .tempfile_in(directory)
                .map(tempfile::NamedTempFile::into_parts)
        })
        .await??;
        let mut file = tokio::fs::File::from_std(file);

        while let Some(chunk) = upload_stream.next().await {
            let chunk = chunk?;
            let len = u64::try_from(chunk.len()).map_err(|_| ServerError::OverflowError)?;
            if reservation.bytes.saturating_add(len) > self.max_allowed_file_size.get() {
                return Err(ServerError::FileTooBig);
            }
            reservation.grow(len, self.max_allowed_cache_size.get())?;
            file.write_all(&chunk).await?;
        }
        file.flush().await?;
        drop(file);
        let length = NonZeroU64::new(reservation.bytes).ok_or(ServerError::BadRequest {
            reason: "Uploaded file must have at least 1 byte.".to_string(),
        })?;

        let service = Arc::clone(self);
        self.finish(async move {
            let result = service
                .publish(upload, length, reservation, staging_path)
                .await;
            if let Err(error) = &result {
                tracing::warn!(%error, "Could not finalize upload");
            }
            result
        })
        .await?;
        Ok(key)
    }

    /// Reserve storage and issue a private token scoped to one transfer.
    pub async fn create_resumable(
        self: &Arc<Self>,
        username: String,
        file_name: String,
        size: NonZeroU64,
        expiry: Duration,
    ) -> ServerResult<Uuid> {
        let (_, mut upload) = self.prepare_upload(username, file_name, size, expiry)?;
        let token = Uuid::new_v4();
        upload.id = session_id(token);
        let id = upload.id;
        upload.file_name_on_disk = Some(Uuid::new_v4());
        let service = Arc::clone(self);
        self.finish(async move {
            let mut reservation = service.cache_reservation();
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
    pub async fn resumable_status(&self, token: Uuid) -> ServerResult<ResumeStatus> {
        let _writes = self.resumable_writes.lock().await;
        let (upload, offset) = self.resumable_upload(token).await?;
        Ok(ResumeStatus {
            offset,
            upload_id: upload.uploaded_at.map(|_| upload.upload_key),
        })
    }

    /// Append a fully received chunk and acknowledge progress only after it is durable.
    pub async fn append_resumable(
        self: &Arc<Self>,
        token: Uuid,
        offset: u64,
        chunk: Bytes,
    ) -> ServerResult<ResumeStatus> {
        let service = Arc::clone(self);
        self.finish(async move {
            let _writes = service.resumable_writes.lock().await;
            let (upload, committed) = service.resumable_upload(token).await?;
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
    async fn resumable_upload(&self, token: Uuid) -> ServerResult<(Upload, u64)> {
        let id = session_id(token);
        let upload = Upload::select_by_id(&self.db_pool, id)
            .await?
            .filter(|upload| upload.deleted_at.is_none() && upload.expires_at > Utc::now())
            .ok_or(ServerError::NotFound)?;
        let offset = committed_offset(&self.db_pool, id)
            .await?
            .ok_or(ServerError::NotFound)?;
        Ok((upload, offset))
    }

    /// Start tracking bytes claimed by an upload in the shared cache.
    fn cache_reservation(&self) -> CacheReservation {
        CacheReservation {
            used: Arc::clone(&self.size_of_files_on_disk),
            bytes: 0,
        }
    }

    /// Keep filesystem and database changes running after the request is cancelled.
    async fn finish<T: Send + 'static>(
        &self,
        operation: impl Future<Output = ServerResult<T>> + Send + 'static,
    ) -> ServerResult<T> {
        let (result_tx, result_rx) = tokio::sync::oneshot::channel();
        {
            let mut finalizers = self
                .finalizers
                .lock()
                .expect("Upload finalizer lock poisoned");
            while let Some(result) = finalizers.try_join_next() {
                if let Err(error) = result {
                    tracing::error!(%error, "Upload finalization task failed");
                }
            }
            finalizers.spawn(async move {
                let result = operation.await;
                let _client_waiting = result_tx.send(result);
                Ok(())
            });
        }
        result_rx
            .await
            .map_err(|_| ServerError::Internal("Upload finalization stopped".into()))?
    }

    /// Persist the complete file before making it visible in SQLite.
    async fn publish(
        &self,
        mut upload: Upload,
        length: NonZeroU64,
        mut reservation: CacheReservation,
        staging_path: tempfile::TempPath,
    ) -> ServerResult<()> {
        let now = chrono::Utc::now();
        if upload.expires_at <= now {
            return Err(ServerError::UploadExpired);
        }
        let file_id = uuid::Uuid::new_v4();
        let path = self.cache_directory.join(file_id.to_string());
        staging_path
            .persist_noclobber(&path)
            .map_err(|error| error.error)?;

        // Keep the reservation with the published file. Startup removes it if the process
        // stops before SQLite finishes recording it.
        reservation.bytes = 0;
        upload.file_name_on_disk = Some(file_id);
        upload.file_size = length;
        upload.uploaded_at = Some(now);
        if let Err(error) = upload.insert(&self.db_pool).await {
            match tokio::fs::remove_file(&path).await {
                Ok(()) => {
                    reservation.bytes = length.get();
                }
                Err(error) => {
                    tracing::error!(%file_id, %error, "Failed to remove unpublished file");
                }
            }
            return Err(error.into());
        }
        Ok(())
    }

    /// Retrieves information about an upload by its key.
    ///
    /// # Arguments
    ///
    /// * `key` - The unique identifier for the upload.
    ///
    /// # Returns
    ///
    /// An `Upload` object containing information about the upload.
    ///
    /// # Errors
    ///
    /// Returns `ServerError::NotFound` if the upload does not exist or has expired.
    pub async fn info(&self, key: UploadId) -> ServerResult<Upload> {
        let upload = Upload::select_by_upload_key(&self.db_pool, key)
            .await?
            .ok_or(ServerError::NotFound)?;

        if upload.expires_at <= chrono::Utc::now()
            || upload.uploaded_at.is_none()
            || upload.deleted_at.is_some()
        {
            return Err(ServerError::NotFound);
        }

        Ok(upload)
    }

    /// Open the file for a currently available upload.
    pub async fn open_download(&self, key: UploadId) -> ServerResult<(Upload, tokio::fs::File)> {
        let upload = self.info(key).await?;

        let file_name_on_disk = match upload.file_name_on_disk {
            Some(file_name_on_disk) => file_name_on_disk,
            None => return Err(ServerError::NotFound),
        };

        let file_path = self.cache_directory.join(file_name_on_disk.to_string());

        let file = tokio::fs::File::open(&file_path).await.map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                ServerError::NotFound
            } else {
                error.into()
            }
        })?;

        Ok((upload, file))
    }
}

#[cfg(test)]
mod tests {
    use futures::stream;
    use tokio::{io::AsyncReadExt, sync::oneshot};

    use super::*;

    async fn service(pool: sqlx::SqlitePool, cache: &std::path::Path) -> Arc<Uploads> {
        let limit = NonZeroU64::new(4).expect("nonzero");
        Arc::new(
            Uploads::builder()
                .db_pool(pool)
                .cache_directory(cache.to_path_buf())
                .max_allowed_cache_size(limit)
                .max_allowed_file_size(limit)
                .min_time_to_live(Duration::from_secs(1))
                .max_time_to_live(Duration::from_secs(60))
                .bookkeeping_interval(Duration::from_secs(1))
                .build()
                .await
                .expect("uploads"),
        )
    }

    /// Keeps unwritten session quota across restart and releases it on expiry.
    #[tokio::test]
    async fn restores_and_releases_unwritten_resumable_reservations() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:")
            .await
            .expect("SQLite");
        database::migrate(&pool).await.expect("migrate");
        let cache = tempfile::tempdir().expect("cache");
        let limit = NonZeroU64::new(4).expect("nonzero");
        let first = service(pool.clone(), cache.path()).await;
        let token = first
            .create_resumable(
                "test".into(),
                "pending.txt".into(),
                limit,
                Duration::from_secs(2),
            )
            .await
            .expect("reserve the whole cache");
        assert_eq!(std::fs::read_dir(cache.path()).expect("cache").count(), 0);
        drop(first);

        let restarted = service(pool, cache.path()).await;
        assert!(matches!(
            restarted
                .create_resumable(
                    "test".into(),
                    "new.txt".into(),
                    limit,
                    Duration::from_secs(30)
                )
                .await,
            Err(ServerError::FileTooBig)
        ));
        tokio::time::sleep(Duration::from_secs(2)).await;
        restarted
            .bookkeeping()
            .await
            .expect("reclaim expired reservation");
        assert!(matches!(
            restarted.resumable_status(token).await,
            Err(ServerError::NotFound)
        ));
        restarted
            .create_resumable(
                "test".into(),
                "new.txt".into(),
                limit,
                Duration::from_secs(30),
            )
            .await
            .expect("reuse the expired quota");
    }

    async fn submit(
        uploads: &Arc<Uploads>,
        body: impl Stream<Item = ServerResult<axum::body::Bytes>> + Send + Unpin,
    ) -> ServerResult<UploadId> {
        uploads
            .upload(
                "test".into(),
                "test.txt".into(),
                NonZeroU64::new(4).expect("nonzero"),
                Duration::from_secs(30),
                body,
            )
            .await
    }

    fn contents() -> axum::body::Bytes {
        axum::body::Bytes::from_static(b"test")
    }

    async fn upload_count(pool: &sqlx::SqlitePool) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM uploads")
            .fetch_one(pool)
            .await
            .expect("count uploads")
    }

    /// Checks that cancelling a partial upload removes its staging file and frees quota without publishing a row.
    #[tokio::test]
    async fn cancelling_upload_returns_quota_without_publishing() {
        let dir = tempfile::tempdir().expect("test directory");
        let pool = sqlx::SqlitePool::connect("sqlite::memory:")
            .await
            .expect("database");
        database::migrate(&pool).await.expect("migrate");
        let uploads = service(pool.clone(), dir.path()).await;
        let (started_tx, started_rx) = oneshot::channel();
        let task = tokio::spawn({
            let uploads = Arc::clone(&uploads);
            async move {
                let input = stream::iter([Ok(contents())])
                    .chain(stream::once(async {
                        started_tx.send(()).expect("test waiting");
                        std::future::pending().await
                    }))
                    .boxed();
                submit(&uploads, input).await
            }
        });

        tokio::time::timeout(Duration::from_secs(3), started_rx)
            .await
            .expect("upload started")
            .expect("chunk stored");
        assert_eq!(uploads.size_of_files_on_disk.load(Ordering::Relaxed), 4);
        assert_eq!(upload_count(&pool).await, 0);
        task.abort();
        assert!(task.await.expect_err("upload cancelled").is_cancelled());
        assert_eq!(uploads.size_of_files_on_disk.load(Ordering::Relaxed), 0);
        assert!(dir.path().read_dir().expect("read cache").next().is_none());
        assert_eq!(upload_count(&pool).await, 0);

        submit(&uploads, stream::iter([Ok(contents())]))
            .await
            .expect("subsequent upload can use the entire budget");
    }

    /// Checks that a failed database insert removes the completed file and frees quota for a retry.
    #[tokio::test]
    async fn failed_insert_removes_the_complete_file_and_releases_quota() {
        let dir = tempfile::tempdir().expect("test directory");
        let pool = sqlx::SqlitePool::connect("sqlite::memory:")
            .await
            .expect("database");
        database::migrate(&pool).await.expect("migrate");
        sqlx::query("CREATE TRIGGER reject_upload BEFORE INSERT ON uploads BEGIN SELECT RAISE(ABORT, 'insert rejected'); END")
            .execute(&pool).await.expect("install failure");
        let uploads = service(pool.clone(), dir.path()).await;

        assert!(matches!(
            submit(&uploads, stream::iter([Ok(contents())])).await,
            Err(ServerError::DatabaseError(_))
        ));
        assert_eq!(upload_count(&pool).await, 0);
        assert_eq!(uploads.size_of_files_on_disk.load(Ordering::Relaxed), 0);
        assert!(dir.path().read_dir().expect("read cache").next().is_none());

        sqlx::query("DROP TRIGGER reject_upload")
            .execute(&pool)
            .await
            .expect("remove failure");
        submit(&uploads, stream::iter([Ok(contents())]))
            .await
            .expect("retry after database failure");
    }

    /// Checks that startup reclaims staging and orphan files while preserving published downloads.
    #[tokio::test]
    async fn restarting_preserves_published_files_and_reclaims_interrupted_uploads() {
        let dir = tempfile::tempdir().expect("test directory");
        let cache = dir.path().join("cache");
        let options = sqlx::sqlite::SqliteConnectOptions::new()
            .filename(dir.path().join("uploads.sqlite"))
            .create_if_missing(true);
        let pool = sqlx::SqlitePool::connect_with(options.clone())
            .await
            .expect("database");
        database::migrate(&pool).await.expect("migrate");
        let uploads = service(pool.clone(), &cache).await;
        let key = submit(&uploads, stream::iter([Ok(contents())]))
            .await
            .expect("publish file");
        drop(uploads);
        pool.close().await;

        // Simulate a process stopping during a stream, and after moving a file before INSERT.
        let staging = cache.join(format!("{STAGING_PREFIX}interrupted"));
        let orphan = cache.join(uuid::Uuid::new_v4().to_string());
        tokio::fs::write(&staging, b"partial")
            .await
            .expect("create staging file");
        tokio::fs::write(&orphan, b"complete")
            .await
            .expect("create orphaned file");

        let pool = sqlx::SqlitePool::connect_with(options)
            .await
            .expect("reopen database");
        let uploads = service(pool.clone(), &cache).await;
        assert!(!staging.exists() && !orphan.exists());
        assert_eq!(upload_count(&pool).await, 1);
        assert_eq!(uploads.size_of_files_on_disk.load(Ordering::Relaxed), 4);
        let (_, mut download) = uploads
            .open_download(key)
            .await
            .expect("published file survived restart");
        let mut bytes = Vec::new();
        download
            .read_to_end(&mut bytes)
            .await
            .expect("read download");
        assert_eq!(bytes, b"test");
    }
}
