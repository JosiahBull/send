# Send

A file transfer tool for sharing files over the internet.

## Running with Docker Compose

```bash
git clone https://github.com/josiahbull/send
cd send
cp .example.env .env
mkdir -p data
```

Edit `.env` to set the public URL and authorized SSH key sources. Compose keeps the SQLite database and uploaded files together under `./data`. The container runs as UID and GID 10001. Make sure that account can write to the bind mount. On Linux, for a new deployment, run `sudo chown 10001:10001 data` before starting.

```bash
docker compose up --build -d
```

Published images are available at `ghcr.io/josiahbull/send` for Linux amd64 and arm64. The image defaults to port 4000 and stores the database and cache in `/data`. Supply the remaining application settings from `.example.env` and mount persistent storage there. Set `SERVER__DOMAIN` to the externally reachable URL used in download links. Run one server per database and cache directory so a single process owns quota accounting and cleanup.

## Uploads

Use `/api/v1/upload` over HTTPS for both upload modes. A `POST` with `Content-Type: multipart/form-data` uploads the file in one request. A `POST` with `Content-Type: application/json` starts a resumable upload.

1. Start a resumable upload with a fresh `Authorization: SshSig …` and a JSON object containing `file_name`, `file_size` (bytes), and `expiry_secs`. The response includes a private `token`, initial `offset`, and maximum `chunk_limit` in bytes. Send reserves the declared file size against its cache quota.
2. Send raw file chunks to the same URL using `PATCH`, `Authorization: Bearer <token>`, and `Upload-Offset: <offset>`. Advance to the returned `offset` only after receiving a response. The last chunk returns an `upload_id` for the public download page.
3. After an interruption or an offset conflict, send `GET` to the same URL with the bearer token. Resume from the returned offset. If the last response was lost, GET returns the completed `upload_id`. Offsets survive server restarts.

Keep the token private. Both the session and download expire at the deadline set at creation. An incomplete chunk is retried in full.

## Development and releases

```bash
./scripts/format.sh -- --check
SQLX_OFFLINE=true cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
./scripts/test.sh
cargo audit
```

Run `./scripts/docker-build.sh` to build the local `send:local` image. After changing SQL queries, run `./scripts/codegen.sh` with SQLx CLI 0.9 installed to refresh the offline metadata.

CI runs on pull requests and on pushes to `main`. To release, update the version under `[workspace.package]` in the root `Cargo.toml` and run `cargo update --workspace` to refresh `Cargo.lock`. Tag the corresponding commit on `main` with `vX.Y.Z`. The release workflow uses that commit's successful CI result, or runs the same checks if no result is available. It verifies the combined `X.Y.Z` image before creating the GitHub release. Only the highest stable version tagged on `main` can advance `latest`, and only the highest patch in each minor series can advance `X.Y`.

## Contribution

If you would like to contribute to this project, please open an issue or a pull request.

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
