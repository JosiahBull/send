# Send

A file transfer tool for sharing files over the internet.

## One-time use to send a file

```bash
curl https://raw.githubusercontent.com/JosiahBull/send/main/scripts/upload.sh | bash -s -- --key ~/.ssh/id_ed25519 -f <file>
```

## Permanent installation

```bash
curl https://raw.githubusercontent.com/JosiahBull/send/main/scripts/upload.sh | bash -s -- --install
```

## Installing the server binary

Tagged releases include `send-server` archives for Linux (glibc) and macOS on x86-64 and ARM64. The installer picks the matching archive, verifies its SHA-256 checksum, and installs the executable to `~/.local/bin`. Pass an installation directory as the first argument to override that location.

```bash
curl -fsSL https://raw.githubusercontent.com/JosiahBull/send/main/scripts/install-server.sh | bash
```

Set the environment variables in [`.example.env`](.example.env) before running `send-server`.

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

## Development and releases

```bash
cargo fmt --all -- --check
SQLX_OFFLINE=true cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
SQLX_OFFLINE=true cargo test --locked --workspace --all-features
cargo audit
```

After changing SQL queries, run `just codegen` with SQLx CLI 0.9 installed to refresh the offline metadata.

CI runs on pull requests and on pushes to `main`. To release, update the version in `crates/server/Cargo.toml` and `Cargo.lock`, then tag the corresponding commit on `main` with `vX.Y.Z`. The release workflow uses that commit's successful CI result, or runs the same checks if no result is available. It publishes the combined image as `X.Y.Z`, `X.Y`, and `latest`, then creates the GitHub release with generated notes.

## Contribution

If you would like to contribute to this project, please open an issue or a pull request.

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
