# Send

A file transfer tool for sharing files over the internet.

## Sending a file

Build the CLI with Rustup and the pinned nightly toolchain.

```bash
rustup toolchain install nightly-2026-12-08 --profile minimal --component rust-src
./scripts/build-cli.sh
```

The CLI uses `curl` 7.55 or later and OpenSSH's `ssh` and `ssh-keygen -Y sign` from your PATH. SSH signing is available in OpenSSH 8.1 and later. Some older system packages need newer standalone builds of these tools.

| Platform | Build targets |
| --- | --- |
| Linux | `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl` |
| macOS | `aarch64-apple-darwin`, `x86_64-apple-darwin` |
| Windows 7, 8, 10, and 11 | `x86_64-win7-windows-gnu`, `i686-win7-windows-gnu` |

The Linux executable links musl statically for use on Debian, Ubuntu, NixOS, Rocky Linux, Fedora, CentOS, and Linux-based TrueNAS. The macOS build works with the same CLI on both supported macOS versions. On Windows, install versions of [curl](https://curl.se/windows/) and [Win32 OpenSSH](https://github.com/PowerShell/Win32-OpenSSH/wiki/Install-Win32-OpenSSH) that support your Windows version. Add both to PATH and start the OpenSSH Authentication Agent service before using agent-backed keys.

Pass a target to build explicitly, for example `./scripts/build-cli.sh x86_64-win7-windows-gnu`. Windows cross-builds require the corresponding MinGW-w64 compiler. The output is `target/<target>/cli/send` (`send.exe` on Windows).

Add an entry to your SSH config using your Send server's HTTPS hostname and a key the server is configured to trust.

```sshconfig
Host send
    HostName send.example.com
    IdentityFile ~/.ssh/id_ed25519
```

```bash
send ./file.txt
```

The CLI prints the download page URL. It tries configured identities in order with a fresh challenge for each, and can use keys already loaded in your SSH agent. Load encrypted keys with `ssh-add` before uploading. Set `SEND_URL` for a custom endpoint or port, `SEND_SSH_CONFIG` for an alternate SSH config, or `SEND_EXPIRY_SECS` to override the default six-hour expiry.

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
./scripts/format.sh -- --check
SQLX_OFFLINE=true cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
./scripts/test.sh
cargo audit
```

CI exercises the distributed Linux and Windows CLI binaries. To run the CLI smoke test against a local Send server build, use `python3 scripts/test-cli.py <path-to-send> --server target/debug/server`.

Run `./scripts/docker-build.sh` to build the local `send:local` image. After changing SQL queries, run `./scripts/codegen.sh` with SQLx CLI 0.9 installed to refresh the offline metadata.

CI runs on pull requests and on pushes to `main`. To release, update the version under `[workspace.package]` in the root `Cargo.toml` and run `cargo update --workspace` to refresh `Cargo.lock`. Tag the corresponding commit on `main` with `vX.Y.Z`. The release workflow uses that commit's successful CI result, or runs the same checks if no result is available. It verifies the combined `X.Y.Z` image before creating the GitHub release. Only the highest stable version tagged on `main` can advance `latest`, and only the highest patch in each minor series can advance `X.Y`.

## Contribution

If you would like to contribute to this project, please open an issue or a pull request.

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
