# Send

A file transfer tool for sharing files over the internet.

## Sending a file

Build the CLI with Rustup and the pinned nightly toolchain.

```bash
rustup toolchain install nightly-2026-12-08 --profile minimal --component rust-src
./scripts/build-cli.sh
```

The CLI uses a running SSH agent to sign upload challenges and streams uploads using the system TLS library. It connects directly to the agent without invoking curl or OpenSSH executables.

| Platform | Build targets |
| --- | --- |
| Linux | `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu` |
| macOS | `aarch64-apple-darwin`, `x86_64-apple-darwin` |
| Windows, targeting Windows 7 or later | `x86_64-win7-windows-gnu`, `i686-win7-windows-gnu` |

The Linux executable links your distribution's OpenSSL libraries and glibc. Build against the oldest compatible distribution you plan to deploy on, using its OpenSSL development package and `pkg-config`. macOS uses Security.framework and Windows uses Schannel. On Windows 7 the server must offer TLS 1.2 with a compatible cipher suite.

Pass a target to build explicitly, for example `./scripts/build-cli.sh x86_64-win7-windows-gnu`. Windows cross-builds require the corresponding MinGW-w64 compiler. The output is `target/<target>/cli/send` (`send.exe` on Windows).

Set `SEND_URL` to your HTTPS server URL and load a key the server trusts into your SSH agent.

```bash
ssh-add ~/.ssh/id_ed25519
export SEND_URL=https://send.example.com
send ./file.txt
```

The CLI connects to the agent at `SSH_AUTH_SOCK`. On Windows it defaults to `\\.\pipe\openssh-ssh-agent` when `SSH_AUTH_SOCK` is unset. It tries the keys listed by the agent with a fresh challenge for each, then prints the download page URL. Set `SEND_CA_FILE` to trust a private CA instead of the system roots, or `SEND_EXPIRY_SECS` to override the default six-hour expiry.

If Send reports that the agent has no usable keys, run `ssh-add -l` in the same shell to see which keys are loaded. Use `ssh-add` with the path to a key the server trusts if it is missing.

To sign directly with an unencrypted OpenSSH or PEM private key, pass its absolute path with `--key`. This mode does not require a running agent. Load encrypted keys into the agent instead.

```bash
send --key /path/to/key.pem ./file.txt
```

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

CI exercises TLS, agent-only signing, and streamed uploads on Linux, macOS, and Windows. The test fixture uses OpenSSL and OpenSSH to generate certificates and verify signatures, and runs the built CLI with an empty PATH. Run it locally with `python3 scripts/test-cli.py <path-to-send> --protocol-fixture --inprocess-tls`, or use `--server target/debug/server` to exercise a local Send server.

Run `./scripts/docker-build.sh` to build the local `send:local` image. After changing SQL queries, run `./scripts/codegen.sh` with SQLx CLI 0.9 installed to refresh the offline metadata.

CI runs on pull requests and on pushes to `main`. To release, update the version under `[workspace.package]` in the root `Cargo.toml` and run `cargo update --workspace` to refresh `Cargo.lock`. Tag the corresponding commit on `main` with `vX.Y.Z`. The release workflow uses that commit's successful CI result, or runs the same checks if no result is available. It verifies the combined `X.Y.Z` image before creating the GitHub release. Only the highest stable version tagged on `main` can advance `latest`, and only the highest patch in each minor series can advance `X.Y`.

## Contribution

If you would like to contribute to this project, please open an issue or a pull request.

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
