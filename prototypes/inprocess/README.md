# Send with in-process signing and system TLS

This standalone prototype uses ordinary Rust `std` and forbids unsafe code in its own crate. It reads `Host send` using `ssh2-config`, signs local OpenSSH keys with `ssh-key`, and streams the multipart HTTPS upload through `ureq` and `native-tls`. The client runs without OpenSSH or curl executables. For agent-backed identities, it talks to the running agent over a Unix socket or a local Windows named pipe.

The prototype supports unencrypted Ed25519, ECDSA and RSA private keys. Load encrypted keys into an agent. Configure the matching `IdentityFile` or its public key for agent signing. The config parser supports includes and host patterns. Rules that would execute an external command are skipped.

## Build

```sh
rustup toolchain install nightly-2026-12-08 --profile minimal --component rust-src
./prototypes/inprocess/build.sh
```

The binary is written to `target/inprocess/<target>/release/send-inprocess`. Pass `x86_64-win7-windows-gnu` or `i686-win7-windows-gnu` as the first argument for a Windows cross-build using the corresponding MinGW-w64 compiler. Windows uses Schannel and requires a server that offers TLS 1.2 with a compatible cipher suite.

macOS uses Security.framework. The measured Linux build targets glibc and dynamically links the system OpenSSL 3 libraries. This Linux build needs the matching shared libraries and trust store, which differs from the static musl build in PR #72.

The lockfile resolves `dirs-sys` against `windows-sys` 0.59 so it imports `CoTaskMemFree` from `ole32.dll`. The newer binding imports it from `combase.dll`, which breaks loading on Windows 7. After changing the lockfile, verify both Windows executables' imports before distributing them.

## Measured size

All sizes are bytes. Files are stripped and compressed for comparison using the same host's `gzip -n -9`.

| Target | Stripped | gzip |
| --- | ---: | ---: |
| macOS ARM64 | 624,384 | 368,985 |
| Linux ARM64, Debian 12 OpenSSL 3 | 657,808 | 400,942 |
| Windows x86-64 | 899,584 | 454,419 |
| Windows x86 | 994,816 | 527,056 |

## Test

```sh
python3 scripts/test-cli.py target/inprocess/aarch64-apple-darwin/release/send-inprocess --protocol-fixture --inprocess-tls
```

The TLS fixture creates a private test CA, rejects a connection that lacks trust in that CA, and uses TLS 1.2 for uploads. It tests a local private key, an unauthorized identity, fallback to an agent-only private key, and a 16 MiB upload and download with matching hashes. The CLI receives an empty PATH. The fixture uses OpenSSL and OpenSSH tools to generate certificates and keys and to verify signatures independently.

The fixture passed on macOS and Debian. The macOS executable also passed against the real Send server. Windows x64 passed file signing, named-pipe agent fallback and a streamed 16 MiB round trip over HTTP in Wine set to Windows 7. Wine's Schannel rejected the private TLS fixture with a certificate revocation error. Native Windows TLS and Windows x86 execution need separate verification.
