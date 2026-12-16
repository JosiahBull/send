//! Owns the test server, public-key source, and upload cache for one scenario.

use std::{io::Read, path::Path, time::Duration};

use assert_cmd::cargo_bin;
use base64::Engine;
use httpmock::{Mock, MockServer};
use ssh_key::{
    PrivateKey,
    private::{Ed25519Keypair, KeypairData},
};

/// One isolated instance of Send and the resources its scenario uses.
pub struct Rig {
    /// Drop the process before its mock server and cache.
    server: Option<ServerInstance>,
    keys: MockServer,
    key_request: usize,
    private_key: PrivateKey,
    cache: tempfile::TempDir,
    port: u16,
}

impl Rig {
    /// Run a scenario with a ready server and verify graceful process shutdown.
    pub async fn run(scenario: impl AsyncFnOnce(&Self)) {
        tokio::time::timeout(Duration::from_secs(30), async {
            let mut rig = Self::new().await;
            rig.start().await;
            scenario(&rig).await;
            rig.finish();
        })
        .await
        .expect("Send scenario exceeded 30 seconds");
    }

    pub async fn new() -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("find a free port");
        let port = listener.local_addr().expect("listener address").port();

        let private_key = PrivateKey::new(
            KeypairData::Ed25519(Ed25519Keypair::from_seed(&[2; 32])),
            "a static test key",
        )
        .expect("valid signing key");
        let keys = MockServer::start_async().await;
        let mock = keys
            .mock_async(|when, then| {
                when.method(httpmock::Method::GET).path("/testuser.keys");
                then.status(200)
                    .body(private_key.public_key().to_string())
                    .header("Content-Type", "text/plain");
            })
            .await;
        let key_request = mock.id();

        Self {
            server: None,
            keys,
            key_request,
            private_key,
            cache: tempfile::tempdir().expect("create upload cache"),
            port,
        }
    }

    pub fn base(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    pub fn cache(&self) -> &Path {
        self.cache.path()
    }

    pub const fn private_key(&self) -> &PrivateKey {
        &self.private_key
    }

    pub async fn start(&mut self) {
        assert!(self.server.is_none(), "Send is already running");
        let mock = Mock::new(self.key_request, &self.keys);
        let prior_requests = mock.calls_async().await;
        let mut cmd = std::process::Command::new(cargo_bin!("server"));
        cmd.env_clear()
            // Rust directives
            .env("RUST_LOG", "DEBUG")
            // Server directives
            .env("SERVER__HOST", "127.0.0.1")
            .env("SERVER__PORT", self.port.to_string())
            .env("SERVER__DOMAIN", "http://127.0.0.1:3000")
            .env("DATABASE__URL", "sqlite::memory:")
            .env("UPLOAD__CACHE_DIRECTORY", self.cache())
            .env("UPLOAD__MAX_CACHE_SIZE", "5M")
            .env("UPLOAD__MAX_FILE_SIZE", "1M")
            .env("UPLOAD__BOOK_KEEPING_INTERVAL", "5s")
            .env("UPLOAD__MIN_FILE_TIME_TO_LIVE", "5s")
            .env("UPLOAD__MAX_FILE_TIME_TO_LIVE", "1d")
            .env("AUTH__NONCE_MAX_TIME_TO_LIVE", "5s")
            .env("AUTH__KEY_REFRESH_INTERVAL", "1h")
            .env("AUTH__MAX_NUMBER_OF_KEYS_PER_USER", "20")
            .env("AUTH__MAX_TIME_ALLOWED_SINCE_REFRESH", "6h")
            .env("AUTH__AUTH_KEYS__0__USERNAME", "testuser")
            .env(
                "AUTH__AUTH_KEYS__0__URL",
                format!("http://127.0.0.1:{}/testuser.keys", self.keys.port()),
            )
            .env("RATE_LIMIT__BUCKET_SIZE", "20")
            .env("RATE_LIMIT__REFILL_INTERVAL", "5s");

        let mut child = cmd
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("start Send");
        let stdout = drain_output(child.stdout.take().expect("captured stdout"));
        let stderr = drain_output(child.stderr.take().expect("captured stderr"));
        self.server = Some(ServerInstance::new(child, stderr, stdout));

        let health_url = format!("{}/api/health", self.base());
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if let Ok(response) = reqwest::get(&health_url).await
                    && response.status().is_success()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        })
        .await
        .expect("Send did not become healthy");

        tokio::time::timeout(Duration::from_secs(10), async {
            while mock.calls_async().await == prior_requests {
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        })
        .await
        .expect("Send did not request the signing key");
        // The key endpoint records the request before Send installs the response.
        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    pub fn stop(&mut self) {
        self.server.take().expect("running server").finish();
    }

    pub fn finish(mut self) {
        self.stop();
    }
}

/// Drain a pipe to prevent the subprocess blocking, retaining the end for diagnostics.
fn drain_output(mut pipe: impl Read + Send + 'static) -> std::thread::JoinHandle<String> {
    std::thread::spawn(move || {
        let mut output = Vec::new();
        let mut buffer = [0; 1024];
        while let Ok(len) = pipe.read(&mut buffer) {
            if len == 0 {
                break;
            }
            output.extend_from_slice(buffer.get(..len).expect("read within buffer"));
            if output.len() > 10_000_000 {
                drop(output.drain(..1_000_000));
            }
        }
        String::from_utf8_lossy(&output).into_owned()
    })
}

struct ServerInstance {
    process: Option<std::process::Child>,
    stderr_drainer: Option<std::thread::JoinHandle<String>>,
    stdout_drainer: Option<std::thread::JoinHandle<String>>,
    armed: bool,
}

impl ServerInstance {
    const fn new(
        process: std::process::Child,
        stderr_drainer: std::thread::JoinHandle<String>,
        stdout_drainer: std::thread::JoinHandle<String>,
    ) -> Self {
        Self {
            process: Some(process),
            stderr_drainer: Some(stderr_drainer),
            stdout_drainer: Some(stdout_drainer),
            armed: true,
        }
    }

    fn finish(mut self) {
        self.armed = false;
        drop(self);
    }
}

impl Drop for ServerInstance {
    fn drop(&mut self) {
        let Self {
            process,
            armed,
            stderr_drainer,
            stdout_drainer,
        } = self;
        let mut process = process.take().expect("To always be Some");

        // SAFETY:
        // 1. We are sending a signal to a valid process id.
        // 2. We are sending a signal that the process is expected to handle.
        #[allow(unsafe_code, reason = "This is a test")]
        unsafe {
            libc::kill(process.id() as i32, libc::SIGINT);
        }

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(40);
        let output = loop {
            if let Some(status) = process.try_wait().unwrap() {
                break status;
            }
            if std::time::Instant::now() >= deadline {
                let _kill_result = process.kill();
                break process.wait().unwrap();
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        };
        let stdout = stdout_drainer
            .take()
            .expect("To always be Some")
            .join()
            .unwrap();
        let stderr = stderr_drainer
            .take()
            .expect("To always be Some")
            .join()
            .unwrap();

        if !output.success() || *armed || stderr.contains("panic") || stderr.contains("panicked") {
            let diagnostic = format!(
                "Server exited with status: {output}\nstdout:\n{stdout}\nstderr:\n{stderr}"
            );
            if std::thread::panicking() {
                eprintln!("{diagnostic}");
            } else {
                panic!("{diagnostic}");
            }
        }
    }
}

pub fn sign_and_encode_nonce(nonce: &str, private_key: &PrivateKey) -> String {
    let nonce = base64::engine::general_purpose::STANDARD
        .decode(nonce.trim_matches('"'))
        .unwrap();
    let signature = private_key
        .sign("file", ssh_key::HashAlg::Sha256, &nonce)
        .unwrap();
    let signature = signature
        .to_pem(ssh_key::LineEnding::LF)
        .unwrap()
        .replace("\n", "");

    let json = serde_json::json!({
        "signature": signature,
        "nonce": base64::engine::general_purpose::STANDARD.encode(nonce),
    });

    base64::engine::general_purpose::STANDARD.encode(json.to_string())
}
