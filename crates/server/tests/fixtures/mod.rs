//! Owns the test server, public-key source, and upload cache for one scenario.

use std::{path::Path, process::Stdio, time::Duration};

use assert_cmd::cargo_bin;
use base64::Engine;
use httpmock::{Mock, MockServer};
use ssh_key::{PrivateKey, private::Ed25519Keypair};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    process::{Child, Command},
    task::JoinHandle,
};

/// One isolated instance of Send and the resources its scenario uses.
pub struct Rig {
    /// Drop the process before its mock server and cache.
    server: Option<ServerInstance>,
    keys: MockServer,
    key_request: usize,
    private_key: PrivateKey,
    database: Option<tempfile::NamedTempFile>,
    cache: tempfile::TempDir,
    port: u16,
}

impl Rig {
    /// Run a scenario with a ready server and verify graceful process shutdown.
    pub async fn run(scenario: impl AsyncFnOnce(&Self)) {
        let mut rig = tokio::time::timeout(Duration::from_secs(30), async {
            let mut rig = Self::new().await;
            rig.start().await;
            scenario(&rig).await;
            rig
        })
        .await
        .expect("Send scenario exceeded 30 seconds");
        rig.stop().await;
    }

    pub async fn new() -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("find a free port");
        let port = listener.local_addr().expect("listener address").port();

        let private_key = PrivateKey::from(Ed25519Keypair::from_seed(&[2; 32]));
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
            database: None,
            cache: tempfile::tempdir().expect("create upload cache"),
            port,
        }
    }

    pub async fn persistent() -> Self {
        let mut rig = Self::new().await;
        rig.database = Some(tempfile::NamedTempFile::new().expect("create upload database"));
        rig
    }

    pub fn database_url(&self) -> String {
        match &self.database {
            Some(file) => format!("sqlite://{}", file.path().display()),
            None => "sqlite::memory:".to_owned(),
        }
    }

    pub fn base(&self) -> String {
        format!("http://127.0.0.1:{}", self.port())
    }

    pub const fn port(&self) -> u16 {
        self.port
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
        let mut cmd = Command::new(cargo_bin!("server"));
        cmd.env_clear()
            // Rust directives
            .env("RUST_LOG", "DEBUG")
            // Server directives
            .env("SERVER__HOST", "127.0.0.1")
            .env("SERVER__PORT", self.port.to_string())
            .env("SERVER__DOMAIN", "http://127.0.0.1:3000")
            .env("DATABASE__URL", self.database_url())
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
            .kill_on_drop(true)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start Send");
        let stdout = drain_output(child.stdout.take().expect("captured stdout"));
        let stderr = drain_output(child.stderr.take().expect("captured stderr"));
        self.server = Some(ServerInstance {
            process: child,
            stdout,
            stderr,
        });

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

    pub async fn stop(&mut self) {
        self.server.take().expect("running server").finish().await;
    }
}

/// Drain a pipe to prevent the subprocess blocking, retaining the end for diagnostics.
fn drain_output(mut pipe: impl AsyncRead + Unpin + Send + 'static) -> JoinHandle<String> {
    tokio::spawn(async move {
        let mut output = Vec::new();
        let mut buffer = [0; 1024];
        while let Ok(len) = pipe.read(&mut buffer).await {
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
    process: Child,
    stdout: JoinHandle<String>,
    stderr: JoinHandle<String>,
}

impl ServerInstance {
    async fn finish(mut self) {
        let pid = self.process.id().expect("unreaped Send process");
        // Send may already have exited. Check its exit status below.
        let _signal_status = Command::new("kill")
            .args(["-s", "INT", &pid.to_string()])
            .status()
            .await
            .expect("run kill to interrupt Send");

        let exit = tokio::time::timeout(Duration::from_secs(40), self.process.wait()).await;
        if exit.is_err() {
            self.process.kill().await.expect("force stop Send");
        }
        let stdout = self.stdout.await.expect("collect Send stdout");
        let stderr = self.stderr.await.expect("collect Send stderr");

        let status = exit.unwrap_or_else(|_| {
            panic!("Send shutdown timed out\nstdout:\n{stdout}\nstderr:\n{stderr}");
        });
        let status = status.expect("wait for Send");
        assert!(
            status.success() && !stderr.contains("panic"),
            "Send failed graceful shutdown (status: {status})\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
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
