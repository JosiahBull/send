//! Handles authentication by signing nonces with an ssh key.

// TODO: move this into it's own library which can be published to crates.io

use std::{
    collections::{HashMap, HashSet},
    time::Duration,
};

use axum_extra::headers::authorization::Credentials;
use base64::Engine;
use bon::bon;
use rand::Rng;
use reqwest::Url;
use ssh_key::{PublicKey, SshSig, public::KeyData};
use tokio::{sync::RwLock, time::Instant};
use tokio_util::sync::CancellationToken;
use tracing::Instrument;
use tracing_opentelemetry::OpenTelemetrySpanExt;

use crate::error::{ServerError, ServerResult};

/// The length of the nonce in bytes.
const NONCE_LENGTH: usize = 32;

/// Represents a signature provided by a user which must be validated.
#[derive(Debug)]
pub struct AuthenticatedUpload {
    /// The original nonce signed by the user.
    nonce: [u8; NONCE_LENGTH],
    /// The signature provided by the user.
    signature: SshSig,
}

#[allow(clippy::missing_docs_in_private_items, reason = "Obvious naming.")]
impl AuthenticatedUpload {
    pub const fn nonce(&self) -> &[u8; NONCE_LENGTH] {
        &self.nonce
    }

    pub const fn signature(&self) -> &SshSig {
        &self.signature
    }
}

impl Credentials for AuthenticatedUpload {
    const SCHEME: &'static str = "SshSig";

    #[tracing::instrument]
    fn decode(value: &axum::http::HeaderValue) -> Option<Self> {
        // Ensure the string starts with 'SshSig '.
        let value = value.to_str().ok()?;
        if !value.starts_with(Self::SCHEME) {
            tracing::warn!("Invalid scheme");
            return None;
        }

        // Split the string by space, grabbing the second part.
        let value = value.split_once(' ')?.1.to_string();

        // Parse the incoming string as base64
        let string = base64::engine::general_purpose::STANDARD
            .decode(value.as_bytes())
            .ok()?;

        #[allow(clippy::missing_docs_in_private_items, reason = "Internal type")]
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "snake_case", deny_unknown_fields)]
        struct Inner {
            nonce: String,
            signature: String,
        }

        let Inner { nonce, signature } = serde_json::from_slice::<Inner>(&string).ok()?;

        // Try parsing the nonce
        let nonce = base64::engine::general_purpose::STANDARD
            .decode(nonce.as_bytes())
            .ok()?;
        let nonce: [u8; NONCE_LENGTH] = nonce.try_into().ok()?;

        // Try parsing the signature
        // Split the string by space.
        let signature = signature.replace(
            "-----BEGIN SSH SIGNATURE-----",
            "-----BEGIN SSH SIGNATURE-----\n",
        );
        let signature = signature.replace(
            "-----END SSH SIGNATURE-----",
            "\n-----END SSH SIGNATURE-----",
        );

        // Get the index of these two newlines
        let [index_start, index_end] = {
            let mut indices = signature.match_indices("\n");
            let start = indices.next()?.0;
            let end = indices.next()?.0;
            [start, end]
        };

        // Insert a newline every 76 characters after the first newline but before the last newline.
        let mut signature = signature.chars().collect::<Vec<_>>();
        let mut i = index_start.checked_add(71).expect("Overflow occurred");
        while i < index_end {
            signature.insert(i, '\n');
            i = i.checked_add(71).expect("Overflow occurred");
        }
        let signature = signature.into_iter().collect::<String>();

        // Parse the string as a PEM encoded SSH signature.
        let signature = SshSig::from_pem(&signature).ok()?;

        Some(Self { nonce, signature })
    }

    #[tracing::instrument]
    fn encode(&self) -> axum::http::HeaderValue {
        unreachable!("Why are we encoding an AuthenticatedUpload?");
    }
}

/// Represents a user and the public key associated with them in fully denormalised form. Given more
/// users have more than one public key, normalising this could result in some benefits.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct KeyDataInner {
    /// The public key.
    public_key: PublicKey,
    /// The username associated with the key.
    username: String,
}

/// A source of SSH public keys to fetch for authentication.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct KeySource {
    /// The URL to fetch the keys from.
    pub url: Url,
    /// The username associated with the keys.
    pub username: String,
}

/// Inner data structure for managing GitHub keys and nonces.
#[derive(Debug)]
struct GithubKeysInner {
    /// The verifying keys that are used to verify the nonces.
    keys: HashMap<KeyData, KeyDataInner>,

    /// When the keys were last requested from the sources.
    last_requested: Option<Instant>,

    /// The currently active nonces that can be used for a valid upload.
    active_nonces: HashMap<[u8; NONCE_LENGTH], tokio::time::Instant>,
}

/// Manages SSH keys and nonce-based authentication for uploads.
#[derive(Debug)]
pub struct GithubKeys {
    /// Keys and nonces shared by requests and maintenance.
    inner: RwLock<GithubKeysInner>,
    /// Endpoints that publish each authorized user's keys.
    sources: HashSet<KeySource>,
    /// How long an issued nonce may be used.
    nonce_time_to_live: Duration,
    /// Delay between refresh attempts.
    key_refresh_interval: Duration,
    /// Maximum age of the last successful refresh.
    max_time_allowed_since_refresh: Duration,
    /// Maximum number of keys per user.
    max_number_of_keys: usize,
}

#[bon]
impl GithubKeys {
    /// Create the authentication service. The caller owns its maintenance task.
    #[builder]
    pub fn new(
        sources_to_check: Vec<KeySource>,
        nonce_time_to_live: Duration,
        key_refresh_interval: Duration,
        max_time_allowed_since_refresh: Duration,
        max_number_of_keys: usize,
    ) -> Self {
        let sources: HashSet<_> = sources_to_check.into_iter().collect();
        assert!(!sources.is_empty(), "No sources to check for keys");
        for source in &sources {
            assert!(
                source.url.as_str().ends_with(".keys"),
                "Source does not end in .keys: {}",
                source.url
            );
        }
        Self {
            inner: RwLock::new(GithubKeysInner {
                keys: HashMap::new(),
                last_requested: None,
                active_nonces: HashMap::new(),
            }),
            sources,
            nonce_time_to_live,
            key_refresh_interval,
            max_time_allowed_since_refresh,
            max_number_of_keys,
        }
    }

    /// Run authentication maintenance until the application cancels it.
    pub async fn maintain(&self, cancel: CancellationToken) -> ServerResult<()> {
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(15))
            .build()?;

        tokio::select! {
            biased;
            () = cancel.cancelled() => {}
            () = async {
                tokio::join!(self.refresh_keys(&client), self.expire_nonces());
            } => {}
        }
        tracing::info!("Authentication maintenance stopped");
        Ok(())
    }

    /// Periodically fetch a complete set of keys and keep the previous set on error.
    async fn refresh_keys(&self, client: &reqwest::Client) {
        loop {
            match self
                .fetch_keys(client)
                .instrument(tracing::info_span!("refresh_keys"))
                .await
            {
                Ok(keys) => {
                    let mut inner = self.inner.write().await;
                    inner.keys = keys;
                    inner.last_requested = Some(Instant::now());
                }
                Err(error) => tracing::warn!(%error, "Failed to refresh authorized SSH keys"),
            }
            tokio::time::sleep(self.key_refresh_interval).await;
        }
    }

    /// Read bounded responses and enforce the key limit independently for each user.
    async fn fetch_keys(
        &self,
        client: &reqwest::Client,
    ) -> ServerResult<HashMap<KeyData, KeyDataInner>> {
        /// Generous upper bound for one OpenSSH public key listing.
        const MAX_KEY_RESPONSE_BYTES: usize = 256 * 1024;
        let mut keys_by_user = HashMap::<&str, HashMap<KeyData, KeyDataInner>>::new();

        for source in &self.sources {
            let mut request = client.get(source.url.clone()).build()?;
            let context = tracing::Span::current().context();
            opentelemetry::global::get_text_map_propagator(|propagator| {
                propagator.inject_context(
                    &context,
                    &mut opentelemetry_http::HeaderInjector(request.headers_mut()),
                );
            });
            let mut response = client.execute(request).await?.error_for_status()?;
            let mut body = Vec::new();
            while let Some(chunk) = response.chunk().await? {
                if body.len().saturating_add(chunk.len()) > MAX_KEY_RESPONSE_BYTES {
                    return Err(ServerError::Internal(
                        "SSH key listing exceeds size limit".into(),
                    ));
                }
                body.extend_from_slice(&chunk);
            }

            let user_keys = keys_by_user.entry(&source.username).or_default();
            for line in String::from_utf8_lossy(&body)
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
            {
                match PublicKey::from_openssh(line) {
                    Ok(public_key) => {
                        user_keys.insert(
                            KeyData::from(&public_key),
                            KeyDataInner {
                                public_key,
                                username: source.username.clone(),
                            },
                        );
                        if user_keys.len() > self.max_number_of_keys {
                            return Err(ServerError::Internal(format!(
                                "Too many SSH keys for {}",
                                source.username
                            )));
                        }
                    }
                    Err(error) => {
                        tracing::warn!(%error, username = %source.username, "Failed to parse published SSH key");
                    }
                }
            }
        }

        let mut keys = HashMap::new();
        for user_keys in keys_by_user.into_values() {
            for (key, owner) in user_keys {
                if keys.insert(key, owner).is_some() {
                    return Err(ServerError::Internal(
                        "SSH key is shared by multiple configured users".into(),
                    ));
                }
            }
        }
        Ok(keys)
    }

    /// Discard expired nonces and stale keys.
    async fn expire_nonces(&self) {
        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;
            let mut inner = self.inner.write().await;
            inner
                .active_nonces
                .retain(|_, issued| issued.elapsed() < self.nonce_time_to_live);
            if inner
                .last_requested
                .is_some_and(|last| last.elapsed() > self.max_time_allowed_since_refresh)
            {
                tracing::error!("Authorized SSH keys have not been refreshed in time");
                inner.last_requested = None;
                inner.keys.clear();
                inner.active_nonces.clear();
            }
        }
    }

    /// Generate a new random nonce and store it as active.
    #[tracing::instrument(skip(self))]
    pub async fn generate_nonce(&self) -> String {
        let data = {
            let mut rng = rand::rng();
            let mut data = [0_u8; NONCE_LENGTH];
            rng.fill_bytes(&mut data);
            data
        };

        {
            let mut inner = self.inner.write().await;
            inner
                .active_nonces
                .insert(data, tokio::time::Instant::now());
        }

        base64::engine::general_purpose::STANDARD.encode(data)
    }

    /// Verify a signed nonce and return the associated username if valid.
    #[tracing::instrument(skip(self, nonce, signature))]
    pub async fn get_user(&self, nonce: &[u8; NONCE_LENGTH], signature: &SshSig) -> Option<String> {
        let key = {
            let mut inner = self.inner.write().await;
            let issued = inner.active_nonces.remove(nonce)?;
            if issued.elapsed() >= self.nonce_time_to_live
                || inner.last_requested?.elapsed() > self.max_time_allowed_since_refresh
            {
                return None;
            }
            inner.keys.get(signature.public_key())?.clone()
        };

        key.public_key
            .verify("file", nonce, signature)
            .is_ok()
            .then_some(key.username)
    }
}

#[cfg(test)]
mod tests {
    use httpmock::MockServer;
    use itertools::Itertools;
    use ssh_key::{
        HashAlg, PrivateKey,
        private::{Ed25519Keypair, KeypairData},
    };
    use tracing_test::traced_test;

    use super::*;

    // TODO: test with variable config.

    /// Checks that auth maintenance fetches keys and exits when cancelled.
    #[traced_test]
    #[tokio::test]
    async fn graceful_shutdown() {
        let public_keys = [
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICaveS9skud+9YZF51mC6gYNENuWeTXFhZdg6EBiPSgg",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHI/e24QlOg4YtW1RCMJ1gAClWvkEWCbmNlwfKNowD2T",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILarW3/lgpjM30FAgYLSd6i/2CE3tEZ44O7m2Q6ESzb9",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIECGkEQqSyVcTmklLfklDFEAidcSStbNxECjOXSK7in2",
        ]
        .join("\n");

        let server = MockServer::start();
        let mock = server.mock(|when, then| {
            when.method(httpmock::Method::GET).path("/testuser.keys");
            then.status(200)
                .body(public_keys)
                .header("Content-Type", "text/plain");
        });

        let keys = GithubKeys::builder()
            .nonce_time_to_live(Duration::from_secs(10))
            .key_refresh_interval(Duration::from_secs(10))
            .max_time_allowed_since_refresh(Duration::from_secs(10))
            .max_number_of_keys(10)
            .sources_to_check(vec![KeySource {
                url: Url::parse(&server.url("/testuser.keys")).expect("to be valid url"),
                username: "testuser".to_string(),
            }])
            .build();

        let keys = std::sync::Arc::new(keys);
        let cancel = CancellationToken::new();
        let worker = tokio::spawn({
            let keys = std::sync::Arc::clone(&keys);
            let cancel = cancel.clone();
            async move { keys.maintain(cancel).await }
        });
        tokio::time::timeout(Duration::from_secs(3), async {
            while mock.calls_async().await == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("key refresh should start");
        mock.assert_calls_async(1).await;

        // Get the number of requests
        mock.assert_calls(1);

        // Wait another second
        tokio::time::sleep(Duration::from_secs(1)).await;

        // Get the number of requests
        mock.assert_calls(1);

        assert!(!logs_contain("Authentication maintenance stopped"));
        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(1), worker)
            .await
            .expect("maintenance must stop promptly")
            .expect("maintenance must not panic")
            .expect("maintenance must succeed");
        assert!(logs_contain("Authentication maintenance stopped"));
    }

    /// Checks a large batch of generated authentication nonces for duplicates.
    #[tokio::test]
    async fn test_nonces_are_unique() {
        const NUM_TO_GENERATE: usize = 100_000;

        let keys = GithubKeys::builder()
            .nonce_time_to_live(Duration::from_secs(10))
            .key_refresh_interval(Duration::from_secs(10))
            .max_time_allowed_since_refresh(Duration::from_secs(10))
            .max_number_of_keys(10)
            .sources_to_check(vec![KeySource {
                url: "https://doesnotexistlakjdlfkj.com/testuser.keys"
                    .parse()
                    .expect("The URL to be parseable."),
                username: "testuser".to_string(),
            }])
            .build();
        let mut nonces = Vec::with_capacity(NUM_TO_GENERATE);
        for _ in 0..NUM_TO_GENERATE {
            nonces.push(keys.generate_nonce().await);
        }

        let mut deduplicated_nonces = nonces.clone().into_iter().unique().collect_vec();

        nonces.sort();
        deduplicated_nonces.sort();

        assert_eq!(
            nonces, deduplicated_nonces,
            "Nonces are expected to always be unique."
        );
    }

    /// Checks that verifying a signed nonce against fetched keys identifies the configured user.
    #[traced_test]
    #[tokio::test]
    async fn get_user_exists() {
        let private_key = PrivateKey::new(
            KeypairData::Ed25519(Ed25519Keypair::from_seed(&[1; 32])),
            "a static test key",
        )
        .expect("to be a valid private key");
        let public_key = private_key.public_key().to_string();

        assert_eq!(
            public_key,
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIqI4910CfGV/VLbLTy6XXLKZwm/HZQSG/N0iAG0D29c a static test key",
            "public key should match expected constant"
        );

        let server = MockServer::start();
        let mock = server.mock(|when, then| {
            when.method(httpmock::Method::GET).path("/testuser.keys");
            then.status(200)
                .body(public_key)
                .header("Content-Type", "text/plain");
        });

        let keys = GithubKeys::builder()
            .nonce_time_to_live(Duration::from_secs(10))
            .key_refresh_interval(Duration::from_secs(10))
            .max_time_allowed_since_refresh(Duration::from_secs(10))
            .max_number_of_keys(10)
            .sources_to_check(vec![KeySource {
                url: Url::parse(&server.url("/testuser.keys")).expect("to be valid url"),
                username: "testuser".to_string(),
            }])
            .build();

        let client = reqwest::Client::new();
        let fetched = keys
            .fetch_keys(&client)
            .await
            .expect("fetch test user's keys");
        mock.assert_calls(1);
        {
            let mut inner = keys.inner.write().await;
            inner.keys = fetched;
            inner.last_requested = Some(Instant::now());
        }

        // Get a nonce
        let nonce = keys.generate_nonce().await;

        // Decode the nonce using base64
        // XXX: this API seems... odd. This bears further investigation and potentially a restructure.
        let nonce = base64::engine::general_purpose::STANDARD
            .decode(nonce.as_bytes())
            .expect("to be valid base64");

        // Generate a valid signature.
        let sig = private_key
            .sign("file", HashAlg::Sha256, &nonce)
            .expect("to be able to sign file");

        let user = keys
            .get_user(&nonce.try_into().expect("nonce to be 32 bytes line"), &sig)
            .await;

        assert_eq!(
            user,
            Some("testuser".to_string()),
            "Expected to get the correct test user."
        );
    }

    /// Checks that a known SshSig authorization header decodes to the expected nonce and signature.
    #[test]
    fn test_decode_credentials() {
        let header_value = axum::http::HeaderValue::from_static(
            "SshSig eyJub25jZSI6ImgvOC9jSldvaWdJZzlKYkdCSUZuWjhtWXJENjk0QlFHL0dSS09WS2p5ZTQ9Iiwic2lnbmF0dXJlIjoiLS0tLS1CRUdJTiBTU0ggU0lHTkFUVVJFLS0tLS1VMU5JVTBsSEFBQUFBUUFBQURNQUFBQUxjM05vTFdWa01qVTFNVGtBQUFBZ3RxdGJmK1dDbU16ZlFVQ0JndEozcUwvWUlUZTBSbmpnN3ViWkRvUkxOdjBBQUFBRVptbHNaUUFBQUFBQUFBQUdjMmhoTlRFeUFBQUFVd0FBQUF0emMyZ3RaV1F5TlRVeE9RQUFBRURyZ1JnOHRFc0xIQ3NtQmx1RGd6MUpLaFRGNitablpFa1RzQmdxYmZHQjMzM2VVMU4wVFZYUXhpV1dVeWV0cjlIL1hocmxEM0NlNk42K0xiUFJrYklJLS0tLS1FTkQgU1NIIFNJR05BVFVSRS0tLS0tIn0=",
        );

        let credentials =
            AuthenticatedUpload::decode(&header_value).expect("credentials to be valid");

        assert_eq!(
            credentials.nonce(),
            &[
                135, 255, 63, 112, 149, 168, 138, 2, 32, 244, 150, 198, 4, 129, 103, 103, 201, 152,
                172, 62, 189, 224, 20, 6, 252, 100, 74, 57, 82, 163, 201, 238
            ],
            "Expected nonce to be correct."
        );

        assert_eq!(
            credentials.signature().to_string(),
            "-----BEGIN SSH SIGNATURE-----\nU1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgtqtbf+WCmMzfQUCBgtJ3qL/YIT\ne0Rnjg7ubZDoRLNv0AAAAEZmlsZQAAAAAAAAAGc2hhNTEyAAAAUwAAAAtzc2gtZWQyNTUx\nOQAAAEDrgRg8tEsLHCsmBluDgz1JKhTF6+ZnZEkTsBgqbfGB333eU1N0TVXQxiWWUyetr9\nH/XhrlD3Ce6N6+LbPRkbII\n-----END SSH SIGNATURE-----\n".to_string(),
            "Expected signature to be correct."
        );
    }

    /// Checks that attempting to encode authenticated upload credentials panics.
    #[tokio::test]
    #[should_panic = "internal error: entered unreachable code: Why are we encoding an AuthenticatedUpload?"]
    async fn test_encode_credentials() {
        let private_key = PrivateKey::new(
            KeypairData::Ed25519(Ed25519Keypair::from_seed(&[1; 32])),
            "a static test key",
        )
        .expect("private key to be valid");

        let signature = private_key
            .sign("file", HashAlg::Sha256, &[0; NONCE_LENGTH])
            .expect("able to sign nonce");

        let credentials = AuthenticatedUpload {
            nonce: [0; NONCE_LENGTH],
            signature,
        };

        credentials.encode();
    }

    /// Checks that auth key maintenance refuses to start with an empty source list.
    #[test]
    #[should_panic = "No sources to check for keys"]
    fn test_starting_with_empty_sources_panics() {
        GithubKeys::builder()
            .nonce_time_to_live(Duration::from_secs(10))
            .key_refresh_interval(Duration::from_secs(10))
            .max_time_allowed_since_refresh(Duration::from_secs(10))
            .max_number_of_keys(10)
            // XXX: this could be validated in the builder
            .sources_to_check(vec![])
            .build();
    }

    /// Checks that auth key maintenance rejects a source URL without a .keys suffix.
    #[test]
    #[should_panic = "Source does not end in .keys: https://github.com/josiahbull"]
    fn test_that_invalid_urls_panic() {
        GithubKeys::builder()
            .nonce_time_to_live(Duration::from_secs(10))
            .key_refresh_interval(Duration::from_secs(10))
            .max_time_allowed_since_refresh(Duration::from_secs(10))
            .max_number_of_keys(10)
            .sources_to_check(vec![KeySource {
                url: "https://github.com/josiahbull"
                    .parse()
                    .expect("The url to be valid"),
                username: "josiahbull".to_string(),
            }])
            .build();
    }
}
