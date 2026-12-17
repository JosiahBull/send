//! Handles configuration for the server, typically pulling from structured environment variables.

use std::{
    collections::HashMap,
    net::Ipv4Addr,
    num::{NonZeroU32, NonZeroU64},
    path::PathBuf,
};

use url::Url;

use crate::{ServerError, ServerResult};

/// Read a required, non-empty setting.
fn required<'a>(env: &'a HashMap<String, String>, name: &'static str) -> ServerResult<&'a str> {
    env.get(name)
        .filter(|value| !value.is_empty())
        .map(String::as_str)
        .ok_or(ServerError::MissingEnvVar(name))
}

/// Parse a setting and report errors with its name and value.
fn setting<T, E: std::fmt::Display>(
    env: &HashMap<String, String>,
    name: &'static str,
    parse: impl FnOnce(&str) -> Result<T, E>,
) -> ServerResult<T> {
    let value = required(env, name)?;
    parse(value)
        .map_err(|error| ServerError::InvalidEnvVar(name, value.to_owned(), error.to_string()))
}

/// The main configuration struct for the server.
#[derive(Debug)]
pub struct Config {
    /// Configuration for the server module.
    pub server: ServerConfig,
    /// Configuration for the database module.
    pub database: DatabaseConfig,
    /// Configuration for the uploads module.
    pub upload: UploadConfig,
    /// Configuration for the auth module.
    pub auth: AuthConfig,
    /// Configuration for rate limiting.
    pub rate_limit: RateLimitConfig,
}

impl Config {
    /// Constructs a `Config` instance by loading settings from a hashmap of environment variables.
    ///
    /// # Arguments
    /// * `env` - A HashMap of environment variables.
    ///
    /// # Errors
    /// Returns a `ServerError` if any required environment variable is missing or invalid.
    ///
    /// # Examples
    /// ```rust
    /// let config = Config::from_env().expect("Failed to load configuration");
    /// println!("Server is running on {}:{}", config.server.host, config.server.port);
    /// ```
    pub fn from_env(env: &HashMap<String, String>) -> ServerResult<Self> {
        Ok(Self {
            server: ServerConfig::from_env(env)?,
            database: DatabaseConfig::from_env(env)?,
            upload: UploadConfig::from_env(env)?,
            auth: AuthConfig::from_env(env)?,
            rate_limit: RateLimitConfig::from_env(env)?,
        })
    }
}

/// Configuration specific to the global server module.
#[derive(Debug)]
pub struct ServerConfig {
    /// The host to bind the server to.
    pub host: Ipv4Addr,
    /// The port to bind the server to.
    pub port: u16,
    /// The domain the server is hosted at.
    /// Should have a scheme and no trailing slash.
    pub domain: Url,
}

impl ServerConfig {
    /// Constructs a `ServerConfig` instance by loading `SERVER__HOST` and `SERVER__PORT` from a provided HashMap.
    ///
    /// # Arguments
    /// * `env` - A HashMap of environment variables.
    ///
    /// # Errors
    /// Returns a `ServerError` if any of the required environment variables are missing or invalid.
    ///
    /// # Examples
    /// ```rust
    /// let env = std::env::vars().collect::<HashMap<String, String>>();
    /// # let mut env = env;
    /// # env.insert("SERVER__HOST".to_string(), "127.0.0.1");
    /// # env.insert("SERVER__PORT".to_string(), "8080");
    /// # env.insert("SERVER__DOMAIN".to_string(), "http://localhost");
    /// # let env = env;
    /// println!("Server host: {}, port: {}, domain: {}", server_config.host, server_config.port, server_config.domain);
    /// # assert_eq!(server_config.host, std::net::Ipv4Addr::new(127, 0, 0, 1));
    /// # assert_eq!(server_config.port, 8080);
    /// # assert_eq!(server_config.domain, url::Url::parse("http://localhost").unwrap());
    /// ```
    pub fn from_env(env: &HashMap<String, String>) -> ServerResult<Self> {
        let host = setting(env, "SERVER__HOST", str::parse)?;
        let port = setting(env, "SERVER__PORT", str::parse)?;
        let domain = setting(env, "SERVER__DOMAIN", |value| {
            let domain = Url::parse(value).map_err(|error| error.to_string())?;
            if domain.cannot_be_a_base() {
                return Err("Invalid URL".into());
            }
            Ok::<_, String>(domain)
        })?;

        Ok(Self { host, port, domain })
    }
}

/// Configuration specific to the database module.
#[derive(Debug)]
pub struct DatabaseConfig {
    /// The URL to connect to the database.
    pub url: String,
}

impl DatabaseConfig {
    /// Constructs a `DatabaseConfig` instance by loading `DATABASE__URL` from the environment variables.
    ///
    /// # Arguments
    /// * `env` - A HashMap of environment variables.
    ///
    /// # Errors
    /// Returns a `ServerError` if the `DATABASE__URL` environment variable is missing.
    ///
    /// # Examples
    /// ```rust
    /// let env = std::env::vars().collect::<HashMap<String, String>>();
    /// # let mut env = env;
    /// # env.insert("DATABASE__URL".to_string(), "postgres://user:password@localhost/dbname");
    /// # let env = env;
    /// let database_config = DatabaseConfig::from_env(&env).expect("Failed to load database configuration");
    /// println!("Database URL: {}", database_config.url);
    /// # assert_eq!(database_config.url, "postgres://user:password@localhost/dbname");
    /// ```
    pub fn from_env(env: &HashMap<String, String>) -> ServerResult<Self> {
        let url = required(env, "DATABASE__URL")?.to_owned();

        Ok(Self { url })
    }
}

/// Configuration specific to the uploads module.
#[derive(Debug)]
pub struct UploadConfig {
    /// The directory to store files in.
    pub cache_directory: PathBuf,
    /// The maximum size of the uploads directory before we reject new uploads.
    pub max_cache_size_bytes: NonZeroU64,
    /// The maximum size of any individual file before we reject it.
    pub max_file_size_bytes: NonZeroU64,
    /// How often to perform book keeping and cleanup expired files.
    pub book_keeping_interval: std::time::Duration,
    /// The minimum time a file must live in the cache.
    pub min_file_time_to_live: std::time::Duration,
    /// The maximum time a file may live in the cache before it is considered expired and summarily deleted.
    pub max_file_time_to_live: std::time::Duration,
}

impl UploadConfig {
    /// Constructs an `UploadConfig` instance by loading the following environment variables from the provided HashMap:
    ///
    /// - `UPLOAD__CACHE_DIRECTORY`
    /// - `UPLOAD__MAX_SIZE`
    /// - `UPLOAD__MAX_TIME`
    ///
    /// Max size must specify units: `B`, `KB`, `MB`, `GB`. For example, `10MB`.
    /// Max time must specify units: `s`, `m`, `h`, `d`. For example, `1h`.
    ///
    /// # Arguments
    /// * `env` - A HashMap of environment variables.
    ///
    /// # Errors
    /// Returns a `ServerError` if any of the required environment variables are missing or invalid.
    ///
    /// # Examples
    /// ```rust
    /// let env = std::env::vars().collect::<HashMap<String, String>>();
    /// # let mut env = env;
    /// # env.insert("UPLOAD__CACHE_DIRECTORY".to_string(), "/tmp/uploads");
    /// # env.insert("UPLOAD__MAX_CACHE_SIZE".to_string(), "10MB");
    /// # env.insert("UPLOAD__MAX_FILE_SIZE".to_string(), "1MB");
    /// # env.insert("UPLOAD__BOOK_KEEPING_INTERVAL".to_string(), "1h");
    /// # env.insert("UPLOAD__MAX_FILE_TIME_TO_LIVE".to_string(), "1h");
    /// # let env = env;
    /// let upload_config = UploadConfig::from_env(&env).expect("Failed to load upload configuration");
    /// println!(
    /// println!(
    ///     "Cache directory: {:?}, max cache size: {}, max file size: {}, book keeping interval: {:?}, max file time to live: {:?}",
    ///     upload_config.cache_directory,
    ///     upload_config.max_cache_size_bytes,
    ///     upload_config.max_file_size_bytes,
    ///     upload_config.book_keeping_interval,
    ///     upload_config.max_file_time_to_live
    /// );
    /// # assert_eq!(upload_config.cache_directory, std::path::PathBuf::from("/tmp/uploads"));
    /// # assert_eq!(upload_config.max_cache_size_bytes, 10 * 1024 * 1024);
    /// # assert_eq!(upload_config.max_file_size_bytes, 1 * 1024 * 1024);
    /// # assert_eq!(upload_config.book_keeping_interval, std::time::Duration::from_secs(60 * 60));
    /// # assert_eq!(upload_config.max_file_time_to_live, std::time::Duration::from_secs(60 * 60));
    /// ```
    pub fn from_env(env: &HashMap<String, String>) -> ServerResult<Self> {
        let cache_directory = PathBuf::from(required(env, "UPLOAD__CACHE_DIRECTORY")?);
        let max_cache_size_bytes = setting(env, "UPLOAD__MAX_CACHE_SIZE", parse_size)?;
        let max_file_size_bytes = setting(env, "UPLOAD__MAX_FILE_SIZE", parse_size)?;
        let book_keeping_interval = setting(env, "UPLOAD__BOOK_KEEPING_INTERVAL", parse_time)?;
        let min_file_time_to_live = setting(env, "UPLOAD__MIN_FILE_TIME_TO_LIVE", parse_time)?;
        let max_file_time_to_live = setting(env, "UPLOAD__MAX_FILE_TIME_TO_LIVE", parse_time)?;

        Ok(Self {
            cache_directory,
            max_cache_size_bytes,
            max_file_size_bytes,
            book_keeping_interval,
            min_file_time_to_live,
            max_file_time_to_live,
        })
    }
}

/// Configuration specifically for the auth module.
#[derive(Debug)]
pub struct AuthConfig {
    /// The maximum time a nonce may live before it is considered expired.
    pub nonce_max_time_to_live: std::time::Duration,
    /// The time to wait between refreshing keys, recommended to be no lower than 60 seconds.
    pub key_refresh_interval: std::time::Duration,
    /// The maximum number of keys a single user may have from a provided source, it's generally
    /// recommended to keep this number low to prevent abuse.
    pub max_number_of_keys_per_user: usize,
    /// If a key upstream is not available, this is the maximum time to continue allowing authentication with stale
    /// keys before rejecting all requests.
    pub max_time_allowed_since_refresh: std::time::Duration,
    /// Url + usernames to authentication keys used for validation.
    pub auth_keys: HashMap<Url, String>,
}

impl AuthConfig {
    /// Constructs an `AuthConfig` instance by loading the following environment variables from the provided HashMap:
    ///
    /// - `AUTH__NONCE_MAX_TIME_TO_LIVE`
    /// - `AUTH__KEY_REFRESH_INTERVAL`
    /// - `AUTH__MAX_NUMBER_OF_KEYS_PER_USER`
    /// - `AUTH__MAX_TIME_ALLOWED_SINCE_REFRESH`
    /// - `AUTH__AUTH_KEYS__*` (where `*` is a URL)
    ///
    /// The time values must specify units: `s`, `m`, `h`, `d`. For example, `1h`.
    ///
    /// # Arguments
    /// * `env` - A HashMap of environment variables.
    ///
    /// # Errors
    /// Returns a `ServerError` if any of the required environment variables are missing or invalid.
    ///
    /// # Examples
    ///
    /// ```rust
    /// let env = std::env::vars().collect::<HashMap<String, String>>();
    /// # let mut env = env;
    /// # env.insert("AUTH__NONCE_MAX_TIME_TO_LIVE".to_string(), "100s");
    /// # env.insert("AUTH__KEY_REFRESH_INTERVAL".to_string(), "60s");
    /// # env.insert("AUTH__MAX_NUMBER_OF_KEYS_PER_USER".to_string(), "5");
    /// # env.insert("AUTH__MAX_TIME_ALLOWED_SINCE_REFRESH".to_string(), "1h");
    /// # env.insert("AUTH__AUTH_KEYS__http://example.com".to_string(), "key1");
    /// # let env = env;
    /// let auth_config = AuthConfig::from_env(&env).expect("Failed to load auth configuration");
    /// println!("Nonce max time-to-live: {:?}", auth_config.nonce_max_time_to_live);
    /// println!("Key refresh interval: {:?}", auth_config.key_refresh_interval);
    /// println!("Max number of keys per user: {}", auth_config.max_number_of_keys_per_user);
    /// println!("Max time allowed since refresh: {:?}", auth_config.max_time_allowed_since_refresh);
    /// println!("Auth keys: {:?}", auth_config.auth_keys);
    /// ```
    pub fn from_env(env: &HashMap<String, String>) -> ServerResult<Self> {
        let nonce_max_time_to_live = setting(env, "AUTH__NONCE_MAX_TIME_TO_LIVE", parse_time)?;
        let key_refresh_interval = setting(env, "AUTH__KEY_REFRESH_INTERVAL", parse_time)?;
        let max_number_of_keys_per_user =
            setting(env, "AUTH__MAX_NUMBER_OF_KEYS_PER_USER", str::parse)?;
        let max_time_allowed_since_refresh =
            setting(env, "AUTH__MAX_TIME_ALLOWED_SINCE_REFRESH", parse_time)?;

        let mut auth_keys = HashMap::new();
        let mut index = 0_usize;

        loop {
            if index > 10_000 {
                panic!("Too many AUTH__AUTH_KEYS__* entries");
            }

            let username_key = format!("AUTH__AUTH_KEYS__{}__USERNAME", index);
            let url_key = format!("AUTH__AUTH_KEYS__{}__URL", index);

            let username = match env.get(&username_key) {
                Some(username) => username,
                None => break,
            };

            let url = match env.get(&url_key) {
                Some(url) => Url::parse(url).map_err(|e| {
                    ServerError::InvalidEnvVar("AUTH__AUTH_KEYS__*", url.clone(), e.to_string())
                })?,
                None => break,
            };

            auth_keys.insert(url, username.clone());
            index = index.saturating_add(1);
        }

        if let Some(invalid) = auth_keys
            .iter()
            .find(|(url, _)| !matches!(url.scheme(), "http" | "https"))
        {
            return Err(ServerError::InvalidEnvVar(
                "AUTH__AUTH_KEYS__*",
                format!("{invalid:?}"),
                "Invalid URL".to_string(),
            ));
        }

        Ok(Self {
            nonce_max_time_to_live,
            key_refresh_interval,
            max_number_of_keys_per_user,
            max_time_allowed_since_refresh,
            auth_keys,
        })
    }
}

/// Configuration for rate limiting.
#[derive(Debug)]
pub struct RateLimitConfig {
    /// The size of the rate limit bucket.
    /// [`NonZeroU32`] is due to internal limitation on variable size in rate limiting library.
    pub bucket_size: NonZeroU32,
    /// The duration to wait before adding 1 request to the bucket.
    pub duration_between_refill: std::time::Duration,
}

impl RateLimitConfig {
    /// Configuration for rate limiting.
    ///
    /// This struct provides the configuration for rate limiting, including the
    /// bucket size and the duration between refills.
    ///
    /// # Methods
    ///
    /// - `from_env`: Constructs a `RateLimitConfig` from environment variables.
    ///
    /// # Environment Variables
    ///
    /// - `RATE_LIMIT__BUCKET_SIZE`: The size of the rate limit bucket.
    /// - `RATE_LIMIT__REFILL_INTERVAL`: The duration between refills of the rate limit bucket.
    ///
    /// # Errors
    ///
    /// This function will return a `ServerError::MissingEnvVar` if any of the required
    /// environment variables are missing or empty.
    ///
    /// # Examples
    /// ```
    /// let env = std::env::vars().collect::<HashMap<String, String>>();
    /// # let mut env = env;
    /// # env.insert("RATE_LIMIT__BUCKET_SIZE".to_string(), "100MB");
    /// # env.insert("RATE_LIMIT__REFILL_INTERVAL".to_string(), "1h");
    /// # let env = env;
    /// let rate_limit_config = RateLimitConfig::from_env(&env).expect("Failed to load rate limit configuration");
    /// println!("Bucket size: {}, Duration between refill: {:?}", rate_limit_config.bucket_size, rate_limit_config.duration_between_refill);
    /// # assert_eq!(rate_limit_config.bucket_size, 100 * 1024 * 1024);
    /// # assert_eq!(rate_limit_config.duration_between_refill, std::time::Duration::from_secs(60 * 60));
    /// ```
    pub fn from_env(env: &HashMap<String, String>) -> ServerResult<Self> {
        let bucket_size = setting(env, "RATE_LIMIT__BUCKET_SIZE", |value| {
            let size = value.parse::<u32>().map_err(|error| error.to_string())?;
            NonZeroU32::new(size).ok_or_else(|| "Size must be non-zero".to_owned())
        })?;
        let duration_between_refill = setting(env, "RATE_LIMIT__REFILL_INTERVAL", parse_time)?;

        Ok(Self {
            bucket_size,
            duration_between_refill,
        })
    }
}

/// Parses a size string with units (e.g., `10MB`, `500KB`) into a size in bytes.
///
/// Supported units:
/// - `B` for bytes
/// - `KB` for kilobytes (1024 bytes)
/// - `MB` for megabytes (1024^2 bytes)
/// - `GB` for gigabytes (1024^3 bytes)
///
/// # Errors
/// Returns a diagnostic for an invalid value, unsupported unit or overflow.
fn parse_size(size: &str) -> Result<NonZeroU64, String> {
    let size = size.trim();
    let index = size
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .ok_or("Invalid size string")?;
    let (value, unit) = size.split_at(index);
    let value = value
        .parse::<NonZeroU64>()
        .map_err(|error| error.to_string())?;
    let factor = match unit.to_ascii_uppercase().as_str() {
        "B" => 1,
        "K" | "KB" => 1024,
        "M" | "MB" => 1024 * 1024,
        "G" | "GB" => 1024 * 1024 * 1024,
        other => return Err(format!("Unsupported unit: {other}")),
    };
    value
        .checked_mul(NonZeroU64::new(factor).expect("unit multiplier is nonzero"))
        .ok_or_else(|| "Size overflow".to_owned())
}

/// Parse a positive duration with a case-insensitive `s`, `m`, `h`, or `d` suffix.
fn parse_time(time: &str) -> Result<std::time::Duration, String> {
    let time = time.trim();
    let (index, unit) = time.char_indices().next_back().ok_or("Length too short")?;
    let (value, _) = time.split_at(index);
    let value = value
        .parse::<NonZeroU64>()
        .map_err(|error| error.to_string())?;
    let factor = match unit.to_ascii_lowercase() {
        's' => 1,
        'm' => 60,
        'h' => 60 * 60,
        'd' => 60 * 60 * 24,
        other => return Err(format!("Unsupported unit: {other}")),
    };
    let seconds = value.get().checked_mul(factor).ok_or("Time overflow")?;
    Ok(std::time::Duration::from_secs(seconds))
}

#[cfg(test)]
mod test_server_config {
    use super::*;

    fn base_valid_env() -> HashMap<String, String> {
        let mut env = HashMap::new();
        env.insert("SERVER__HOST".to_string(), "127.0.0.1".to_string());
        env.insert("SERVER__PORT".to_string(), "8080".to_string());
        env.insert("SERVER__DOMAIN".to_string(), "http://owo.com".to_string());
        env
    }

    /// Checks that server configuration reads the bind address, port, and public URL from the environment.
    #[test]
    fn test_server_config_from_env() {
        let env = base_valid_env();
        let ServerConfig { host, port, domain } =
            ServerConfig::from_env(&env).expect("Failed to load ServerConfig");
        assert_eq!(host, Ipv4Addr::new(127, 0, 0, 1));
        assert_eq!(port, 8080);
        assert_eq!(
            domain,
            Url::parse("http://owo.com").expect("Failed to parse URL")
        );
    }

    /// Checks that an invalid bind address produces an error naming SERVER__HOST.
    #[test]
    fn test_invalid_server_host() {
        let mut env = base_valid_env();
        env.insert("SERVER__HOST".to_string(), "invalid_host".to_string());

        let err = ServerConfig::from_env(&env);

        assert!(err.is_err());
        assert_eq!(
            err.expect_err("Should fail due to invalid host")
                .to_string(),
            "Invalid environment variable: SERVER__HOST: invalid_host, failed due to: invalid IPv4 address syntax"
        );
    }

    /// Checks that a nonnumeric bind port produces an error naming SERVER__PORT.
    #[test]
    fn test_invalid_server_port() {
        let mut env = base_valid_env();
        env.insert("SERVER__PORT".to_string(), "invalid_port".to_string());

        let err = ServerConfig::from_env(&env);

        assert!(err.is_err());
        assert_eq!(
            err.expect_err("Should valid due to invalid port")
                .to_string(),
            "Invalid environment variable: SERVER__PORT: invalid_port, failed due to: invalid digit found in string"
        );
    }
}

#[cfg(test)]
mod test_database_config {
    use super::*;

    fn base_valid_env() -> HashMap<String, String> {
        let mut env = HashMap::new();
        env.insert(
            "DATABASE__URL".to_string(),
            "postgres://user:password@localhost/dbname".to_string(),
        );
        env
    }

    /// Checks that database configuration preserves the URL provided in the environment.
    #[test]
    fn test_database_config_from_env() {
        let env = base_valid_env();

        let DatabaseConfig { url } =
            DatabaseConfig::from_env(&env).expect("Failed to load DatabaseConfig");
        assert_eq!(url, "postgres://user:password@localhost/dbname");
    }
}

#[cfg(test)]
mod test_upload_config {
    use super::*;

    fn base_valid_env() -> HashMap<String, String> {
        let mut env = HashMap::new();
        env.insert(
            "UPLOAD__CACHE_DIRECTORY".to_string(),
            "/tmp/uploads".to_string(),
        );
        env.insert("UPLOAD__MAX_CACHE_SIZE".to_string(), "10MB".to_string());
        env.insert("UPLOAD__MAX_FILE_SIZE".to_string(), "1MB".to_string());
        env.insert(
            "UPLOAD__BOOK_KEEPING_INTERVAL".to_string(),
            "1h".to_string(),
        );
        env.insert(
            "UPLOAD__MIN_FILE_TIME_TO_LIVE".to_string(),
            "30m".to_string(),
        );
        env.insert(
            "UPLOAD__MAX_FILE_TIME_TO_LIVE".to_string(),
            "2h".to_string(),
        );
        env
    }

    /// Checks that upload configuration reads the cache path, storage limits, and retention settings.
    #[test]
    fn test_upload_config_from_env() {
        let env = base_valid_env();
        let UploadConfig {
            cache_directory,
            max_cache_size_bytes,
            max_file_size_bytes,
            book_keeping_interval,
            min_file_time_to_live,
            max_file_time_to_live,
        } = UploadConfig::from_env(&env).expect("Failed to load UploadConfig");

        assert_eq!(cache_directory, PathBuf::from("/tmp/uploads"));
        assert_eq!(
            max_cache_size_bytes,
            NonZeroU64::new(10 * 1024 * 1024).expect("Failed to create NonZeroU64")
        );
        assert_eq!(
            min_file_time_to_live,
            std::time::Duration::from_secs(30 * 60)
        );
        assert_eq!(
            max_file_time_to_live,
            std::time::Duration::from_secs(2 * 60 * 60)
        );
        assert_eq!(
            book_keeping_interval,
            std::time::Duration::from_secs(60 * 60)
        );
        assert_eq!(
            max_file_size_bytes,
            NonZeroU64::new(1024 * 1024).expect("Failed to create NonZeroU64")
        );
    }

    /// Checks that cache sizes in gigabytes and kilobytes convert to the expected byte counts.
    #[test]
    fn test_upload_size_units() {
        let mut env = base_valid_env();
        env.insert("UPLOAD__MAX_CACHE_SIZE".to_string(), "1GB".to_string());
        let upload_config = UploadConfig::from_env(&env).expect("Failed to load UploadConfig");
        assert_eq!(
            upload_config.max_cache_size_bytes,
            NonZeroU64::new(1024 * 1024 * 1024).expect("Failed to create NonZeroU64")
        );

        env.insert("UPLOAD__MAX_CACHE_SIZE".to_string(), "500KB".to_string());
        let upload_config = UploadConfig::from_env(&env).expect("Failed to load UploadConfig");
        assert_eq!(
            upload_config.max_cache_size_bytes,
            NonZeroU64::new(500 * 1024).expect("Failed to create NonZeroU64")
        );
    }

    /// Checks that a cache size exceeding u64 after unit conversion returns a configuration error.
    #[test]
    fn overflowing_upload_size_returns_config_error() {
        let mut env = base_valid_env();
        env.insert("UPLOAD__MAX_CACHE_SIZE".into(), format!("{}G", u64::MAX));
        let error = UploadConfig::from_env(&env).expect_err("the multiplication must overflow");
        assert!(matches!(
            error,
            ServerError::InvalidEnvVar("UPLOAD__MAX_CACHE_SIZE", _, reason) if reason == "Size overflow"
        ));
    }

    /// Checks that a fractional cache size is rejected with a configuration error.
    #[test]
    fn test_invalid_upload_size() {
        let mut env = base_valid_env();
        env.insert("UPLOAD__MAX_CACHE_SIZE".to_string(), "1.5GB".to_string());
        let err = UploadConfig::from_env(&env);

        assert!(err.is_err());
        assert_eq!(
            err.expect_err("Should fail due to float value").to_string(),
            "Invalid environment variable: UPLOAD__MAX_CACHE_SIZE: 1.5GB, failed due to: invalid digit found in string"
        );
    }
}

#[cfg(test)]
mod test_auth_config {
    use std::time::Duration;

    use super::*;

    #[allow(clippy::arithmetic_side_effects, reason = "tests can panic")]
    fn insert_auth_keys(env: &mut HashMap<String, String>, username: &str, url: &str) {
        // Find the max existing key using a binary search, in the search space 0 -> 100k
        let mut low = 0;
        let mut high = 100_000;

        // if the high key exists already - panic
        if env.contains_key(&format!("AUTH__AUTH_KEYS__{}__USERNAME", high - 1)) {
            panic!("Too many AUTH__AUTH_KEYS__* entries");
        }

        while low < high {
            let mid = low + (high - low) / 2;
            let key = format!("AUTH__AUTH_KEYS__{}__USERNAME", mid);
            if env.contains_key(&key) {
                low = mid + 1;
            } else {
                high = mid;
            }
        }

        let index = low;

        env.insert(
            format!("AUTH__AUTH_KEYS__{}__USERNAME", index),
            username.to_string(),
        );
        env.insert(format!("AUTH__AUTH_KEYS__{}__URL", index), url.to_string());
    }

    fn base_valid_env() -> HashMap<String, String> {
        let mut env = HashMap::new();
        env.insert(
            "AUTH__NONCE_MAX_TIME_TO_LIVE".to_string(),
            "100s".to_string(),
        );
        env.insert("AUTH__KEY_REFRESH_INTERVAL".to_string(), "60s".to_string());
        env.insert(
            "AUTH__MAX_NUMBER_OF_KEYS_PER_USER".to_string(),
            "5".to_string(),
        );
        env.insert(
            "AUTH__MAX_TIME_ALLOWED_SINCE_REFRESH".to_string(),
            "1h".to_string(),
        );
        insert_auth_keys(&mut env, "username0", "http://example.com/user0.keys");
        env
    }

    /// Checks that auth configuration loads key sources, refresh settings, and nonce lifetime.
    #[test]
    fn test_auth_config_from_env() {
        let env = base_valid_env();
        let AuthConfig {
            nonce_max_time_to_live,
            key_refresh_interval,
            max_number_of_keys_per_user,
            max_time_allowed_since_refresh,
            auth_keys,
        } = AuthConfig::from_env(&env).expect("Failed to load AuthConfig");

        assert_eq!(nonce_max_time_to_live, Duration::from_secs(100));
        assert_eq!(key_refresh_interval, Duration::from_secs(60));
        assert_eq!(max_number_of_keys_per_user, 5);
        assert_eq!(max_time_allowed_since_refresh, Duration::from_secs(60 * 60));
        assert_eq!(
            auth_keys,
            vec![(
                Url::parse("http://example.com/user0.keys").expect("Failed to parse URL"),
                "username0".to_string()
            )]
            .into_iter()
            .collect()
        );
    }

    /// Checks that a fractional nonce lifetime is rejected with a configuration error.
    #[test]
    fn test_invalid_auth_nonce_time() {
        let mut env = base_valid_env();
        env.insert(
            "AUTH__NONCE_MAX_TIME_TO_LIVE".to_string(),
            "1.5h".to_string(),
        );

        let err = AuthConfig::from_env(&env);

        assert!(err.is_err());
        assert_eq!(
            err.expect_err("Should fail due to float value").to_string(),
            "Invalid environment variable: AUTH__NONCE_MAX_TIME_TO_LIVE: 1.5h, failed due to: invalid digit found in string"
        );
    }

    /// Checks that configuration accepts the maximum of 10,000 auth key sources.
    #[test]
    fn test_auth_config_max_number_of_keys() {
        let mut env = base_valid_env();
        for i in 1..10_000 {
            // one already present
            insert_auth_keys(
                &mut env,
                &format!("username{}", i),
                &format!("http://example.com/user{}.keys", i),
            );
        }

        let config = AuthConfig::from_env(&env).expect("Failed to load AuthConfig");

        assert_eq!(config.auth_keys.len(), 10_000);
    }

    /// Checks that configuration rejects more than 10,000 auth key sources.
    #[test]
    #[should_panic = "Too many AUTH__AUTH_KEYS__* entries"]
    fn test_auth_config_too_many_keys() {
        let mut env = base_valid_env();
        for i in 0..10_000 {
            // one already present
            insert_auth_keys(
                &mut env,
                &format!("username{}", i),
                &format!("http://example.com/user{}.keys", i),
            );
        }

        AuthConfig::from_env(&env).expect("Should panic due to too many keys");
    }

    /// Checks that a key source URL without a scheme is rejected.
    #[test]
    fn test_that_auth_key_url_should_have_scheme() {
        let mut env = base_valid_env();
        insert_auth_keys(&mut env, "username1", "www.example.com/user1.keys");

        let err = AuthConfig::from_env(&env);

        assert!(err.is_err());
        assert_eq!(
            err.expect_err("Should fail due to missing scheme")
                .to_string(),
            "Invalid environment variable: AUTH__AUTH_KEYS__*: www.example.com/user1.keys, failed due to: relative URL without a base"
        );
    }

    /// Checks that a file URL cannot be used as an auth key source.
    #[test]
    fn test_that_auth_key_url_must_not_be_base() {
        let mut env = base_valid_env();
        insert_auth_keys(&mut env, "username1", "file:///user1.keys");

        let err = AuthConfig::from_env(&env);

        assert!(err.is_err());
        assert_eq!(
            err.expect_err("Should fail due to base URL").to_string(),
            "Invalid environment variable: AUTH__AUTH_KEYS__*: (Url { scheme: \"file\", cannot_be_a_base: false, username: \"\", password: None, host: None, port: None, path: \"/user1.keys\", query: None, fragment: None }, \"username1\"), failed due to: Invalid URL"
        );
    }
}

#[cfg(test)]
mod test_rate_limit_config {
    use super::*;

    fn base_valid_env() -> HashMap<String, String> {
        let mut env = HashMap::new();
        env.insert("RATE_LIMIT__BUCKET_SIZE".to_string(), "100".to_string());
        env.insert("RATE_LIMIT__REFILL_INTERVAL".to_string(), "1h".to_string());
        env
    }

    /// Checks that the request bucket size and refill interval load from the environment.
    #[test]
    fn test_rate_limit_config_from_env() {
        let env = base_valid_env();
        let RateLimitConfig {
            bucket_size,
            duration_between_refill,
        } = RateLimitConfig::from_env(&env).expect("Failed to load RateLimitConfig");

        assert_eq!(
            bucket_size,
            NonZeroU32::new(100).expect("Failed to create NonZeroU64")
        );
        assert_eq!(
            duration_between_refill,
            std::time::Duration::from_secs(60 * 60)
        );
    }

    /// Checks that a nonnumeric rate-limit bucket size returns a configuration error.
    #[test]
    fn test_invalid_rate_limit_bucket_size() {
        let mut env = base_valid_env();
        env.insert("RATE_LIMIT__BUCKET_SIZE".to_string(), "nan".to_string());

        let err = RateLimitConfig::from_env(&env);

        assert!(err.is_err());
        assert_eq!(
            err.expect_err("Should fail due to invalid bucket size")
                .to_string(),
            "Invalid environment variable: RATE_LIMIT__BUCKET_SIZE: nan, failed due to: invalid digit found in string"
        );
    }

    /// Checks that a malformed rate-limit refill interval returns a configuration error.
    #[test]
    fn test_invalid_rate_limit_duration_between_refill() {
        let mut env = base_valid_env();
        env.insert(
            "RATE_LIMIT__REFILL_INTERVAL".to_string(),
            "invalid_duration".to_string(),
        );

        let err = RateLimitConfig::from_env(&env);

        assert!(err.is_err());
        assert_eq!(
            err.expect_err("Should fail due to invalid duration")
                .to_string(),
            "Invalid environment variable: RATE_LIMIT__REFILL_INTERVAL: invalid_duration, failed due to: invalid digit found in string"
        );
    }

    /// Checks that rate-limit refill intervals in minutes and hours are parsed correctly.
    #[test]
    fn test_rate_limit_duration_units() {
        let mut env = base_valid_env();
        env.insert("RATE_LIMIT__REFILL_INTERVAL".to_string(), "30m".to_string());
        let rate_limit_config =
            RateLimitConfig::from_env(&env).expect("Failed to load RateLimitConfig");
        assert_eq!(
            rate_limit_config.duration_between_refill,
            std::time::Duration::from_secs(30 * 60)
        );

        env.insert("RATE_LIMIT__REFILL_INTERVAL".to_string(), "2h".to_string());
        let rate_limit_config =
            RateLimitConfig::from_env(&env).expect("Failed to load RateLimitConfig");
        assert_eq!(
            rate_limit_config.duration_between_refill,
            std::time::Duration::from_secs(2 * 60 * 60)
        );
    }
}
