//! Send server and SSH agent settings from the environment.

use std::{env, path::PathBuf};

use crate::Result;

/// The resolved server and SSH agent endpoints.
pub struct Settings {
    /// The server's base HTTP(S) URL.
    pub base: String,
    /// The agent's socket or named pipe.
    pub agent: PathBuf,
}

impl Settings {
    /// Read the server URL and resolve the platform's SSH agent endpoint.
    pub fn load() -> Result<Self> {
        let url = env::var("SEND_URL").map_err(|_| "set SEND_URL to the Send server URL")?;
        let base = endpoint(&url)?.to_owned();
        let agent = env::var_os("SSH_AUTH_SOCK")
            .filter(|socket| !socket.is_empty())
            .map(PathBuf::from);
        #[cfg(windows)]
        let agent = agent.unwrap_or_else(|| PathBuf::from(r"\\.\pipe\openssh-ssh-agent"));
        #[cfg(not(windows))]
        let agent = agent.ok_or("set SSH_AUTH_SOCK to a running SSH agent's socket")?;
        Ok(Self { base, agent })
    }
}

/// Validate the HTTP(S) destination for signed requests.
fn endpoint(url: &str) -> Result<&str> {
    let base = url.trim_end_matches('/');
    let authority = base
        .strip_prefix("https://")
        .or_else(|| base.strip_prefix("http://"));
    if authority.is_none_or(|part| {
        part.is_empty()
            || part.starts_with('/')
            || part.contains(['?', '#', '@'])
            || part.chars().any(char::is_whitespace)
    }) {
        return Err(
            "SEND_URL must be an HTTP(S) URL without credentials, query or fragment".into(),
        );
    }
    Ok(base)
}
