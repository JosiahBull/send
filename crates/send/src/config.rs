use std::{
    env,
    fs::File,
    io::BufReader,
    net::Ipv6Addr,
    path::{Path, PathBuf},
};

use ssh2_config::{HostParams, ParseRule, SshConfig};

use crate::Result;

/// The resolved Send host and its candidate signing identities.
pub struct Settings {
    /// The server's base HTTP(S) URL.
    pub base: String,
    /// The agent socket or named pipe, when enabled.
    pub agent: Option<PathBuf>,
    /// The configured identity paths in authentication order.
    pub identities: Vec<PathBuf>,
    /// Restrict authentication to the configured identity files.
    pub identities_only: bool,
}

impl Settings {
    /// Read the user's SSH configuration and resolve the Send host.
    pub fn load() -> Result<Self> {
        let home = env::home_dir().ok_or("cannot find the SSH home directory")?;
        let explicit = env::var_os("SEND_SSH_CONFIG");
        let path = explicit
            .as_ref()
            .map_or_else(|| home.join(".ssh/config"), PathBuf::from);
        let config = match File::open(path) {
            Ok(config) => SshConfig::default()
                .parse(&mut BufReader::new(config), ParseRule::ALLOW_UNKNOWN_FIELDS)?,
            Err(error) if explicit.is_none() && error.kind() == std::io::ErrorKind::NotFound => {
                SshConfig::default()
            }
            Err(error) => return Err(error.into()),
        }
        .query("send");
        let base = endpoint(config.host_name.as_deref())?;
        let agent = agent_path(&home, &config)?;
        let identities = if let Some(paths) = &config.identity_file {
            paths
                .iter()
                .filter(|path| path.as_path() != Path::new("none"))
                .map(|path| expand_path(path, &home, &config))
                .collect::<Result<Vec<_>>>()?
        } else {
            ["id_ed25519", "id_ecdsa", "id_rsa"]
                .map(|name| home.join(".ssh").join(name))
                .to_vec()
        };
        Ok(Self {
            base,
            agent,
            identities,
            identities_only: config.identities_only.unwrap_or_default(),
        })
    }
}

/// Expand the supported SSH identity and agent path tokens.
fn expand_path(path: &Path, home: &Path, config: &HostParams) -> Result<PathBuf> {
    let Some(path) = path.to_str() else {
        return Ok(path.into());
    };
    let mut expanded = String::new();
    let mut input =
        if let Some(relative) = path.strip_prefix("~/").or_else(|| path.strip_prefix("~\\")) {
            expanded.push_str(&home.to_string_lossy());
            expanded.push(std::path::MAIN_SEPARATOR);
            relative.chars()
        } else {
            path.chars()
        };
    let port = config.port.unwrap_or(22).to_string();
    while let Some(character) = input.next() {
        if character != '%' {
            expanded.push(character);
            continue;
        }
        match input.next() {
            Some('%') => expanded.push('%'),
            Some('d') => expanded.push_str(&home.to_string_lossy()),
            Some('h') => expanded.push_str(config.host_name.as_deref().unwrap_or("send")),
            Some('n') => expanded.push_str("send"),
            Some('p') => expanded.push_str(&port),
            Some('r') => expanded.push_str(config.user.as_deref().unwrap_or_default()),
            _ => return Err(format!("unsupported SSH path token in {path}").into()),
        }
    }
    Ok(expanded.into())
}

/// Resolve the configured agent override and platform default.
fn agent_path(home: &Path, config: &HostParams) -> Result<Option<PathBuf>> {
    if let Some(value) = config.identity_agent.as_deref() {
        if value == "none" {
            return Ok(None);
        }
        if value == "SSH_AUTH_SOCK" {
            return Ok(env::var_os(value).map(PathBuf::from));
        }
        if let Some(key) = value.strip_prefix('$') {
            let key = key
                .strip_prefix('{')
                .and_then(|key| key.strip_suffix('}'))
                .unwrap_or(key);
            return Ok(env::var_os(key).map(PathBuf::from));
        }
        return expand_path(Path::new(value), home, config).map(Some);
    }
    let socket = env::var_os("SSH_AUTH_SOCK").map(PathBuf::from);
    #[cfg(windows)]
    let socket = socket.or_else(|| Some(PathBuf::from(r"\\.\pipe\openssh-ssh-agent")));
    Ok(socket)
}

/// Resolve and validate the HTTP(S) destination for signed requests.
fn endpoint(host: Option<&str>) -> Result<String> {
    let url = match env::var("SEND_URL") {
        Ok(url) => url,
        Err(_) => match host {
            Some(host) if host.parse::<Ipv6Addr>().is_ok() => format!("https://[{host}]"),
            Some(host)
                if !host.is_empty()
                    && host
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b".-_".contains(&byte)) =>
            {
                format!("https://{host}")
            }
            _ => return Err("set HostName under Host send or set SEND_URL".into()),
        },
    };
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
    Ok(base.into())
}
