#![no_std]
#![no_main]

extern crate alloc;

// Cargo's usual workspace checks use the unwind profile. The CLI build profile
// uses immediate abort and links only core and alloc.
#[cfg(panic = "unwind")]
extern crate std;

use alloc::string::String;
use base64::{Engine, engine::general_purpose::STANDARD};

#[cfg_attr(unix, path = "posix.rs")]
#[cfg_attr(windows, path = "windows.rs")]
#[allow(
    unsafe_code,
    reason = "The platform module owns the native runtime and process calls"
)]
mod platform;

/// Error displayed by the client’s entry point.
type Result<T> = core::result::Result<T, String>;

/// Usage text shared by help and argument validation.
const USAGE: &str =
    "Usage: send <file>\nUses the SSH Host send entry. SEND_URL can override the HTTPS endpoint.\n";

/// Resolve SSH identities and upload using the first identity accepted by the server.
fn run(args: &[&str]) -> Result<()> {
    let [arg] = args else {
        return Err(USAGE.into());
    };
    if matches!(*arg, "-h" | "--help") {
        return platform::stdout(USAGE.as_bytes());
    }

    let name = arg
        .rsplit(platform::PATH_SEPARATORS)
        .next()
        .filter(|name| !name.is_empty())
        .ok_or("expected a file name")?;
    let (path, size) = platform::file(arg)?;
    let mut file = String::from("file=@\"");
    for c in path.chars() {
        if matches!(c, '\\' | '"') {
            file.push('\\');
        }
        file.push(c);
    }
    file.push('"');
    let size = ["file_size=", itoa::Buffer::new().format(size)].concat();
    let name = ["file_name=", name].concat();
    let seconds = platform::env("SEND_EXPIRY_SECS")?
        .map_or(Ok(21_600), |s| s.parse::<u64>())
        .map_err(|_| "SEND_EXPIRY_SECS must be a positive integer")?;
    if seconds == 0 {
        return Err("SEND_EXPIRY_SECS must be a positive integer".into());
    }
    let expiry = ["expiry_secs=", itoa::Buffer::new().format(seconds)].concat();

    let ssh_config = platform::env("SEND_SSH_CONFIG")?;
    let options = match &ssh_config {
        Some(file) => &["ssh", "-G", "-T", "-F", file, "send"][..],
        None => &["ssh", "-G", "-T", "send"][..],
    };
    let config = platform::run(options, &[], false)?;
    if config.status != 0 {
        return Err("ssh could not resolve Host send".into());
    }
    let config = &config.text;
    let base = endpoint(config)?;
    let nonce_url = [base.as_str(), "/api/v1/nonce"].concat();
    let upload_url = [base.as_str(), "/api/v1/upload"].concat();
    let home = platform::home()?.unwrap_or_default();
    configure_agent(config, &home)?;

    let mut attempted = false;
    for identity in config
        .lines()
        .filter_map(|line| line.strip_prefix("identityfile "))
    {
        if identity == "none" {
            continue;
        }
        let key = expand_path(identity, &home, config)?;
        let public = [key.as_str(), ".pub"].concat();
        if !platform::is_file(&key) && !platform::is_file(&public) {
            continue;
        }
        let response = curl(&["--fail", "--max-time", "10", "--url", &nonce_url], &[])?;
        if response.status != 0 {
            return Err([
                "could not get a challenge (curl exit ",
                itoa::Buffer::new().format(response.status),
                ")",
            ]
            .concat());
        }
        let nonce = json_token(&response.text)?;
        let mut bytes = [0; 32];
        if STANDARD.decode_slice(nonce, &mut bytes) != Ok(bytes.len()) {
            return Err("the server returned an invalid challenge".into());
        }
        let signature = match sign(&public, &bytes)? {
            Some(signature) => Some(signature),
            None => sign(&key, &bytes)?,
        };
        let Some(signature) = signature else { continue };
        attempted = true;
        let token = STANDARD.encode(
            [
                r#"{"nonce":""#,
                nonce,
                r#"","signature":""#,
                &signature,
                r#""}"#,
            ]
            .concat(),
        );
        let header = ["Authorization: SshSig ", &token, "\n"].concat();
        let response = curl(
            &[
                "--header",
                "@-",
                "--write-out",
                "\n%{http_code}",
                "--form-string",
                &name,
                "--form-string",
                &size,
                "--form-string",
                &expiry,
                "--form",
                &file,
                "--url",
                &upload_url,
            ],
            header.as_bytes(),
        )?;
        let (body, status) = response
            .text
            .rsplit_once('\n')
            .unwrap_or((&response.text, "000"));
        if matches!(status, "401" | "403") {
            continue;
        }
        if response.status != 0 {
            return Err([
                "upload transport failed (curl exit ",
                itoa::Buffer::new().format(response.status),
                ")",
            ]
            .concat());
        }
        if status != "200" {
            return Err(["upload failed (HTTP ", status, "): ", body.trim()].concat());
        }
        let id = json_token(body)?;
        if !id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-') {
            return Err("the server returned an invalid upload ID".into());
        }
        return platform::stdout([base.as_str(), "/", id, "\n"].concat().as_bytes());
    }
    Err(if attempted {
        "the server rejected the configured SSH identities"
    } else {
        "no usable SSH identity found. Check IdentityFile or load the key with ssh-add"
    }
    .into())
}

/// Read a resolved OpenSSH option, preserving spaces in its value.
fn option<'a>(config: &'a str, name: &str) -> Option<&'a str> {
    config
        .lines()
        .filter_map(|line| line.split_once(' '))
        .find_map(|(option, value)| (option == name).then_some(value))
}

/// Determine and validate the HTTP endpoint before calling curl.
fn endpoint(config: &str) -> Result<String> {
    let host = option(config, "hostname").unwrap_or("send");
    let base = match platform::env("SEND_URL")? {
        Some(url) => url,
        None if host == "send" => {
            return Err("set HostName under Host send in your SSH config, or set SEND_URL".into());
        }
        None if platform::is_ipv6(host) => ["https://[", host, "]"].concat(),
        None if host
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b".-_".contains(&c)) =>
        {
            ["https://", host].concat()
        }
        None => return Err("invalid SSH HostName. Set SEND_URL for a custom endpoint".into()),
    };
    let url = base.trim_end_matches('/');
    let authority = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"));
    if authority.is_none_or(|part| {
        part.is_empty()
            || part.starts_with('/')
            || part.contains(['?', '#', '@'])
            || part.chars().any(char::is_whitespace)
    }) {
        return Err(
            "SEND_URL must be an HTTP(S) URL without credentials, a query, or a fragment".into(),
        );
    }
    Ok(url.into())
}

/// Expand home-relative paths and the common OpenSSH tokens.
fn expand_path(path: &str, home: &str, config: &str) -> Result<String> {
    let mut output = String::new();
    let mut chars =
        if let Some(relative) = path.strip_prefix("~/").or_else(|| path.strip_prefix("~\\")) {
            output.push_str(home);
            output.push('/');
            relative.chars()
        } else {
            path.chars()
        };
    while let Some(c) = chars.next() {
        if c != '%' {
            output.push(c);
            continue;
        }
        output.push_str(match chars.next() {
            Some('%') => "%",
            Some('d') => home,
            Some('h') => option(config, "hostname").unwrap_or("send"),
            Some('n') => "send",
            Some('p') => option(config, "port").unwrap_or("22"),
            Some('r') => option(config, "user").unwrap_or_default(),
            _ => return Err(["unsupported SSH path token in ", path].concat()),
        });
    }
    Ok(output)
}

/// Apply the optional IdentityAgent override returned by OpenSSH.
fn configure_agent(config: &str, home: &str) -> Result<()> {
    let Some(value) = option(config, "identityagent") else {
        return Ok(());
    };
    let value = if let Some(name) = value.strip_prefix('$') {
        platform::env(name)?.unwrap_or_default()
    } else if value == "SSH_AUTH_SOCK" {
        platform::env("SSH_AUTH_SOCK")?.unwrap_or_default()
    } else {
        expand_path(value, home, config)?
    };
    platform::set_agent(&value)
}

/// Call curl with user configuration and URL globbing disabled.
fn curl(args: &[&str], input: &[u8]) -> Result<platform::Output> {
    let mut command = alloc::vec![
        "curl",
        "-q",
        "--silent",
        "--show-error",
        "--globoff",
        "--proto",
        "=https,http",
        "--connect-timeout",
        "10",
    ];
    command.extend_from_slice(args);
    platform::run(&command, input, false)
}

/// Unwrap the server’s JSON string before validating its contents.
fn json_token(response: &str) -> Result<&str> {
    response
        .trim()
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "expected a JSON string from Send".into())
}

/// Sign the challenge in the server’s SSH signature namespace.
fn sign(key: &str, nonce: &[u8; 32]) -> Result<Option<String>> {
    if !platform::is_file(key) {
        return Ok(None);
    }
    let output = platform::run(
        &["ssh-keygen", "-q", "-Y", "sign", "-n", "file", "-f", key],
        nonce,
        true,
    )?;
    if output.status != 0 {
        return Ok(None);
    }
    let signature = output.text.lines().collect::<String>();
    if !signature
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || b"+/=- ".contains(&c))
    {
        return Err("ssh-keygen returned an invalid signature".into());
    }
    Ok(Some(signature))
}
