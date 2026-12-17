//! Minimal Send client. OpenSSH handles signing and curl handles HTTP and TLS.

use std::{
    env,
    error::Error,
    fs,
    io::Write,
    net::Ipv6Addr,
    path::{Path, PathBuf},
    process::{Command, ExitCode, Output, Stdio},
};

use base64::{Engine, engine::general_purpose::STANDARD};

/// Error returned to the command line.
type Result<T> = std::result::Result<T, Box<dyn Error>>;

/// Short CLI help.
const USAGE: &str =
    "Usage: send <file>\nUses the SSH Host send entry. SEND_URL can override the HTTPS endpoint.";

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("send: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Resolve credentials and upload, trying another identity only after authentication rejection.
fn run() -> Result<()> {
    let mut args = env::args_os().skip(1);
    let arg = match (args.next(), args.next()) {
        (Some(arg), None) if arg == "--help" || arg == "-h" => {
            println!("{USAGE}");
            return Ok(());
        }
        (Some(arg), None) => arg,
        _ => return Err(USAGE.into()),
    };
    let path = Path::new(&arg);
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or("expected a UTF-8 file name")?;
    let metadata = fs::metadata(path)?;
    if !metadata.is_file() || metadata.len() == 0 {
        return Err("expected a non-empty regular file".into());
    }
    let path = path.canonicalize()?;
    let path = path.to_str().ok_or("expected a UTF-8 file path")?;
    let file = format!(
        "file=@\"{}\"",
        path.replace('\\', "\\\\").replace('"', "\\\"")
    );
    let size = format!("file_size={}", metadata.len());
    let filename = format!("file_name={name}");
    let expiry = env::var("SEND_EXPIRY_SECS").map_or(Ok(21_600), |value| value.parse::<u64>())?;
    if expiry == 0 {
        return Err("SEND_EXPIRY_SECS must be greater than zero".into());
    }
    let expiry = format!("expiry_secs={expiry}");

    let mut ssh = Command::new("ssh");
    ssh.args(["-G", "-T"]);
    if let Some(config) = env::var_os("SEND_SSH_CONFIG") {
        ssh.arg("-F").arg(config);
    }
    let config = ssh
        .arg("send")
        .output()
        .map_err(|error| format!("run ssh: {error}"))?;
    let config = output_text(config)?;
    let hostname = ssh_value(&config, "hostname").ok_or("ssh did not resolve a hostname")?;
    let base = match env::var("SEND_URL") {
        Ok(url) => url,
        Err(_) if hostname == "send" => {
            return Err("set HostName under Host send in your SSH config, or set SEND_URL".into());
        }
        Err(_) if hostname.parse::<Ipv6Addr>().is_ok() => format!("https://[{hostname}]"),
        Err(_)
            if hostname
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b".-_".contains(&c)) =>
        {
            format!("https://{hostname}")
        }
        Err(_) => return Err("invalid SSH HostName. Set SEND_URL for a custom endpoint".into()),
    };
    let base = base.trim_end_matches('/');
    let authority = base
        .strip_prefix("https://")
        .or_else(|| base.strip_prefix("http://"));
    if authority.is_none_or(|url| {
        url.is_empty()
            || url.starts_with('/')
            || url.contains(['?', '#', '@'])
            || url.chars().any(char::is_whitespace)
    }) {
        return Err(
            "SEND_URL must be an HTTP(S) URL without credentials, a query, or a fragment".into(),
        );
    }

    let home = env::var("HOME").unwrap_or_default();
    let agent = ssh_value(&config, "identityagent")
        .map(|value| {
            if let Some(name) = value.strip_prefix('$') {
                Ok(env::var(name).unwrap_or_default())
            } else if value == "SSH_AUTH_SOCK" {
                Ok(env::var(value).unwrap_or_default())
            } else {
                expand_path(value, &home, &config)
            }
        })
        .transpose()?;
    let mut attempted = false;
    for identity in config
        .lines()
        .filter_map(|line| line.strip_prefix("identityfile "))
    {
        if identity == "none" {
            continue;
        }
        let identity = PathBuf::from(expand_path(identity, &home, &config)?);
        let mut public = identity.as_os_str().to_owned();
        public.push(".pub");
        let public = PathBuf::from(public);
        if !identity.is_file() && !public.is_file() {
            continue;
        }

        let response = curl()
            .args([
                "--fail",
                "--max-time",
                "10",
                "--url",
                &format!("{base}/api/v1/nonce"),
            ])
            .output()?;
        let response = output_text(response)?;
        let nonce = json_token(&response)?;
        let mut challenge = [0; 32];
        if STANDARD.decode_slice(nonce, &mut challenge) != Ok(challenge.len()) {
            return Err("the server returned an invalid challenge".into());
        }
        let mut signature = None;
        for key in [&public, &identity]
            .into_iter()
            .filter(|path| path.is_file())
        {
            if let Some(signed) = sign(key, agent.as_deref(), &challenge)? {
                signature = Some(signed);
                break;
            }
        }
        let Some(signature) = signature else { continue };
        attempted = true;

        let token = STANDARD.encode(format!(
            r#"{{"nonce":"{nonce}","signature":"{signature}"}}"#
        ));
        let header = format!("Authorization: SshSig {token}\n");
        let response = with_input(
            curl().args([
                "--header",
                "@-",
                "--write-out",
                "\n%{http_code}",
                "--form-string",
                &filename,
                "--form-string",
                &size,
                "--form-string",
                &expiry,
                "--form",
                &file,
                "--url",
                &format!("{base}/api/v1/upload"),
            ]),
            header.as_bytes(),
        )?;
        let transport = response.status;
        let error = String::from_utf8_lossy(&response.stderr);
        let response = String::from_utf8_lossy(&response.stdout);
        let (body, status) = response.rsplit_once('\n').unwrap_or((&response, "000"));
        // Curl can hit a broken pipe while the server is rejecting the Authorization header.
        if matches!(status, "401" | "403") {
            continue;
        }
        if !transport.success() {
            return Err(format!("upload transport failed ({transport}): {}", error.trim()).into());
        }
        match status {
            "200" => {
                let id = json_token(body)?;
                if !id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-') {
                    return Err("the server returned an invalid upload ID".into());
                }
                println!("{base}/{id}");
                return Ok(());
            }
            _ => return Err(format!("upload failed (HTTP {status}): {}", body.trim()).into()),
        }
    }
    if attempted {
        Err("the server rejected the configured SSH identities".into())
    } else {
        Err("no usable SSH identity found. Check IdentityFile or load the key with ssh-add".into())
    }
}

/// Read a value from the output of `ssh -G`, preserving spaces in paths.
fn ssh_value<'a>(config: &'a str, option: &str) -> Option<&'a str> {
    config
        .lines()
        .filter_map(|line| line.split_once(' '))
        .find_map(|(name, value)| (name == option).then_some(value))
}

/// Expand home-relative paths and the common SSH tokens left unexpanded by `ssh -G`.
fn expand_path(path: &str, home: &str, config: &str) -> Result<String> {
    let mut resolved = String::new();
    let mut chars = if let Some(path) = path.strip_prefix("~/") {
        resolved.push_str(home);
        resolved.push('/');
        path.chars()
    } else {
        path.chars()
    };
    while let Some(c) = chars.next() {
        if c != '%' {
            resolved.push(c);
            continue;
        }
        let value = match chars.next() {
            Some('%') => "%",
            Some('d') => home,
            Some('h') => ssh_value(config, "hostname").unwrap_or("send"),
            Some('n') => "send",
            Some('p') => ssh_value(config, "port").unwrap_or("22"),
            Some('r') => ssh_value(config, "user").unwrap_or_default(),
            _ => return Err(format!("unsupported SSH path token in {path}").into()),
        };
        resolved.push_str(value);
    }
    Ok(resolved)
}

/// Use curl's normal TLS verification with redirects and user curl configuration disabled.
fn curl() -> Command {
    let mut command = Command::new("curl");
    command.args([
        "-q",
        "--silent",
        "--show-error",
        "--globoff",
        "--proto",
        "=https,http",
        "--connect-timeout",
        "10",
    ]);
    command
}

/// Pass a small secret or challenge over stdin instead of exposing it in the argument list.
fn with_input(command: &mut Command, input: &[u8]) -> Result<Output> {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("run {}: {error}", command.get_program().to_string_lossy()))?;
    let write = child.stdin.take().expect("piped stdin").write_all(input);
    let output = child.wait_with_output()?;
    if output.status.success() {
        write?;
    }
    Ok(output)
}

/// Read successful command output or report the subprocess error.
fn output_text(output: Output) -> Result<String> {
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr)
            .trim()
            .to_owned()
            .into());
    }
    Ok(String::from_utf8(output.stdout)?)
}

/// Unwrap the JSON string framing. Callers validate the server's base64 nonce and path-safe ID.
fn json_token(response: &str) -> Result<&str> {
    response
        .trim()
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "expected a JSON string from Send".into())
}

/// Sign in Send's SSH signature namespace and flatten the PEM for the upload API.
fn sign(identity: &Path, agent: Option<&str>, challenge: &[u8]) -> Result<Option<String>> {
    let mut command = Command::new("ssh-keygen");
    if let Some(socket) = agent {
        if socket == "none" || socket.is_empty() {
            command.env_remove("SSH_AUTH_SOCK");
        } else {
            command.env("SSH_AUTH_SOCK", socket);
        }
    }
    let output = with_input(
        command
            .args(["-q", "-Y", "sign", "-n", "file", "-f"])
            .arg(identity),
        challenge,
    )?;
    if !output.status.success() {
        return Ok(None);
    }
    let signature = String::from_utf8(output.stdout)?;
    let signature = signature.lines().collect::<String>();
    if !signature
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || b"+/=- ".contains(&c))
    {
        return Err("ssh-keygen returned an invalid signature".into());
    }
    Ok(Some(signature))
}
