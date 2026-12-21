#![forbid(unsafe_code)]

mod agent;
/// Read SSH settings and select the Send endpoint.
mod config;

use std::{
    env, fs,
    io::{Cursor, Read},
    path::{Path, PathBuf},
    time::Duration,
};

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use ssh_key::{HashAlg, LineEnding, PrivateKey, PublicKey, SshSig};
use ureq::tls::{Certificate, RootCerts, TlsConfig, TlsProvider};

/// Errors reported by the CLI.
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// Help text for the single-file upload command.
const USAGE: &str =
    "Usage: send <file>\nUses the SSH Host send entry. SEND_URL can override the HTTPS endpoint.";

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("send: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}

/// Try the configured identities in order and print the resulting download URL.
fn run() -> Result<()> {
    let mut args = env::args_os().skip(1);
    let path = match (args.next(), args.next()) {
        (Some(arg), None) if arg == "-h" || arg == "--help" => {
            println!("{USAGE}");
            return Ok(());
        }
        (Some(arg), None) => PathBuf::from(arg),
        _ => return Err(USAGE.into()),
    };
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or("expected a UTF-8 filename")?;
    let info = path.metadata()?;
    let size = info.len();
    if !info.is_file() || size == 0 {
        return Err("expected a non-empty regular file".into());
    }
    let expiry = env::var("SEND_EXPIRY_SECS").map_or(Ok(21_600), |value| value.parse::<u64>())?;
    if expiry == 0 {
        return Err("SEND_EXPIRY_SECS must be greater than zero".into());
    }

    let config = config::Settings::load()?;
    let client = http_client()?;
    let nonce_url = format!("{}/api/v1/nonce", config.base);
    let upload_url = format!("{}/api/v1/upload", config.base);
    let mut attempted = false;
    for key_path in config.identities {
        let key = PrivateKey::read_openssh_file(&key_path).ok();
        let public = config.agent.as_ref().and_then(|_| {
            let mut public_path = key_path.as_os_str().to_owned();
            public_path.push(".pub");
            PublicKey::read_openssh_file(PathBuf::from(public_path))
                .ok()
                .or_else(|| PublicKey::read_openssh_file(&key_path).ok())
                .or_else(|| key.as_ref().map(|key| key.public_key().clone()))
        });
        if key.is_none() && public.is_none() {
            continue;
        }

        let mut response = client.get(&nonce_url).call()?;
        if response.status() != 200 {
            return Err(format!("nonce request returned HTTP {}", response.status()).into());
        }
        let nonce: String = serde_json::from_str(
            &response
                .body_mut()
                .with_config()
                .limit(4096)
                .read_to_string()?,
        )?;
        let mut challenge = [0; 32];
        if STANDARD.decode_slice(&nonce, &mut challenge)? != challenge.len() {
            return Err("invalid challenge length".into());
        }
        let Some(signature) = sign(
            config.agent.as_deref(),
            public.as_ref(),
            key.as_ref(),
            &challenge,
        ) else {
            continue;
        };
        attempted = true;
        let pem: String = signature.to_pem(LineEnding::LF)?.lines().collect();
        let token = STANDARD.encode(format!(r#"{{"nonce":"{nonce}","signature":"{pem}"}}"#));
        let mut response = upload(&client, &upload_url, &token, &path, name, size, expiry)?;
        match response.status().as_u16() {
            401 | 403 => continue,
            200 => {
                let id: String = serde_json::from_str(
                    &response
                        .body_mut()
                        .with_config()
                        .limit(4096)
                        .read_to_string()?,
                )?;
                if id.is_empty()
                    || !id
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                {
                    return Err("invalid upload ID".into());
                }
                println!("{}/{id}", config.base);
                return Ok(());
            }
            status => return Err(format!("upload failed (HTTP {status})").into()),
        }
    }
    if attempted {
        Err("the server rejected the configured SSH identities".into())
    } else {
        Err(
            "no usable SSH identity found. Check IdentityFile or load the key into an SSH agent"
                .into(),
        )
    }
}

/// Ask the agent first, then try the matching local private key.
fn sign(
    socket: Option<&Path>,
    public: Option<&PublicKey>,
    key: Option<&PrivateKey>,
    message: &[u8],
) -> Option<SshSig> {
    socket
        .zip(public)
        .and_then(|(socket, public)| agent::sign(socket, public, message).ok())
        .or_else(|| key?.sign("file", HashAlg::Sha512, message).ok())
}

/// Create a client that verifies TLS with the system roots or an explicit private CA.
fn http_client() -> Result<ureq::Agent> {
    let roots = if let Some(path) = env::var_os("SEND_CA_FILE") {
        RootCerts::Specific(vec![Certificate::from_pem(&fs::read(path)?)?].into())
    } else {
        RootCerts::PlatformVerifier
    };
    let tls = TlsConfig::builder()
        .provider(TlsProvider::NativeTls)
        .root_certs(roots)
        .build();
    Ok(ureq::Agent::config_builder()
        .tls_config(tls)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_connect(Some(Duration::from_secs(10)))
        .timeout_recv_response(Some(Duration::from_secs(30)))
        .build()
        .new_agent())
}

/// Stream one multipart upload from disk under its signed challenge.
fn upload(
    client: &ureq::Agent,
    url: &str,
    token: &str,
    path: &Path,
    name: &str,
    size: u64,
    expiry: u64,
) -> Result<ureq::http::Response<ureq::Body>> {
    let mut random = [0; 24];
    getrandom::fill(&mut random).map_err(|_| "could not generate upload boundary")?;
    let boundary = URL_SAFE_NO_PAD.encode(random);
    let head = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"file_name\"\r\n\r\n{name}\r\n\
         --{boundary}\r\nContent-Disposition: form-data; name=\"file_size\"\r\n\r\n{size}\r\n\
         --{boundary}\r\nContent-Disposition: form-data; name=\"expiry_secs\"\r\n\r\n{expiry}\r\n\
         --{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"upload\"\r\n\
         Content-Type: application/octet-stream\r\n\r\n"
    );
    let tail = format!("\r\n--{boundary}--\r\n");
    let reader = Cursor::new(head)
        .chain(fs::File::open(path)?.take(size))
        .chain(Cursor::new(tail));
    Ok(client
        .post(url)
        .header("Authorization", format!("SshSig {token}"))
        .header(
            "Content-Type",
            format!("multipart/form-data; boundary={boundary}"),
        )
        .header("Expect", "100-continue")
        .send(ureq::SendBody::from_owned_reader(reader))?)
}
