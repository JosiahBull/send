mod agent;
mod args;
mod config;
mod private_key;

use std::{
    collections::HashSet,
    env, fs,
    io::{Cursor, Read},
    num::NonZeroU64,
    path::Path,
    time::Duration,
};

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use ssh_key::{HashAlg, LineEnding, PrivateKey, PublicKey};
use ureq::tls::{Certificate, RootCerts, TlsConfig, TlsProvider};

/// Errors reported by the CLI.
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// A signing candidate for this upload.
enum Signer<'a> {
    /// Sign with the explicitly requested private key.
    File(&'a PrivateKey),
    /// Ask the agent to sign with a listed public key.
    Agent(&'a Path, &'a PublicKey),
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("send: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}

/// Sign the upload challenge and print the download URL.
fn run() -> Result<()> {
    let args::Command::Upload(args::Args { path, expiry, key }) = args::parse(
        env::args_os().skip(1),
        env::var_os("SEND_EXPIRY_SECS").as_deref(),
    )?
    else {
        println!("{}", args::USAGE);
        return Ok(());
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
    let base = config::server_url()?;
    let private;
    let socket;
    let agent_keys;
    let signers = if let Some(key) = &key {
        private = private_key::load(key)
            .map_err(|error| format!("cannot use --key {}: {error}", key.display()))?;
        vec![Signer::File(&private)]
    } else {
        socket = config::agent_path()?;
        agent_keys = agent::identities(&socket)
            .map_err(|error| format!("cannot list keys from the SSH agent: {error}"))?;
        if agent_keys.is_empty() {
            return Err(
                "the SSH agent has no usable keys. Run 'ssh-add -l' in this shell to check which keys are loaded, then load an authorized key"
                    .into(),
            );
        }
        let mut seen = HashSet::new();
        agent_keys
            .iter()
            .filter(|key| seen.insert(key.key_data()))
            .map(|key| Signer::Agent(&socket, key))
            .collect()
    };
    let client = http_client()?;
    let nonce_url = format!("{base}/api/v1/nonce");
    let upload_url = format!("{base}/api/v1/upload");
    let mut attempted = false;
    for signer in signers {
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
        let signature = match signer {
            Signer::File(key) => key.sign("file", HashAlg::Sha512, &challenge)?,
            Signer::Agent(socket, key) => {
                let Ok(signature) = agent::sign(socket, key, &challenge) else {
                    continue;
                };
                signature
            }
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
                println!("{base}/{id}");
                return Ok(());
            }
            status => return Err(format!("upload failed (HTTP {status})").into()),
        }
    }
    if key.is_some() {
        Err("the server rejected the key supplied with --key".into())
    } else if attempted {
        Err("the server rejected the SSH identities".into())
    } else {
        Err("the SSH agent could not sign with any of its keys".into())
    }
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
    expiry: NonZeroU64,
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
