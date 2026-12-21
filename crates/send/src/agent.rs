//! Standard SSH agent signing over a local socket or named pipe.

use ssh_encoding::{Decode, Decoder, Encode};
use ssh_key::{Algorithm, HashAlg, PublicKey, Signature, SshSig};
use std::{
    io::{Read, Write},
    path::Path,
};

use crate::Result;

#[cfg(unix)]
/// Open a local SSH agent transport.
fn connect(path: &Path) -> Result<impl Read + Write> {
    use std::{os::unix::net::UnixStream, time::Duration};
    let socket = UnixStream::connect(path)?;
    socket.set_read_timeout(Some(Duration::from_secs(30)))?;
    socket.set_write_timeout(Some(Duration::from_secs(30)))?;
    Ok(socket)
}

#[cfg(windows)]
/// Open a local SSH agent transport.
fn connect(path: &Path) -> Result<impl Read + Write> {
    use std::{fs::OpenOptions, os::windows::fs::OpenOptionsExt};
    use windows_sys::Win32::{
        Foundation::GENERIC_READ,
        Storage::FileSystem::{FILE_WRITE_DATA, SECURITY_IDENTIFICATION},
    };
    if !path.as_os_str().to_string_lossy().starts_with(r"\\.\pipe\") {
        return Err("SSH agent must use a local Windows named pipe".into());
    }
    // Allow the pipe server to identify the client without impersonating it.
    // The OpenSSH service grants data writes to ordinary users. GENERIC_WRITE
    // also requests the right to create another pipe instance.
    Ok(OpenOptions::new()
        .access_mode(GENERIC_READ | FILE_WRITE_DATA)
        .security_qos_flags(SECURITY_IDENTIFICATION)
        .open(path)?)
}

/// Ask an agent to sign an SSHSIG payload built by ssh-key.
pub fn sign(path: &Path, key: &PublicKey, nonce: &[u8]) -> Result<SshSig> {
    const SIGN_REQUEST: u8 = 13;
    const SIGN_RESPONSE: u8 = 14;
    const RSA_SHA2_512: u32 = 4;
    let namespace = "file";
    let hash = HashAlg::Sha512;
    let payload = SshSig::signed_data(namespace, hash, nonce)?;
    let flags = if matches!(key.algorithm(), Algorithm::Rsa { .. }) {
        RSA_SHA2_512
    } else {
        0
    };
    let mut request = vec![SIGN_REQUEST];
    key.to_bytes()?.encode(&mut request)?;
    payload.encode(&mut request)?;
    flags.encode(&mut request)?;

    let mut socket = connect(path)?;
    socket.write_all(&u32::try_from(request.len())?.to_be_bytes())?;
    socket.write_all(&request)?;
    let mut length = [0; 4];
    socket.read_exact(&mut length)?;
    let length = usize::try_from(u32::from_be_bytes(length))?;
    if !(1..=64 * 1024).contains(&length) {
        return Err("invalid SSH agent response length".into());
    }
    let mut response = vec![0; length];
    socket.read_exact(&mut response)?;
    let mut decoder = Decoder::from_bytes(&response)?;
    if u8::decode(&mut decoder)? != SIGN_RESPONSE {
        return Err("SSH agent refused to sign".into());
    }
    let signature = decoder.read_prefixed(Signature::decode)?;
    decoder.finish(())?;
    Ok(SshSig::new(
        key.key_data().clone(),
        namespace,
        hash,
        signature,
    )?)
}
