//! Read an explicitly requested private key for signing without SSH agent access.

use std::{fs::File, io::Read, path::Path};

use rsa::{pkcs1::DecodeRsaPrivateKey, pkcs8::DecodePrivateKey};
use ssh_key::{
    PrivateKey,
    private::{EcdsaKeypair, Ed25519Keypair, KeypairData, RsaKeypair},
};
use zeroize::Zeroizing;

use crate::Result;

/// Maximum size of an armored private key file.
const MAX_KEY_SIZE: usize = 64 * 1024;

/// Read one unencrypted OpenSSH or PEM private key from disk.
pub fn load(path: &Path) -> Result<PrivateKey> {
    if !path.metadata()?.is_file() {
        return Err("--key requires a regular private key file".into());
    }
    let mut pem = Zeroizing::new(Vec::with_capacity(MAX_KEY_SIZE + 1));
    File::open(path)?
        .take(u64::try_from(MAX_KEY_SIZE + 1)?)
        .read_to_end(&mut pem)?;
    if pem.len() > MAX_KEY_SIZE {
        return Err("--key file is too large".into());
    }
    let pem = std::str::from_utf8(&pem)?.trim();
    let key = if pem.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----") {
        PrivateKey::from_openssh(pem)?
    } else {
        PrivateKey::new(decode_pem(pem)?, "")?
    };
    if key.is_encrypted() {
        return Err(
            "--key requires an unencrypted private key. Load encrypted keys into the SSH agent"
                .into(),
        );
    }
    Ok(key)
}

/// Convert a standard PEM key to the keypair type used by SSHSIG.
fn decode_pem(pem: &str) -> Result<KeypairData> {
    if let Ok(key) =
        rsa::PrivateKey::from_pkcs8_pem(pem).or_else(|_| rsa::PrivateKey::from_pkcs1_pem(pem))
    {
        return Ok(RsaKeypair::try_from(key)?.into());
    }
    if let Ok(key) = ed25519_dalek::SigningKey::from_pkcs8_pem(pem) {
        return Ok(Ed25519Keypair::from(key).into());
    }
    if let Ok(key) = p256::SecretKey::from_pem(pem) {
        return Ok(EcdsaKeypair::NistP256 {
            public: key.public_key().into(),
            private: key.into(),
        }
        .into());
    }
    if let Ok(key) = p384::SecretKey::from_pem(pem) {
        return Ok(EcdsaKeypair::NistP384 {
            public: key.public_key().into(),
            private: key.into(),
        }
        .into());
    }
    if let Ok(key) = p521::SecretKey::from_pem(pem) {
        return Ok(EcdsaKeypair::NistP521 {
            public: key.public_key().into(),
            private: key.into(),
        }
        .into());
    }
    Err(
        "--key requires an unencrypted OpenSSH or PEM private key (Ed25519, RSA, or NIST ECDSA)"
            .into(),
    )
}
