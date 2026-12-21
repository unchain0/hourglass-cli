use std::path::{Path, PathBuf};

use base64::{Engine as _, engine::general_purpose};
use chrono::Utc;
use p256::ecdsa::SigningKey;
use p256::elliptic_curve::rand_core::{OsRng, RngCore as _};
use p256::pkcs8::EncodePrivateKey as _;

use crate::auth::cbor;
use crate::fs_util::{check_private_file, ensure_private_dir, write_private_atomic};
use crate::models::{Credential, StoredCredentials};
use crate::{Error, Result};

pub struct Storage {
    path: PathBuf,
}

impl Storage {
    pub fn new<P>(path: P) -> Result<Self>
    where
        P: AsRef<Path>,
    {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            ensure_private_dir(parent)?;
        }
        Ok(Self { path })
    }

    pub fn load(&self) -> Result<StoredCredentials> {
        if !self.path.exists() {
            return Ok(StoredCredentials {
                version: 1,
                credentials: Vec::new(),
                updated_at: Some(Utc::now()),
            });
        }
        check_private_file(&self.path)?;
        let raw = std::fs::read_to_string(&self.path)
            .map_err(|err| Error::Message(format!("failed to read credentials file: {err}")))?;
        serde_json::from_str(&raw)
            .map_err(|err| Error::Message(format!("failed to parse credentials: {err}")))
    }

    pub fn save(&self, credentials: &mut StoredCredentials) -> Result<()> {
        credentials.updated_at = Some(Utc::now());
        let raw = serde_json::to_vec_pretty(credentials)
            .map_err(|err| Error::Message(format!("failed to marshal credentials: {err}")))?;
        write_private_atomic(&self.path, &raw)
    }
}

/// Generates a new P-256 credential and encodes it in the Go daemon's format.
pub fn generate_credential(rp_id: &str, user_id: &str, user_name: &str) -> Result<Credential> {
    let signing = SigningKey::random(&mut OsRng);
    let private_der = signing
        .to_pkcs8_der()
        .map_err(|err| Error::Webauthn(format!("failed to marshal private key: {err}")))?;
    let mut credential_id = [0u8; 16];
    OsRng.fill_bytes(&mut credential_id);
    let public_cose = create_cose_public_key(&signing)?;

    Ok(Credential {
        id: general_purpose::URL_SAFE_NO_PAD.encode(credential_id),
        private_key: general_purpose::STANDARD.encode(private_der.as_bytes()),
        public_key: general_purpose::STANDARD.encode(public_cose),
        user_id: user_id.to_string(),
        user_name: user_name.to_string(),
        rp_id: rp_id.to_string(),
        sign_count: 0,
        created_at: Some(Utc::now()),
        last_used_at: None,
    })
}

fn create_cose_public_key(signing: &SigningKey) -> Result<Vec<u8>> {
    let encoded = signing.verifying_key().to_encoded_point(false);
    let bytes = encoded.as_bytes();
    let Some((&tag, coordinates)) = bytes.split_first() else {
        return Err(Error::Webauthn("empty ECDSA public key".into()));
    };
    if tag != 0x04 || coordinates.len() != 64 {
        return Err(Error::Webauthn(format!(
            "unexpected ECDSA public key length: {}",
            bytes.len()
        )));
    }
    let (x, y) = coordinates.split_at(32);

    let mut out = Vec::with_capacity(80);
    cbor::map_header(5, &mut out);
    cbor::integer(1, &mut out);
    cbor::integer(2, &mut out);
    cbor::integer(3, &mut out);
    cbor::integer(-7, &mut out);
    cbor::integer(-1, &mut out);
    cbor::integer(1, &mut out);
    cbor::integer(-2, &mut out);
    cbor::bytes(x, &mut out);
    cbor::integer(-3, &mut out);
    cbor::bytes(y, &mut out);
    Ok(out)
}

#[must_use]
pub fn generate_user_id() -> String {
    let mut raw = [0u8; 16];
    OsRng.fill_bytes(&mut raw);
    general_purpose::URL_SAFE_NO_PAD.encode(raw)
}
