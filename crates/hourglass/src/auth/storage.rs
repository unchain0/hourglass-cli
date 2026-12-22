//! Private credential storage and P-256 credential generation.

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

/// Persistent credential store backed by a private JSON file.
pub struct Storage {
    /// Filesystem location of the credentials file.
    path: PathBuf,
}

impl Storage {
    /// Creates a storage handle and ensures its parent directory is private.
    pub fn new(path: &Path) -> Result<Self> {
        let path = path.to_path_buf();
        if let Some(parent) = path.parent() {
            ensure_private_dir(parent)?;
        }
        Ok(Self { path })
    }

    /// Loads credentials, returning an empty store when the file is absent.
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

    /// Stamps the update time and atomically writes credentials with private permissions.
    pub fn save(&self, credentials: &mut StoredCredentials) -> Result<()> {
        credentials.updated_at = Some(Utc::now());
        let raw = serde_json::to_vec_pretty(credentials).unwrap_or_default();
        write_private_atomic(&self.path, &raw)
    }
}

/// Generates a new P-256 credential and encodes it in the Go daemon's format.
pub fn generate_credential(rp_id: &str, user_id: &str, user_name: &str) -> Result<Credential> {
    let signing = SigningKey::random(&mut OsRng);
    let private_der = signing.to_pkcs8_der().map(|der| der.as_bytes().to_vec());
    let public_cose = create_cose_public_key(&signing);
    build_credential(rp_id, user_id, user_name, private_der, public_cose)
}

/// Builds a credential from private-key and COSE public-key encodings.
fn build_credential(
    rp_id: &str,
    user_id: &str,
    user_name: &str,
    private_der: std::result::Result<Vec<u8>, p256::pkcs8::Error>,
    public_cose: Result<Vec<u8>>,
) -> Result<Credential> {
    let private_der = private_der
        .map_err(|err| Error::Webauthn(format!("failed to marshal private key: {err}")))?;
    let public_cose = public_cose?;
    let mut credential_id = [0u8; 16];
    OsRng.fill_bytes(&mut credential_id);

    Ok(Credential {
        id: general_purpose::URL_SAFE_NO_PAD.encode(credential_id),
        private_key: general_purpose::STANDARD.encode(private_der),
        public_key: general_purpose::STANDARD.encode(public_cose),
        user_id: user_id.to_string(),
        user_name: user_name.to_string(),
        rp_id: rp_id.to_string(),
        sign_count: 0,
        created_at: Some(Utc::now()),
        last_used_at: None,
    })
}

/// Encodes an uncompressed P-256 public key as a COSE EC2 key map.
fn create_cose_public_key(signing: &SigningKey) -> Result<Vec<u8>> {
    let encoded = signing.verifying_key().to_encoded_point(false);
    cose_public_key_from_bytes(encoded.as_bytes())
}

/// Encodes uncompressed P-256 point bytes as a COSE EC2 public key map.
fn cose_public_key_from_bytes(bytes: &[u8]) -> Result<Vec<u8>> {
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

/// Generates a URL-safe random WebAuthn user identifier.
#[must_use]
pub fn generate_user_id() -> String {
    let mut raw = [0u8; 16];
    OsRng.fill_bytes(&mut raw);
    general_purpose::URL_SAFE_NO_PAD.encode(raw)
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::assertions_on_result_states,
        reason = "tests assert storage rejection branches with standard assertions"
    )]

    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    #[test]
    fn storage_reports_io_and_parse_failures() {
        let dir = tempfile::tempdir().expect("dir");
        let nested = dir.path().join("nested");
        std::fs::write(&nested, b"file").expect("write blocker");
        assert!(Storage::new(&nested.join("credentials.json")).is_err());

        let as_dir = dir.path().join("as-dir");
        std::fs::create_dir_all(&as_dir).expect("dir target");
        std::fs::set_permissions(&as_dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod dir");
        let directory_store = Storage::new(&as_dir).expect("dir storage");
        assert!(
            directory_store
                .load()
                .expect_err("reading a directory fails")
                .to_string()
                .contains("failed to read credentials file")
        );

        let path = dir.path().join("credentials.json");
        std::fs::write(&path, b"not json").expect("write bad json");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let storage = Storage::new(&path).expect("storage");
        assert!(
            storage
                .load()
                .expect_err("invalid json fails")
                .to_string()
                .contains("failed to parse credentials")
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        storage.load().expect_err("private mode required");
        assert!(Storage::new(Path::new("/")).is_ok());
    }

    #[test]
    fn storage_save_errors_when_destination_is_a_directory() {
        let dir = tempfile::tempdir().expect("dir");
        let target = dir.path().join("credentials.json");
        std::fs::create_dir_all(&target).expect("target dir");
        let storage = Storage::new(&target).expect("storage");
        let mut credentials = StoredCredentials {
            version: 1,
            credentials: Vec::new(),
            updated_at: None,
        };
        assert!(storage.save(&mut credentials).is_err());
    }

    #[test]
    fn generates_credentials_and_public_keys() {
        let credential =
            generate_credential("hourglass-app.com", "user-1", "User").expect("credential");
        assert_eq!(credential.rp_id, "hourglass-app.com");
        assert_ne!(credential.id, "");
        assert_ne!(generate_user_id(), "");

        assert!(cose_public_key_from_bytes(&[]).is_err());
        assert!(cose_public_key_from_bytes(&[0x04; 32]).is_err());
        assert!(cose_public_key_from_bytes(&[0x03; 65]).is_err());
        let mut valid = vec![0x04; 65];
        valid[1..].fill(7);
        assert!(cose_public_key_from_bytes(&valid).is_ok());
        assert!(
            build_credential(
                "rp",
                "user",
                "User",
                Err(p256::pkcs8::Error::KeyMalformed),
                Ok(vec![]),
            )
            .is_err()
        );
        assert!(
            build_credential(
                "rp",
                "user",
                "User",
                Ok(vec![]),
                Err(Error::Webauthn("public key".into())),
            )
            .is_err()
        );
    }
}
