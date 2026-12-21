#![expect(
    clippy::big_endian_bytes,
    reason = "WebAuthn signature counters are encoded in big-endian"
)]

use base64::{Engine as _, engine::general_purpose};
use p256::ecdsa::{Signature, SigningKey, signature::Signer as _};
use p256::pkcs8::{DecodePrivateKey as _, DecodePublicKey as _};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use crate::{
    Error, Result,
    models::{BeginResponse, Credential},
};

/// `WebAuthn` assertion payload sent to `POST /auth/webauthn/login/finish`.
#[derive(Debug, Clone)]
pub struct Assertion {
    pub payload: Value,
    pub next_sign_count: u32,
}

/// Build a `webauthn.get` assertion with the stored P-256 credential.
///
/// Mirrors the Go daemon byte for byte: client data JSON, SHA-256 of it,
/// authenticator data (`rpIdHash || flags=0x01 || signCount`), and ECDSA over
/// the SHA-256 of `authData || clientDataHash`, DER-encoded.
pub fn create_assertion(
    credential: &Credential,
    begin: &BeginResponse,
    origin: &str,
) -> Result<Assertion> {
    if origin != crate::WEB_ORIGIN {
        return Err(Error::Webauthn(format!(
            "origin `{origin}` is not {}; refusing to sign a foreign challenge",
            crate::WEB_ORIGIN
        )));
    }
    if begin.public_key.challenge.is_empty() {
        return Err(Error::Webauthn("challenge is empty".into()));
    }
    if !begin.public_key.rp_id.is_empty() && begin.public_key.rp_id != credential.rp_id {
        return Err(Error::Webauthn(format!(
            "begin rpId `{}` does not match the stored credential rpId `{}`",
            begin.public_key.rp_id, credential.rp_id
        )));
    }
    let rp_id = if begin.public_key.rp_id.is_empty() {
        credential.rp_id.clone()
    } else {
        begin.public_key.rp_id.clone()
    };
    if rp_id != crate::RP_ID {
        return Err(Error::Webauthn(format!(
            "rpId `{rp_id}` is not {}",
            crate::RP_ID
        )));
    }

    let private = decode_key(&credential.private_key)?;
    let signing_key = SigningKey::from_pkcs8_der(&private)
        .map_err(|err| Error::Webauthn(format!("PKCS#8 P-256 key: {err}")))?;

    let client_data = json!({
        "type": "webauthn.get",
        "challenge": begin.public_key.challenge,
        "origin": origin,
        "crossOrigin": false,
    });
    let client_data_json = serde_json::to_vec(&client_data)?;
    let client_data_hash = Sha256::digest(&client_data_json);

    let mut auth_data = Vec::with_capacity(37);
    auth_data.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
    auth_data.push(0x01); // user present
    auth_data.extend_from_slice(&credential.sign_count.to_be_bytes());

    let mut signed = auth_data.clone();
    signed.extend_from_slice(&client_data_hash);
    let signature: Signature = signing_key.sign(&signed);

    let user_handle = decode_url(&credential.user_id)?;

    Ok(Assertion {
        payload: json!({
            "type": "public-key",
            "id": credential.id,
            "rawId": credential.id,
            "authenticatorAttachment": "platform",
            "response": {
                "authenticatorData": b64_url(&auth_data),
                "clientDataJSON": b64_url(&client_data_json),
                "signature": b64_url(signature.to_der().as_bytes()),
                "userHandle": b64_url(&user_handle),
            },
            "clientExtensionResults": {},
        }),
        next_sign_count: credential.sign_count.wrapping_add(1),
    })
}

/// Verify an assertion against a public key, for tests and local diagnostics.
pub fn verify_assertion(
    credential: &Credential,
    assertion: &Value,
    expected_challenge: &str,
    origin: &str,
) -> Result<()> {
    let response = assertion
        .get("response")
        .ok_or_else(|| Error::Webauthn("missing response".into()))?;
    let auth_data = decode_url(
        response
            .get("authenticatorData")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::Webauthn("missing authenticatorData".into()))?,
    )?;
    let client_json = decode_url(
        response
            .get("clientDataJSON")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::Webauthn("missing clientDataJSON".into()))?,
    )?;
    let signature = decode_url(
        response
            .get("signature")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::Webauthn("missing signature".into()))?,
    )?;

    let client: Value = serde_json::from_slice(&client_json)?;
    if client["challenge"] != expected_challenge {
        return Err(Error::Webauthn("challenge mismatch".into()));
    }
    if client["origin"] != origin || client["type"] != "webauthn.get" {
        return Err(Error::Webauthn("client data mismatch".into()));
    }

    let mut message = auth_data;
    message.extend_from_slice(&Sha256::digest(&client_json));

    let public = decode_key(&credential.public_key)?;
    let verifying = p256::ecdsa::VerifyingKey::from_public_key_der(&public)
        .map_err(|err| Error::Webauthn(format!("public key DER: {err}")))?;
    let signature = Signature::from_der(&signature)
        .map_err(|err| Error::Webauthn(format!("signature DER: {err}")))?;
    p256::ecdsa::signature::Verifier::verify(&verifying, &message, &signature)
        .map_err(|err| Error::Webauthn(format!("signature rejected: {err}")))
}

fn decode_key(raw: &str) -> Result<Vec<u8>> {
    for engine in [
        &general_purpose::STANDARD,
        &general_purpose::STANDARD_NO_PAD,
        &general_purpose::URL_SAFE,
        &general_purpose::URL_SAFE_NO_PAD,
    ] {
        if let Ok(bytes) = engine.decode(raw) {
            return Ok(bytes);
        }
    }
    Err(Error::Webauthn("key is not valid base64".into()))
}

fn decode_url(raw: &str) -> Result<Vec<u8>> {
    general_purpose::URL_SAFE_NO_PAD
        .decode(raw)
        .map_err(|err| Error::Webauthn(format!("base64url value: {err}")))
}

fn b64_url(raw: &[u8]) -> String {
    general_purpose::URL_SAFE_NO_PAD.encode(raw)
}

#[cfg(test)]
mod tests {
    use p256::pkcs8::{EncodePrivateKey as _, EncodePublicKey as _};

    use super::*;

    fn credential(signing: &SigningKey) -> Credential {
        let private = signing.to_pkcs8_der().expect("pkcs8").as_bytes().to_vec();
        let public = signing
            .verifying_key()
            .to_public_key_der()
            .expect("spki")
            .as_bytes()
            .to_vec();
        Credential {
            id: b64_url(b"credential-id"),
            private_key: general_purpose::STANDARD.encode(private),
            public_key: general_purpose::STANDARD.encode(public),
            user_id: b64_url(b"user-1"),
            user_name: "user".into(),
            rp_id: "hourglass-app.com".into(),
            sign_count: 7,
            created_at: None,
            last_used_at: None,
        }
    }

    fn begin() -> BeginResponse {
        serde_json::from_value(json!({
            "publicKey": {"challenge": "challenge-abc", "rpId": "hourglass-app.com"}
        }))
        .expect("begin")
    }

    #[test]
    fn assertion_matches_go_layout_and_verifies() {
        let signing = SigningKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
        let cred = credential(&signing);
        let assertion =
            create_assertion(&cred, &begin(), "https://app.hourglass-app.com").expect("assertion");
        verify_assertion(
            &cred,
            &assertion.payload,
            "challenge-abc",
            "https://app.hourglass-app.com",
        )
        .expect("signature must verify");
        assert_eq!(assertion.next_sign_count, 8);
        assert_eq!(assertion.payload["type"], "public-key");
        assert_eq!(
            assertion.payload["response"]["userHandle"],
            b64_url(b"user-1")
        );

        let auth_data = decode_url(
            assertion.payload["response"]["authenticatorData"]
                .as_str()
                .expect("auth data"),
        )
        .expect("base64");
        assert_eq!(auth_data.len(), 37);
        assert_eq!(auth_data[32], 0x01);
        assert_eq!(&auth_data[33..37], &7u32.to_be_bytes());
        let expected: [u8; 32] = Sha256::digest(b"hourglass-app.com").into();
        assert_eq!(&auth_data[..32], &expected);
    }

    #[test]
    fn rejects_empty_challenge() {
        let signing = SigningKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
        let cred = credential(&signing);
        let begin: BeginResponse =
            serde_json::from_value(json!({"publicKey": {"challenge": ""}})).expect("begin");
        let err = create_assertion(&cred, &begin, "https://app.hourglass-app.com")
            .expect_err("must reject");
        assert!(err.to_string().contains("challenge"));
    }

    #[test]
    fn rejects_tampered_signature() {
        let signing = SigningKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
        let cred = credential(&signing);
        let mut assertion = create_assertion(&cred, &begin(), "https://app.hourglass-app.com")
            .expect("assertion")
            .payload;
        let sig = assertion["response"]["signature"]
            .as_str()
            .expect("sig")
            .to_string();
        assertion["response"]["signature"] = json!(b64_url(&decode_url(&sig).unwrap()[..8]));
        let err = verify_assertion(
            &cred,
            &assertion,
            "challenge-abc",
            "https://app.hourglass-app.com",
        )
        .expect_err("must reject");
        assert!(err.to_string().contains("signature"));
    }

    #[test]
    fn refuses_a_foreign_origin() {
        let signing = SigningKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
        let cred = credential(&signing);
        let err =
            create_assertion(&cred, &begin(), "https://evil.example").expect_err("must reject");
        assert!(err.to_string().contains("origin"), "{err}");
    }

    #[test]
    fn refuses_an_rp_id_the_site_did_not_issue() {
        let signing = SigningKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
        let cred = credential(&signing);
        let begin: BeginResponse = serde_json::from_value(
            json!({"publicKey": {"challenge": "c", "rpId": "evil.example"}}),
        )
        .expect("begin");
        let err = create_assertion(&cred, &begin, "https://app.hourglass-app.com")
            .expect_err("must reject");
        assert!(err.to_string().contains("rpId"), "{err}");
    }
}
