//! Minimal deterministic CBOR encoder for the `WebAuthn` attestation payload.

#![expect(
    clippy::big_endian_bytes,
    reason = "CBOR integer and length encodings are big-endian"
)]

fn encode_head(major: u8, value: u64, out: &mut Vec<u8>) {
    let prefix = major << 0x05;
    if let Ok(byte) = u8::try_from(value) {
        if value < 0x18 {
            out.push(prefix | byte);
        } else {
            out.push(prefix | 0x18);
            out.push(byte);
        }
    } else if let Ok(medium) = u16::try_from(value) {
        out.push(prefix | 0x19);
        out.extend_from_slice(&medium.to_be_bytes());
    } else if let Ok(long) = u32::try_from(value) {
        out.push(prefix | 0x1a);
        out.extend_from_slice(&long.to_be_bytes());
    } else {
        out.push(prefix | 0x1b);
        out.extend_from_slice(&value.to_be_bytes());
    }
}

fn unsigned(value: u64, out: &mut Vec<u8>) {
    encode_head(0, value, out);
}

fn negative(value: i64, out: &mut Vec<u8>) {
    debug_assert!(value < 0, "negative CBOR integer must be negative");
    let Ok(magnitude) = u64::try_from(-1i128 - i128::from(value)) else {
        return;
    };
    encode_head(1, magnitude, out);
}

pub fn bytes(value: &[u8], out: &mut Vec<u8>) {
    encode_head(2, u64::try_from(value.len()).unwrap_or(u64::MAX), out);
    out.extend_from_slice(value);
}

pub fn text(value: &str, out: &mut Vec<u8>) {
    encode_head(3, u64::try_from(value.len()).unwrap_or(u64::MAX), out);
    out.extend_from_slice(value.as_bytes());
}

pub fn map_header(len: u64, out: &mut Vec<u8>) {
    encode_head(5, len, out);
}

pub fn integer(value: i64, out: &mut Vec<u8>) {
    if value >= 0 {
        if let Ok(encoded) = u64::try_from(value) {
            unsigned(encoded, out);
        }
    } else {
        negative(value, out);
    }
}
