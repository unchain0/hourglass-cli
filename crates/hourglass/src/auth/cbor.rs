//! Minimal deterministic CBOR encoder for the `WebAuthn` attestation payload.

#![expect(
    clippy::big_endian_bytes,
    reason = "CBOR integer and length encodings are big-endian"
)]

/// Appends a CBOR item header with the given major type and argument.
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

/// Appends an unsigned integer item.
fn unsigned(value: u64, out: &mut Vec<u8>) {
    encode_head(0, value, out);
}

/// Appends a negative integer item.
fn negative(value: i64, out: &mut Vec<u8>) {
    debug_assert!(value < 0, "negative CBOR integer must be negative");
    encode_head(1, value.unsigned_abs() - 1, out);
}

/// Appends a byte-string item.
pub fn bytes(value: &[u8], out: &mut Vec<u8>) {
    encode_head(2, u64::try_from(value.len()).unwrap_or(u64::MAX), out);
    out.extend_from_slice(value);
}

/// Appends a UTF-8 text-string item.
pub fn text(value: &str, out: &mut Vec<u8>) {
    encode_head(3, u64::try_from(value.len()).unwrap_or(u64::MAX), out);
    out.extend_from_slice(value.as_bytes());
}

/// Appends a map header declaring `len` key/value pairs.
pub fn map_header(len: u64, out: &mut Vec<u8>) {
    encode_head(5, len, out);
}

/// Appends a signed integer item, choosing the positive or negative encoding.
pub fn integer(value: i64, out: &mut Vec<u8>) {
    if value >= 0 {
        unsigned(value.unsigned_abs(), out);
    } else {
        negative(value, out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_head_widths() {
        let mut out = Vec::new();
        encode_head(0, 0x17, &mut out);
        assert_eq!(out, [0x17]);
        out.clear();
        encode_head(0, 0x18, &mut out);
        assert_eq!(out, [0x18, 0x18]);
        out.clear();
        encode_head(0, 0x100, &mut out);
        assert_eq!(out, [0x19, 0x01, 0x00]);
        out.clear();
        encode_head(0, 0x1_0000, &mut out);
        assert_eq!(out, [0x1a, 0x00, 0x01, 0x00, 0x00]);
        out.clear();
        encode_head(0, 0x1_0000_0000, &mut out);
        assert_eq!(out, [0x1b, 0, 0, 0, 1, 0, 0, 0, 0]);
    }

    #[test]
    fn encodes_items_and_signed_integers() {
        let mut out = Vec::new();
        bytes(b"ab", &mut out);
        text("hi", &mut out);
        map_header(2, &mut out);
        integer(0, &mut out);
        integer(i64::MAX, &mut out);
        integer(-1, &mut out);
        integer(i64::MIN, &mut out);
        assert!(out.len() > 20);
        assert_eq!(&out[..3], &[0x42, b'a', b'b']);
        let mut only = Vec::new();
        integer(-1, &mut only);
        assert_eq!(only, [0x20]);
        only.clear();
        integer(i64::MIN, &mut only);
        assert_eq!(only, [0x3b, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
    }
}
