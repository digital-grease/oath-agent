//! Encodings an extension's wire uses, and the canonical form a digest of
//! one of its JSON documents is taken over.

/// `value` with every object's keys sorted, at every level: the form a
/// digest of a server's JSON is taken over, so a server that reorders its
/// keys changes no digest and any change of a value does. A remote agent's
/// card and an MCP tool's definition are both digested over it.
#[must_use]
pub fn canonical(value: &serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            Value::Object(
                keys.into_iter()
                    .map(|k| (k.clone(), canonical(&map[k])))
                    .collect(),
            )
        }
        Value::Array(items) => Value::Array(items.iter().map(canonical).collect()),
        other => other.clone(),
    }
}

/// Standard base64, padded, strictly: anything else is `None`. An MCP
/// server's media and a plugin's exported body are decoded before they are
/// kept or sent, never kept as text.
#[must_use]
pub fn decode_base64(text: &str) -> Option<Vec<u8>> {
    fn value(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some(u32::from(c - b'A')),
            b'a'..=b'z' => Some(u32::from(c - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(c - b'0') + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for (i, chunk) in bytes.chunks(4).enumerate() {
        let last = i == bytes.len() / 4 - 1;
        let pad = chunk.iter().rev().take_while(|b| **b == b'=').count();
        if pad > 2 || (pad > 0 && !last) {
            return None;
        }
        let mut n = 0_u32;
        for (j, c) in chunk.iter().enumerate() {
            let v = if j >= 4 - pad { 0 } else { value(*c)? };
            n = (n << 6) | v;
        }
        let decoded = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        out.extend_from_slice(&decoded[..3 - pad]);
    }
    Some(out)
}

/// Standard base64, padded: what a remote agent is sent a file's bytes in
/// (A2A 1.0 `Part.raw`).
#[must_use]
pub fn encode_base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0_u32, |n, (i, b)| n | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // A reorder of keys at any depth is the same document; an array's order is
    // not.
    #[test]
    fn the_canonical_form_sorts_keys_at_every_level_and_keeps_arrays_in_order() {
        let a = serde_json::json!({"b": 1, "a": {"y": [2, 1], "x": null}});
        let b = serde_json::json!({"a": {"x": null, "y": [2, 1]}, "b": 1});
        let bytes = |v: &serde_json::Value| serde_json::to_vec(&canonical(v)).unwrap();
        assert_eq!(bytes(&a), bytes(&b));
        assert_eq!(bytes(&a), br#"{"a":{"x":null,"y":[2,1]},"b":1}"#);
        assert_ne!(
            bytes(&a),
            bytes(&serde_json::json!({"b": 1, "a": {"y": [1, 2], "x": null}}))
        );
    }

    #[test]
    fn base64_is_decoded_strictly() {
        assert_eq!(decode_base64("aGk=").unwrap(), b"hi");
        assert_eq!(decode_base64("aGVsbG8=").unwrap(), b"hello");
        assert_eq!(decode_base64("aGVsbG8h").unwrap(), b"hello!");
        assert_eq!(decode_base64("").unwrap(), b"");
        for bad in ["aGk", "a=Gk", "aG!k", "a===", "aGk=aGk="] {
            assert!(decode_base64(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn base64_is_encoded_padded_and_decodes_back() {
        assert_eq!(encode_base64(b""), "");
        assert_eq!(encode_base64(b"hi"), "aGk=");
        assert_eq!(encode_base64(b"hello"), "aGVsbG8=");
        assert_eq!(encode_base64(b"hello!"), "aGVsbG8h");
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(decode_base64(&encode_base64(&all)).unwrap(), all);
    }
}
