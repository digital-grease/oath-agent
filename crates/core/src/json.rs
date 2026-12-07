//! JSON's canonical form, the one a digest of a JSON document is taken over
//! wherever two encodings of the same document must digest alike.
//!
//! A JSON document's meaning does not depend on its whitespace, the order of
//! an object's keys or how a string's characters are escaped, so a digest of
//! its text tells two encodings of one document apart. [`canonical`] sorts
//! every object's keys at every level, and serializing what it returns
//! writes no whitespace and escapes a string only where JSON must: the same
//! document always gives the same bytes. A number keeps the form it was
//! written in as far as JSON's own model does (`1` and `1.0` are two
//! documents), which the tools reading them agree with.
//!
//! An extension's definitions are digested over it (`oath-extensions`'s
//! `encoding`), and so is a tool call's arguments when a run is evaluated: the
//! fingerprint that tells which call's result reached a model, so a model that
//! writes `{"path": "src/lib.rs"}` made the call a case wrote as
//! `{"path":"src/lib.rs"}`.

use serde_json::Value;

/// `value` with every object's keys sorted, at every level.
#[must_use]
pub fn canonical(value: &Value) -> Value {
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

/// The bytes a digest of `text` is taken over: its canonical form where it
/// is a JSON document, and `text` itself where it is not, so text that is no
/// document still digests, and never as a document does, since a document's
/// canonical form is a document.
#[must_use]
pub fn canonical_bytes(text: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    match serde_json::from_slice::<Value>(text) {
        Ok(value) => std::borrow::Cow::Owned(
            serde_json::to_vec(&canonical(&value)).expect("a JSON value serializes"),
        ),
        Err(_) => std::borrow::Cow::Borrowed(text),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A first live run found a model's read of src/lib.rs, written with a space
    // after its colon, counted as another call than the case's.
    #[test]
    fn one_document_written_two_ways_gives_the_same_bytes() {
        let compact = br#"{"path":"src/lib.rs","first_line":315,"last_line":325}"#;
        let spaced = br#"{ "last_line": 325, "path": "src/lib.rs",
            "first_line": 315 }"#;
        let escaped = br#"{"path":"src\/lib.rs","first_line":315,"last_line":325}"#;
        assert_eq!(canonical_bytes(compact), canonical_bytes(spaced));
        assert_eq!(canonical_bytes(compact), canonical_bytes(escaped));
        assert_eq!(
            canonical_bytes(spaced).as_ref(),
            br#"{"first_line":315,"last_line":325,"path":"src/lib.rs"}"#
        );
    }

    #[test]
    fn two_documents_never_give_the_same_bytes() {
        for (a, b) in [
            (
                &br#"{"path":"src/lib.rs"}"#[..],
                &br#"{"path":"src/main.rs"}"#[..],
            ),
            (br#"{"line":1}"#, br#"{"line":1.0}"#),
            (br#"{"ops":[1,2]}"#, br#"{"ops":[2,1]}"#),
            (br#"{"a":{"b":1,"c":2}}"#, br#"{"a":{"b":2,"c":1}}"#),
        ] {
            assert_ne!(canonical_bytes(a), canonical_bytes(b), "{a:?} {b:?}");
        }
    }

    #[test]
    fn text_that_is_no_document_is_its_own_bytes() {
        for text in [&b"{\"path\":"[..], b"not json", b"", b"\xff\xfe"] {
            assert_eq!(canonical_bytes(text).as_ref(), text);
        }
    }

    #[test]
    fn nested_objects_are_sorted_at_every_level() {
        let value: Value =
            serde_json::from_str(r#"{"z":[{"y":1,"x":2}],"a":{"d":1,"c":{"f":1,"e":2}}}"#).unwrap();
        assert_eq!(
            serde_json::to_string(&canonical(&value)).unwrap(),
            r#"{"a":{"c":{"e":2,"f":1},"d":1},"z":[{"x":2,"y":1}]}"#
        );
    }
}
