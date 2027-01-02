//! Scrubbing a revealed secret out of what a process prints.
//!
//! A process given a secret's value may print it, and what it prints
//! becomes an `exec`'s preview, an artifact, an observation the model reads
//! and the events that carry it. Each of those is a record, and a record
//! never holds a credential, so every byte a process holding a
//! value prints passes through a [`Scrubber`] before anything keeps it: the
//! exact bytes of each value, and their base64 forms, are replaced by
//! [`REDACTED`].
//!
//! # Base64
//!
//! **Provisional**: the standard and the URL-safe alphabets, the value encoded
//! on its own. Only the characters its bytes fix alone are matched, every whole
//! six bits, which an unpadded encoding and a padded one share, and which stay
//! the same when the value is followed by more bytes in a longer encoding. A
//! value encoded starting partway through a group of three bytes, inside some
//! longer encoded text, is not found; nor is any other encoding, hexadecimal,
//! URL escaping or a value split by the process. Scrubbing is defence in depth:
//! a process given a value may write it into the workspace or send it wherever
//! it can reach, and the reveal is the person's decision for exactly that
//! reason.
//!
//! # A value split across reads
//!
//! Output arrives in pieces, and a value can straddle two. A scrubber holds
//! back the longest tail of what it has been given that could be the start
//! of a value, and releases it once the next piece says it is not, or at
//! the end. A tail still held at the end is the start of a value cut off by
//! the end of the stream, or by a capture's bound: it is replaced too, when
//! it is at least [`PARTIAL_MATCH_BYTES`] long.

use base64::Engine as _;

/// What a value, or one of its forms, is replaced with.
pub const REDACTED: &[u8] = b"[secret redacted]";

/// The shortest start of a value replaced at the end of a stream.
///
/// **Provisional.** A shorter start is as likely an ordinary byte that
/// happens to begin a value as a cut-off value, and replacing it would
/// corrupt ordinary output for nothing: three bytes of a credential are not
/// the credential.
pub const PARTIAL_MATCH_BYTES: usize = 4;

/// What a scrubber does with a form it finds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Replacement {
    /// Replace it with [`REDACTED`]: what a process prints.
    #[default]
    Marker,
    /// Replace each of its bytes with this one, keeping the stream's length,
    /// so a response's framing, its length or its chunks, still holds
    /// (the egress gateway's scrub of a credential from a response).
    Fill(u8),
    /// Change nothing, and say it was found ([`Scrubber::found`]): the
    /// egress gateway's search for a stand-in sent where it may not go.
    Detect,
}

/// The forms of one or more values to replace, and what is held back.
#[derive(Default)]
pub struct Scrubber {
    patterns: Vec<zeroize::Zeroizing<Vec<u8>>>,
    held: zeroize::Zeroizing<Vec<u8>>,
    replacement: Replacement,
    found: bool,
}

impl std::fmt::Debug for Scrubber {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Scrubber")
            .field("patterns", &self.patterns.len())
            .finish_non_exhaustive()
    }
}

impl Scrubber {
    /// A scrubber that replaces nothing: a process given no value.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    /// A scrubber for `values`: each value's bytes and its base64 forms.
    #[must_use]
    pub fn for_values<'a>(values: impl IntoIterator<Item = &'a [u8]>) -> Self {
        Self::with_forms(values, std::iter::empty(), Replacement::Marker)
    }

    /// A scrubber for `values`, each value's bytes and its base64 forms, and
    /// for `exact`, each looked for only as it is, doing `replacement` with
    /// what it finds.
    #[must_use]
    pub fn with_forms<'a>(
        values: impl IntoIterator<Item = &'a [u8]>,
        exact: impl IntoIterator<Item = &'a [u8]>,
        replacement: Replacement,
    ) -> Self {
        let mut patterns: Vec<zeroize::Zeroizing<Vec<u8>>> = Vec::new();
        for value in exact {
            if !value.is_empty() && !patterns.iter().any(|p| **p == *value) {
                patterns.push(zeroize::Zeroizing::new(value.to_vec()));
            }
        }
        let mut scrubber = Self {
            patterns,
            held: zeroize::Zeroizing::new(Vec::new()),
            replacement,
            found: false,
        };
        scrubber.longest_first();
        for value in values {
            scrubber.also(value);
        }
        scrubber
    }

    /// From now on `value` too, its bytes and its base64 forms: one given to a
    /// process that already runs.
    pub fn also(&mut self, value: &[u8]) {
        if value.is_empty() {
            return;
        }
        if !self.patterns.iter().any(|p| **p == *value) {
            self.patterns.push(zeroize::Zeroizing::new(value.to_vec()));
        }
        // The characters every whole six bits of the value fix.
        let fixed = value.len() * 8 / 6;
        for engine in [
            &base64::engine::general_purpose::STANDARD_NO_PAD,
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        ] {
            let mut encoded = zeroize::Zeroizing::new(engine.encode(value).into_bytes());
            encoded.truncate(fixed);
            if !encoded.is_empty() && !self.patterns.iter().any(|p| **p == *encoded) {
                self.patterns
                    .push(zeroize::Zeroizing::new(encoded.to_vec()));
            }
        }
        self.longest_first();
    }

    /// Longest first, so a value is replaced whole before a shorter form that is
    /// part of it is looked for.
    fn longest_first(&mut self) {
        self.patterns
            .sort_by_key(|pattern| std::cmp::Reverse(pattern.len()));
    }

    /// Whether it is holding back the start of a form, to release or
    /// replace at the next piece or the end.
    #[must_use]
    pub fn holding(&self) -> bool {
        !self.held.is_empty()
    }

    /// Whether it has found any form in what it was given.
    #[must_use]
    pub fn found(&self) -> bool {
        self.found
    }

    /// What `len` bytes of a form found become.
    fn replace(&mut self, out: &mut Vec<u8>, found: &[u8]) {
        self.found = true;
        match self.replacement {
            Replacement::Marker => out.extend_from_slice(REDACTED),
            Replacement::Fill(byte) => out.extend(std::iter::repeat_n(byte, found.len())),
            Replacement::Detect => out.extend_from_slice(found),
        }
    }

    /// Whether it replaces anything at all.
    #[must_use]
    pub fn is_active(&self) -> bool {
        !self.patterns.is_empty()
    }

    /// `bytes`, the next piece of the stream, scrubbed: what can be released
    /// now. Whatever could still be the start of a value is held back for
    /// the next piece or [`Scrubber::finish`].
    pub fn feed(&mut self, bytes: &[u8]) -> Vec<u8> {
        if !self.is_active() {
            return bytes.to_vec();
        }
        let mut pending = zeroize::Zeroizing::new(std::mem::take(&mut *self.held));
        pending.extend_from_slice(bytes);
        let mut out = Vec::with_capacity(pending.len());
        let mut at = 0;
        while at < pending.len() {
            if let Some(len) = self.match_at(&pending[at..]) {
                self.replace(&mut out, &pending[at..at + len]);
                at += len;
                continue;
            }
            // From here to the end could be a value still arriving: hold it.
            if self.could_start(&pending[at..]) {
                self.held.extend_from_slice(&pending[at..]);
                return out;
            }
            out.push(pending[at]);
            at += 1;
        }
        out
    }

    /// The end of the stream: what was held back, replaced when it is the
    /// start of a value at least [`PARTIAL_MATCH_BYTES`] long.
    pub fn finish(&mut self) -> Vec<u8> {
        let held = zeroize::Zeroizing::new(std::mem::take(&mut *self.held));
        if held.is_empty() {
            return Vec::new();
        }
        // The held tail begins as the start of a value; the scan below
        // replaces it, or releases its first byte and looks again.
        let mut out = Vec::new();
        let mut at = 0;
        while at < held.len() {
            let rest = &held[at..];
            // A stand-in cut off is no stand-in: only a value's start is
            // replaced.
            if rest.len() >= PARTIAL_MATCH_BYTES
                && self.could_start(rest)
                && self.replacement != Replacement::Detect
            {
                let rest = rest.to_vec();
                self.replace(&mut out, &rest);
                return out;
            }
            out.push(held[at]);
            at += 1;
        }
        out
    }

    /// `bytes`, a whole stream, scrubbed.
    #[must_use]
    pub fn whole(values: &Self, bytes: &[u8]) -> Vec<u8> {
        let mut scrubber = values.clone();
        let mut out = scrubber.feed(bytes);
        out.extend(scrubber.finish());
        out
    }

    /// `bytes` with every form in it that is whole replaced, and nothing that only begins as one does:
    /// for what is said in full, whose end is no form cut off.
    #[must_use]
    pub fn complete(&self, bytes: &[u8]) -> Vec<u8> {
        let mut scrubber = self.clone();
        let mut out = Vec::with_capacity(bytes.len());
        let mut at = 0;
        while at < bytes.len() {
            if let Some(len) = scrubber.match_at(&bytes[at..]) {
                scrubber.replace(&mut out, &bytes[at..at + len]);
                at += len;
            } else {
                out.push(bytes[at]);
                at += 1;
            }
        }
        out
    }

    /// The length of the longest form that `bytes` begins with.
    fn match_at(&self, bytes: &[u8]) -> Option<usize> {
        self.patterns
            .iter()
            .find(|p| bytes.starts_with(p))
            .map(|p| p.len())
    }

    /// Whether `bytes`, all of what is left, is a proper start of a form.
    fn could_start(&self, bytes: &[u8]) -> bool {
        self.patterns
            .iter()
            .any(|p| bytes.len() < p.len() && p.starts_with(bytes))
    }
}

impl Clone for Scrubber {
    /// The same forms and replacement, holding nothing and having found
    /// nothing.
    fn clone(&self) -> Self {
        Self {
            patterns: self.patterns.clone(),
            held: zeroize::Zeroizing::new(Vec::new()),
            replacement: self.replacement,
            found: false,
        }
    }
}

/// How much of a channel [`lines`] reads at once.
const LINES_CHUNK_BYTES: usize = 16 * 1024;

/// `reader`, a channel of lines, read through `scrubber`: every form of
/// each value and stand-in its process holds replaced as it passes, and
/// each line released whole once its end is read, so no line waits on the
/// next for what it held back (a local MCP server's standard output, whose
/// every message is one line, reaches the host scrubbed, as its standard error
/// is).
///
/// A value is looked for within a line: a message of JSON-RPC holds no raw
/// line break, so one that held a value across one would not be what the
/// process was given. Memory is bounded by the longest form, never by a
/// line. A `scrubber` that replaces nothing gives `reader` back as it is.
#[must_use]
pub fn lines<R>(reader: R, scrubber: Scrubber) -> Box<dyn tokio::io::AsyncRead + Unpin + Send>
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
{
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    if !scrubber.is_active() {
        return Box::new(reader);
    }
    let (mut write, read) = tokio::io::duplex(4 * LINES_CHUNK_BYTES);
    tokio::spawn(async move {
        let (mut reader, mut scrubber) = (reader, scrubber);
        let mut buffer = vec![0_u8; LINES_CHUNK_BYTES];
        loop {
            let read = match reader.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(read) => read,
            };
            let mut out = Vec::with_capacity(read);
            for piece in buffer[..read].split_inclusive(|byte| *byte == b'\n') {
                match piece.split_last() {
                    Some((b'\n', line)) => {
                        out.extend(scrubber.feed(line));
                        out.extend(scrubber.finish());
                        out.push(b'\n');
                    }
                    _ => out.extend(scrubber.feed(piece)),
                }
            }
            if write.write_all(&out).await.is_err() {
                return;
            }
        }
        let _ = write.write_all(&scrubber.finish()).await;
    });
    Box::new(read)
}

/// The longest line read whole by [`messages`], past what a channel's reader takes of one.
const MESSAGE_BYTES: usize = 5 * 1024 * 1024;

/// What is looked for in the messages of a channel ([`messages`]).
#[derive(Debug, Clone)]
pub struct LookedFor {
    /// In the words of each.
    pub in_words: Scrubber,
    /// In the names things are called by in each, a part of a message as much as its brackets are: what a
    /// field or a tool is called, which method is asked for.
    pub in_names: Scrubber,
}

/// The fields of a message whose word is what something is called by.
const NAMES: [&str; 3] = ["method", "name", "$ref"];

/// `reader`, a channel whose every line is a message of JSON, read message by message: what is looked for
/// is taken out of the words of each, whole and never by how it begins, and out of its names only as
/// `looked_for` says; and never out of what holds them together. A line that is no JSON, or too long to be
/// read as one, is scrubbed as it is.
#[must_use]
pub fn messages<R>(reader: R, looked_for: LookedFor) -> Box<dyn tokio::io::AsyncRead + Unpin + Send>
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
{
    use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _};
    if !looked_for.in_words.is_active() {
        return Box::new(reader);
    }
    let (mut write, read) = tokio::io::duplex(4 * LINES_CHUNK_BYTES);
    tokio::spawn(async move {
        let mut reader = tokio::io::BufReader::new(reader);
        loop {
            let mut line = zeroize::Zeroizing::new(Vec::new());
            let most = u64::try_from(MESSAGE_BYTES).unwrap_or(u64::MAX);
            match (&mut reader).take(most).read_until(b'\n', &mut line).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
            if write.write_all(&message(&looked_for, &line)).await.is_err() {
                return;
            }
        }
    });
    Box::new(read)
}

/// One message, scrubbed.
fn message(looked_for: &LookedFor, line: &[u8]) -> Vec<u8> {
    let Ok(mut said) = serde_json::from_slice::<serde_json::Value>(line) else {
        return Scrubber::whole(&looked_for.in_words, line);
    };
    if !words(looked_for, &mut said, false) {
        return line.to_vec();
    }
    let mut out = serde_json::to_vec(&said).unwrap_or_default();
    if line.ends_with(b"\n") {
        out.push(b'\n');
    }
    out
}

/// Take what is looked for out of every word of `said`, or, where it `is_a_name`, what is looked for in
/// one: whether any had it.
fn words(looked_for: &LookedFor, said: &mut serde_json::Value, is_a_name: bool) -> bool {
    use serde_json::Value;
    let scrubbed = |by: &Scrubber, text: &str| {
        let out = by.complete(text.as_bytes());
        (out != text.as_bytes()).then(|| String::from_utf8_lossy(&out).into_owned())
    };
    match said {
        Value::String(text) => {
            let by = if is_a_name {
                &looked_for.in_names
            } else {
                &looked_for.in_words
            };
            scrubbed(by, text).map(|out| *text = out).is_some()
        }
        Value::Array(all) => {
            (all.iter_mut()).fold(false, |any, one| words(looked_for, one, is_a_name) | any)
        }
        Value::Object(all) => {
            let named: Vec<(String, String)> = (all.keys())
                .filter_map(|name| Some((name.clone(), scrubbed(&looked_for.in_names, name)?)))
                .collect();
            let mut any = !named.is_empty();
            for (name, out) in named {
                if let Some(value) = all.remove(&name) {
                    all.insert(out, value);
                }
            }
            for (name, value) in all.iter_mut() {
                // A schema's list of what it requires is of names.
                let of_names = NAMES.contains(&name.as_str()) || name == "required";
                any |= words(looked_for, value, of_names && !value.is_object());
            }
            any
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A local server's channel reaches the host scrubbed of what its process
    // holds, each line released whole when its end is read, a value split
    // across reads still replaced, and a channel holding nothing passed through
    // as it is.
    #[tokio::test]
    async fn a_channels_lines_are_scrubbed_and_each_released_at_its_end() {
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};
        let value = b"s3cr3t-value-41";
        let (mut process, host) = tokio::io::duplex(1024);
        let mut lines =
            tokio::io::BufReader::new(super::lines(host, Scrubber::for_values([value.as_slice()])))
                .lines();
        process.write_all(b"{\"text\":\"s3cr3t-va").await.unwrap();
        process.write_all(b"lue-41 and more\"}\n").await.unwrap();
        let first = lines.next_line().await.unwrap().unwrap();
        assert_eq!(first, "{\"text\":\"[secret redacted] and more\"}");
        // A line ending where a form could begin is not held for the next.
        process.write_all(b"{\"tail\":\"s3cr\"}\n").await.unwrap();
        let second = lines.next_line().await.unwrap().unwrap();
        assert_eq!(second, "{\"tail\":\"s3cr\"}");
        // A line ending in what could begin a value is released whole at
        // its end, the held bytes with it, not prefixed to the next.
        process.write_all(b"ends s3c\n").await.unwrap();
        assert_eq!(lines.next_line().await.unwrap().unwrap(), "ends s3c");
        process.write_all(b"next\n").await.unwrap();
        assert_eq!(lines.next_line().await.unwrap().unwrap(), "next");
        drop(process);
        assert!(lines.next_line().await.unwrap().is_none());

        let (mut plain, host) = tokio::io::duplex(64);
        let mut passed = tokio::io::BufReader::new(super::lines(host, Scrubber::none())).lines();
        plain.write_all(b"s3cr3t-value-41\n").await.unwrap();
        assert_eq!(
            passed.next_line().await.unwrap().unwrap(),
            "s3cr3t-value-41"
        );
    }

    // Read as a message first, a value is taken out of its words whatever way they are escaped, and
    // nothing else of the message is touched; what is no message is scrubbed as it is.
    #[tokio::test]
    async fn a_message_is_read_before_a_value_is_taken_out_of_its_words() {
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};
        let (mut process, host) = tokio::io::duplex(4096);
        let token = b"a/b\"c-t0ken-1".as_slice();
        let looked_for = LookedFor {
            in_words: Scrubber::for_values([token, b"github".as_slice()]),
            in_names: Scrubber::for_values([token]),
        };
        let mut lines = tokio::io::BufReader::new(messages(host, looked_for)).lines();
        for (said, read) in [
            (
                r#"{"id":18446744073709551615,"of":["a\/b\"c-t0ken-1!"]}"#,
                r#"{"id":18446744073709551615,"of":["[secret redacted]!"]}"#,
            ),
            (r#"{"id": 1.50, "ok": true}"#, r#"{"id": 1.50, "ok": true}"#),
            // A tool and its arguments are still called what they are, and a word that only begins as
            // one does is left.
            (
                r#"{"name":"search_github","required":["github"],"of":{"github":1},"text":"a/b githu"}"#,
                r#"{"name":"search_github","required":["github"],"of":{"github":1},"text":"a/b githu"}"#,
            ),
            (
                r#"{"name":"x","text":"my github"}"#,
                r#"{"name":"x","text":"my [secret redacted]"}"#,
            ),
            (r#"not json: a/b"c-t0ken-1"#, "not json: [secret redacted]"),
        ] {
            process
                .write_all(format!("{said}\n").as_bytes())
                .await
                .unwrap();
            assert_eq!(lines.next_line().await.unwrap().unwrap(), read);
        }
    }

    const VALUE: &[u8] = b"s3cr3t-t0ken-value";

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn a_value_and_its_base64_forms_are_replaced() {
        let scrubber = Scrubber::for_values([VALUE]);
        let standard = base64::engine::general_purpose::STANDARD.encode(VALUE);
        let url = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"\xfb\xff??>>value");
        let url_scrubber = Scrubber::for_values([&b"\xfb\xff??>>value"[..]]);
        let text = format!("token={} b64={standard}\n", String::from_utf8_lossy(VALUE));
        let out = Scrubber::whole(&scrubber, text.as_bytes());
        assert!(!contains(&out, VALUE));
        assert!(!contains(&out, standard.trim_end_matches('=').as_bytes()));
        assert_eq!(
            out,
            format!(
                "token={} b64={}\n",
                String::from_utf8_lossy(REDACTED),
                String::from_utf8_lossy(REDACTED)
            )
            .into_bytes()
        );
        let url_out = Scrubber::whole(&url_scrubber, format!("u={url}").as_bytes());
        assert!(!contains(&url_out, url.as_bytes()), "the URL-safe form too");
    }

    #[test]
    fn a_value_inside_a_longer_encoding_is_found_by_the_bits_it_fixes() {
        // Followed by more bytes, the last character of the value's own
        // encoding changes; the characters its bytes fix alone do not.
        let scrubber = Scrubber::for_values([&b"abcdefgh"[..]]);
        let longer = base64::engine::general_purpose::STANDARD.encode(b"abcdefghXYZ");
        let fixed = &base64::engine::general_purpose::STANDARD.encode(b"abcdefgh")[..10];
        assert!(longer.starts_with(fixed));
        let out = Scrubber::whole(&scrubber, longer.as_bytes());
        assert!(
            !contains(&out, fixed.as_bytes()),
            "{}",
            String::from_utf8_lossy(&out)
        );
    }

    #[test]
    fn a_value_split_across_pieces_is_replaced_and_ordinary_text_is_kept() {
        for split in 1..VALUE.len() {
            let mut scrubber = Scrubber::for_values([VALUE]);
            let mut out = scrubber.feed(b"before ");
            out.extend(scrubber.feed(&VALUE[..split]));
            out.extend(scrubber.feed(&VALUE[split..]));
            out.extend(scrubber.feed(b" after"));
            out.extend(scrubber.finish());
            assert_eq!(
                out,
                [&b"before "[..], REDACTED, b" after"].concat(),
                "split at {split}"
            );
        }
    }

    #[test]
    fn a_value_cut_off_at_the_end_is_replaced_from_its_fourth_byte() {
        let scrubber = Scrubber::for_values([VALUE]);
        let cut = Scrubber::whole(&scrubber, &[b"x".as_slice(), &VALUE[..6]].concat());
        assert_eq!(cut, [b"x".as_slice(), REDACTED].concat());
        // Three bytes are released: too short to tell from ordinary text.
        let short = Scrubber::whole(&scrubber, &VALUE[..3]);
        assert_eq!(short, VALUE[..3].to_vec());
    }

    #[test]
    fn a_scrubber_for_no_value_changes_nothing() {
        let mut scrubber = Scrubber::none();
        assert!(!scrubber.is_active());
        assert_eq!(scrubber.feed(b"anything"), b"anything".to_vec());
        assert!(scrubber.finish().is_empty());
    }

    // A response's scrub keeps its length, so its framing holds, a value split
    // across pieces included.
    #[test]
    fn a_same_length_scrub_keeps_the_streams_length() {
        let scrubber = Scrubber::with_forms([VALUE], std::iter::empty(), Replacement::Fill(b'*'));
        let text = [b"a ".as_slice(), VALUE, b" b"].concat();
        let out = Scrubber::whole(&scrubber, &text);
        assert_eq!(out.len(), text.len());
        assert!(!contains(&out, VALUE));
        for split in 1..VALUE.len() {
            let mut scrubber = scrubber.clone();
            let mut out = scrubber.feed(&text[..split + 2]);
            out.extend(scrubber.feed(&text[split + 2..]));
            out.extend(scrubber.finish());
            assert_eq!(out.len(), text.len(), "split at {split}");
            assert!(!contains(&out, VALUE));
        }
    }

    // The search for a stand-in changes nothing and says what it found; a
    // stand-in cut off at the end is none.
    #[test]
    fn a_detector_changes_nothing_and_says_what_it_found() {
        let detector = Scrubber::with_forms(std::iter::empty(), [VALUE], Replacement::Detect);
        let mut found = detector.clone();
        let text = [b"x=".as_slice(), VALUE].concat();
        let mut out = found.feed(&text[..5]);
        out.extend(found.feed(&text[5..]));
        out.extend(found.finish());
        assert_eq!(out, text);
        assert!(found.found());
        let mut cut = detector.clone();
        let mut out = cut.feed(&VALUE[..8]);
        out.extend(cut.finish());
        assert_eq!(out, VALUE[..8].to_vec());
        assert!(!cut.found());
        // An exact form is looked for as it is, never in base64.
        let mut encoded = detector.clone();
        let b64 = base64::engine::general_purpose::STANDARD.encode(VALUE);
        let _ = encoded.feed(b64.as_bytes());
        let _ = encoded.finish();
        assert!(!encoded.found());
    }

    #[test]
    fn its_debug_names_no_value() {
        let scrubber = Scrubber::for_values([VALUE]);
        assert!(!format!("{scrubber:?}").contains("s3cr3t"));
    }
}
