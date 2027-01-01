//! Credential material and the contract for reading it.
//!
//! > The agent usually needs the ability to use a credential, not to know the
//! > credential.
//!
//! A [`Secret`] holds material between the moment a host reads it and the one
//! call that sends it. A [`CredentialResolver`] reads it, from the places a
//! binding names ([`CredentialSource`]). The contract is here, in the domain,
//! because two crates that may not depend on each other use it: a provider
//! adapter in `oath-inference` and the MCP gateway beside `oath-execution`. The
//! host's implementation, which reaches the keyring and the process
//! environment, is `oath-execution`'s; nothing here does any I/O.
//!
//! # The patterns credentials take
//!
//! The secret gate's patterns are here too: [`screen`], which refuses text
//! holding credential material and names the pattern, and [`redact`], which
//! replaces each match with `[secret redacted: <pattern>]`. They moved from the
//! memory gate (`oath_cognition::memory::secret`, which calls them) so that
//! cognition, the runtime and telemetry share one list without a new dependency
//! edge. Pure, as everything here is.
//!
//! Before a proposal is persisted, before a call that sends its arguments
//! off the host is recorded, and before anything is exported, deterministic
//! patterns find credential material: known key and token prefixes,
//! private-key blocks, and an assignment of a long high-entropy value to a
//! name like a key, token, secret or password. A refusal names the pattern
//! and quotes nothing of the content, so recording it records no secret. A
//! model cannot mark content safe: nothing here takes an override.
//!
//! **Provisional.** The patterns are a floor, not a scanner. They are chosen
//! to catch the shapes credentials take in a developer's conversation
//! without refusing prose about credentials, and every threshold below says
//! why it is the number it is.
//!
//! The armour markers of a key block are assembled from parts rather than
//! written whole, so that this file is not itself mistaken for one by a
//! repository's own secret scanning.

use std::borrow::Cow;

use crate::inference::CredentialSource;

/// Credential material. Redacted everywhere but the one call that sends it.
///
/// Not `Clone`, not `Serialize`, and its `Debug` prints nothing of the value,
/// so a struct holding one cannot leak it through a log line or an event by
/// accident. The memory is wiped when it is dropped.
pub struct Secret(zeroize::Zeroizing<String>);

impl Secret {
    /// Wrap material read from a store.
    #[must_use]
    pub fn new(material: String) -> Self {
        Self(zeroize::Zeroizing::new(material))
    }

    /// The material, for the one place that sends it: a request's header,
    /// built as the request is sent. Named so that every use is found by one
    /// search; nothing else should call it.
    #[must_use]
    pub fn expose_to_send(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret([redacted])")
    }
}

/// Why a credential could not be resolved.
///
/// Carries no material, by construction: none of its variants has a field
/// that could hold one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CredentialError {
    /// No source held the material.
    #[error("credential binding {binding} has no material in any of its {sources} source(s)")]
    NotFound {
        /// The binding's name.
        binding: String,
        /// How many sources were tried.
        sources: usize,
    },
    /// No source held the material, each source's reason kept, as the
    /// host's resolver says it: "the keyring could not be reached (...); no
    /// protected file; `ANTHROPIC_API_KEY` is not set", and the next step. A
    /// resolver with nothing to say returns [`CredentialError::NotFound`].
    #[error("credential binding {binding} has no material: {}", .reasons.join("; "))]
    Missing {
        /// The binding's name.
        binding: String,
        /// Why each source gave nothing, in the order tried, then the next
        /// step; never a value.
        reasons: Vec<String>,
        /// Whether a source that is there could not be asked, as a locked keyring: it may hold it.
        unread: bool,
    },
    /// A source held something that is not usable material.
    #[error("credential binding {binding}: {detail}")]
    Invalid {
        /// The binding's name.
        binding: String,
        /// What was wrong, never the value.
        detail: String,
    },
}

/// Reads credential material for a binding.
pub trait CredentialResolver: Send + Sync + std::fmt::Debug {
    /// The material the binding named `name` keeps in `sources`, tried in
    /// order.
    ///
    /// # Errors
    ///
    /// Returns [`CredentialError`] when no source answers.
    fn resolve(&self, name: &str, sources: &[CredentialSource]) -> Result<Secret, CredentialError>;
}

/// Why content was refused. Names a pattern; never quotes the content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecretRefusal {
    /// What was found, in words that quote nothing of it.
    pub reason: &'static str,
}

/// Prefixes that begin a credential, with the fewest characters that must
/// follow for the token to be one rather than a word that shares the prefix
/// (`sk-learn` is not an API key). The following run must also hold a digit.
const PREFIXES: &[(&str, usize, &str)] = &[
    ("sk-ant-", 20, "an Anthropic API key"),
    ("sk-proj-", 20, "an OpenAI API key"),
    ("sk-", 20, "an API key"),
    ("sk_live_", 16, "a payment API key"),
    ("rk_live_", 16, "a payment API key"),
    ("ghp_", 30, "a GitHub token"),
    ("gho_", 30, "a GitHub token"),
    ("ghu_", 30, "a GitHub token"),
    ("ghs_", 30, "a GitHub token"),
    ("ghr_", 30, "a GitHub token"),
    ("github_pat_", 30, "a GitHub token"),
    ("glpat-", 20, "a GitLab token"),
    ("xoxb-", 20, "a Slack token"),
    ("xoxp-", 20, "a Slack token"),
    ("xoxa-", 20, "a Slack token"),
    ("xoxr-", 20, "a Slack token"),
    ("xapp-", 20, "a Slack token"),
    ("AIza", 35, "a Google API key"),
    ("ya29.", 20, "a Google access token"),
    ("1//0", 30, "a Google sign-in"),
    ("GOCSPX-", 20, "a Google client secret"),
    ("ABSK", 30, "an Amazon Bedrock key"),
    ("bedrock-api-key-", 20, "an Amazon Bedrock key"),
    ("npm_", 30, "an npm token"),
    ("pypi-", 30, "a PyPI token"),
    ("hf_", 30, "a Hugging Face token"),
];

/// The prefixes of a cloud access key id, followed by exactly sixteen
/// upper-case alphanumerics.
const ACCESS_KEY_PREFIXES: [&str; 2] = ["AK", "AS"];
const ACCESS_KEY_SUFFIX: &str = "IA";

/// Names that, assigned a long high-entropy value, make the value a secret.
const SECRET_NAMES: &[&str] = &[
    "key",
    "token",
    "secret",
    "password",
    "passwd",
    "passphrase",
    "pwd",
    "credential",
    "credentials",
    "auth",
];

/// The shortest assigned value treated as a secret. Sixteen characters is the
/// shortest generated credential in common use; anything shorter assigned to
/// a secret-like name is as likely a placeholder or a word.
const MIN_ASSIGNED_LEN: usize = 16;

/// Shannon entropy, in bits per character, an assigned value must reach. A
/// random base64 or hex string of that length is well above 3.5; an English
/// identifier of the same length is usually below it.
const MIN_ASSIGNED_ENTROPY: f64 = 3.5;

/// What a private key block is called, in a refusal and a redaction.
const KEY_BLOCK: &str = "a private key block";

/// What an assignment of a long random value is called.
const ASSIGNED: &str = "a long random value assigned to a secret-like name";

/// The characters a credential glued to what precedes it is split at:
/// `GH=ghp_…`, a URL's `?t=ghp_…`. Each is one byte, so a piece's offset
/// within its token is the lengths before it and one byte for each.
const PIECE_SEPARATORS: [char; 6] = ['=', '/', '?', '&', '+', '.'];

/// Screen `text` for credential material.
///
/// # Errors
///
/// Returns the [`SecretRefusal`] of the first pattern found.
pub fn screen(text: &str) -> Result<(), SecretRefusal> {
    if holds_key_block(text) {
        return Err(SecretRefusal { reason: KEY_BLOCK });
    }
    if let Some((_, _, reason)) = credential_tokens(text).next() {
        return Err(SecretRefusal { reason });
    }
    if assigned_values(text).next().is_some() {
        return Err(SecretRefusal { reason: ASSIGNED });
    }
    Ok(())
}

/// `text` with each match of a pattern [`screen`] knows replaced by
/// `[secret redacted: <pattern>]`, the pattern named as a refusal names it,
/// and nothing else changed; borrowed when nothing matched.
///
/// What leaves the host by export carries text through this, at every
/// visibility; what is recorded stays as recorded. A private key block is
/// replaced from its `BEGIN` marker through its `END` marker's line, or to
/// the end of the text when it has none; a token, or the piece of one a
/// credential is glued into, whole; an assigned value, the value alone, so
/// its name still says what was there. Matches that overlap are replaced
/// as one, named by the first. What is left holds nothing [`screen`]
/// refuses.
#[must_use]
pub fn redact(text: &str) -> Cow<'_, str> {
    let mut spans: Vec<(usize, usize, &'static str)> = Vec::new();
    if holds_key_block(text) {
        spans.extend(key_blocks(text).map(|(start, end)| (start, end, KEY_BLOCK)));
    }
    spans.extend(credential_tokens(text));
    spans.extend(assigned_values(text).map(|(start, end)| (start, end, ASSIGNED)));
    if spans.is_empty() {
        return Cow::Borrowed(text);
    }
    spans.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    let mut spans = spans.into_iter().peekable();
    while let Some((start, mut end, reason)) = spans.next() {
        // Every match that overlaps this one, in order, is joined to it.
        while let Some(next) = spans.peek().filter(|next| next.0 < end) {
            end = end.max(next.1);
            spans.next();
        }
        out.push_str(&text[at..start]);
        out.push_str("[secret redacted: ");
        out.push_str(reason);
        out.push(']');
        at = end;
    }
    out.push_str(&text[at..]);
    Cow::Owned(out)
}

/// Whether `text` holds the armour of a private key.
fn holds_key_block(text: &str) -> bool {
    let begin = ["-----", "BEGIN "].concat();
    let private = ["PRIVATE", " KEY"].concat();
    text.contains(&begin) && text.contains(&private)
}

/// Each armoured block of `text`, as byte offsets: from a `BEGIN` marker
/// through the line of the `END` marker after it, or to the end of the text.
/// Every block, since [`screen`] refuses a text holding a `BEGIN` marker and
/// a private key's name anywhere, whichever block names it.
fn key_blocks(text: &str) -> impl Iterator<Item = (usize, usize)> + '_ {
    let begin = ["-----", "BEGIN "].concat();
    let end_marker = ["-----", "END "].concat();
    let mut from = 0;
    std::iter::from_fn(move || {
        let start = from + text[from..].find(&begin)?;
        let after = start + begin.len();
        let end = match text[after..].find(&end_marker) {
            Some(found) => {
                let marker = after + found + end_marker.len();
                // The marker's closing dashes, else the end of its line.
                let line = text[marker..].find('\n').map_or(text.len(), |n| marker + n);
                text[marker..line]
                    .find("-----")
                    .map_or(line, |dashes| marker + dashes + 5)
            }
            None => text.len(),
        };
        from = end;
        Some((start, end))
    })
}

/// The runs of characters a credential is made of, each with its offset.
fn tokens(text: &str) -> impl Iterator<Item = (usize, &str)> {
    text.char_indices()
        .filter(|&(at, c)| {
            is_token_char(c)
                && text[..at]
                    .chars()
                    .next_back()
                    .is_none_or(|before| !is_token_char(before))
        })
        .map(move |(start, _)| {
            let end = text[start..]
                .find(|c: char| !is_token_char(c))
                .map_or(text.len(), |n| start + n);
            (start, &text[start..end])
        })
}

/// Each token of `text` that is a credential, or each piece of one a
/// credential is glued into, with its offsets and what it is.
fn credential_tokens(text: &str) -> impl Iterator<Item = (usize, usize, &'static str)> + '_ {
    tokens(text).flat_map(|(start, token)| {
        let found: Vec<(usize, usize, &'static str)> = match credential_token(token) {
            Some(reason) => vec![(start, start + token.len(), reason)],
            None => {
                let mut offset = start;
                let pieces: Vec<_> = token
                    .split(PIECE_SEPARATORS)
                    .filter_map(|piece| {
                        let at = offset;
                        offset += piece.len() + 1;
                        credential_token(piece).map(|reason| (at, at + piece.len(), reason))
                    })
                    .collect();
                if pieces.is_empty() {
                    // One written with a separator within it, `ya29.…` or a signed token, is
                    // no single piece: it runs from its start to the end.
                    token
                        .match_indices(PIECE_SEPARATORS)
                        .find_map(|(at, _)| {
                            let reason = credential_token(&token[at + 1..])?;
                            Some((start + at + 1, start + token.len(), reason))
                        })
                        .into_iter()
                        .collect()
                } else {
                    pieces
                }
            }
        };
        found
    })
}

fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '+' | '/' | '=')
}

fn credential_token(token: &str) -> Option<&'static str> {
    for (prefix, min_after, reason) in PREFIXES {
        if let Some(rest) = token.strip_prefix(prefix)
            && rest.len() >= *min_after
            && rest.bytes().any(|b| b.is_ascii_digit())
        {
            return Some(reason);
        }
    }
    for prefix in ACCESS_KEY_PREFIXES {
        if let Some(rest) = token
            .strip_prefix(prefix)
            .and_then(|r| r.strip_prefix(ACCESS_KEY_SUFFIX))
            && rest.len() == 16
            && rest
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            return Some("a cloud access key");
        }
    }
    // A JSON Web Token: three base64url parts, the first a JSON object.
    if token.starts_with("eyJ") && token.len() >= 40 {
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() == 3 && parts.iter().all(|p| p.len() >= 4) {
            return Some("a signed token");
        }
    }
    None
}

/// Each long high-entropy value `text` assigns to a secret-like name, as
/// byte offsets of the value alone: `NAME = value`, `NAME: value`,
/// `"NAME": "value"`.
fn assigned_values(text: &str) -> impl Iterator<Item = (usize, usize)> + '_ {
    text.bytes().enumerate().filter_map(move |(at, b)| {
        if b != b'=' && b != b':' {
            return None;
        }
        // `=` and `:` are ASCII, so `at` and `at + 1` are character boundaries.
        if !is_secret_name(name_before(&text[..at])) {
            return None;
        }
        let (skipped, value) = value_after(&text[at + 1..]);
        (value.len() >= MIN_ASSIGNED_LEN
            && entropy(value) >= MIN_ASSIGNED_ENTROPY
            && looks_generated(value))
        .then(|| {
            let start = at + 1 + skipped;
            (start, start + value.len())
        })
    })
}

/// The identifier ending just before an assignment, past spaces and a quote.
fn name_before(before: &str) -> &str {
    let trimmed = before.trim_end_matches([' ', '\t', '"', '\'']);
    // Past the last character that is not part of a name, a whole character
    // rather than a byte, since it may be multi-byte.
    let start = trimmed
        .char_indices()
        .rev()
        .find(|(_, c)| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')))
        .map_or(0, |(i, c)| i + c.len_utf8());
    &trimmed[start..]
}

/// Whether a name has a secret-like part: `api_key`, `GITHUB_TOKEN`,
/// `db.password`, `DB_PASSWORD_PROD`; `clientSecret`, which has no separator,
/// must end in the word with at most a short word before it.
fn is_secret_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    // Any part of the name, not only the last: `DB_PASSWORD_PROD`,
    // `SECRET_KEY_BASE`; and a part's trailing digits are ignored:
    // `password1`.
    lower.split(['_', '-', '.']).any(|part| {
        let part = part.trim_end_matches(|c: char| c.is_ascii_digit());
        SECRET_NAMES
            .iter()
            .any(|word| part == *word || (part.ends_with(word) && part.len() <= word.len() + 6))
    })
}

/// The value just after an assignment, past spaces and an opening quote,
/// with how many bytes were passed over before it.
fn value_after(after: &str) -> (usize, &str) {
    let trimmed = after.trim_start_matches([' ', '\t']);
    let unquoted = trimmed.trim_start_matches(['"', '\'']);
    let end = unquoted
        .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | '}'))
        .unwrap_or(unquoted.len());
    (after.len() - unquoted.len(), &unquoted[..end])
}

/// Shannon entropy in bits per character.
fn entropy(value: &str) -> f64 {
    let mut counts = [0_u32; 256];
    for b in value.bytes() {
        counts[usize::from(b)] += 1;
    }
    let len = value.len() as f64;
    counts
        .iter()
        .filter(|&&n| n > 0)
        .map(|&n| {
            let p = f64::from(n) / len;
            -p * p.log2()
        })
        .sum()
}

/// Whether a value mixes what a generated credential mixes: a digit among
/// letters, or both cases. A long lower-case identifier with underscores has
/// high entropy too, and is not a secret.
fn looks_generated(value: &str) -> bool {
    let bytes = value.as_bytes();
    let lower = bytes.iter().any(u8::is_ascii_lowercase);
    let upper = bytes.iter().any(u8::is_ascii_uppercase);
    let digit = bytes.iter().any(u8::is_ascii_digit);
    (digit && (lower || upper)) || (lower && upper)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Credential-shaped strings are assembled at run time, so that no literal
    /// credential sits in the source for a scanner to flag.
    const BODY: &str = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9";
    const RANDOM: &str = "Xk9vQ2mZ7pL4rT8wN3bY";

    fn refused(text: &str) -> bool {
        screen(text).is_err()
    }

    fn access_key() -> String {
        format!(
            "{}{}Q7RZ2MXK4BWN8T3P",
            ACCESS_KEY_PREFIXES[0], ACCESS_KEY_SUFFIX
        )
    }

    fn key_block() -> String {
        let (dashes, kind) = ("-----", ["PRIVATE", " KEY"].concat());
        format!("{dashes}BEGIN OPENSSH {kind}{dashes}\nAAAA\n{dashes}END OPENSSH {kind}{dashes}")
    }

    fn signed_token() -> String {
        [
            "eyJhbGciOiJIUzI1NiJ9",
            "eyJzdWIiOiIxMjM0In0",
            "c2lnbmF0dXJlLXZhbHVl",
        ]
        .join(".")
    }

    /// Text holding each pattern the gate knows.
    fn credentials() -> Vec<String> {
        let mut texts: Vec<String> = PREFIXES
            .iter()
            .map(|(prefix, _, _)| format!("the value is {prefix}{BODY} for now"))
            .collect();
        texts.extend([
            format!("key id {}", access_key()),
            key_block(),
            format!("bearer {}", signed_token()),
            format!("DATABASE_PASSWORD={RANDOM}"),
            format!("api_key: \"{RANDOM}\""),
            format!("{{\"client_secret\": \"{RANDOM}\"}}"),
            format!("set GITHUB_TOKEN = {RANDOM}"),
            format!("auth={RANDOM}"),
            format!("clientSecret: {RANDOM}"),
            format!("GH=ghp_{BODY}"),
            format!("https://host/x?t=ghp_{BODY}"),
            format!("https://host/x?t=ya29.{BODY}"),
            format!("R=1//0{BODY}"),
            format!("https://host/x?t={}", signed_token()),
            format!("AWS_ACCESS_KEY_ID={}", access_key()),
            format!("SECRET_KEY_BASE={RANDOM}"),
            format!("DB_PASSWORD_PROD={RANDOM}"),
            format!("password1={RANDOM}"),
        ]);
        texts
    }

    /// Prose about credentials, and identifiers that share their shapes.
    const PROSE: &[&str] = &[
        "Store the API key in the system keyring, never in the repository",
        "we use sk-learn for the classifier",
        "the token: it expires after an hour",
        "password: use the one from the vault",
        "key = value pairs are parsed by the config loader",
        "Use SQLite WAL mode with busy_timeout = 5000",
        "the cache_key: build_cache_identifier_for_request",
        "prefer ripgrep over grep",
        "access key ids begin with a four letter prefix",
        "the monkey: a primate, not a credential",
        "ghp_ is the prefix GitHub tokens begin with",
    ];

    // Credential material is refused before persistence.
    #[test]
    fn known_credential_prefixes_are_refused() {
        for (prefix, _, _) in PREFIXES {
            let text = format!("the value is {prefix}{BODY} for now");
            assert!(refused(&text), "should refuse a {prefix} token");
        }
    }

    #[test]
    fn a_cloud_access_key_id_is_refused() {
        for prefix in ACCESS_KEY_PREFIXES {
            let text = format!("key id {prefix}{ACCESS_KEY_SUFFIX}Q7RZ2MXK4BWN8T3P");
            assert!(refused(&text), "should refuse a {prefix} id");
        }
    }

    #[test]
    fn a_private_key_block_is_refused() {
        assert!(refused(&key_block()));
    }

    #[test]
    fn a_signed_token_is_refused() {
        assert!(refused(&format!("bearer {}", signed_token())));
    }

    #[test]
    fn a_long_random_value_assigned_to_a_secret_name_is_refused() {
        for text in [
            format!("DATABASE_PASSWORD={RANDOM}"),
            format!("api_key: \"{RANDOM}\""),
            format!("{{\"client_secret\": \"{RANDOM}\"}}"),
            format!("set GITHUB_TOKEN = {RANDOM}"),
            format!("auth={RANDOM}"),
            format!("clientSecret: {RANDOM}"),
        ] {
            assert!(refused(&text), "should refuse {text:?}");
        }
    }

    // The gate refuses credentials, not conversation about them.
    #[test]
    fn prose_about_credentials_and_ordinary_identifiers_pass() {
        for text in PROSE {
            assert!(screen(text).is_ok(), "should pass {text:?}");
        }
    }

    // A credential glued to what precedes it, or named by a name whose secret
    // word is not its last part, is refused.
    #[test]
    fn a_glued_or_differently_named_credential_is_refused() {
        for text in [
            format!("GH=ghp_{BODY}"),
            format!("https://host/x?t=ghp_{BODY}"),
            format!("AWS_ACCESS_KEY_ID={}", access_key()),
            format!("SECRET_KEY_BASE={RANDOM}"),
            format!("DB_PASSWORD_PROD={RANDOM}"),
            format!("password1={RANDOM}"),
        ] {
            assert!(refused(&text), "should refuse {text:?}");
        }
    }

    #[test]
    fn a_refusal_quotes_nothing_of_the_content() {
        let refusal = screen(&format!("ghp_{BODY}")).unwrap_err();
        assert!(!refusal.reason.contains("ghp_"));
        assert!(!refusal.reason.contains("a1b2"));
    }

    #[test]
    fn multibyte_text_is_screened_without_panicking() {
        assert!(screen("préférez le mode WAL, clé: ünïcödé ✓").is_ok());
        assert!(refused(&format!("clé ghp_{BODY} ✓")));
        assert!(refused(&format!("clé ✓ db_password: {RANDOM}")));
    }

    // What leaves the host by export carries no credential the patterns know.
    // Each match is replaced, named as the gate names it, quoting nothing of
    // it, and what is left passes the gate.
    #[test]
    fn redact_replaces_each_pattern_the_gate_knows() {
        for text in credentials() {
            let redacted = redact(&text);
            let reason = screen(&text).unwrap_err().reason;
            assert!(
                redacted.contains(&format!("[secret redacted: {reason}]")),
                "{text:?} became {redacted:?}"
            );
            assert!(screen(&redacted).is_ok(), "{text:?} became {redacted:?}");
            for part in [BODY, RANDOM, "Q7RZ2MXK4BWN8T3P", "AAAA", "c2lnbmF0dXJl"] {
                assert!(!redacted.contains(part), "{text:?} became {redacted:?}");
            }
        }
    }

    // And nothing else. Prose about credentials is borrowed as it was, and
    // around a match every byte is kept.
    #[test]
    fn redact_changes_nothing_but_what_it_replaces() {
        for text in PROSE {
            assert!(
                matches!(redact(text), Cow::Borrowed(t) if t == *text),
                "{text:?}"
            );
        }
        assert_eq!(
            redact(&format!("clé « ghp_{BODY} » ✓")),
            "clé « [secret redacted: a GitHub token] » ✓"
        );
        // A glued credential: the piece alone, the name and the query kept.
        assert_eq!(
            redact(&format!(
                "GH=ghp_{BODY} and https://host/x?t=ghp_{BODY}&page=2"
            )),
            "GH=[secret redacted: a GitHub token] and \
             https://host/x?t=[secret redacted: a GitHub token]&page=2"
        );
        // An assignment: the value alone, its name and its quotes kept.
        assert_eq!(
            redact(&format!("{{\"api_key\": \"{RANDOM}\", \"page\": 2}}")),
            "{\"api_key\": \"[secret redacted: a long random value assigned to a secret-like \
             name]\", \"page\": 2}"
        );
        // A key block from its BEGIN through its END line, and only that.
        assert_eq!(
            redact(&format!("before\n{}\nafter", key_block())),
            "before\n[secret redacted: a private key block]\nafter"
        );
        // One with no END runs to the end of the text.
        let open = key_block();
        let open = &open[..open.find("\n").unwrap()];
        assert_eq!(
            redact(&format!("x {open}\nAAAA")),
            "x [secret redacted: a private key block]"
        );
        // Two credentials, each replaced; one inside an assignment once.
        assert_eq!(
            redact(&format!("token=ghp_{BODY} then hf_{BODY}")),
            "token=[secret redacted: a GitHub token] then [secret redacted: a Hugging Face \
             token]"
        );
    }

    // Logs do not persist raw credentials.
    #[test]
    fn a_secret_never_prints_its_value() {
        let secret = Secret::new(format!("{}{}", "sk-", "very-secret"));
        let rendered = format!("{secret:?} {:?}", Some(&secret));
        assert!(!rendered.contains("very-secret"), "{rendered}");
        assert_eq!(secret.expose_to_send(), "sk-very-secret");
    }
}
