//! The secret gate.
//!
//! Before a proposal is persisted, deterministic patterns refuse content that
//! holds credential material: known key and token prefixes, private-key
//! blocks, and an assignment of a long high-entropy value to a name like a
//! key, token, secret or password. A refusal names the pattern and quotes
//! nothing of the content, so recording it records no secret. A model cannot
//! mark content safe: nothing here takes an override.
//!
//! **Provisional.** The patterns are a floor, not a scanner. They are chosen to
//! catch the shapes credentials take in a developer's conversation without
//! refusing prose about credentials, and every threshold below says why it is
//! the number it is.
//!
//! The armour markers of a key block are assembled from parts rather than
//! written whole, so that this file is not itself mistaken for one by a
//! repository's own secret scanning.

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

/// Screen `text` for credential material.
///
/// # Errors
///
/// Returns the [`SecretRefusal`] of the first pattern found.
pub fn screen(text: &str) -> Result<(), SecretRefusal> {
    if holds_key_block(text) {
        return Err(SecretRefusal {
            reason: "a private key block",
        });
    }
    for token in tokens(text) {
        // A credential glued to what precedes it, `GH=ghp_…` or a URL's
        // `?t=ghp_…`, is found in the token's pieces as well as whole.
        let pieces = std::iter::once(token).chain(token.split(['=', '/', '?', '&', '+', '.']));
        for piece in pieces {
            if let Some(reason) = credential_token(piece) {
                return Err(SecretRefusal { reason });
            }
        }
    }
    if assigns_secret(text) {
        return Err(SecretRefusal {
            reason: "a long random value assigned to a secret-like name",
        });
    }
    Ok(())
}

/// Whether `text` holds the armour of a private key.
fn holds_key_block(text: &str) -> bool {
    let begin = ["-----", "BEGIN "].concat();
    let private = ["PRIVATE", " KEY"].concat();
    text.contains(&begin) && text.contains(&private)
}

/// The runs of characters a credential is made of.
fn tokens(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !is_token_char(c))
        .filter(|t| !t.is_empty())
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

/// Whether `text` assigns a long high-entropy value to a secret-like name:
/// `NAME = value`, `NAME: value`, `"NAME": "value"`.
fn assigns_secret(text: &str) -> bool {
    for (at, b) in text.bytes().enumerate() {
        if b != b'=' && b != b':' {
            continue;
        }
        // `=` and `:` are ASCII, so `at` and `at + 1` are character boundaries.
        if !is_secret_name(name_before(&text[..at])) {
            continue;
        }
        let value = value_after(&text[at + 1..]);
        if value.len() >= MIN_ASSIGNED_LEN
            && entropy(value) >= MIN_ASSIGNED_ENTROPY
            && looks_generated(value)
        {
            return true;
        }
    }
    false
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

/// The value just after an assignment, past spaces and an opening quote.
fn value_after(after: &str) -> &str {
    let trimmed = after.trim_start_matches([' ', '\t']);
    let unquoted = trimmed.trim_start_matches(['"', '\'']);
    let end = unquoted
        .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | '}'))
        .unwrap_or(unquoted.len());
    &unquoted[..end]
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
        let (dashes, kind) = ("-----", ["PRIVATE", " KEY"].concat());
        let block = format!(
            "{dashes}BEGIN OPENSSH {kind}{dashes}\nAAAA\n{dashes}END OPENSSH {kind}{dashes}"
        );
        assert!(refused(&block));
    }

    #[test]
    fn a_signed_token_is_refused() {
        let token = [
            "eyJhbGciOiJIUzI1NiJ9",
            "eyJzdWIiOiIxMjM0In0",
            "c2lnbmF0dXJlLXZhbHVl",
        ]
        .join(".");
        assert!(refused(&format!("bearer {token}")));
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
        for text in [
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
        ] {
            assert!(screen(text).is_ok(), "should pass {text:?}");
        }
    }

    // Found: a credential glued to what precedes it, or named by a name whose
    // secret word is not its last part.
    #[test]
    fn a_glued_or_differently_named_credential_is_refused() {
        let access = format!(
            "{}{}Q7RZ2MXK4BWN8T3P",
            ACCESS_KEY_PREFIXES[0], ACCESS_KEY_SUFFIX
        );
        for text in [
            format!("GH=ghp_{BODY}"),
            format!("https://host/x?t=ghp_{BODY}"),
            format!("AWS_ACCESS_KEY_ID={access}"),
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
}
