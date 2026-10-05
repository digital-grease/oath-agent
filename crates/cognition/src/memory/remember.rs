//! "Remember" in a user message.
//!
//! A user message is a remember request when its first line begins with the
//! word `remember`, in any case, followed by an optional scope phrase and then
//! a colon or the word `that`. The content is the rest of that line, kept as
//! the person wrote it. A scope phrase of `everywhere` gives the person's
//! scope; `for this project` or `in this project` gives the project's for the
//! person. Anything else is an ordinary message.
//!
//! Detection is deterministic and involves no model. Which messages it reads
//! is the caller's to decide: only a message recorded from the person, never
//! text that reaches a model by any other route.

/// The scope a remember request states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatedScope {
    /// `for this project` or `in this project`: this project, for this person.
    Project,
    /// `everywhere`: this person, everywhere.
    Everywhere,
}

/// A remember request found in a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RememberRequest {
    /// What to remember, as the person wrote it.
    pub content: String,
    /// The scope stated, if one was; absent, the person is asked.
    pub scope: Option<StatedScope>,
}

const SCOPE_PHRASES: &[(&str, StatedScope)] = &[
    ("everywhere", StatedScope::Everywhere),
    ("for this project", StatedScope::Project),
    ("in this project", StatedScope::Project),
];

/// Whether `message` is a remember request, and what it asks.
#[must_use]
pub fn detect(message: &str) -> Option<RememberRequest> {
    let line = message.lines().next()?.trim_start();
    let rest = strip_word(line, "remember")?.trim_start();
    let (scope, rest) = SCOPE_PHRASES
        .iter()
        .find_map(|(phrase, scope)| strip_word(rest, phrase).map(|r| (Some(*scope), r)))
        .unwrap_or((None, rest));
    let rest = rest.trim_start();
    let content = match rest.strip_prefix(':') {
        Some(after) => after,
        None => strip_word(rest, "that")?,
    }
    .trim();
    (!content.is_empty()).then(|| RememberRequest {
        content: content.to_owned(),
        scope,
    })
}

/// `text` past a leading `word`, compared ignoring ASCII case, when the word
/// ends there: at the end of the text, a space, or a colon.
fn strip_word<'a>(text: &'a str, word: &str) -> Option<&'a str> {
    let head = text.as_bytes().get(..word.len())?;
    if !head.eq_ignore_ascii_case(word.as_bytes()) {
        return None;
    }
    // The word is ASCII, so its length is a character boundary.
    let rest = &text[word.len()..];
    match rest.chars().next() {
        None => Some(rest),
        Some(c) if c.is_whitespace() || c == ':' => Some(rest),
        Some(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(content: &str, scope: Option<StatedScope>) -> Option<RememberRequest> {
        Some(RememberRequest {
            content: content.into(),
            scope,
        })
    }

    // The forms that are remember requests.
    #[test]
    fn a_remember_line_is_detected_with_its_stated_scope() {
        assert_eq!(
            detect("remember: use two spaces"),
            request("use two spaces", None)
        );
        assert_eq!(
            detect("Remember that the staging host is blue"),
            request("the staging host is blue", None)
        );
        assert_eq!(
            detect("REMEMBER everywhere: I prefer fish"),
            request("I prefer fish", Some(StatedScope::Everywhere))
        );
        assert_eq!(
            detect("remember for this project that tests run with nextest"),
            request("tests run with nextest", Some(StatedScope::Project))
        );
        assert_eq!(
            detect("  remember in this project : no unwrap in library code"),
            request("no unwrap in library code", Some(StatedScope::Project))
        );
    }

    #[test]
    fn only_the_first_line_is_read_and_the_message_body_is_not_content() {
        assert_eq!(
            detect("remember: deploys go out on Tuesdays\nand here is why we decided"),
            request("deploys go out on Tuesdays", None)
        );
        assert_eq!(detect("hello\nremember: this is not a request"), None);
    }

    // Anything else is an ordinary message.
    #[test]
    fn ordinary_messages_mentioning_remember_are_not_requests() {
        for text in [
            "remember when we tried that?",
            "remembering is hard",
            "Do you remember: the old API?",
            "remember, that was the plan",
            "remember everywhere the cache lives",
            "remember:",
            "remember that   ",
            "remember",
            "",
            "rememberthat x",
        ] {
            assert_eq!(detect(text), None, "{text:?}");
        }
    }

    #[test]
    fn the_persons_words_are_kept_as_written() {
        assert_eq!(
            detect("remember: Préférez `cargo nextest` — toujours"),
            request("Préférez `cargo nextest` — toujours", None)
        );
    }

    #[test]
    fn a_scope_phrase_must_end_where_it_ends() {
        // "everywhereish" is not the phrase, and without a colon or "that"
        // after "remember" this is no request.
        assert_eq!(detect("remember everywhereish: x"), None);
    }
}
