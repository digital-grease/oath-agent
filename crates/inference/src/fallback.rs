//! Deterministic fallback parsing.
//!
//! A route that cannot constrain its output to a schema answers in text, and
//! where policy permits fallback parsing the host extracts the value from that
//! text. This module is the extraction, and it is narrow on purpose. It
//! accepts exactly two shapes:
//!
//! ```text
//! the whole text, trimmed, is one JSON value
//! the text contains exactly one fenced code block, and its content is one JSON value
//! ```
//!
//! Everything else is refused, including two fenced blocks of which one would
//! parse: choosing between them would be a guess about which one was meant.
//! There is no scanning for braces, no stripping of trailing commas, and no
//! repair. Each of those would widen what the host accepts by an amount nobody
//! decided, out model-assisted repair for the same reason.
//!
//! A value this returns is not yet a structured output. It is validated exactly
//! as a natively constrained value is, by the same validator.

use serde_json::Value;

/// Why no value could be extracted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("no structured value could be parsed from the answer: {detail}")]
pub struct NotParseable {
    /// What the parser found instead.
    pub detail: String,
}

/// Extract one JSON value from an unconstrained answer.
///
/// # Errors
///
/// Returns [`NotParseable`] unless the text is one of the two accepted shapes.
pub fn parse(text: &str) -> Result<Value, NotParseable> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(NotParseable {
            detail: "the answer is empty".to_owned(),
        });
    }
    if let Ok(value) = serde_json::from_str::<Value>(trimmed) {
        return Ok(value);
    }
    let blocks = fenced_blocks(text);
    match blocks.as_slice() {
        [] => Err(NotParseable {
            detail: "the answer is not JSON and contains no fenced code block".to_owned(),
        }),
        [only] => serde_json::from_str::<Value>(only.trim()).map_err(|e| NotParseable {
            detail: format!("the fenced code block is not one JSON value: {e}"),
        }),
        many => Err(NotParseable {
            detail: format!(
                "the answer contains {} fenced code blocks, and choosing one would be a guess",
                many.len()
            ),
        }),
    }
}

/// The contents of every closed fenced code block, in order.
///
/// A fence is a line whose trimmed text starts with three backticks; an
/// opening fence may carry an info string (` ```json `), a closing one may
/// not. An opening fence with no closing one is not a block.
fn fenced_blocks(text: &str) -> Vec<String> {
    let mut blocks = Vec::new();
    let mut open: Option<Vec<&str>> = None;
    for line in text.lines() {
        let fence = line.trim_start();
        match open.as_mut() {
            None if fence.starts_with("```") => open = Some(Vec::new()),
            None => {}
            Some(body) if fence.trim_end() == "```" => {
                blocks.push(body.join("\n"));
                open = None;
            }
            Some(body) => body.push(line),
        }
    }
    blocks
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_bare_json_answer_is_the_value() {
        assert_eq!(parse("  {\"a\": 1}\n").unwrap(), json!({"a": 1}));
        assert_eq!(parse("[1, 2]").unwrap(), json!([1, 2]));
    }

    #[test]
    fn one_fenced_block_is_the_value_whatever_surrounds_it() {
        let text = "Here is the result:\n\n```json\n{\"count\": 3}\n```\n\nHope that helps.";
        assert_eq!(parse(text).unwrap(), json!({"count": 3}));
        let plain = "```\n[\"x\"]\n```";
        assert_eq!(parse(plain).unwrap(), json!(["x"]));
    }

    #[test]
    fn two_fenced_blocks_are_refused_even_if_one_would_parse() {
        // Choosing between them would be a guess.
        let text = "```\nnot json\n```\nand\n```json\n{\"a\": 1}\n```";
        let refused = parse(text).unwrap_err();
        assert!(
            refused.detail.contains("2 fenced code blocks"),
            "{}",
            refused.detail
        );
    }

    #[test]
    fn json_buried_in_prose_is_not_hunted_for() {
        // No brace scanning: the value has to be the whole answer or the
        // whole of the one fenced block.
        assert!(parse("The answer is {\"a\": 1}, I think.").is_err());
    }

    #[test]
    fn nothing_is_repaired() {
        assert!(
            parse("{\"a\": 1,}").is_err(),
            "a trailing comma is not fixed"
        );
        assert!(
            parse("```json\n{'a': 1}\n```").is_err(),
            "single quotes are not fixed"
        );
    }

    #[test]
    fn an_unclosed_fence_is_not_a_block() {
        assert!(parse("```json\n{\"a\": 1}").is_err());
    }

    #[test]
    fn an_empty_answer_is_not_parseable() {
        assert!(parse("   \n").is_err());
    }
}
