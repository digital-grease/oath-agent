//! How a person writes an MCP prompt's invocation as a command, read alike
//! by the shell and the editor adapter:
//!
//! ```text
//! /mcp.<integration>.<prompt> [name=value ...] [-- their own words]
//! ```
//!
//! A value may be written in double quotes, with `\"` and `\\` inside them,
//! to hold spaces. What follows `--` is the person's own words, sent with the
//! invocation as their message. Nothing here decides anything: the host
//! checks the integration, the prompt and the arguments, and refuses what may
//! not be invoked.

use std::collections::BTreeMap;

use crate::command::IntegrationPromptRequest;

/// The prefix a prompt's command begins with.
pub const PREFIX: &str = "/mcp.";

/// What a command line asks, or why it cannot be read: `None` for a line
/// that is not a prompt's command at all, which is the person's words.
///
/// # Errors
///
/// `Some(Err)` names what is wrong with a line that begins as a prompt's
/// command: no integration or prompt, an argument that is not
/// `name=value`, one given twice, or an unclosed quote.
#[must_use]
pub fn parse(line: &str) -> Option<Result<(IntegrationPromptRequest, String), String>> {
    let rest = line.trim_start().strip_prefix(PREFIX)?;
    let (name, rest) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
    Some(read(name, rest))
}

fn read(name: &str, rest: &str) -> Result<(IntegrationPromptRequest, String), String> {
    let (integration, prompt) = name
        .split_once('.')
        .filter(|(integration, prompt)| !integration.is_empty() && !prompt.is_empty())
        .ok_or_else(|| "write /mcp.<integration>.<prompt>, naming both".to_owned())?;
    let (arguments, words) = match find_words(rest) {
        Some((arguments, words)) => (arguments, words.trim().to_owned()),
        None => (rest, String::new()),
    };
    let mut given = BTreeMap::new();
    for token in tokens(arguments)? {
        let (key, value) = token
            .split_once('=')
            .filter(|(key, _)| !key.is_empty())
            .ok_or_else(|| {
                format!("`{token}` is not an argument: write name=value, and put your own words after --")
            })?;
        if given.insert(key.to_owned(), value.to_owned()).is_some() {
            return Err(format!("the argument {key} is given twice"));
        }
    }
    Ok((
        IntegrationPromptRequest {
            integration: integration.to_owned(),
            prompt: prompt.to_owned(),
            arguments: given,
        },
        words,
    ))
}

/// The arguments and the words after a `--` that stands alone, outside
/// quotes, if there is one.
fn find_words(text: &str) -> Option<(&str, &str)> {
    let mut quoted = false;
    let mut escaped = false;
    let bytes = text.as_bytes();
    for (at, c) in text.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match c {
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            '-' if !quoted
                && bytes.get(at + 1) == Some(&b'-')
                && (at == 0 || bytes[at - 1].is_ascii_whitespace())
                && bytes.get(at + 2).is_none_or(u8::is_ascii_whitespace) =>
            {
                return Some((&text[..at], &text[at + 2..]));
            }
            _ => {}
        }
    }
    None
}

/// `text` split at white space outside double quotes, the quotes removed and
/// `\"` and `\\` within them read as the character.
fn tokens(text: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut started = false;
    let mut quoted = false;
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                quoted = !quoted;
                started = true;
            }
            '\\' if quoted => match chars.next() {
                Some(next @ ('"' | '\\')) => current.push(next),
                Some(other) => {
                    current.push('\\');
                    current.push(other);
                }
                None => return Err("a quoted value ends in a lone backslash".to_owned()),
            },
            c if c.is_whitespace() && !quoted => {
                if started {
                    out.push(std::mem::take(&mut current));
                    started = false;
                }
            }
            c => {
                current.push(c);
                started = true;
            }
        }
    }
    if quoted {
        return Err("a quoted value is not closed".to_owned());
    }
    if started {
        out.push(current);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::parse;

    // A prompt's command names its integration and prompt, takes name=value
    // arguments, quoted to hold spaces, and the person's own words after `--`;
    // anything else is the person's words.
    #[test]
    fn a_prompts_command_is_read_and_anything_else_is_words() {
        let (request, words) = parse(
            "/mcp.tracker.triage issue=42 note=\"two \\\"quoted\\\" words\" -- look at it -- now",
        )
        .unwrap()
        .unwrap();
        assert_eq!(request.integration, "tracker");
        assert_eq!(request.prompt, "triage");
        assert_eq!(request.arguments["issue"], "42");
        assert_eq!(request.arguments["note"], "two \"quoted\" words");
        assert_eq!(words, "look at it -- now");
        let (dotted, none) = parse("/mcp.tracker.code.review").unwrap().unwrap();
        assert_eq!(dotted.prompt, "code.review");
        assert!(dotted.arguments.is_empty() && none.is_empty());
        assert!(parse("please run /mcp.tracker.triage").is_none());
        assert!(parse("/mcpx.tracker.triage").is_none());
        for wrong in [
            "/mcp.tracker",
            "/mcp..triage",
            "/mcp.tracker.triage issue",
            "/mcp.tracker.triage =42",
            "/mcp.tracker.triage a=1 a=2",
            "/mcp.tracker.triage a=\"open",
        ] {
            assert!(parse(wrong).unwrap().is_err(), "{wrong}");
        }
    }
}
