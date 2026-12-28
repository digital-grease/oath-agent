//! A program asked, outside any task, what it can do and how it signs in, and
//! whether it opens a conversation as it is signed in now. None of it takes a
//! model.
//!
//! It is written to and read from by whoever runs it, a line at a time, so that
//! a short question needs no conversation's tasks and pipes.

use std::collections::VecDeque;

use serde_json::{Value, json};

use super::client::{Abilities, AcpError, abilities, introduction, refused, session};

/// The most of what a program says heard before it has answered. **Provisional**:
/// an answer is a kilobyte or two.
const MOST: usize = 1024 * 1024;

/// One such talk.
#[derive(Debug)]
pub struct Introduction {
    to_say: VecDeque<Value>,
    unread: Vec<u8>,
    opening: bool,
    abilities: Option<Result<Abilities, AcpError>>,
    opened: Option<Result<(), AcpError>>,
}

impl Introduction {
    /// With a program told this host is `host_version`; `opening`, asked to open
    /// a conversation as well.
    #[must_use]
    pub fn new(host_version: &str, opening: bool) -> Self {
        Self {
            // Able to run what signs a person in at a terminal, which a program
            // offers only to a client that can.
            to_say: VecDeque::from([json!({
                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": introduction(
                    host_version,
                    &json!({"elicitation": {"form": {}}, "auth": {"terminal": true}}),
                ),
            })]),
            unread: Vec::new(),
            opening,
            abilities: None,
            opened: None,
        }
    }

    /// What to tell it next, a whole line; `None` until it has answered.
    pub fn says(&mut self) -> Option<Vec<u8>> {
        let mut line = self.to_say.pop_front()?.to_string().into_bytes();
        line.push(b'\n');
        Some(line)
    }

    /// Take in what it printed.
    pub fn hears(&mut self, printed: &[u8]) {
        self.unread.extend_from_slice(printed);
        while let Some(end) = self.unread.iter().position(|byte| *byte == b'\n') {
            let line: Vec<u8> = self.unread.drain(..=end).collect();
            if let Ok(message) = serde_json::from_slice::<Value>(&line) {
                self.takes(&message);
            }
        }
        if self.unread.len() > MOST {
            self.abilities
                .get_or_insert(Err(AcpError::Protocol("a line that does not end")));
        }
    }

    fn takes(&mut self, message: &Value) {
        let result = || match message.get("error") {
            Some(error) => Err(refused(error)),
            None => Ok(message.get("result").cloned().unwrap_or_default()),
        };
        match message.get("id").and_then(Value::as_u64) {
            Some(1) if self.abilities.is_none() => {
                self.abilities = Some(result().and_then(|answer| abilities(&answer)));
                if self.opening && matches!(self.abilities, Some(Ok(_))) {
                    self.to_say.push_back(json!({
                        "jsonrpc": "2.0", "id": 2, "method": "session/new",
                        "params": session(oath_execution::sandbox::WORKSPACE_TARGET, &[], None),
                    }));
                }
            }
            Some(2) if self.opened.is_none() => self.opened = Some(result().map(|_| ())),
            _ => {}
        }
    }

    /// Whether it has answered all it was asked.
    #[must_use]
    pub const fn done(&self) -> bool {
        match &self.abilities {
            None => false,
            Some(Err(_)) => true,
            Some(Ok(_)) => !self.opening || self.opened.is_some(),
        }
    }

    /// What it can do, once it said.
    #[must_use]
    pub fn abilities(&self) -> Option<&Abilities> {
        self.abilities.as_ref()?.as_ref().ok()
    }

    /// Why it did not say, where it refused to.
    #[must_use]
    pub fn failed(&self) -> Option<&AcpError> {
        self.abilities.as_ref()?.as_ref().err()
    }

    /// Whether it opened a conversation, once asked and answered.
    #[must_use]
    pub const fn opened(&self) -> Option<&Result<(), AcpError>> {
        self.opened.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn told(talk: &mut Introduction) -> Value {
        serde_json::from_slice(&talk.says().unwrap()).unwrap()
    }

    // It is asked one thing at a time and its answers are read as they arrive,
    // in whatever pieces, with what else it prints passed over.
    #[test]
    fn a_program_is_asked_what_it_can_do_and_then_to_open_a_conversation() {
        let mut talk = Introduction::new("9", true);
        let asked = told(&mut talk);
        assert_eq!(asked["method"], "initialize");
        assert_eq!(
            asked["params"]["clientCapabilities"]["auth"]["terminal"],
            true
        );
        assert!(talk.says().is_none(), "nothing more until it answers");
        let answer = json!({"jsonrpc": "2.0", "id": 1, "result": {
        "protocolVersion": 1, "agentInfo": {"name": "x", "version": "3.1"},
        "authMethods": [
            {"id": "own", "name": "By itself"},
            {"id": "term", "name": "Here", "type": "terminal", "args": ["--login"],
             "env": {"LOGIN": "1"}},
            {"id": "odd", "name": "Another", "type": "carrier-pigeon"},
        ]}});
        let line = format!("warming up\n{answer}\n");
        let (first, rest) = line.split_at(40);
        talk.hears(first.as_bytes());
        assert!(!talk.done() && talk.abilities().is_none());
        talk.hears(rest.as_bytes());
        let can = talk.abilities().unwrap();
        assert_eq!(can.version.as_deref(), Some("3.1"));
        let ids: Vec<&str> = can.sign_ins.iter().map(|m| m.id.as_str()).collect();
        assert_eq!(ids, ["own", "term"], "one of a kind unknown is not offered");
        assert_eq!(
            can.sign_ins[1].terminal,
            Some((vec!["--login".into()], vec![("LOGIN".into(), "1".into())]))
        );
        assert_eq!(told(&mut talk)["method"], "session/new");
        assert!(!talk.done());
        talk.hears(
            b"{\"jsonrpc\":\"2.0\",\"id\":2,\"error\":{\"code\":-32000,\"message\":\"no\"}}\n",
        );
        assert!(talk.done());
        assert_eq!(talk.opened(), Some(&Err(AcpError::NotSignedIn)));
    }

    #[test]
    fn one_that_refuses_or_speaks_another_version_is_done_at_once() {
        for answer in [
            r#"{"id":1,"error":{"code":-32603,"message":"broken"}}"#,
            r#"{"id":1,"result":{"protocolVersion":2}}"#,
        ] {
            let mut talk = Introduction::new("9", true);
            talk.hears(answer.as_bytes());
            assert!(!talk.done(), "not before its line ends");
            talk.hears(b"\n");
            assert!(talk.done() && talk.failed().is_some(), "{answer}");
        }
    }
}
