//! A program asked, outside any task, what it can do and how it signs in, to
//! sign its person in or out, and whether it opens a conversation as it is
//! signed in now. None of it takes a model.
//!
//! It is written to and read from by whoever runs it, a line at a time, so that
//! a short question needs no conversation's tasks and pipes.

use std::collections::VecDeque;

use serde_json::{Value, json};

use super::client::{
    Abilities, AcpError, Setting, abilities, introduction, no_such_method, refused, session,
    settings,
};

/// The most of what a program says heard before it has answered. **Provisional**:
/// an answer is a kilobyte or two.
const MOST: usize = 1024 * 1024;

/// The most questions of its own it may have open. **Provisional**: a page or
/// two.
const MOST_ASKED: usize = 32;

/// What a program is asked once it has said what it can do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asks {
    /// Nothing more.
    Nothing,
    /// To open a conversation, and, should it want to be told first how its
    /// person signed in, that: by its own name for the way.
    ToOpen(Option<String>),
    /// To sign its person in, by its own name for the way.
    ToSignIn(String),
    /// To end its sign-in with its vendor, where it says it can.
    ToSignOut,
}

/// One such talk.
#[derive(Debug)]
pub struct Introduction {
    asks: Asks,
    to_say: VecDeque<Value>,
    unread: Vec<u8>,
    abilities: Option<Result<Abilities, AcpError>>,
    did: Option<Result<(), AcpError>>,
    settings: Vec<Setting>,
    pages: VecDeque<(Value, String)>,
}

/// Which question an answer is to.
mod asked {
    pub(super) const WHAT_IT_CAN: u64 = 1;
    pub(super) const TO_OPEN: u64 = 2;
    pub(super) const HOW_SIGNED_IN: u64 = 3;
    pub(super) const TO_OPEN_AGAIN: u64 = 4;
    pub(super) const TO_SIGN_IN: u64 = 5;
    pub(super) const TO_SIGN_OUT: u64 = 6;
}

impl Introduction {
    /// With a program told this host is `host_version`, and asked `asks` once it
    /// has said what it can do.
    #[must_use]
    pub fn new(host_version: &str, asks: Asks) -> Self {
        // Able to run what signs a person in at a terminal, which a program
        // offers only to a client that can; and, as it signs them in, to put a
        // page to them.
        let mut can = json!({"elicitation": {"form": {}}, "auth": {"terminal": true}});
        if matches!(asks, Asks::ToSignIn(_)) {
            can["elicitation"]["url"] = json!({});
        }
        let mut talk = Self {
            asks,
            to_say: VecDeque::new(),
            unread: Vec::new(),
            abilities: None,
            did: None,
            settings: Vec::new(),
            pages: VecDeque::new(),
        };
        talk.ask(
            asked::WHAT_IT_CAN,
            "initialize",
            introduction(host_version, &can),
        );
        talk
    }

    fn ask(&mut self, id: u64, method: &str, params: Value) {
        self.to_say
            .push_back(json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
    }

    fn ask_to_open(&mut self, id: u64) {
        let folder = oath_execution::sandbox::WORKSPACE_TARGET;
        self.ask(id, "session/new", session(folder, &[], None));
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
        // Either way it is done with: nothing it says is held without end.
        let wrong = if self.unread.len() > MOST {
            "a line that does not end"
        } else if self.to_say.len() + self.pages.len() > MOST_ASKED {
            "more questions than are answered"
        } else {
            return;
        };
        self.unread.clear();
        self.to_say.clear();
        self.pages.clear();
        self.abilities.get_or_insert(Err(AcpError::Protocol(wrong)));
        self.did.get_or_insert(Err(AcpError::Protocol(wrong)));
    }

    fn takes(&mut self, message: &Value) {
        if let Some(method) = message.get("method").and_then(Value::as_str) {
            if let Some(id) = message.get("id") {
                self.is_asked(id, method, message.get("params"));
            }
            return;
        }
        let result = match message.get("error") {
            Some(error) => Err(refused(error)),
            None => Ok(message.get("result").cloned().unwrap_or_default()),
        };
        let id = message.get("id").and_then(Value::as_u64);
        if let (Some(asked::TO_OPEN | asked::TO_OPEN_AGAIN), Ok(opened)) = (id, &result) {
            self.settings = settings(opened);
        }
        match id {
            Some(asked::WHAT_IT_CAN) if self.abilities.is_none() => {
                let can = result.and_then(|answer| abilities(&answer));
                if let Ok(can) = &can {
                    match self.asks.clone() {
                        Asks::Nothing => {}
                        Asks::ToOpen(_) => self.ask_to_open(asked::TO_OPEN),
                        Asks::ToSignIn(way) => {
                            self.ask(asked::TO_SIGN_IN, "authenticate", by(&way));
                        }
                        Asks::ToSignOut if can.logout => {
                            self.ask(asked::TO_SIGN_OUT, "logout", json!({}));
                        }
                        Asks::ToSignOut => self.asks = Asks::Nothing,
                    }
                }
                self.abilities = Some(can);
            }
            Some(asked::TO_OPEN) if self.did.is_none() => match (&result, self.asks.clone()) {
                (Err(AcpError::NotSignedIn), Asks::ToOpen(Some(way))) => {
                    self.ask(asked::HOW_SIGNED_IN, "authenticate", by(&way));
                }
                _ => self.did = Some(result.map(|_| ())),
            },
            Some(asked::HOW_SIGNED_IN) if self.did.is_none() => match result {
                Ok(_) => self.ask_to_open(asked::TO_OPEN_AGAIN),
                Err(error) => self.did = Some(Err(error)),
            },
            Some(asked::TO_OPEN_AGAIN | asked::TO_SIGN_IN | asked::TO_SIGN_OUT)
                if self.did.is_none() =>
            {
                self.did = Some(result.map(|_| ()));
            }
            _ => {}
        }
    }

    /// Its questions of this host: a page for its person as it signs them in, and
    /// nothing else, since it is at no task.
    fn is_asked(&mut self, id: &Value, method: &str, params: Option<&Value>) {
        let text = |name: &str| params?.get(name)?.as_str().map(str::to_owned);
        let page = (method == "elicitation/create" && text("mode").as_deref() == Some("url"))
            .then(|| text("url"))
            .flatten()
            .filter(|_| matches!(self.asks, Asks::ToSignIn(_)));
        match page {
            Some(page) => self.pages.push_back((id.clone(), page)),
            None => self.to_say.push_back(no_such_method(
                id,
                "this client offers no such method outside a task",
            )),
        }
    }

    /// The next page it asks its person for, and what to answer it by
    /// ([`Introduction::opened`]).
    pub fn wants(&mut self) -> Option<(Value, String)> {
        self.pages.pop_front()
    }

    /// Tell it whether its person was shown the page it asked for as `id`.
    pub fn opened(&mut self, id: &Value, shown: bool) {
        let action = if shown { "accept" } else { "decline" };
        self.to_say
            .push_back(json!({"jsonrpc": "2.0", "id": id, "result": {"action": action}}));
    }

    /// Whether it has answered all it was asked.
    #[must_use]
    pub const fn done(&self) -> bool {
        match &self.abilities {
            None => false,
            Some(Err(_)) => true,
            Some(Ok(_)) => matches!(self.asks, Asks::Nothing) || self.did.is_some(),
        }
    }

    /// What it can do, once it said.
    #[must_use]
    pub fn abilities(&self) -> Option<&Abilities> {
        self.abilities.as_ref()?.as_ref().ok()
    }

    /// The settings of the conversation it opened, where it opened one.
    #[must_use]
    pub fn settings(&self) -> &[Setting] {
        &self.settings
    }

    /// Why it did not say, where it refused to.
    #[must_use]
    pub fn failed(&self) -> Option<&AcpError> {
        self.abilities.as_ref()?.as_ref().err()
    }

    /// Whether it did what it was asked, once it answered; `None` for one asked
    /// nothing, or that cannot.
    #[must_use]
    pub const fn did(&self) -> Option<&Result<(), AcpError>> {
        self.did.as_ref()
    }
}

/// The way `way` of signing in, as a program is told it.
fn by(way: &str) -> Value {
    json!({"methodId": way})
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
        let mut talk = Introduction::new("9", Asks::ToOpen(None));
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
        assert_eq!(talk.did(), Some(&Err(AcpError::NotSignedIn)));
    }

    const CAN: &str = r#"{"id":1,"result":{"protocolVersion":1,
        "agentCapabilities":{"auth":{"logout":{}}}}}"#;

    fn hears(talk: &mut Introduction, line: &str) {
        talk.hears(format!("{}\n", line.replace('\n', " ")).as_bytes());
    }

    // One that sees to signing its person in itself is asked to, by its own name
    // for the way; a page it asks for meanwhile is put to them and nothing else
    // is done for it; and it is done when it says how that went.
    #[test]
    fn a_program_is_asked_to_sign_its_person_in_and_may_ask_for_a_page() {
        let mut talk = Introduction::new("9", Asks::ToSignIn("web".into()));
        let asked = told(&mut talk);
        assert!(asked["params"]["clientCapabilities"]["elicitation"]["url"].is_object());
        hears(&mut talk, CAN);
        let asked = told(&mut talk);
        assert_eq!(
            (&asked["method"], &asked["params"]["methodId"]),
            (&json!("authenticate"), &json!("web"))
        );
        hears(
            &mut talk,
            r#"{"id":"p","method":"elicitation/create",
                "params":{"mode":"url","requestId":5,"url":"https://vendor.test/in"}}"#,
        );
        hears(
            &mut talk,
            r#"{"id":"f","method":"fs/read_text_file","params":{}}"#,
        );
        assert_eq!(told(&mut talk)["error"]["code"], -32601);
        let (id, page) = talk.wants().unwrap();
        assert_eq!(page, "https://vendor.test/in");
        talk.opened(&id, true);
        let said = told(&mut talk);
        assert_eq!(
            (&said["id"], &said["result"]["action"]),
            (&json!("p"), &json!("accept"))
        );
        assert!(!talk.done());
        hears(&mut talk, r#"{"id":5,"result":{}}"#);
        assert!(talk.done() && talk.did() == Some(&Ok(())));
    }

    // One that wants to hear at each start how its person signed in is told it,
    // and asked again; one that says it can is asked to end its sign-in.
    #[test]
    fn a_program_is_told_how_its_person_signed_in_and_asked_to_end_it() {
        let mut talk = Introduction::new("9", Asks::ToOpen(Some("web".into())));
        told(&mut talk);
        hears(&mut talk, CAN);
        assert_eq!(told(&mut talk)["method"], "session/new");
        hears(
            &mut talk,
            r#"{"id":2,"error":{"code":-32000,"message":"sign in"}}"#,
        );
        assert_eq!(told(&mut talk)["method"], "authenticate");
        hears(&mut talk, r#"{"id":3,"result":{}}"#);
        assert_eq!(told(&mut talk)["method"], "session/new");
        hears(&mut talk, r#"{"id":4,"result":{"sessionId":"s"}}"#);
        assert_eq!(talk.did(), Some(&Ok(())));

        let mut talk = Introduction::new("9", Asks::ToSignOut);
        told(&mut talk);
        hears(&mut talk, CAN);
        assert_eq!(told(&mut talk)["method"], "logout");
        hears(&mut talk, r#"{"id":6,"result":{}}"#);
        assert!(talk.done() && talk.did() == Some(&Ok(())));
        let mut talk = Introduction::new("9", Asks::ToSignOut);
        hears(&mut talk, r#"{"id":1,"result":{"protocolVersion":1}}"#);
        assert!(talk.done() && talk.did().is_none(), "it cannot");
    }

    #[test]
    fn one_that_refuses_or_speaks_another_version_is_done_at_once() {
        for answer in [
            r#"{"id":1,"error":{"code":-32603,"message":"broken"}}"#,
            r#"{"id":1,"result":{"protocolVersion":2}}"#,
        ] {
            let mut talk = Introduction::new("9", Asks::ToOpen(None));
            talk.hears(answer.as_bytes());
            assert!(!talk.done(), "not before its line ends");
            talk.hears(b"\n");
            assert!(talk.done() && talk.failed().is_some(), "{answer}");
        }
    }
}
