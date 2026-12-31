//! What came to a turn once one of its answers was given, on each provider's wire: it stands after
//! that answer and what its calls returned, on the person's side, and stays there, so that what
//! was sent before it is sent again as it was.

use oath_core::context::{
    AnsweredCall, ContextAuthority, SemanticContext, SemanticMessage, SemanticRole,
};
use oath_core::ids::{ContextManifestId, InvocationId};
use oath_core::inference::ReasoningIntensity;
use oath_inference::contract::{InferenceRequest, ToolDescriptor};
use serde_json::{Value, json};

use crate::files_sent::{PROVIDERS, adapter, done, path};
use crate::support::Server;

fn said(role: SemanticRole, text: &str) -> SemanticMessage {
    SemanticMessage::text(role, ContextAuthority::ActiveTaskState, text)
}

/// What each call sent is, in order: the opening; a call that was made and answered; what the
/// person said then; an answer that made none; and what they said to that.
fn turn(calls: bool) -> Vec<SemanticMessage> {
    let mut all = vec![
        said(SemanticRole::SystemPolicy, "POLICY"),
        said(SemanticRole::CurrentUser, "FIRST"),
    ];
    if calls {
        all.push(said(SemanticRole::Transcript, "BESIDE").beside(0));
        all.push(
            said(SemanticRole::ToolObservation, "RESULT").answering(AnsweredCall {
                call_id: "call_1".to_owned(),
                tool: "inspect.file".to_owned(),
                arguments: "{}".to_owned(),
                response: 0,
                failed: false,
                place: None,
            }),
        );
        all.push(said(SemanticRole::CurrentUser, "SECOND").after(0));
    }
    all.push(said(SemanticRole::Transcript, "ANSWERED").beside(1));
    all.push(said(SemanticRole::CurrentUser, "THIRD").after(1));
    all
}

/// The parts of `body` a turn is sent in, in order.
fn sent(provider: &str, body: &Value) -> Vec<Value> {
    let at = match provider {
        "anthropic" | "compatible" => "messages",
        _ => "input",
    };
    body[at].as_array().unwrap().clone()
}

/// `part` with nothing of a cache's marks in it, which move as a turn goes on.
fn unmarked(mut part: Value) -> Value {
    fn strip(value: &mut Value) {
        match value {
            Value::Object(fields) => {
                fields.remove("cache_control");
                fields.values_mut().for_each(strip);
            }
            Value::Array(all) => all.iter_mut().for_each(strip),
            _ => {}
        }
    }
    strip(&mut part);
    part
}

async fn bodies(provider: &str, calls: bool) -> Vec<Value> {
    let server = Server::start(done(provider), path(provider)).await;
    let all = turn(calls);
    // Each call of the turn, as it was when each of the person's words had come.
    let ends: Vec<usize> = all
        .iter()
        .enumerate()
        .filter(|(_, message)| message.role == SemanticRole::CurrentUser)
        .map(|(at, _)| at + 1)
        .collect();
    for end in ends {
        let request = InferenceRequest::new(
            InvocationId::generate(),
            SemanticContext::new(ContextManifestId::generate(), all[..end].to_vec()),
            ReasoningIntensity::Off,
        )
        .with_tools(vec![ToolDescriptor {
            name: "inspect.file".into(),
            description: "read a file".into(),
            input_schema: json!({ "type": "object", "properties": {} }),
        }]);
        adapter(provider, &server.url)
            .invoke(request)
            .await
            .unwrap();
    }
    server.requests().into_iter().map(|one| one.body).collect()
}

#[tokio::test]
async fn what_the_person_says_since_stands_after_the_answer_it_followed_and_stays() {
    for provider in PROVIDERS {
        for calls in [true, false] {
            let all = bodies(provider, calls).await;
            let whole = all.last().unwrap();
            let text = whole.to_string();
            let mut at = 0;
            let order: &[&str] = if calls {
                &["FIRST", "BESIDE", "RESULT", "SECOND", "ANSWERED", "THIRD"]
            } else {
                &["FIRST", "ANSWERED", "THIRD"]
            };
            for word in order {
                let found = text[at..]
                    .find(word)
                    .unwrap_or_else(|| panic!("{provider}: {word} is out of place in {text}"));
                at += found;
            }
            // The person's words are theirs on the wire, and never inside a result.
            let last = sent(provider, whole).pop().unwrap();
            match provider {
                "google" => assert_eq!(last["type"], "user_input"),
                _ => assert_eq!(last["role"], "user", "{provider}"),
            }
            assert!(last.to_string().contains("THIRD"), "{provider}: {last}");
            assert!(
                last.to_string().contains("current_user"),
                "{provider}: {last}"
            );
            // Google takes back a call only with the answer it wrote whole, which is not held
            // here, so what precedes it goes in the opening.
            if provider == "google" && calls {
                continue;
            }
            for pair in all.windows(2) {
                let (before, now) = (sent(provider, &pair[0]), sent(provider, &pair[1]));
                assert!(before.len() < now.len(), "{provider}");
                for (one, same) in before.into_iter().zip(now) {
                    assert_eq!(
                        unmarked(one),
                        unmarked(same),
                        "{provider}: what was sent changed"
                    );
                }
            }
        }
    }
}

// An answer nothing is left of, its call and result too large to be sent again, is no message of
// its own: what came after it follows what came before, and no provider is sent an empty one.
#[tokio::test]
async fn words_after_an_answer_nothing_is_left_of_follow_what_came_before() {
    for provider in PROVIDERS {
        let server = Server::start(done(provider), path(provider)).await;
        let messages: Vec<SemanticMessage> = turn(true)
            .into_iter()
            .filter(|message| message.call.is_none() && message.beside.is_none())
            .collect();
        let request = InferenceRequest::new(
            InvocationId::generate(),
            SemanticContext::new(ContextManifestId::generate(), messages),
            ReasoningIntensity::Off,
        )
        .with_tools(vec![ToolDescriptor {
            name: "inspect.file".into(),
            description: "read a file".into(),
            input_schema: json!({ "type": "object", "properties": {} }),
        }]);
        adapter(provider, &server.url)
            .invoke(request)
            .await
            .unwrap();
        let body = server.requests().remove(0).body;
        let text = body.to_string();
        let at = |word: &str| text.find(word).unwrap();
        assert!(at("FIRST") < at("SECOND") && at("SECOND") < at("THIRD"));
        for part in sent(provider, &body) {
            let empty = part["content"].as_array().is_some_and(Vec::is_empty)
                || part["content"].as_str() == Some("");
            assert!(!empty, "{provider}: {part}");
            if provider == "anthropic" {
                assert_eq!(part["role"], "user", "{part}");
            }
        }
    }
}
