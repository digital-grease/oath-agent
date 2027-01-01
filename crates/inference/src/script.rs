//! A serialized form for [`ScriptedModel`](crate::scripted::ScriptedModel).
//!
//! The scripted model is what makes agent-loop tests deterministic, whatever the
//! provider. A Rust test builds one in code; anything outside the test binary,
//! the CLI driven by hand or an evaluation fixture, needs the same script as
//! data.
//!
//! **This is a development affordance, not a product surface.** Nothing here is
//! a public contract: it is a fixture format, for the tests and for a person exercising
//! the loop without a live provider.

use oath_core::inference::FinishReason;
use serde::{Deserialize, Serialize};

use crate::contract::InferenceOutputItem;
use crate::error::{Billed, ErrorClass, ProviderError};
use crate::scripted::{ScriptedResponse, ScriptedTurn};

/// A whole script.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScriptFile {
    /// The turns, in the order the model will answer them.
    pub turns: Vec<ScriptedTurnFile>,
    /// The context window the scripted deployment advertises, when a fixture
    /// needs a smaller one than the default.
    ///
    /// An evaluation case uses it to put the context compiler under budget
    /// pressure without a harness change: the window is the model's, so every
    /// variant of the case runs against the same one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_limit: Option<u64>,
    /// Whether the scripted deployment can constrain its output to a schema,
    /// when a fixture needs one that cannot.
    ///
    /// The scripted model can by default. A fixture that sets this to `false`
    /// exercises routing's exclusion and fallback parsing: the capability is
    /// the deployment's, so it is declared here with the rest of what the
    /// deployment advertises.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structured_output: Option<bool>,
    /// The modalities the scripted deployment accepts, when a fixture needs
    /// one that takes an image: text alone by default, as before the field
    /// existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modalities: Option<Vec<oath_core::inference::Modality>>,
    /// Where the scripted deployment serves a call that can wait at half the price, how long it takes
    /// over one, in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub for_less_after_ms: Option<u64>,
}

/// One scripted turn, as data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind", deny_unknown_fields)]
pub enum ScriptedTurnFile {
    /// Produce output and finish.
    Respond {
        /// The normalized output items.
        items: Vec<InferenceOutputItem>,
        /// Why generation stopped.
        #[serde(default = "default_finish_reason")]
        finish_reason: FinishReason,
        /// Whether its provider goes on with it when asked, where it was cut
        /// off: the next turn is then what follows it.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        goes_on: bool,
        /// What its searches of the web found, for a call that may search.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        found: Option<Box<crate::search::Found>>,
    },
    /// Fail with a normalized error class.
    Fail {
        /// Which class.
        class: ErrorClass,
        /// What to say about it.
        message: String,
        /// The provider's retry hint, in milliseconds, if it gave one.
        #[serde(default)]
        retry_after_ms: Option<u64>,
        /// For an overflow, the input tokens the provider counted, if it said.
        #[serde(default)]
        input_tokens: Option<u64>,
        /// What the provider billed: as it reported, nothing, unless the
        /// script says the answer was lost (`UNKNOWN`) or never sent.
        #[serde(default = "reported", skip_serializing_if = "is_reported")]
        billed: Billed,
    },
    /// Stream some output, then fail with a normalized error class: a
    /// provider's stream cut short. Called rather than streamed, it fails at
    /// once, as a whole answer that failed would.
    PartialThenFail {
        /// What is streamed before the failure.
        items: Vec<InferenceOutputItem>,
        /// Which class.
        class: ErrorClass,
        /// What to say about it.
        message: String,
        /// What the provider billed, as for a failure.
        #[serde(default = "reported", skip_serializing_if = "is_reported")]
        billed: Billed,
    },
}

const fn default_finish_reason() -> FinishReason {
    FinishReason::Stop
}

/// A scripted failure's billing unless it says otherwise: as the provider
/// reported, as an error status is.
const fn reported() -> Billed {
    Billed::Reported
}

#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde's skip_serializing_if passes a reference"
)]
fn is_reported(billed: &Billed) -> bool {
    *billed == Billed::Reported
}

impl ScriptFile {
    /// Parse a script.
    ///
    /// # Errors
    ///
    /// Returns the underlying `serde_json` error, which names the offending
    /// field. A script is written by a person, so the error is for a person.
    pub fn parse(json: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(json)
    }

    /// The turns, as the scripted model wants them.
    #[must_use]
    pub fn into_turns(self) -> Vec<ScriptedTurn> {
        self.turns
            .into_iter()
            .map(|turn| match turn {
                ScriptedTurnFile::Respond {
                    items,
                    finish_reason,
                    goes_on,
                    found,
                } => ScriptedResponse {
                    items,
                    finish_reason,
                    usage: oath_core::inference::Usage::default(),
                    provider_state: None,
                    reasoning_state: None,
                    provider_request_id: None,
                    provider_response_id: None,
                    goes_on,
                    found,
                }
                .into_turn(),
                ScriptedTurnFile::Fail {
                    class,
                    message,
                    retry_after_ms,
                    input_tokens,
                    billed,
                } => {
                    let mut error = ProviderError::new(class, message).with_billed(billed);
                    if let Some(ms) = retry_after_ms {
                        error = error.with_retry_after_ms(ms);
                    }
                    if let Some(tokens) = input_tokens {
                        error = error.with_reported_input_tokens(tokens);
                    }
                    ScriptedTurn::Fail(error)
                }
                ScriptedTurnFile::PartialThenFail {
                    items,
                    class,
                    message,
                    billed,
                } => ScriptedTurn::PartialThenFail {
                    partial: Box::new(ScriptedResponse {
                        items,
                        finish_reason: FinishReason::Stop,
                        usage: oath_core::inference::Usage::default(),
                        provider_state: None,
                        reasoning_state: None,
                        provider_request_id: None,
                        provider_response_id: None,
                        goes_on: false,
                        found: None,
                    }),
                    error: ProviderError::new(class, message).with_billed(billed),
                },
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::ToolCall;

    #[test]
    fn a_script_of_a_tool_call_then_an_answer_parses() {
        let json = r#"{
          "turns": [
            {
              "kind": "RESPOND",
              "finish_reason": "TOOL_CALL",
              "items": [
                {
                  "kind": "TOOL_CALL",
                  "call_id": "1",
                  "name": "inspect.file",
                  "arguments": "{\"path\":\"src/lib.rs\"}"
                }
              ]
            },
            {
              "kind": "RESPOND",
              "items": [{ "kind": "ASSISTANT_TEXT", "text": "it subtracts" }]
            }
          ]
        }"#;
        let turns = ScriptFile::parse(json).unwrap().into_turns();
        assert_eq!(turns.len(), 2);
        match &turns[0] {
            ScriptedTurn::Respond(response) => {
                assert_eq!(response.finish_reason, FinishReason::ToolCall);
                assert_eq!(
                    response.items,
                    vec![InferenceOutputItem::ToolCall(ToolCall {
                        call_id: "1".into(),
                        name: "inspect.file".into(),
                        arguments: r#"{"path":"src/lib.rs"}"#.into(),
                    })]
                );
            }
            other => panic!("expected a response, got {other:?}"),
        }
    }

    #[test]
    fn a_failure_turn_carries_its_normalized_class() {
        let json = r#"{"turns":[{"kind":"FAIL","class":"RATE_LIMIT","message":"slow down"}]}"#;
        let turns = ScriptFile::parse(json).unwrap().into_turns();
        match &turns[0] {
            ScriptedTurn::Fail(error) => {
                assert_eq!(error.class, ErrorClass::RateLimit);
                assert!(error.to_string().contains("slow down"));
            }
            other => panic!("expected a failure, got {other:?}"),
        }
    }

    // A scripted failure is billed as an error status is, what the provider
    // reported, unless the script says its answer was lost or never sent.
    #[test]
    fn a_failure_turn_is_billed_as_reported_unless_it_says_otherwise() {
        let json = r#"{"turns":[
            {"kind":"FAIL","class":"RATE_LIMIT","message":"slow down"},
            {"kind":"FAIL","class":"NETWORK","message":"lost","billed":"UNKNOWN"},
            {"kind":"PARTIAL_THEN_FAIL","items":[],"class":"NETWORK","message":"cut",
             "billed":"UNKNOWN"},
            {"kind":"FAIL","class":"NETWORK","message":"refused","billed":"NOT_SENT"}
        ]}"#;
        let billed: Vec<Billed> = ScriptFile::parse(json)
            .unwrap()
            .into_turns()
            .into_iter()
            .map(|turn| match turn {
                ScriptedTurn::Fail(error) | ScriptedTurn::PartialThenFail { error, .. } => {
                    error.billed
                }
                ScriptedTurn::Respond(_) => panic!("a failure was scripted"),
            })
            .collect();
        assert_eq!(
            billed,
            [
                Billed::Reported,
                Billed::Unknown,
                Billed::Unknown,
                Billed::NotSent
            ]
        );
    }

    #[test]
    fn an_unknown_field_is_reported_rather_than_ignored() {
        // A script is hand-written, so a typo must be a loud failure rather
        // than a turn that silently does something else.
        let json = r#"{"turns":[{"kind":"RESPOND","itmes":[]}]}"#;
        let error = ScriptFile::parse(json).unwrap_err();
        assert!(error.to_string().contains("itmes"), "{error}");
    }

    #[test]
    fn a_response_round_trips() {
        let file = ScriptFile {
            turns: vec![ScriptedTurnFile::Respond {
                items: vec![InferenceOutputItem::AssistantText {
                    text: "done".into(),
                }],
                finish_reason: FinishReason::Stop,
                goes_on: false,
                found: None,
            }],
            context_limit: None,
            structured_output: None,
            modalities: None,
            for_less_after_ms: None,
        };
        let json = serde_json::to_string(&file).unwrap();
        assert_eq!(ScriptFile::parse(&json).unwrap(), file);
    }

    #[test]
    fn a_fixture_may_narrow_the_scripted_window_and_an_old_one_need_not_say() {
        // An evaluation case's budget-pressure fixture s window; every script
        // written before the field existed still parses.
        let narrowed = ScriptFile::parse(r#"{"turns":[],"context_limit":8000}"#).unwrap();
        assert_eq!(narrowed.context_limit, Some(8_000));
        assert_eq!(
            ScriptFile::parse(r#"{"turns":[]}"#).unwrap().context_limit,
            None
        );
    }
}
