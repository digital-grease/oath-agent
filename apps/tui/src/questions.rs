//! The questions a session waits on its person for, as a client follows
//! them: its approvals, its agent's questions and its calls waiting for a
//! sign-in, from the snapshot an attach gives and the frames that follow,
//! oldest first.
//!
//! The line shell's loop reads it to answer `:a` and `:answer`, the
//! full-screen client's panel to list and answer them. It is a view, never
//! a record: what the host holds decides, and a question the host no longer
//! holds leaves it with the frame that says so.

use oath_core::ids::{ApprovalRequestId, ExtensionId, OperationId, PersonQuestionId, TurnId};
use oath_protocol::dto::{ApprovalAnswer, ApprovalReach, SessionSnapshot};
use oath_protocol::envelope::EventFrame;
use oath_protocol::event_name::PublicEvent;

/// A pending approval, as the panel shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approval {
    /// What `approval.resolve` names.
    pub id: ApprovalRequestId,
    /// The capability asked for, in its textual form.
    pub capability: String,
    /// What it would apply to, described.
    pub resource: String,
    /// Why it is asked for.
    pub reason: String,
    /// What each answer it offers reaches; empty where the host did not
    /// say, and then `deny` alone is offered.
    pub reach: Vec<ApprovalReach>,
    /// The answer this client sent, until the host's frame removes it.
    pub sent: Option<ApprovalAnswer>,
}

/// The root agent's question to its person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    /// What `question.answer` names.
    pub id: PersonQuestionId,
    /// What it asked.
    pub question: String,
    /// The answers it offered.
    pub choices: Vec<String>,
    /// Whether this client sent an answer, until the host's frame
    /// removes it.
    pub sent: bool,
}

/// A call waiting for its person to sign in to a remote MCP server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignIn {
    /// The integration, which `:signin` and `:decline` name.
    pub integration_id: ExtensionId,
    /// Its configured name, where the snapshot gave it.
    pub integration: Option<String>,
    /// The waiting call's operation.
    pub operation_id: Option<OperationId>,
    /// The waiting call's tool.
    pub tool: Option<String>,
    /// The turn that waits.
    pub turn_id: Option<TurnId>,
}

/// One question waiting for the person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Question {
    /// An approval.
    Approval(Approval),
    /// The agent's question.
    Asked(Asked),
    /// A sign-in.
    SignIn(SignIn),
}

/// Every question a session waits on its person for, oldest first.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Questions {
    /// The questions, oldest first.
    pub items: Vec<Question>,
}

impl Questions {
    /// The session's questions as a snapshot gives them, in place of
    /// those followed before: approvals and questions by when they were
    /// raised, then the sign-ins.
    pub fn from_snapshot(&mut self, snapshot: &SessionSnapshot) {
        let mut raised: Vec<(oath_core::time::Timestamp, Question)> = Vec::new();
        for pending in &snapshot.pending_approvals {
            raised.push((
                pending.created_at,
                Question::Approval(Approval {
                    id: pending.approval_id,
                    capability: pending.capability.clone(),
                    resource: pending.resource.clone(),
                    reason: pending.reason.clone(),
                    reach: pending.reach.clone(),
                    sent: None,
                }),
            ));
        }
        for asked in &snapshot.pending_questions {
            raised.push((
                asked.asked_at,
                Question::Asked(Asked {
                    id: asked.question_id,
                    question: asked.question.clone(),
                    choices: asked.choices.clone(),
                    sent: false,
                }),
            ));
        }
        raised.sort_by_key(|(at, _)| *at);
        self.items = raised.into_iter().map(|(_, question)| question).collect();
        for pending in &snapshot.pending_sign_ins {
            self.items.push(Question::SignIn(SignIn {
                integration_id: pending.integration_id,
                integration: Some(pending.integration.clone()),
                operation_id: Some(pending.operation_id),
                tool: Some(pending.tool.clone()),
                turn_id: Some(pending.turn_id),
            }));
        }
    }

    /// What `frame` changes: a question raised is added at the end, one
    /// the host ended is removed. Returns whether a question arrived.
    pub fn frame(&mut self, frame: &EventFrame) -> bool {
        let field = |name: &str| frame.data.get(name);
        let text = |name: &str| {
            field(name)
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        match frame.event {
            PublicEvent::ApprovalRequested => {
                let Some(id) = parsed(frame, "approval_id") else {
                    return false;
                };
                if self.approval(id).is_some() {
                    return false;
                }
                self.items.push(Question::Approval(Approval {
                    id,
                    capability: text("capability"),
                    resource: text("resource"),
                    reason: text("reason"),
                    // Absent, or unreadable, is no reach at all: `deny`
                    // alone is then offered.
                    reach: parsed(frame, "reach").unwrap_or_default(),
                    sent: None,
                }));
                true
            }
            PublicEvent::ApprovalGranted
            | PublicEvent::ApprovalDenied
            | PublicEvent::ApprovalExpired
            | PublicEvent::ApprovalCancelled => {
                let id: Option<ApprovalRequestId> = parsed(frame, "approval_id");
                self.items
                    .retain(|q| !matches!(q, Question::Approval(a) if Some(a.id) == id));
                false
            }
            PublicEvent::PersonQuestionAsked => {
                let Some(id) = parsed(frame, "question_id") else {
                    return false;
                };
                if self.asked(id).is_some() {
                    return false;
                }
                self.items.push(Question::Asked(Asked {
                    id,
                    question: text("question"),
                    choices: parsed(frame, "choices").unwrap_or_default(),
                    sent: false,
                }));
                true
            }
            PublicEvent::PersonQuestionAnswered | PublicEvent::PersonQuestionWithdrawn => {
                let id: Option<PersonQuestionId> = parsed(frame, "question_id");
                self.items
                    .retain(|q| !matches!(q, Question::Asked(a) if Some(a.id) == id));
                false
            }
            PublicEvent::IntegrationSignInRequested => {
                let Some(integration_id) = parsed(frame, "integration_id") else {
                    return false;
                };
                let operation_id: Option<OperationId> = parsed(frame, "operation_id");
                if self.items.iter().any(|q| {
                    matches!(q, Question::SignIn(s) if s.operation_id == operation_id
                        && s.integration_id == integration_id)
                }) {
                    return false;
                }
                self.items.push(Question::SignIn(SignIn {
                    integration_id,
                    integration: None,
                    operation_id,
                    tool: field("tool")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned),
                    turn_id: parsed(frame, "turn_id"),
                }));
                true
            }
            PublicEvent::IntegrationSignInDeclined => {
                let integration: Option<ExtensionId> = parsed(frame, "integration_id");
                self.items.retain(
                    |q| !matches!(q, Question::SignIn(s) if Some(s.integration_id) == integration),
                );
                false
            }
            // A sign-in's call that ended, or its turn ending other than
            // by waiting, takes it down.
            PublicEvent::OperationCompleted
            | PublicEvent::OperationFailed
            | PublicEvent::OperationCancelled => {
                let operation: Option<OperationId> = parsed(frame, "operation_id");
                self.items.retain(|q| {
                    !matches!(q, Question::SignIn(s) if s.operation_id.is_some() && s.operation_id == operation)
                });
                false
            }
            PublicEvent::TurnCompleted => {
                if text("outcome") != "WAITING" {
                    let turn: Option<TurnId> = parsed(frame, "turn_id").or(frame.turn_id);
                    self.items.retain(|q| {
                        !matches!(q, Question::SignIn(s) if s.turn_id.is_some() && s.turn_id == turn)
                    });
                }
                false
            }
            _ => false,
        }
    }

    /// The approval `id`, if it waits.
    #[must_use]
    pub fn approval(&self, id: ApprovalRequestId) -> Option<&Approval> {
        self.items.iter().find_map(|q| match q {
            Question::Approval(a) if a.id == id => Some(a),
            _ => None,
        })
    }

    /// The question `id`, if it waits.
    #[must_use]
    pub fn asked(&self, id: PersonQuestionId) -> Option<&Asked> {
        self.items.iter().find_map(|q| match q {
            Question::Asked(a) if a.id == id => Some(a),
            _ => None,
        })
    }

    /// The approvals waiting, oldest first.
    pub fn approvals(&self) -> impl Iterator<Item = &Approval> {
        self.items.iter().filter_map(|q| match q {
            Question::Approval(a) => Some(a),
            _ => None,
        })
    }

    /// The questions waiting, oldest first.
    pub fn asked_all(&self) -> impl Iterator<Item = &Asked> {
        self.items.iter().filter_map(|q| match q {
            Question::Asked(a) => Some(a),
            _ => None,
        })
    }

    /// Whether an approval or the agent's question waits, for a title that
    /// says so.
    #[must_use]
    pub fn hold_up(&self) -> bool {
        self.items
            .iter()
            .any(|q| matches!(q, Question::Approval(_) | Question::Asked(_)))
    }

    /// Whether the agent's question waits, which words typed for something
    /// else must not answer. An approval is never answered by words.
    #[must_use]
    pub fn waiting(&self) -> bool {
        self.asked_all().next().is_some()
    }

    /// Mark the approval `id` as answered `answer` by this client.
    pub fn sent_approval(&mut self, id: ApprovalRequestId, answer: ApprovalAnswer) {
        for q in &mut self.items {
            if let Question::Approval(a) = q
                && a.id == id
            {
                a.sent = Some(answer);
            }
        }
    }

    /// Mark the question `id` as answered by this client.
    pub fn sent_asked(&mut self, id: PersonQuestionId) {
        for q in &mut self.items {
            if let Question::Asked(a) = q
                && a.id == id
            {
                a.sent = true;
            }
        }
    }
}

/// `frame`'s field `name`, read as a `T`.
fn parsed<T: serde::de::DeserializeOwned>(frame: &EventFrame, name: &str) -> Option<T> {
    frame
        .data
        .get(name)
        .and_then(|value| serde_json::from_value(value.clone()).ok())
}

/// The one waiting approval `written` names: whole, or by six or more of
/// its last digits, or the oldest when it names none; an approval named whole
/// that this client has not seen is taken as named, for the host to judge. Why
/// not, otherwise: none waiting, none named, or more than one.
///
/// # Errors
///
/// What the person is told when no single approval is named.
pub fn approval_named(
    questions: &Questions,
    written: Option<&str>,
) -> Result<ApprovalRequestId, String> {
    use oath_core::ids::{WrittenId, short_form};
    let Some(written) = written else {
        return questions
            .approvals()
            .next()
            .map(|a| a.id)
            .ok_or_else(|| "no approval waits".to_owned());
    };
    let reference = WrittenId::parse::<ApprovalRequestId>(written)
        .ok_or_else(|| format!("`{}` names no approval", oath_core::text::reveal(written)))?;
    let found: Vec<ApprovalRequestId> = questions
        .approvals()
        .map(|a| a.id)
        .filter(|id| reference.matches(id))
        .collect();
    match (found.as_slice(), reference.whole::<ApprovalRequestId>()) {
        ([one], _) => Ok(*one),
        ([], Some(whole)) => Ok(whole),
        ([], None) => Err(format!(
            "no waiting approval ends {}",
            oath_core::text::reveal(written)
        )),
        (many, _) => Err(format!(
            "{} names more than one approval: {}",
            oath_core::text::reveal(written),
            many.iter().map(short_form).collect::<Vec<_>>().join(", ")
        )),
    }
}

/// The one waiting question `written` names, as [`approval_named`] names
/// an approval, though never the oldest unnamed: an answer is words for
/// one question, named.
///
/// # Errors
///
/// What the person is told when no single question is named.
pub fn asked_named(questions: &Questions, written: &str) -> Result<PersonQuestionId, String> {
    use oath_core::ids::{WrittenId, short_form};
    let reference = WrittenId::parse::<PersonQuestionId>(written)
        .ok_or_else(|| format!("`{}` names no question", oath_core::text::reveal(written)))?;
    let found: Vec<PersonQuestionId> = questions
        .asked_all()
        .map(|a| a.id)
        .filter(|id| reference.matches(id))
        .collect();
    match (found.as_slice(), reference.whole::<PersonQuestionId>()) {
        ([one], _) => Ok(*one),
        ([], Some(whole)) => Ok(whole),
        ([], None) => Err(format!(
            "no waiting question ends {}",
            oath_core::text::reveal(written)
        )),
        (many, _) => Err(format!(
            "{} names more than one question: {}",
            oath_core::text::reveal(written),
            many.iter().map(short_form).collect::<Vec<_>>().join(", ")
        )),
    }
}
