//! A root agent's questions to its person (`USER_INPUT`).
//!
//! `person.ask` is the root agent's alone: a child asks its parent with
//! `agents.message`, and a child's question reaching the person would skip
//! its parent. The loop carries it out itself, as it carries out
//! `task.update`: asking needs no capability and has no effect outside the
//! session's own records, so it is not an operation; its record is the
//! [`PersonQuestion`] and its events. The turn then waits durably,
//! `turn.waiting` naming the question, until the person answers with
//! `question.answer`, `oath session answer`, or their next prompt to the
//! session, and goes on with the answer as the call's result.
//!
//! **An answer grants nothing**: the person's words are evidence
//! the agent reads, as a prompt is, and an effect the answer agrees to still
//! needs its grant and, where policy says so, an approval. Nothing here mints,
//! widens or waives authority.

use oath_core::ids::PersonQuestionId;
use oath_core::session::PersonQuestion;
use oath_inference::contract::ToolDescriptor;

/// The tool's name.
pub const TOOL: &str = "person.ask";

/// The longest question, in characters.
///
/// **Provisional**: that it is bounded and inline is settled, and how much is
/// not. Room for a question with its context, well inside the inline bound an
/// event keeps, since the question's words are carried by
/// `session.question.asked`.
pub const MAX_QUESTION_CHARS: usize = 4_000;

/// The most choices one question offers. **Provisional**: a short list a
/// person reads at a glance; a longer one is a question of its own.
pub const MAX_CHOICES: usize = 8;

/// The longest choice, in characters. **Provisional**, as [`MAX_CHOICES`].
pub const MAX_CHOICE_CHARS: usize = 200;

/// The longest answer, in characters.
///
/// **Provisional**: twice a question's bound, since a person may say more
/// than they were asked, and still inline in `session.question.answered`. A
/// prompt longer than this is not taken as an answer; the person is told to
/// answer more briefly.
pub const MAX_ANSWER_CHARS: usize = 8_000;

/// What is recorded as the person's answer where they declined to give one, in the host's words.
pub(crate) const DECLINED: &str = "I would rather not say.";

/// Why a question for a secret is refused, and what is done instead.
const NO_SECRETS: &str = "never ask for a password, a key or a card's number: what a person answers \
                          is kept with the session and sent to its model. A deployment's key is \
                          given with `oath model key set <name>` in a terminal, a server's sign-in \
                          with `oath extension login <name>`, and a file's password is asked for \
                          by itself when they give you the file";

/// Whether `question` asks for the value of a secret: it asks to be given one, and does not go on to
/// say it is of something about it, a form's field or a policy. It reads the words, so one put in a way
/// nobody thought of passes; the tool's description says never to ask.
fn asks_for_a_secret(question: &str) -> bool {
    let plain = question.to_lowercase().replace('\u{2019}', "'");
    plain
        .split(['.', '?', '!', '\n', ';'])
        .any(|sentence| asks_for_one(&sentence.split_whitespace().collect::<Vec<_>>()))
}

/// What a secret is called, whoever's it is.
const SECRETS: [&[&str]; 23] = [
    &["password"],
    &["passphrase"],
    &["passcode"],
    &["credentials"],
    &["api", "key"],
    &["api-key"],
    &["apikey"],
    &["secret", "key"],
    &["private", "key"],
    &["access", "key"],
    &["client", "secret"],
    &["access", "token"],
    &["auth", "token"],
    &["bearer", "token"],
    &["api", "token"],
    &["card", "number"],
    &["card's", "number"],
    &["cvv"],
    &["cvc"],
    &["one-time", "code"],
    &["2fa", "code"],
    &["recovery", "code"],
    &["seed", "phrase"],
];

/// What one is called where it is said to be the person's, and may be anything else elsewhere.
const SECRETS_OF_THEIRS: [&[&str]; 5] = [&["token"], &["key"], &["pin"], &["secret"], &["login"]];

/// The ways of asking to be given a thing; `true` for those that say whose it is.
const ASKS: [(&[&str], bool); 26] = [
    (&["what", "is", "your"], true),
    (&["what's", "your"], true),
    (&["what", "is", "the"], false),
    (&["what's", "the"], false),
    (&["give", "me", "your"], true),
    (&["give", "me"], false),
    (&["send", "me", "your"], true),
    (&["send", "me"], false),
    (&["tell", "me", "your"], true),
    (&["tell", "me"], false),
    (&["paste", "your"], true),
    (&["paste"], false),
    (&["enter", "your"], true),
    (&["enter", "the"], false),
    (&["type", "your"], true),
    (&["provide", "me", "with"], false),
    (&["please", "provide"], false),
    (&["you", "provide"], false),
    (&["provide", "your"], true),
    (&["share", "your"], true),
    (&["share", "the"], false),
    (&["can", "i", "have"], false),
    (&["could", "i", "have"], false),
    (&["i", "need", "your"], true),
    (&["i'll", "need", "your"], true),
    (&["i", "need", "the"], false),
];

/// [`asks_for_a_secret`], of the words of one sentence.
fn asks_for_one(words: &[&str]) -> bool {
    let bare =
        |word: &str| -> String { word.trim_matches(|c: char| !c.is_alphanumeric()).to_owned() };
    let all: Vec<String> = words.iter().map(|word| bare(word)).collect();
    let is = |at: usize, of: &[&str]| {
        (all.get(at..at + of.len())).is_some_and(|here| here.iter().eq(of.iter()))
    };
    let first = all.first().map_or("", String::as_str);
    // "Which password should I use" asks for one; "should the password be shown" for none.
    let to_use = |from: usize| {
        (from..all.len()).any(|at| {
            ["should", "do", "can"]
                .iter()
                .any(|may| is(at, &[may, "i", "use"]))
        })
    };
    // What a secret is called at `at`, by one of `named`: a word in quotes is a name, a column's say, and
    // so is one that another word goes on from.
    let secret = |at: usize, named: &[&[&str]]| {
        named.iter().any(|name| {
            is(at, name)
                && !words[at].starts_with(['`', '"', '\'', '\u{201c}'])
                && its_value_is_meant(words, at + name.len())
        })
    };
    if matches!(first, "which" | "what") {
        let asked =
            (1..all.len().min(5)).any(|at| SECRETS.iter().any(|name| is(at, name)) && to_use(at));
        if asked {
            return true;
        }
    }
    if matches!(
        first,
        "should" | "shall" | "does" | "how" | "do" | "is" | "are" | "would"
    ) {
        return false;
    }
    (0..all.len()).any(|at| {
        ASKS.iter().any(|(asks, theirs)| {
            is(at, asks)
                // What it is asked for stands right behind, within a few words.
                && (at + asks.len()..all.len().min(at + asks.len() + 6)).any(|at| {
                    secret(at, &SECRETS) || (*theirs && secret(at, &SECRETS_OF_THEIRS))
                })
        })
    })
}

/// Whether the secret that ends right before `next` is itself what is asked for: the sentence ends
/// there, or goes on with a word that says what it is for. Any other word makes it a part of a name.
fn its_value_is_meant(words: &[&str], next: usize) -> bool {
    const GOES_ON: [&str; 17] = [
        "for", "to", "of", "so", "please", "and", "here", "you", "that", "in", "on", "from",
        "with", "below", "now", "if", "or",
    ];
    if words[next - 1].ends_with([',', ')', '-']) {
        return true;
    }
    let Some(word) = words.get(next) else {
        return true;
    };
    if word.starts_with(['(', '-', '\u{2014}']) {
        return true;
    }
    // "for: login, or a payment" asks what it is for, and "to be called" what it is called.
    let named = word.ends_with(':') || words.get(next + 1) == Some(&"be");
    GOES_ON.contains(word) && !named
}

/// `person.ask`'s descriptor, offered to a session's root only.
#[must_use]
pub fn descriptor() -> ToolDescriptor {
    ToolDescriptor {
        name: TOOL.into(),
        description: "Ask the person you work for a question, and wait for their answer. Use it \
                      when you cannot go on without them: your turn pauses, holding nothing, \
                      until they answer, and their answer is this call's result. Choices you \
                      offer are suggestions; their words are the answer. An answer authorizes \
                      nothing: an action still needs its permission. Never ask for a password, a \
                      key or a card's number."
            .into(),
        input_schema: serde_json::json!({
            "type": "object",
            "required": ["question"],
            "additionalProperties": false,
            "properties": {
                "question": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": MAX_QUESTION_CHARS
                },
                "choices": {
                    "type": "array",
                    "maxItems": MAX_CHOICES,
                    "items": { "type": "string", "minLength": 1, "maxLength": MAX_CHOICE_CHARS }
                }
            }
        }),
    }
}

/// `person.ask`'s arguments, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AskRequest {
    /// What it asks.
    pub question: String,
    /// The answers it offers.
    pub choices: Vec<String>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    question: String,
    #[serde(default)]
    choices: Vec<String>,
}

impl AskRequest {
    /// Parse and bound a call's arguments.
    ///
    /// # Errors
    ///
    /// Returns what is wrong with them, in words the model reads. A
    /// parser's message is not passed on, since it can quote the value it
    /// choked on.
    pub fn parse(arguments: &str) -> Result<Self, String> {
        let Arguments { question, choices } = serde_json::from_str(arguments)
            .map_err(|_| "person.ask takes a question, with choices if wanted".to_owned())?;
        let question = question.trim().to_owned();
        if question.is_empty() {
            return Err("the question is empty".to_owned());
        }
        if asks_for_a_secret(&question) {
            return Err(NO_SECRETS.to_owned());
        }
        if question.chars().count() > MAX_QUESTION_CHARS {
            return Err(format!(
                "a question is at most {MAX_QUESTION_CHARS} characters"
            ));
        }
        if choices.len() > MAX_CHOICES {
            return Err(format!("a question offers at most {MAX_CHOICES} choices"));
        }
        let choices: Vec<String> = choices.iter().map(|c| c.trim().to_owned()).collect();
        if choices
            .iter()
            .any(|c| c.is_empty() || c.chars().count() > MAX_CHOICE_CHARS)
        {
            return Err(format!(
                "each choice is between 1 and {MAX_CHOICE_CHARS} characters"
            ));
        }
        Ok(Self { question, choices })
    }
}

/// Check a person's answer: not empty, and within [`MAX_ANSWER_CHARS`].
/// Returns it trimmed.
///
/// # Errors
///
/// Returns why it is not taken.
pub fn checked_answer(answer: &str) -> Result<String, String> {
    let answer = answer.trim();
    if answer.is_empty() {
        return Err("the answer is empty".to_owned());
    }
    if answer.chars().count() > MAX_ANSWER_CHARS {
        return Err(format!(
            "an answer is at most {MAX_ANSWER_CHARS} characters; answer more briefly"
        ));
    }
    Ok(answer.to_owned())
}

/// What the asking turn's model is told when it goes on: the answer, as the
/// call's result, and who gave it. The answer is the person's words; it
/// authorizes nothing. One they `declined` is said to be, and is not to be asked another way.
#[must_use]
pub fn answered(question: &PersonQuestion, declined: bool) -> String {
    if declined {
        return format!(
            "the person was asked your question {} and would rather not say. Go on without it, or \
             say what you cannot do; do not ask it another way",
            question.id
        );
    }
    format!(
        "the person ({}) answered your question {}: {}",
        question
            .answered_by
            .map_or_else(|| "unknown".to_owned(), |by| by.to_string()),
        question.id,
        question.answer.as_deref().unwrap_or_default()
    )
}

/// Beside [`answered`], what the person gave with their answer: each file by name, a text's
/// words where there is room, and what is no text looked at by the host. `read` gives a text.
#[must_use]
pub fn answered_with(
    files: &[oath_core::event::GivenFile],
    read: &dyn Fn(oath_core::ids::ArtifactId) -> Option<String>,
) -> String {
    /// What the texts given with one answer may hold in its result; past it one is read as
    /// the artifact it is.
    const WORDS: usize = 16 * 1024;
    let mut room = WORDS;
    let mut out = String::new();
    for file in files {
        let name = oath_core::text::reveal(&file.name);
        let id = file.artifact_id;
        if !file.media_type.starts_with("text/") {
            out.push_str(&format!(
                "\nThey gave {name} with it ({id}), which is looked at for you."
            ));
            continue;
        }
        match read(id).filter(|text| text.len() <= room) {
            Some(text) => {
                room -= text.len();
                out.push_str(&format!(
                    "\nThey gave {name} with it ({id}), which holds, in its words and not \
                     theirs:\n{text}"
                ));
            }
            None => out.push_str(&format!(
                "\nThey gave {name} with it ({id}); read it with artifact.read."
            )),
        }
    }
    out
}

/// The `person.ask` call that asked `question`, as the host read it: its
/// question and the choices it offered, which is what its record keeps of
/// the call, the call's own text not being recorded. Sent with the answer
/// as their pair.
#[must_use]
pub fn asked_arguments(question: &PersonQuestion) -> String {
    let mut arguments = serde_json::Map::new();
    arguments.insert(
        "question".to_owned(),
        serde_json::Value::String(question.question.clone()),
    );
    if !question.choices.is_empty() {
        arguments.insert(
            "choices".to_owned(),
            serde_json::Value::from(question.choices.clone()),
        );
    }
    serde_json::Value::Object(arguments).to_string()
}

/// How a question reads in the conversation an agent's later turns are
/// shown: the agent's words to its person.
#[must_use]
pub fn as_asked(question_id: PersonQuestionId, question: &str, choices: &[String]) -> String {
    if choices.is_empty() {
        format!("[asked the person, question {question_id}] {question}")
    } else {
        format!(
            "[asked the person, question {question_id}] {question} (choices offered: {})",
            choices.join("; ")
        )
    }
}

/// How an answer reads in that conversation: the person's words.
#[must_use]
pub fn as_answered(question_id: PersonQuestionId, answer: &str) -> String {
    format!("[answering question {question_id}] {answer}")
}

/// Withdraw `question_id` if it is still pending, with
/// `session.question.withdrawn`, as `by` and caused by `caused_by`: its turn
/// ended, or its session is closing, archived or deleted. Returns the
/// withdrawal's event, or `None` for a question no longer pending, which an
/// answer or another withdrawal ended first.
///
/// # Errors
///
/// Returns the store's error.
pub(crate) fn withdraw(
    writer: &oath_store::EventWriter,
    clock: &dyn oath_core::time::Clock,
    by: oath_core::ids::PrincipalId,
    question_id: PersonQuestionId,
    caused_by: Option<oath_core::ids::EventId>,
) -> crate::error::RuntimeResult<Option<oath_core::ids::EventId>> {
    use oath_core::event::{DomainEvent, NewEvent, PersonQuestionWithdrawn, StreamRef};
    let Some(question) =
        oath_store::repository::person_question::get(&writer.database().reader()?, question_id)?
    else {
        return Ok(None);
    };
    if question.status != oath_core::session::PersonQuestionStatus::Pending {
        return Ok(None);
    }
    let mut event = NewEvent::builder(
        StreamRef::session(question.session_id),
        clock.now(),
        DomainEvent::PersonQuestionWithdrawn(PersonQuestionWithdrawn { question_id }),
    )
    .principal(by)
    .session(question.session_id)
    .task(question.task_id)
    .agent(question.agent_id);
    if let Some(cause) = caused_by {
        event = event.caused_by(cause);
    }
    match writer.commit(
        event.build(),
        vec![oath_store::StateMutation::WithdrawPersonQuestion { question_id }],
    ) {
        Ok(withdrawn) => Ok(Some(withdrawn.id)),
        // Answered or withdrawn between the read and the commit.
        Err(oath_store::StoreError::InvalidTransition { .. }) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A question for a secret is refused, which its answer would send to a model; one about a secret is
    // a question as any other.
    #[test]
    fn a_question_for_a_secret_is_refused_and_one_about_one_is_not() {
        for asks in [
            "What is your GitHub password?",
            "Please paste the API key for the staging server.",
            "I need access. Can you give me your access token?",
            "What\u{2019}s the passphrase of the key file?",
            "Enter your card number to go on",
            "Enter your credit card's number",
            "Give me the API key you use for staging, please",
            "What is the password (I need it for the import)?",
            "What is your GitHub token?",
            "What is your OpenAI key?",
            "What is your PIN?",
            "Could you provide me with the database password?",
            "I need your password to go on.",
            "Which password should I use to log in to staging?",
            "Paste your bearer token here",
            "Tell me your AWS credentials",
        ] {
            assert!(asks_for_a_secret(asks), "{asks}");
        }
        for about in [
            "Should the password field be required?",
            "What is the password policy you want: 8 or 12 characters?",
            "Which database holds the access tokens?",
            "Shall I rotate the API key's name in the config?",
            "What is the API key name in your vault?",
            "What is the access token's lifetime to be?",
            "Should users paste the API key in the box, or read it from a file?",
            "How do I give the password to the tests?",
            "What is the `password` column for: hashes or plain text?",
            "What is the API key to be called in the environment: API_KEY or OPENAI_KEY?",
            "What is the one-time code for: login, or confirming a payment?",
            "What is your key concern about the design?",
            "What is the token limit you want?",
            "Which key should the table be sorted by?",
            "Which branch should I use?",
            "What is your login page's address?",
        ] {
            assert!(!asks_for_a_secret(about), "{about}");
        }
    }

    #[test]
    fn a_question_and_its_choices_are_bounded_and_trimmed() {
        // The question and the choices are bounded and inline.
        let asked = AskRequest::parse(r#"{"question":"  which?  ","choices":[" a ","b"]}"#)
            .expect("a question with choices");
        assert_eq!(asked.question, "which?");
        assert_eq!(asked.choices, vec!["a".to_owned(), "b".to_owned()]);
        assert!(AskRequest::parse(r#"{"question":"   "}"#).is_err());
        let long = "x".repeat(MAX_QUESTION_CHARS + 1);
        assert!(AskRequest::parse(&format!(r#"{{"question":"{long}"}}"#)).is_err());
        let many: Vec<String> = (0..=MAX_CHOICES).map(|i| format!("\"{i}\"")).collect();
        assert!(
            AskRequest::parse(&format!(
                r#"{{"question":"q","choices":[{}]}}"#,
                many.join(",")
            ))
            .is_err()
        );
        assert!(AskRequest::parse(r#"{"question":"q","choices":[""]}"#).is_err());
        assert!(
            AskRequest::parse(r#"{"question":"q","grant":"filesystem.write"}"#).is_err(),
            "nothing beside the question and its choices is taken"
        );
    }

    #[test]
    fn an_answer_is_bounded_and_never_empty() {
        assert_eq!(checked_answer("  yes  ").unwrap(), "yes");
        assert!(checked_answer("  ").is_err());
        assert!(checked_answer(&"y".repeat(MAX_ANSWER_CHARS + 1)).is_err());
        assert!(checked_answer(&"y".repeat(MAX_ANSWER_CHARS)).is_ok());
    }
}
