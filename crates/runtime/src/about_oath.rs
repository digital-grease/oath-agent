//! What a session's own agent can tell its person of oath itself.
//!
//! [`descriptor`] is one tool, `oath`, offered to a session's own agent and to no other. It
//! reads four things, all of them here and none of them asked of anybody:
//!
//! - `guide`: the guide this build has ([`crate::guide`]), a page, a part of one, or where
//!   words are said;
//! - `settings`: what holds in this session and why: each setting of [`crate::options`]' table
//!   that matches, what it does and takes, its value as the host holds it, what set it, what a
//!   file says that is not taken up, and what a session has of its own;
//! - `refused`: what was refused in this session, by the decision that refused it;
//! - `machine`: what `oath doctor` finds of this machine, in the form it has for showing others.
//!
//! It changes nothing. What it says is the host's own words, not a file's or a stranger's,
//! but for the values a person set, each cut and with nothing in it hidden. A value the table
//! says is not shown ([`Seen::ThatItIsSet`]) is said to be set and no more: whoever
//! serves the model reads whatever an agent is told.
//!
//! Each call is an operation, authorized by `settings.read` through the broker and checked
//! again here.

use std::fmt::Write as _;
use std::path::Path;
use std::sync::Arc;

use oath_core::capability::{DenialReason, PolicyEffect};
use oath_core::config_error::ConfigLayer;
use oath_core::event::{DomainEvent, EventEnvelope};
use oath_core::session::Session;
use oath_execution::capability::settings::require_read;
use oath_execution::{Authorization, CapabilityError};
use oath_inference::contract::ToolDescriptor;
use oath_store::{Database, EventStore};
use serde::Deserialize;

use crate::effective::{FileKind, Shared, ValueSource, Watch};

use crate::options::{self, Offered, Place};
use crate::whose::Seen;
use crate::{guide, person_files};

/// The tool's name.
pub const TOOL: &str = "oath";

/// The most places of the guide one search shows. **Provisional**: each is an opening of a
/// paragraph, enough to choose a page by.
const MOST_PLACES: usize = 6;

/// The most settings shown whole, and by their name and value alone. Both **Provisional**.
const MOST_WHOLE: usize = 8;
const MOST_NAMED: usize = 60;

/// The most refusals shown, the latest first. **Provisional.**
const MOST_REFUSED: usize = 8;

/// The most of one value shown, in characters. **Provisional.**
const MOST_OF_A_VALUE: usize = 200;

/// A call of `oath`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// What to read.
    pub read: Read,
    /// What of it.
    #[serde(default)]
    pub about: String,
}

/// What a call reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Read {
    /// The guide.
    Guide,
    /// What holds, and why.
    Settings,
    /// What was refused, and why.
    Refused,
    /// What is wrong with the machine for it.
    Machine,
}

impl Request {
    /// `arguments` as a call.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::InvalidArguments`] for anything else.
    pub fn parse(arguments: &str) -> Result<Self, CapabilityError> {
        serde_json::from_str(arguments).map_err(|e| CapabilityError::InvalidArguments {
            detail: e.to_string(),
        })
    }
}

/// The tool's descriptor, the same in every session.
#[must_use]
pub fn descriptor() -> ToolDescriptor {
    ToolDescriptor {
        name: TOOL.into(),
        description: "What oath, the program you run in, is and how it is set up here: for what \
                      your person asks of oath, never for their project. `guide` is its guide; \
                      `settings` what holds in this session and why; `refused` why something \
                      was refused; `machine` what oath lacks on this machine. It changes nothing."
            .into(),
        input_schema: serde_json::json!({
            "type": "object", "required": ["read"], "additionalProperties": false,
            "properties": {
                "read": { "type": "string", "enum": ["guide", "settings", "refused", "machine"] },
                "about": {
                    "type": "string",
                    "description": "A guide page (`shell`, `shell#themes`), a setting's key, or \
                                    words to look for. Leave out for an overview."
                }
            }
        }),
    }
}

/// What the tool reads from.
#[derive(Debug, Clone)]
pub struct AboutOath {
    /// The person's configuration as the host holds it; none for a host given none.
    pub(crate) files: Option<Shared>,
    /// The store, for a session's own and a rule's file.
    pub(crate) db: Arc<Database>,
    /// The ledger, for what was refused.
    pub(crate) events: Arc<dyn EventStore>,
    /// Where the deployments and what they are given access by are declared.
    pub(crate) directories: oath_extensions::ExtensionDirectories,
    /// What the host goes by.
    pub(crate) held: crate::held::Held,
}

/// An answer: what the model reads, and the same as a value.
type Answer = Result<(String, serde_json::Value), CapabilityError>;

impl AboutOath {
    /// Carry `request` out under `authorization`, which must cover `settings.read`.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::NotAuthorized`] when the authorization does not cover it, and
    /// [`CapabilityError::NotFound`] for a page or a setting there is none of.
    pub async fn run_tool(&self, authorization: &Authorization, request: &Request) -> Answer {
        require_read(authorization)?;
        let about = request.about.trim();
        let session = authorization.context().session_id;
        match request.read {
            Read::Guide => read_guide(about),
            Read::Settings => {
                let session = {
                    let reader = self.db.reader()?;
                    oath_store::repository::session::get(&reader, session)?
                };
                let Some(files) = &self.files else {
                    return Err(CapabilityError::UnsupportedOperation {
                        detail: "this host was given no configuration files to read".to_owned(),
                    });
                };
                let mut watch = files.lock();
                watch.look();
                read_settings(&watch, session.as_ref(), about)
            }
            Read::Refused => {
                let all = self.events.read_history(session, None, None)?;
                let own = crate::situation::own_events(&all, authorization.context().agent_id);
                self.read_refused(&own, about)
            }
            Read::Machine => Ok(self.read_machine().await),
        }
    }

    /// What was refused among `events`, the latest first, that `about` speaks of, or all.
    fn read_refused(&self, events: &[EventEnvelope], about: &str) -> Answer {
        let mut found: Vec<Refused> = events.iter().rev().filter_map(Refused::of).collect();
        if !about.is_empty() {
            let texts: Vec<Vec<String>> = found
                .iter()
                .map(|one| guide::words(&format!("{} {}", one.what, one.why)))
                .collect();
            let mut scores = guide::how_said(about, &texts).into_iter();
            found.retain(|_| scores.next().is_some_and(|score| score > 0.0));
        }
        if found.is_empty() {
            let of = if about.is_empty() {
                String::new()
            } else {
                format!(" that speaks of `{}`", plain(about))
            };
            return Ok((
                format!(
                    "Nothing was refused in this session{of}. Two things look like it and are \
                     recorded nowhere: a command that names no site in its `grants` has no \
                     network at all, so every name fails to resolve; and a file or program its \
                     sandbox does not show is simply not there to it. The guide's `sandbox` page \
                     says what one shows."
                ),
                serde_json::json!({ "refused": [] }),
            ));
        }
        let more = found.len().saturating_sub(MOST_REFUSED);
        found.truncate(MOST_REFUSED);
        let reader = self.db.reader()?;
        let mut text = String::new();
        let mut values = Vec::new();
        for one in &found {
            let mut why = one.why.clone();
            if let Some(DenialReason::PolicyDenied { rule_id }) = &one.reason
                && let Some(rule) = oath_store::repository::policy::get(&reader, *rule_id)?
            {
                let effect = match rule.effect {
                    PolicyEffect::Deny => "denies it",
                    _ => "decides it",
                };
                let _ = match &rule.provenance {
                    Some(file) => write!(why, ": a rule in {} {effect}", homely(Path::new(file))),
                    None => write!(
                        why,
                        ": a rule made from an answer of your person's {effect}"
                    ),
                };
            }
            if matches!(one.reason, Some(DenialReason::NoMatchingGrant)) {
                let listed = &self.held.now().granted;
                let _ = if (one.capability.as_ref()).is_some_and(|asked| listed.contains(asked)) {
                    write!(why, ", though agents here hold it: not for this")
                } else {
                    write!(
                        why,
                        ": what agents here may do is `grants.default`, and a policy file can \
                         allow it or have your person asked"
                    )
                };
            }
            let _ = writeln!(text, "{} {}\n  {why}", one.at, one.what);
            values.push(serde_json::json!({ "at": one.at, "what": one.what, "why": why }));
        }
        if more > 0 {
            let _ = writeln!(text, "and {more} earlier; `about` narrows it");
        }
        text.push_str(
            "Tell your person which it was. Do not look for another way to do what was refused.",
        );
        Ok((text, serde_json::json!({ "refused": values, "more": more })))
    }

    /// What the machine lacks for oath, as `oath doctor --redact` would say it.
    async fn read_machine(&self) -> (String, serde_json::Value) {
        use crate::doctor::environment::{self, Redaction, ThisMachine};
        let held = self.held.now();
        let mut found = environment::check(&ThisMachine, None).await;
        found.extend(environment::credential_sources(&self.directories));
        found.extend(environment::undeclared(&self.directories));
        found.extend(environment::searching(&self.directories, &held.search));
        found.extend(environment::browser(&held.browser));
        let folders: Vec<String> = (self.db.reader().ok())
            .and_then(|reader| oath_store::repository::workspace::root_paths(&reader).ok())
            .unwrap_or_default();
        let redaction = Redaction::new(folders, std::env::var_os("HOME").map(Into::into));
        if found.is_empty() {
            return (
                "Nothing is wrong with this machine for oath. `oath doctor` in a terminal also \
                 checks what oath has stored, which needs the daemon stopped."
                    .to_owned(),
                serde_json::json!({ "findings": [] }),
            );
        }
        let mut text = String::new();
        let mut values = Vec::new();
        for one in &found {
            let (subject, detail) = (redaction.text(&one.subject), redaction.text(&one.detail));
            let fix = one.fix.as_deref().map(|fix| redaction.text(fix));
            let _ = writeln!(text, "{} ({subject}): {detail}", one.kind.label());
            if let Some(fix) = &fix {
                let _ = writeln!(text, "  to mend it: {fix}");
            }
            values.push(serde_json::json!({
                "kind": one.kind.label(), "subject": subject, "detail": detail, "fix": fix,
            }));
        }
        text.push_str(
            "`oath doctor` says the same in a terminal, and checks what oath has stored.",
        );
        (text, serde_json::json!({ "findings": values }))
    }
}

/// One refusal, in words.
struct Refused {
    at: String,
    what: String,
    why: String,
    reason: Option<DenialReason>,
    capability: Option<oath_core::capability::Capability>,
}

impl Refused {
    fn of(event: &EventEnvelope) -> Option<Self> {
        use oath_core::egress::EgressDenialReason as Egress;
        use oath_core::sandbox::SandboxDenialReason as Sandbox;
        let (what, why, reason, capability) = match &event.payload {
            DomainEvent::CapabilityDenied(denied) => (
                format!(
                    "{}, for {}",
                    denied.capability,
                    plain(&oath_execution::denial::describe_resource(
                        &denied.resource_scope
                    ))
                ),
                denied.reason.to_string(),
                Some(denied.reason.clone()),
                Some(denied.capability.clone()),
            ),
            DomainEvent::SandboxDenied(denied) => (
                "a command's sandbox".to_owned(),
                match denied.reason {
                    Sandbox::BackendUnavailable => {
                        "bubblewrap is not installed or does not run: `machine` says more"
                    }
                    Sandbox::BackendFailed => "the sandbox could not be made: `machine` says more",
                    Sandbox::RestrictionUnavailable => {
                        "this machine cannot hold something the sandbox must: `machine` says more"
                    }
                }
                .to_owned(),
                None,
                None,
            ),
            DomainEvent::EgressDenied(denied) => (
                if denied.host.is_empty() {
                    "a command's request to the network".to_owned()
                } else {
                    format!(
                        "a command's request to {}:{}",
                        plain(&denied.host),
                        denied.port
                    )
                },
                match denied.reason {
                    Egress::NotGranted => {
                        "the command was given no way there: name `network.connect` and the \
                         site in the command's `grants`, and your person is asked"
                    }
                    Egress::AddressRefused => {
                        "it is an address of this machine or of your person's own network, which \
                         a command reaches only where they said yes to that machine"
                    }
                    Egress::NotResolved => "no address was found for that name",
                    Egress::ProtocolRefused => {
                        "only HTTP and HTTPS through the proxy leave a sandbox"
                    }
                    Egress::LimitReached => {
                        "the command reached the limit on what one may open or send"
                    }
                    Egress::StandInElsewhere => {
                        "it held a stand-in for a secret somewhere other than where that secret \
                         may be sent"
                    }
                    Egress::StandInRevoked => {
                        "the secret it held a stand-in for may no longer be sent there"
                    }
                    Egress::ServerNotVerified => {
                        "the server showed no certificate this system trusts for that name"
                    }
                }
                .to_owned(),
                None,
                None,
            ),
            _ => return None,
        };
        Some(Self {
            at: event.recorded_at.to_string(),
            what,
            why,
            reason,
            capability,
        })
    }
}

/// `text` in pieces that each fit one answer, cut between paragraphs and never within a block of
/// code that fits one.
fn in_pieces(text: &str) -> Vec<&str> {
    // What is said beside a piece fits too.
    const MOST: usize = crate::tools::MAX_FILE_OBSERVATION_BYTES - 256;
    let (mut pieces, mut rest) = (Vec::new(), text);
    while rest.len() > MOST {
        let (mut at, mut cut, mut fenced) = (0, 0, false);
        for line in rest.split_inclusive('\n') {
            if at + line.len() > MOST {
                break;
            }
            at += line.len();
            if line.trim_start().starts_with("```") {
                fenced = !fenced;
            }
            if !fenced && line.trim().is_empty() {
                cut = at;
            }
        }
        // A block that fits none is cut at a line, and a line at a character.
        let cut = [cut, at, rest.floor_char_boundary(MOST)]
            .into_iter()
            .find(|cut| *cut > 0)
            .unwrap_or(rest.len());
        let (piece, after) = rest.split_at(cut);
        pieces.push(piece);
        rest = after;
    }
    pieces.push(rest);
    pieces
}

/// The piece `nth` of `text`, which is asked for by `name`, and how the next is.
fn piece_of(text: &str, name: &str, nth: usize) -> Answer {
    let pieces = in_pieces(text);
    let Some(piece) = nth.checked_sub(1).and_then(|at| pieces.get(at)) else {
        return Err(CapabilityError::NotFound {
            detail: format!("`{name}` is read in {} pieces", pieces.len()),
        });
    };
    let mut said = (*piece).to_owned();
    if nth < pieces.len() {
        let next = nth + 1;
        let _ = write!(
            said,
            "\nThat is {nth} of {}: `about` `{name}:{next}` reads on.",
            pieces.len()
        );
    }
    Ok((
        said,
        serde_json::json!({ "at": name, "piece": nth, "of": pieces.len() }),
    ))
}

/// The page, the part of one or the places `about` asks for.
fn read_guide(about: &str) -> Answer {
    // `shell#keys:2` is the second piece of one longer than an answer.
    let (asked, nth) = about
        .rsplit_once(':')
        .and_then(|(asked, nth)| Some((asked, nth.parse::<usize>().ok()?)))
        .unwrap_or((about, 1));
    let (name, part) = asked.split_once('#').unwrap_or((asked, ""));
    if about.is_empty() {
        let mut text = "The guide's pages:\n".to_owned();
        let written = || {
            (guide::pages().iter())
                .filter(|page| page.name != guide::INDEX && !page.name.contains('/'))
        };
        for page in written() {
            let _ = writeln!(text, "- `{}`: {}", page.name, page.title);
        }
        text.push_str("`about` a page's name reads it, and words find where they are said.");
        let pages: Vec<_> = written()
            .map(|page| serde_json::json!({ "page": page.name, "title": page.title }))
            .collect();
        return Ok((text, serde_json::json!({ "pages": pages })));
    }
    // A page is asked for by its name alone; anything longer is words.
    let page = (!name.contains(char::is_whitespace))
        .then(|| guide::find_page(name))
        .flatten();
    let Some(page) = page else {
        return find_in_guide(about);
    };
    let link = |to: &str| format!("the guide's `{to}`");
    let of = |section: &guide::Section| format!("{}#{}", page.name, section.anchor);
    let parts = || page.sections.iter().skip(1);
    if !part.is_empty() {
        let Some(text) = page.section(part) else {
            let parts: Vec<String> = parts().map(|one| format!("`{}`", of(one))).collect();
            return Err(CapabilityError::NotFound {
                detail: format!(
                    "a part of the guide's `{}` called `{}`; it has {}",
                    page.name,
                    plain(part),
                    parts.join(", ")
                ),
            });
        };
        return piece_of(
            &guide::linked(page.name, text, link),
            &format!("{}#{}", page.name, plain(part)),
            nth,
        );
    }
    let whole = guide::linked(page.name, page.text, link);
    let has_parts = page.sections.len() > 1;
    if !has_parts || nth > 1 || in_pieces(&whole).len() == 1 {
        return piece_of(&whole, page.name, nth);
    }
    // Longer than one answer: what it opens with, and its parts.
    let mut text = page
        .sections
        .first()
        .map(|first| guide::linked(page.name, first.text, link))
        .unwrap_or_default();
    text.push_str("\n\nIts parts, each read by `about`:\n");
    for section in parts() {
        let _ = writeln!(text, "- `{}`: {}", of(section), section.heading);
    }
    let parts: Vec<String> = parts().map(of).collect();
    Ok((
        text,
        serde_json::json!({ "page": page.name, "parts": parts }),
    ))
}

fn find_in_guide(about: &str) -> Answer {
    let places = guide::find(about, MOST_PLACES);
    if places.is_empty() {
        return Err(CapabilityError::NotFound {
            detail: format!(
                "anything the guide says of `{}`; other words may find it, and `about` left out \
                 lists its pages",
                plain(about)
            ),
        });
    }
    let mut text = String::new();
    let mut values = Vec::new();
    for said in &places {
        let words = guide::linked(said.page, &said.words, |to| format!("the guide's `{to}`"));
        let _ = writeln!(
            text,
            "`{}`, {}:\n  {}",
            said.at(),
            said.heading,
            cut(&words, 400)
        );
        values.push(serde_json::json!({ "at": said.at(), "heading": said.heading }));
    }
    text.push_str("`about` one of these reads it whole.");
    Ok((text, serde_json::json!({ "places": values })))
}

/// One setting there is, with what it is about.
struct Known {
    setting: &'static Offered,
    title: &'static str,
}

fn known() -> Vec<Known> {
    options::GROUPS
        .iter()
        .flat_map(|group| {
            group.settings.iter().map(|setting| Known {
                setting,
                title: group.title,
            })
        })
        .collect()
}

/// Whether nothing set it, or what did.
#[derive(Debug, Clone, PartialEq, Eq)]
enum By {
    Default,
    File(ConfigLayer, String),
    Command,
}

impl By {
    fn in_words(&self) -> String {
        match self {
            Self::Default => "the default".to_owned(),
            Self::File(ConfigLayer::System, file) => format!("set for this machine, in {file}"),
            Self::File(_, file) => format!("set by your person, in {file}"),
            Self::Command => {
                "set by the command oath was started with, whatever a file says".to_owned()
            }
        }
    }
}

/// One value of a setting: whose entry it is of, where a file has several, and what set it.
struct Value {
    of: Option<String>,
    shown: String,
    by: By,
}

/// The values of `setting` that `watch` holds: one of a setting of the machine's, and one for
/// each deployment, model or binding that has one of its own.
fn values(watch: &Watch, setting: &Offered) -> Vec<Value> {
    let (place, key) = setting.place();
    let shown = |value: &toml::Value| match setting.seen {
        Seen::ThatItIsSet => "set (not shown)".to_owned(),
        Seen::Value => plain(&cut(
            &person_files::shown(setting.takes, value),
            MOST_OF_A_VALUE,
        )),
    };
    let (kind, section) = match place {
        Place::Config => {
            return config_value(watch, key)
                .map(|(value, by)| Value {
                    of: None,
                    shown: shown(&value),
                    by,
                })
                .into_iter()
                .collect();
        }
        Place::Deployment => (FileKind::Models, "deployments"),
        Place::Model => (FileKind::Models, "models"),
        Place::Routing => (FileKind::Models, "routing"),
        Place::Credential => (FileKind::Credentials, "credentials"),
    };
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for (path, layer, text) in watch.held_files(kind) {
        let Some(toml::Value::Table(entries)) = person_files::held_in(text, &[section.to_owned()])
        else {
            continue;
        };
        let by = || By::File(layer, homely(path));
        // The routing is one, a person's in the place of the system's whole.
        if place == Place::Routing {
            out.extend(entries.get(key).map(|value| Value {
                of: None,
                shown: shown(value),
                by: by(),
            }));
            break;
        }
        for (name, entry) in &entries {
            if seen.insert(name.clone())
                && let Some(value) = entry.get(key)
            {
                out.push(Value {
                    of: Some(plain(name)),
                    shown: shown(value),
                    by: by(),
                });
            }
        }
    }
    out
}

/// The value of `key` in `config.toml`, and what set it, a default counting as one.
fn config_value(watch: &Watch, key: &str) -> Option<(toml::Value, By)> {
    let file = |system: bool| {
        (watch.held_files(FileKind::Config))
            .find(|(_, layer, _)| (*layer == ConfigLayer::System) == system)
            .map(|(path, layer, _)| By::File(layer, homely(path)))
    };
    if let Some(value) = watch.started().values.iter().find(|one| one.key == key) {
        let by = match value.layers.last().map(|(source, _)| *source) {
            Some(ValueSource::Flag) => By::Command,
            Some(ValueSource::Person) => file(false)?,
            Some(ValueSource::System) => file(true)?,
            Some(ValueSource::Default) | None => By::Default,
        };
        return Some((toml::Value::try_from(&value.effective).ok()?, by));
    }
    let path: Vec<String> = key.split('.').map(str::to_owned).collect();
    (watch.held_files(FileKind::Config)).find_map(|(file, layer, text)| {
        Some((
            person_files::held_in(text, &path)?,
            By::File(layer, homely(file)),
        ))
    })
}

/// What a session has of its own that a setting would otherwise decide, by the setting's key.
fn of_the_session(session: Option<&Session>) -> Vec<(&'static str, String)> {
    let Some(session) = session else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(pin) = &session.route_pin {
        out.push((
            "routing.preset",
            format!(
                "this session keeps to the {} `{}`, which its person chose for it",
                match pin.kind {
                    oath_core::session::RoutePinKind::Model => "model",
                    oath_core::session::RoutePinKind::Provider => "provider",
                },
                plain(&pin.target)
            ),
        ));
    }
    if let Some(own) = &session.reasoning {
        out.push((
            "turn.reasoning",
            format!(
                "this session has its own, `{}`, which its person chose for it",
                word_of(&own.level)
            ),
        ));
    }
    if let Some(own) = &session.speed {
        out.push((
            "deployment.speed",
            format!(
                "this session has its own, `{}`, which its person chose for it",
                word_of(&own.speed)
            ),
        ));
    }
    out
}

/// What `watch` holds of the settings `about` speaks of, or of all that something set.
fn read_settings(watch: &Watch, session: Option<&Session>, about: &str) -> Answer {
    let all = known();
    let own = of_the_session(session);
    let waits = watch.differs().0;
    let (whole, named) = if about.is_empty() {
        let set = |one: &&Known| {
            values(watch, one.setting)
                .iter()
                .any(|value| value.by != By::Default)
                || own.iter().any(|(key, _)| *key == one.setting.key)
        };
        (Vec::new(), all.iter().filter(set).collect::<Vec<_>>())
    } else {
        matching(&all, about)?
    };
    let mut text = String::new();
    let mut out = Vec::new();
    for one in &whole {
        describe(watch, one, &own, &waits, &mut text);
        out.push(one.setting.key);
    }
    if !named.is_empty() {
        text.push_str(if about.is_empty() {
            "What is set here, everything else being as it comes:\n"
        } else {
            "Also:\n"
        });
        for one in named.iter().take(MOST_NAMED) {
            let held: Vec<String> = values(watch, one.setting)
                .into_iter()
                .map(|value| match value.of {
                    Some(of) => format!("{} for `{of}`", cut(&value.shown, 60)),
                    None => cut(&value.shown, 60),
                })
                .collect();
            let held = if held.is_empty() {
                "not set".to_owned()
            } else {
                held.join("; ")
            };
            let _ = writeln!(text, "- `{}`: {held}", one.setting.key);
            out.push(one.setting.key);
        }
    }
    if about.is_empty() {
        if named.is_empty() {
            text.push_str("Nothing is set here: every setting is as it comes.\n");
        }
        for (key, said) in &own {
            let _ = writeln!(text, "- `{key}`: {said}");
        }
        for one in &waits {
            let _ = writeln!(text, "- {}", waiting(one));
        }
        let titles: Vec<&str> = options::GROUPS.iter().map(|group| group.title).collect();
        let _ = writeln!(text, "There are settings of: {}.", titles.join("; "));
        text.push_str("`about` a key, or words, says what one does and what holds.\n");
    }
    text.push_str(
        "You cannot change a setting. Your person does, with `oath setup` or in the file, and \
         `oath config reload` then takes it up.",
    );
    Ok((
        text,
        serde_json::json!({ "settings": out, "waiting": waits.len() }),
    ))
}

/// Those `about` names or speaks of: which are shown whole, and which by name.
fn matching<'k>(
    all: &'k [Known],
    about: &str,
) -> Result<(Vec<&'k Known>, Vec<&'k Known>), CapabilityError> {
    let asked = about.trim_matches(['`', '.', '*', '[', ']']);
    if let Some(one) = all.iter().find(|one| one.setting.key == asked) {
        return Ok((vec![one], Vec::new()));
    }
    let under = format!("{asked}.");
    let mut found: Vec<&Known> = (all.iter())
        .filter(|one| one.setting.key.starts_with(&under))
        .collect();
    if found.is_empty() {
        // What its key says of it counts for more than what is said of it does, and what it is
        // beside says little. That it is a model's or a deployment's says nothing: half are.
        let of = |text: fn(&Known) -> &'static str| {
            let texts: Vec<Vec<String>> = all.iter().map(|one| guide::words(text(one))).collect();
            guide::how_said(asked, &texts)
        };
        let mut scores = vec![0.0; all.len()];
        for (weight, said) in [
            (1.5, of(|one| last_of(one.setting).1)),
            (1.0, of(|one| one.setting.about)),
            (1.2, of(|one| last_of(one.setting).0)),
            (0.3, of(|one| one.title)),
        ] {
            for (score, said) in scores.iter_mut().zip(said) {
                *score += weight * said;
            }
        }
        let best = scores.iter().copied().fold(0.0, f64::max);
        let mut said: Vec<(f64, &Known)> = scores
            .into_iter()
            .zip(all)
            .filter(|(score, _)| *score > 0.0 && *score >= best * 0.45)
            .collect();
        said.sort_by(|(a, _), (b, _)| b.total_cmp(a));
        found = said.into_iter().map(|(_, one)| one).collect();
    }
    if found.is_empty() {
        return Err(CapabilityError::NotFound {
            detail: format!(
                "a setting that `{}` speaks of; other words may find it, the guide may, and \
                 `about` left out lists what is set and what there are settings of",
                plain(about)
            ),
        });
    }
    let rest = found.split_off(found.len().min(MOST_WHOLE));
    Ok((found, rest))
}

/// The table of `config.toml` that `setting` is in, nothing for one of another file, and what its
/// key ends in.
fn last_of(setting: &Offered) -> (&'static str, &'static str) {
    let (place, key) = setting.place();
    let (table, last) = key.rsplit_once('.').unwrap_or(("", key));
    let table = if place == Place::Config { table } else { "" };
    (table, last)
}

/// `one` whole: what holds and why, what waits, what it does and takes.
fn describe(
    watch: &Watch,
    one: &Known,
    own: &[(&'static str, String)],
    waits: &[crate::effective::Differs],
    text: &mut String,
) {
    let setting = one.setting;
    let held = values(watch, setting);
    match held.as_slice() {
        [] => {
            let _ = writeln!(text, "`{}`: not set, so {}", setting.key, setting.unset);
        }
        [value] if value.of.is_none() => {
            let by = value.by.in_words();
            let _ = writeln!(text, "`{}`: {} ({by})", setting.key, value.shown);
        }
        several => {
            let _ = writeln!(text, "`{}`:", setting.key);
            for value in several.iter().take(MOST_WHOLE) {
                let of = value.of.as_deref().unwrap_or_default();
                let by = value.by.in_words();
                let _ = writeln!(text, "  {} for `{of}` ({by})", value.shown);
            }
            if several.len() > MOST_WHOLE {
                let _ = writeln!(text, "  and for {} more", several.len() - MOST_WHOLE);
            }
        }
    }
    for (_, said) in own.iter().filter(|(key, _)| *key == setting.key) {
        let _ = writeln!(text, "  {said}");
    }
    let (place, key) = setting.place();
    for waits in waits.iter().filter(|waits| match place {
        Place::Config => is_at(&waits.key, key),
        Place::Routing => is_at(&waits.key, setting.key),
        _ => waits.key.rsplit('.').next() == Some(key),
    }) {
        // What a file says of one that is not shown is not either.
        if setting.seen == Seen::Value {
            let said = waiting(waits);
            let said = (said.split_once("`: ")).map_or(said.as_str(), |(_, said)| said);
            let _ = writeln!(text, "  {said}");
        } else {
            let _ = writeln!(
                text,
                "  {} says otherwise now, which is not taken up",
                homely(&waits.path)
            );
        }
    }
    let mut takes = setting.takes.in_words();
    if !takes.contains("such as") {
        let _ = write!(takes, ", such as {}", setting.example);
    }
    let _ = writeln!(text, "  what it is: {}\n  it takes {takes}", setting.about);
    if !held.is_empty() {
        let _ = writeln!(text, "  without it: {}", setting.unset);
    }
}

/// What a file says that the host does not go by.
fn waiting(one: &crate::effective::Differs) -> String {
    let file = homely(&one.path);
    if one.key.is_empty() {
        return format!("{file} has changed since it was read, and the change is not taken up");
    }
    let known = options::GROUPS
        .iter()
        .flat_map(|group| group.settings)
        .find(|setting| {
            let (place, key) = setting.place();
            match place {
                Place::Config => is_at(&one.key, key),
                Place::Routing => is_at(&one.key, setting.key),
                _ => one.key.rsplit('.').next() == Some(key),
            }
        });
    // A key no row speaks of may hold anything, in its name too, as one of a folder's does.
    let Some(setting) = known else {
        return format!(
            "{file} says something now that is no setting oath knows, which `oath config \
             validate` names"
        );
    };
    let now = match (setting.seen, &one.now) {
        (Seen::ThatItIsSet, _) => "says otherwise now".to_owned(),
        (Seen::Value, Some(now)) => format!("says {} now", plain(&cut(now, MOST_OF_A_VALUE))),
        (Seen::Value, None) => "no longer sets it".to_owned(),
    };
    let taken = if one.overridden {
        "which changes nothing, since the command oath was started with decides it"
    } else {
        "which is not taken up"
    };
    format!("`{}`: {file} {now}, {taken}", setting.key)
}

/// Whether the key `at` of a file is the setting `key`, or something in it.
fn is_at(at: &str, key: &str) -> bool {
    at.strip_prefix(key)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(['.', '[']))
}

/// A closed vocabulary's word, as a file writes it.
fn word_of(value: &impl serde::Serialize) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|value| value.as_str().map(str::to_lowercase))
        .unwrap_or_default()
}

/// `text` on one line, with nothing hidden in it and no secret that looks like one.
fn plain(text: &str) -> String {
    let shown = oath_core::text::reveal(text).into_owned();
    oath_core::secret::redact(&shown).into_owned()
}

fn cut(text: &str, most: usize) -> String {
    let mut out: String = text.chars().take(most).collect();
    if out.len() < text.len() {
        out.push('…');
    }
    out
}

/// `path` as its person writes it, their home as `~`, which says nothing of who they are.
fn homely(path: &Path) -> String {
    let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
    let below = home
        .filter(|home| home.is_absolute())
        .and_then(|home| path.strip_prefix(home).ok().map(Path::to_owned));
    plain(&below.map_or_else(
        || path.display().to_string(),
        |below| format!("~/{}", below.display()),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::effective::{HostDirectories, Overrides, Sources};

    /// What a host given `files`, each a name in a person's folder or, with `system/` before it,
    /// in the machine's, and `flags` holds.
    fn holding(dir: &Path, files: &[(&str, &str)], flags: &[(&str, serde_json::Value)]) -> Watch {
        for (name, text) in files {
            let path = dir.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, format!("schema_version = 1\n{text}")).unwrap();
        }
        let of = |name: &str| Some(dir.join(name)).filter(|path| path.exists());
        let sources = Sources {
            config: crate::instructions::ConfigFiles {
                system: of("system/config.toml"),
                user: Some(dir.join("config.toml")),
            },
            extensions: oath_extensions::ExtensionDirectories {
                system: of("system"),
                user: Some(dir.to_owned()),
                project: false,
            },
            ..Sources::default()
        };
        let flags = (flags.iter())
            .map(|(key, value)| ((*key).to_owned(), value.clone()))
            .collect();
        Watch::start(sources, Overrides(flags), HostDirectories::default())
    }

    const TWO: &str = "[models.big]\nfamily = \"scripted\"\nversion = \"1\"\n\
                       context_limit = 128000\noutput_limit = 8192\n\
                       [deployments.work]\nprovider = \"openai-compatible\"\nmodel = \"big\"\n\
                       endpoint = \"http://127.0.0.1:1/v1\"\n\
                       headers = { \"x-team\" = \"MADE_UP_TEAM\" }\ntimeout_seconds = 90\n\
                       [deployments.home]\nprovider = \"openai-compatible\"\nmodel = \"big\"\n\
                       endpoint = \"http://127.0.0.1:2/v1\"\n";

    fn said(watch: &Watch, session: Option<&Session>, about: &str) -> String {
        read_settings(watch, session, about).map_or_else(|e| e.to_string(), |(text, _)| text)
    }

    // What holds is said with what set it, a person's before the machine's, the command's before
    // both; and what a file says since is said to wait, or to change nothing.
    #[test]
    fn what_holds_is_said_with_what_set_it_and_what_waits() {
        let dir = tempfile::tempdir().unwrap();
        let mut watch = holding(
            dir.path(),
            &[
                (
                    "config.toml",
                    "[turn]\nmax_cost = 2.5\n[grants]\ndefault = []\n",
                ),
                (
                    "system/config.toml",
                    "[turn]\nmax_cost = 9.0\nmax_model_calls = 40\n",
                ),
                ("models.toml", TWO),
            ],
            &[("grants.default", serde_json::json!(["filesystem.read"]))],
        );
        let whole = |watch: &Watch, key: &str| said(watch, None, key);
        assert!(
            whole(&watch, "turn.max_cost")
                .starts_with("`turn.max_cost`: 2.5 (set by your person, in ")
        );
        let machine = whole(&watch, "turn.max_model_calls");
        assert!(
            machine.starts_with("`turn.max_model_calls`: 40 (set for this machine, in "),
            "{machine}"
        );
        let flagged = whole(&watch, "grants.default");
        assert!(
            flagged.starts_with("`grants.default`: filesystem.read (set by the command oath was"),
            "{flagged}"
        );
        assert!(
            whole(&watch, "turn.reasoning").starts_with("`turn.reasoning`: medium (the default)")
        );
        assert!(
            whole(&watch, "turn.max_tool_calls")
                .starts_with("`turn.max_tool_calls`: not set, so no limit")
        );
        let of_one = whole(&watch, "deployment.timeout_seconds");
        assert!(
            of_one.contains("\n  90 for `work` (set by your person, in "),
            "{of_one}"
        );

        std::fs::write(
            dir.path().join("config.toml"),
            "schema_version = 1\n[turn]\nmax_cost = 5.0\n[grants]\ndefault = [\"process.exec\"]\n",
        )
        .unwrap();
        watch.look();
        let waits = whole(&watch, "turn.max_cost");
        assert!(waits.starts_with("`turn.max_cost`: 2.5 ("), "{waits}");
        assert!(
            waits.contains("says 5.0 now, which is not taken up\n"),
            "{waits}"
        );
        let decided = whole(&watch, "grants.default");
        assert!(
            decided.contains(
                "which changes nothing, since the command oath was started with decides it"
            ),
            "{decided}"
        );
        assert!(whole(&watch, "").contains("says 5.0 now, which is not taken up"));
    }

    // Whoever serves the model reads what an agent is told: a value the table keeps back is said
    // to be set wherever it would be named, as it is held and as a file has it now, and so is what
    // is written at a key no row speaks of.
    #[test]
    fn what_is_not_to_be_shown_is_in_no_answer() {
        let dir = tempfile::tempdir().unwrap();
        let config = |mark: &str| {
            format!(
                "[notify]\ncommand = [\"/opt/x\", \"{mark}_ONE\"]\n[search]\nby = \"searxng\"\n\
                 address = \"http://{mark}-two.internal:8080\"\n[shell]\nopen = [\"vi\", \"{mark}_THREE\"]\n\
                 [shell.folder_themes]\n\"/home/x/{mark}_FOUR\" = \"nord\"\n"
            )
        };
        let models = |mark: &str| TWO.replace("MADE_UP_TEAM", &format!("{mark}_FIVE"));
        let mut watch = holding(
            dir.path(),
            &[
                ("config.toml", &config("KEPT")),
                ("models.toml", &models("KEPT")),
            ],
            &[],
        );
        let every = |watch: &Watch| {
            let mut all = said(watch, None, "");
            for one in known() {
                all.push_str(&said(watch, None, one.setting.key));
            }
            all
        };
        let held = every(&watch);
        for (name, text) in [
            ("config.toml", config("NOW")),
            ("models.toml", models("NOW")),
        ] {
            std::fs::write(
                dir.path().join(name),
                format!("schema_version = 1\nnobody_knows = \"NOW_SIX\"\n{text}"),
            )
            .unwrap();
        }
        watch.look();
        assert!(!watch.differs().0.is_empty());
        let now = every(&watch);
        for (all, mark) in [
            (&held, "KEPT"),
            (&now, "KEPT"),
            (&now, "NOW_"),
            (&now, "NOW-"),
        ] {
            assert!(!all.contains(mark), "{all}");
        }
        for key in ["notify.command", "deployment.headers", "shell.open"] {
            let line = said(&watch, None, key);
            assert!(line.contains("set (not shown)"), "{line}");
        }
    }

    // Every setting is said whole at its own key; and one asked for in a person's words is among
    // those said whole.
    #[test]
    fn a_setting_is_found_by_its_key_and_by_a_persons_words() {
        let dir = tempfile::tempdir().unwrap();
        let watch = holding(dir.path(), &[("models.toml", TWO)], &[]);
        for one in known() {
            let text = said(&watch, None, one.setting.key);
            assert!(
                text.starts_with(&format!("`{}`:", one.setting.key)),
                "{text}"
            );
            assert!(text.contains(one.setting.about), "{text}");
        }
        for (asked, key) in [
            ("how much can a turn spend", "turn.max_cost"),
            ("theme", "shell.theme"),
            ("timeout", "deployment.timeout_seconds"),
            ("think harder", "turn.reasoning"),
            ("ring the bell when you finish", "notify.bell"),
            (
                "which folders of my toolchain can commands see",
                "sandbox.toolchains",
            ),
            ("how long can I undo", "undo.keep_days"),
            ("read CLAUDE.md", "instructions.compatible"),
            ("mouse", "shell.mouse"),
            ("how many browsers", "browser.max"),
            ("web search", "search.by"),
            ("prefer the cheaper model", "routing.cost_weight"),
        ] {
            let (first, _) = matching(&known(), asked)
                .map(|(whole, named)| {
                    let keys = |all: Vec<&Known>| {
                        all.iter().map(|one| one.setting.key).collect::<Vec<_>>()
                    };
                    (keys(whole), keys(named))
                })
                .unwrap();
            assert!(first.contains(&key), "{asked}: {first:?}");
        }
        assert!(said(&watch, None, "zzz").contains("a setting that `zzz` speaks of"));
    }

    // A page is read by its name, one longer than an answer by its parts, and words find where
    // they are said; none of it leaves a link that leads nowhere here.
    #[test]
    fn the_guide_is_read_by_page_by_part_and_by_words() {
        let read = |about: &str| read_guide(about).map_or_else(|e| e.to_string(), |(text, _)| text);
        for page in guide::pages() {
            let text = read(page.name);
            assert!(
                text.len() <= crate::tools::MAX_FILE_OBSERVATION_BYTES,
                "{}",
                page.name
            );
            // Every piece of it there is, one after another, is the whole of it.
            let whole = guide::linked(page.name, page.text, |to| format!("the guide's `{to}`"));
            assert_eq!(in_pieces(&whole).concat(), whole);
            for section in page.sections.iter().skip(1) {
                let part = read(&format!("{}#{}", page.name, section.anchor));
                assert!(
                    part.starts_with(&"#".repeat(section.depth)),
                    "{}#{}",
                    page.name,
                    section.anchor
                );
                assert!(part.len() <= crate::tools::MAX_FILE_OBSERVATION_BYTES);
            }
        }
        assert!(read("").contains("- `sandbox`: The sandbox"));
        assert!(
            read("how do I add another model").contains("`questions#how-do-i-add-another-model")
        );
        assert!(read("sandbox#nothing").contains("it has `sandbox#"));
        let first = read("configuration#modelstoml");
        assert!(first.contains("`configuration#modelstoml:2` reads on"));
        assert!(!read("configuration#modelstoml:2").contains("models.toml`\n"));
        assert!(read("configuration#modelstoml:9").contains("is read in"));
    }
}
