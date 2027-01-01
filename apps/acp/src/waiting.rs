//! What waits for a session's person that no button of their editor answers by itself.
//!
//! A permission request is for what an agent wants to do now, and an editor may be set to answer
//! those. What stands from then on, a folder trusted or a tool accepted, or says what is so, which
//! project a memory is for or whether something happened, is its person's own to say: so it is put
//! to them as a form where their editor shows one, which no editor answers for them, and in a
//! message with the command to type where it does not. One they put away waits all the same, and
//! `/waiting` lists all there are.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use oath_core::ids::SessionId;
use oath_core::text::{reveal, shell_word};
use oath_protocol::command::{
    ChangesetInspectParams, ChangesetPublishParams, ChangesetRejectParams, ExtensionEnableParams,
    InstructionsAcceptParams, IntegrationToolsAcceptParams, MemoryAnswerScopeParams,
    OfferedServerEntry, OperationResolveParams, Request, SessionResumeParams, SettingAnswer,
    SettingAnswerParams, WorkspaceTrustParams,
};
use oath_protocol::dto::{
    EditorServerReach, HeldBackTool, HeldTask, OperationResolution, ScopeAnswer, SessionSnapshot,
    SettingNeeds, SettingProposalEntry, SettingProposalShown, TurnIntent,
};
use oath_protocol::proposal_words::{Way, shown_lines};
use serde_json::{Value, json};

use crate::session::{InstructionAsk, PersonAsk};

/// The answer that leaves a thing as it is.
const NOT_NOW: &str = "not_now";

/// One thing that waits.
#[derive(Debug, Clone)]
pub(crate) struct Waits {
    /// What it is and at what: the same thing at another digest is another.
    pub(crate) key: String,
    /// It, on a line.
    pub(crate) title: String,
    /// What it is and what follows, for whoever is asked.
    pub(crate) words: String,
    /// The answers there are.
    pub(crate) choices: Vec<Choice>,
    /// How it is answered without a form, as a sentence.
    pub(crate) how: String,
    /// What it is of, which its person is shown before they are asked.
    pub(crate) shows: Option<Shows>,
    /// What they may tick beside their answer, each by its name in the form.
    pub(crate) boxes: Vec<(&'static str, String)>,
}

/// What a person is shown before they are asked about it.
#[derive(Debug, Clone)]
pub(crate) enum Shows {
    /// An instruction file, with its difference from the one they accepted.
    File(InstructionAsk),
    /// A server's tool, as it was and as it is.
    Tool(HeldBackTool),
    /// What a worker changed, file by file.
    Changes(ChangesetInspectParams),
}

/// One answer.
#[derive(Debug, Clone)]
pub(crate) struct Choice {
    value: &'static str,
    label: String,
    /// What the host is asked for it.
    act: Request,
    /// What came of it, once it is done.
    done: &'static str,
}

/// What came of a form.
#[derive(Debug, Clone)]
pub(crate) enum Said {
    /// This.
    Chose(Box<Choice>),
    /// That it is to be left, until it is another thing.
    NotNow,
    /// Nothing: it was put away, or could not be shown.
    Nothing,
}

impl Choice {
    fn new(
        value: &'static str,
        label: impl Into<String>,
        act: Request,
        done: &'static str,
    ) -> Self {
        Self {
            value,
            label: label.into(),
            act,
            done,
        }
    }

    /// It with what was ticked beside it in `content`, for a server that is let do what is.
    fn ticked(mut self, content: &Value) -> Self {
        if let Request::ExtensionEnable(params) = &mut self.act
            && params.reach.is_some()
        {
            let is = |name: &str| content[name] == true;
            params.reach = Some(EditorServerReach {
                read: is("read"),
                write: is("write"),
                web: is("web"),
                own_network: is("own_network"),
            });
        }
        self
    }

    pub(crate) fn act(&self) -> Request {
        self.act.clone()
    }

    pub(crate) const fn done(&self) -> &'static str {
        self.done
    }
}

impl Waits {
    /// The form it is put to its person by, in `session` as the editor names it.
    pub(crate) fn form(&self, session: &str) -> Value {
        let mut answers: Vec<Value> = self
            .choices
            .iter()
            .map(|choice| json!({ "const": choice.value, "title": choice.label }))
            .collect();
        answers.push(json!({ "const": NOT_NOW, "title": "Not now" }));
        let mut asked = serde_json::Map::new();
        for (name, label) in &self.boxes {
            let one = json!({ "type": "boolean", "title": label, "default": false });
            asked.insert((*name).to_owned(), one);
        }
        asked.insert(
            "answer".to_owned(),
            json!({ "type": "string", "title": "Your answer", "oneOf": answers }),
        );
        json!({
            "sessionId": session,
            "mode": "form",
            "message": format!("{}\n\n{}", self.title, self.words),
            "requestedSchema": {
                "type": "object",
                "properties": asked,
                "required": ["answer"]
            }
        })
    }

    /// What `answer`, a form's, says.
    pub(crate) fn said(&self, answer: Option<&Value>) -> Said {
        let Some(answer) = answer else {
            return Said::Nothing;
        };
        match answer["action"].as_str() {
            Some("decline") => Said::NotNow,
            Some("accept") => match answer["content"]["answer"].as_str() {
                Some(NOT_NOW) => Said::NotNow,
                Some(value) => (self.choices.iter().find(|choice| choice.value == value))
                    .map_or(Said::Nothing, |choice| {
                        Said::Chose(Box::new(choice.clone().ticked(&answer["content"])))
                    }),
                None => Said::Nothing,
            },
            _ => Said::Nothing,
        }
    }

    /// It in a message, where no form is shown: what it is, and what to type.
    pub(crate) fn message(&self) -> String {
        {
            let all = [&*ended(&self.title), &self.words, &self.how];
            let said: Vec<&str> = all.into_iter().filter(|words| !words.is_empty()).collect();
            format!("[{}]", said.join(" "))
        }
    }

    /// Whether a form answers it: a thing its person does by hand is said and no more.
    pub(crate) const fn has_answers(&self) -> bool {
        !self.choices.is_empty()
    }
}

/// `title` as a sentence.
fn ended(title: &str) -> String {
    let stops = if title.ends_with(['?', '.']) { "" } else { "." };
    format!("{title}{stops}")
}

/// How a thing is answered in a terminal.
fn in_a_terminal(command: &str) -> String {
    format!("In a terminal: `{command}`.")
}

/// `names` as a person lists them.
fn listed(names: &[String]) -> String {
    match names {
        [] => String::new(),
        [one] => one.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

/// What waits in the session `snapshot` is of, beside what an editor is asked as a permission: the
/// person's folder, their files' instructions, their memory and what nobody knows the end of.
pub(crate) fn of_snapshot(snapshot: &SessionSnapshot) -> Vec<Waits> {
    let session = snapshot.session.session_id;
    let mut all = Vec::new();
    all.extend((snapshot.session.held.as_ref()).map(|held| of_held(session, held)));
    if let (false, Some(folder)) = (
        snapshot.untrusted_instructions.is_empty(),
        snapshot.session.workspace.as_deref(),
    ) {
        let names: Vec<String> = (snapshot.untrusted_instructions.iter())
            .map(|name| reveal(name).into_owned())
            .collect();
        let are = if names.len() == 1 { "is" } else { "are" };
        all.push(Waits {
            key: format!("trust:{folder}:{}", names.join(",")),
            title: format!(
                "This folder's {} {are} not followed: you have not trusted it",
                listed(&names)
            ),
            words: "Trusting it lets what is in it tell your agent how to work there, from your \
                    next prompt. It gives an agent no permission it does not have."
                .to_owned(),
            choices: vec![Choice::new(
                "trust",
                "Trust this folder",
                Request::WorkspaceTrust(WorkspaceTrustParams {
                    path: folder.to_owned(),
                }),
                "This folder is trusted, and its instructions apply from your next prompt.",
            )],
            how: in_a_terminal(&format!(
                "oath workspace trust {}",
                oath_core::text::shell_word(&reveal(folder))
            )),
            shows: None,
            boxes: Vec::new(),
        });
    }
    all.extend((snapshot.unaccepted_instructions.iter()).map(|changed| {
        of_instructions(&InstructionAsk {
            folder: changed.folder.clone(),
            path: changed.path.clone(),
            digest: changed.digest.clone(),
            invisible: changed.invisible.clone(),
        })
    }));
    for question in &snapshot.pending_memory_questions {
        let answers = |answer: ScopeAnswer| {
            Request::MemoryAnswerScope(MemoryAnswerScopeParams {
                question_id: question.question_id,
                answer,
            })
        };
        all.push(Waits {
            key: format!("memory:{}", question.question_id),
            title: "Where does this hold?".to_owned(),
            words: format!(
                "Your agent would remember: \"{}\"",
                reveal(question.content.trim())
            ),
            choices: vec![
                Choice::new(
                    "project",
                    "In this project",
                    answers(ScopeAnswer::Project),
                    "It is remembered for this project.",
                ),
                Choice::new(
                    "everywhere",
                    "Everywhere you work",
                    answers(ScopeAnswer::Everywhere),
                    "It is remembered wherever you work.",
                ),
            ],
            how: in_a_terminal(&format!(
                "oath memory answer {} --project`, or `--everywhere",
                question.question_id
            )),
            shows: None,
            boxes: Vec::new(),
        });
    }
    all.extend(snapshot.held_back_tools.iter().map(of_tool));
    for unknown in &snapshot.unknown_operations {
        let call = reveal(unknown.tool.as_deref().unwrap_or(&unknown.kind)).into_owned();
        let on = (unknown.target.as_deref())
            .map(|target| format!(" on {}", reveal(target)))
            .unwrap_or_default();
        let settles = |resolution: OperationResolution| {
            Request::OperationResolve(OperationResolveParams {
                operation_id: unknown.operation_id,
                resolution,
            })
        };
        all.push(Waits {
            key: format!("operation:{}", unknown.operation_id),
            title: format!("Did `{call}`{on} happen?"),
            words: "oath was stopped before it could tell, and does it again only at your word."
                .to_owned(),
            choices: vec![
                Choice::new(
                    "happened",
                    "It happened",
                    settles(OperationResolution::Happened),
                    "It is recorded as done.",
                ),
                Choice::new(
                    "did_not",
                    "It did not happen",
                    settles(OperationResolution::DidNotHappen),
                    "It is recorded as not done.",
                ),
            ],
            how: in_a_terminal(&format!(
                "oath operation resolve {} --happened`, or `--did-not-happen",
                unknown.operation_id
            )),
            shows: None,
            boxes: Vec::new(),
        });
    }
    all.extend(snapshot.editor_servers.iter().filter_map(of_server));
    all.extend(change_sets(snapshot));
    all
}

/// `server`, one the person's editor passed that they have not let run: what it is run by, what it is
/// given and what it asks to do beyond that, all by one form.
pub(crate) fn of_server(server: &OfferedServerEntry) -> Option<Waits> {
    let (Some(extension_id), false) = (server.extension_id, server.takes_part) else {
        return None;
    };
    let is_local = server.url.is_none();
    let reads = if server.names.is_empty() && server.secret.is_empty() {
        "Let it read this project"
    } else {
        "Let it read this project, and what it is told of"
    };
    let boxes = [
        ("read", reads),
        ("write", "Let it change files in this project"),
        ("web", "Let it reach any site of the web"),
        ("own_network", "Let it reach machines of your own network"),
    ];
    Some(Waits {
        key: format!("{SERVER}{}", server.digest.as_deref().unwrap_or_default()),
        title: format!(
            "Let your editor's MCP server `{}` run?",
            reveal(&server.name)
        ),
        words: server_words(server).join("\n"),
        choices: vec![Choice::new(
            "run",
            if is_local {
                "Let it run"
            } else {
                "Let your agent use it"
            },
            Request::ExtensionEnable(ExtensionEnableParams {
                extension_id,
                digest: server.digest.clone(),
                visibility: None,
                reach: is_local.then(EditorServerReach::default),
            }),
            "It takes part from your agent's next turn.",
        )],
        how: format!(
            "Here: `/servers enable {}`{}.",
            server.called,
            if is_local {
                ", and after it `with read, write, web, network` for what it may do of those"
            } else {
                ""
            }
        ),
        shows: None,
        boxes: if is_local {
            (boxes.into_iter())
                .map(|(name, label)| (name, label.to_owned()))
                .collect()
        } else {
            Vec::new()
        },
    })
}

/// What a person is told of `server` before they let it run, a line each.
pub(crate) fn server_words(server: &OfferedServerEntry) -> Vec<String> {
    let several = |all: &[String]| -> String {
        listed(
            &all.iter()
                .map(|one| reveal(one).into_owned())
                .collect::<Vec<_>>(),
        )
    };
    if let Some(url) = &server.url {
        return vec![format!(
            "It is at {}. What your agent asks of it goes there, with the headers your editor gave \
             it.",
            reveal(url)
        )];
    }
    let mut out = vec![
        "It runs in a sandbox of its own, and has nothing of yours but what is said here."
            .to_owned(),
    ];
    let command: Vec<String> = (server.command.iter())
        .map(|word| shell_word(&reveal(word)))
        .collect();
    out.push(format!("It runs: {}", command.join(" ")));
    // Whichever that name finds: two of a name may be on this computer.
    if let Some(program) = (server.program.as_deref())
        .filter(|program| server.command.first().map(String::as_str) != Some(*program))
    {
        out.push(format!("That is {}.", shell_word(&reveal(program))));
    }
    if !server.runs_of_folder.is_empty() {
        out.push(format!(
            "It runs {} of this project, which whatever works here may change: as now, and you are \
             asked again when that changes, but not when what it loads does.",
            several(&server.runs_of_folder)
        ));
    }
    if !server.loads_from_folder.is_empty() {
        let all = server.loads_from_folder.iter().any(|from| from == "all");
        out.push(format!(
            "It loads code from {} of this project, whatever is there whenever it starts.",
            if all {
                "the whole".to_owned()
            } else {
                several(&server.loads_from_folder)
            }
        ));
    }
    if let Some(by) = &server.by_the_folder {
        out.push(format!(
            "`{}` runs what this project says, whenever it starts.",
            reveal(by)
        ));
    }
    if !server.sees.is_empty() {
        out.push(format!(
            "It is run from {}, which it sees and cannot change.",
            several(&server.sees)
        ));
    }
    if !server.toolchains.is_empty() {
        out.push(format!(
            "It sees {} too, which your settings show every command.",
            several(&server.toolchains)
        ));
    }
    if !server.variables.is_empty() {
        let given: Vec<String> = (server.variables.iter())
            .map(|variable| {
                let name = reveal(&variable.name);
                if variable.chooses_code {
                    format!("{name}, which says what code it loads")
                } else {
                    name.into_owned()
                }
            })
            .collect();
        out.push(format!("Your editor gives it {}.", listed(&given)));
    }
    for not in &server.left_out {
        out.push(format!(
            "It is not given {}, which {}.",
            reveal(&not.what),
            reveal(&not.why)
        ));
    }
    let (secret, plain): (Vec<String>, Vec<String>) =
        (server.names.iter().cloned()).partition(|name| server.secret.contains(name));
    if !plain.is_empty() {
        out.push(format!(
            "It is told of {}, which it sees if you let it read.",
            several(&plain)
        ));
    }
    let of_project = server
        .secret
        .iter()
        .filter(|name| !server.names.contains(name));
    let secret: Vec<String> = secret.into_iter().chain(of_project.cloned()).collect();
    if !secret.is_empty() {
        out.push(format!(
            "It is told of {}, which looks like a secret: it sees that too if you let it read.",
            several(&secret)
        ));
    }
    for not in &server.hidden {
        out.push(format!(
            "It is told of {}, which it is never shown: it {}.",
            reveal(&not.what),
            reveal(&not.why)
        ));
    }
    out
}

/// What a person says of their editor's servers with `/servers`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OfServers {
    /// Each of them.
    List,
    /// This one may run, and do that.
    Enable(String, EditorServerReach),
    /// This one may not.
    Disable(String),
}

/// `rest`, what follows `/servers`, as what it asks.
pub(crate) fn of_servers(rest: &str) -> Result<OfServers, String> {
    let how = "`/servers` lists your editor's MCP servers; `/servers enable <name> [with read, write, web, \
               network]` lets one run, and `/servers disable <name>` does not";
    let words: Vec<&str> = rest
        .split([' ', ',', '\n', '\t'])
        .filter(|w| !w.is_empty())
        .collect();
    match words.as_slice() {
        [] => Ok(OfServers::List),
        ["disable", name] => Ok(OfServers::Disable((*name).to_owned())),
        ["enable", name] => Ok(OfServers::Enable(
            (*name).to_owned(),
            EditorServerReach::default(),
        )),
        ["enable", name, "with", may @ ..] if !may.is_empty() => {
            let mut reach = EditorServerReach::default();
            for one in may {
                match *one {
                    "and" => {}
                    "read" => reach.read = true,
                    "write" => reach.write = true,
                    "web" => reach.web = true,
                    "network" => reach.own_network = true,
                    _ => return Err(how.to_owned()),
                }
            }
            Ok(OfServers::Enable((*name).to_owned(), reach))
        }
        _ => Err(how.to_owned()),
    }
}

/// `servers`, a paragraph each, for `/servers`.
pub(crate) fn servers(servers: &[OfferedServerEntry]) -> String {
    if servers.is_empty() {
        return "Your editor passes this session no MCP server.".to_owned();
    }
    let one = |server: &OfferedServerEntry| -> String {
        let name = reveal(&server.name);
        if let Some(why) = &server.refused {
            return format!("{name}: not taken. {}", reveal(why));
        }
        let state = match (server.takes_part, server.reach) {
            (false, _) => format!("waits for you: `/servers enable {}`", server.called),
            (true, reach) => {
                let may = may_do(reach.unwrap_or_default());
                let stops = format!("`/servers disable {}` stops it", server.called);
                match &server.failed {
                    Some(why) if !server.runs => format!(
                        "did not start: {}. It is tried again in a while, or at once after \
                         `/servers enable {}`; {stops}",
                        reveal(why.trim_end_matches('.')),
                        server.called
                    ),
                    _ if server.runs => format!("runs{may}; {stops}"),
                    // A remote one has nothing that runs here.
                    _ if server.url.is_some() => format!("takes part; {stops}"),
                    _ => format!("starts when your agent next looks for a tool{may}; {stops}"),
                }
            }
        };
        let words = server_words(server).join("\n  ");
        format!("{name} ({}): {state}\n  {words}", server.called)
    };
    let all: Vec<String> = servers.iter().map(one).collect();
    all.join("\n\n")
}

/// What `reach` lets a server do, to follow a word of it; nothing for one let do no more.
fn may_do(reach: EditorServerReach) -> String {
    let may: Vec<String> = [
        (reach.read || reach.write, "read this project"),
        (reach.write, "change files in it"),
        (reach.web, "reach the web"),
        (reach.own_network, "reach your own network"),
    ]
    .into_iter()
    .filter(|(is, _)| *is)
    .map(|(_, what)| what.to_owned())
    .collect();
    if may.is_empty() {
        String::new()
    } else {
        format!(", and may {}", listed(&may))
    }
}

/// The task `session` holds for its person, `held`.
pub(crate) fn of_held(session: SessionId, held: &HeldTask) -> Waits {
    Waits {
        key: format!("held:{}", held.turn_id),
        title: format!(
            "This session's task waits for you: {}",
            crate::adapter::held_words(held)
        ),
        words: "Nothing continued it by itself. A prompt sent here goes on from it too, with your \
                words."
            .to_owned(),
        choices: vec![Choice::new(
            "go_on",
            "Go on with it",
            Request::SessionResume(SessionResumeParams {
                session_id: session,
                // They are here, and watch it.
                intent: Some(TurnIntent::Interactive),
            }),
            "It goes on.",
        )],
        how: in_a_terminal(&format!(
            "oath session resume {}",
            oath_core::ids::short_form(&session)
        )),
        shows: None,
        boxes: Vec::new(),
    }
}

/// A server's tool that changed, or came after its person accepted the rest, to accept at the digest
/// `held` names.
pub(crate) fn of_tool(held: &HeldBackTool) -> Waits {
    let (server, tool) = (reveal(&held.integration), reveal(&held.tool));
    Waits {
        key: format!("tool:{}:{}:{}", held.integration_id, held.tool, held.digest),
        title: format!("`{server}` changed its tool `{tool}`"),
        words:
            "What it says of itself is its server's words, which your agent's model reads. It is \
                offered to no agent until you accept it as it is now."
                .to_owned(),
        choices: vec![Choice::new(
            "accept",
            "Accept it as it was shown",
            Request::IntegrationToolsAccept(IntegrationToolsAcceptParams {
                integration_id: held.integration_id,
                tool: Some(held.tool.clone()),
                digest: held.digest.clone(),
            }),
            "It is offered again from the agent's next turn.",
        )],
        how: format!(
            "In a terminal: `oath extension tools {}` shows it, and says how to accept it.",
            shell_word(&server)
        ),
        shows: Some(Shows::Tool(held.clone())),
        boxes: Vec::new(),
    }
}

/// An instruction file an agent may have changed, to accept at the digest `ask` names.
pub(crate) fn of_instructions(ask: &InstructionAsk) -> Waits {
    let (path, folder) = (ask.shown_path(), reveal(&ask.folder));
    Waits {
        key: format!("instructions:{}:{}", ask.path, ask.digest),
        title: ask.title(),
        words: ask.text(),
        choices: vec![Choice::new(
            "accept",
            "Accept it as it was shown",
            Request::InstructionsAccept(InstructionsAcceptParams {
                root: ask.folder.clone(),
                path: ask.path.clone(),
                digest: ask.digest.clone(),
            }),
            "It is accepted, and followed again from your agent's next turn.",
        )],
        how: format!(
            "In a terminal: `oath instructions show {} --folder {}` shows it, and says how to \
             accept it.",
            shell_word(&path),
            shell_word(&folder)
        ),
        shows: Some(Shows::File(ask.clone())),
        boxes: Vec::new(),
    }
}

/// A change of its person's settings that waits for them: a form answers one that a yes applies, in the
/// words they are shown and at their digest, and one that is theirs to make by hand is said.
pub(crate) fn of_proposal(one: &SettingProposalEntry, shown: &SettingProposalShown) -> Waits {
    let number = one.proposal;
    let answers = |value, label: &str, answer, shown| {
        let params = SettingAnswerParams {
            proposal: number,
            answer,
            shown,
        };
        Choice::new(value, label, Request::SettingAnswer(params), "")
    };
    let keys: Vec<String> = (one.keys.iter())
        .map(|key| format!("`{}`", reveal(key)))
        .collect();
    let by_a_yes = shown.needs == SettingNeeds::Yes;
    let digest = shown.digest.clone();
    Waits {
        key: format!("{PROPOSAL}{number}:{digest}"),
        title: format!(
            "Your agent proposes a change of your settings, {}",
            listed(&keys)
        ),
        words: if by_a_yes {
            shown_lines(number, shown, Way::Terminal).join("\n")
        } else {
            "It is yours to make by hand.".to_owned()
        },
        choices: if by_a_yes {
            vec![
                answers("yes", "Apply it", SettingAnswer::Yes, Some(digest)),
                answers("no", "Let it go", SettingAnswer::No, None),
            ]
        } else {
            Vec::new()
        },
        how: format!("`{}` shows it.", Way::Editor.typed("show", Some(number))),
        shows: None,
        boxes: Vec::new(),
    }
}

/// What a change set's key begins with, which is asked about only while no turn works.
pub(crate) const CHANGES: &str = "changes:";

/// What the key of a server of their editor's begins with.
pub(crate) const SERVER: &str = "server:";

/// What the key of a change of their settings begins with.
pub(crate) const PROPOSAL: &str = "proposal:";

/// The change sets nobody publishes by themselves: those that stand while no turn of the session's
/// works, whose agent would publish or reject them.
fn change_sets(snapshot: &SessionSnapshot) -> Vec<Waits> {
    if snapshot.current_turn_id.is_some() {
        return Vec::new();
    }
    let session = snapshot.session.session_id;
    (snapshot.changesets.iter())
        .map(|changes| {
            let checked = if changes.verified {
                "A verifier passed them."
            } else {
                "No verifier has passed them."
            };
            Waits {
                key: format!("{CHANGES}{}:{}", changes.changeset_id, changes.verified),
                title: "A worker's changes wait to be put in your folder".to_owned(),
                words: checked.to_owned(),
                // Only what a verifier passed is published, whoever asks.
                choices: (changes.verified.then(|| {
                    Choice::new(
                        "publish",
                        "Put them in my folder",
                        Request::ChangesetPublish(ChangesetPublishParams {
                            session_id: session,
                            changeset_id: changes.changeset_id,
                        }),
                        "They are in your folder.",
                    )
                }))
                .into_iter()
                .chain([Choice::new(
                    "reject",
                    "Let go of them",
                    Request::ChangesetReject(ChangesetRejectParams {
                        session_id: session,
                        changeset_id: changes.changeset_id,
                        reason: None,
                    }),
                    "They are let go of, and your folder is as it was.",
                )])
                .collect(),
                how: in_a_terminal(&format!(
                    "oath changeset {} {session} {}",
                    if changes.verified {
                        "publish"
                    } else {
                        "reject"
                    },
                    changes.changeset_id
                )),
                shows: Some(Shows::Changes(ChangesetInspectParams {
                    session_id: session,
                    changeset_id: changes.changeset_id,
                })),
                boxes: Vec::new(),
            }
        })
        .collect()
}

/// All that waits in the session `snapshot` is of, for `/waiting`: each with how it is answered, what is
/// asked in the editor's own way among it.
pub(crate) fn all(snapshot: &SessionSnapshot, waits: &[Waits]) -> String {
    let mut lines: Vec<String> = Vec::new();
    for pending in &snapshot.pending_approvals {
        lines.push(format!(
            "Your agent asks to use `{}`: `oath approval show {}` shows what for.",
            reveal(&pending.capability),
            pending.approval_id
        ));
    }
    for question in &snapshot.pending_questions {
        lines.push(format!(
            "Your agent asks: \"{}\". Your next prompt answers it.",
            reveal(&question.question)
        ));
    }
    for pending in &snapshot.pending_sign_ins {
        lines.push(format!(
            "`{}` waits for you to sign in to it: `oath extension login {}`.",
            reveal(&pending.tool),
            reveal(&pending.integration)
        ));
    }
    lines.extend((waits.iter()).map(|one| {
        // What it is about, where its title does not say: the first line, the rest being shown apart.
        let words = one.words.lines().next().unwrap_or_default();
        [&*ended(&one.title), words, &one.how]
            .into_iter()
            .filter(|words| !words.is_empty())
            .collect::<Vec<_>>()
            .join(" ")
    }));
    if lines.is_empty() {
        return "Nothing waits for you in this session.".to_owned();
    }
    let listed: Vec<String> = lines.iter().map(|line| format!("- {line}")).collect();
    // Some of it is an agent's words, which are drawn as they are and not as Markdown.
    crate::translate::fenced(&listed.join("\n"))
}

/// The answer that has a question answered in the chat instead.
const IN_CHAT: &str = "in_the_chat";
/// The most of an answer in their own words a form takes: the host's own bound, less a choice beside
/// them.
const MOST_OF_AN_ANSWER: usize = 7_700;

/// The form the agent's own question is put to its person by: its choices where it offers any, their own
/// words whether or not it does, and the way back to the chat.
pub(crate) fn question_form(session: &str, ask: &PersonAsk) -> Value {
    let mut choices: Vec<Value> = (ask.choices.iter())
        .map(|choice| json!({ "const": choice, "title": reveal(choice) }))
        .collect();
    choices.push(json!({ "const": IN_CHAT, "title": "Answer in the chat instead" }));
    let words = if ask.choices.is_empty() {
        "Your answer"
    } else {
        "Or in your own words"
    };
    json!({
        "sessionId": session,
        "mode": "form",
        "message": format!("Your agent asks:\n\n{}", oath_core::text::reveal_keeping_lines(&ask.question)),
        "requestedSchema": {
            "type": "object",
            "properties": {
                "words": { "type": "string", "title": words, "maxLength": MOST_OF_AN_ANSWER },
                "choice": { "type": "string", "title": "One of these", "oneOf": choices }
            }
        }
    })
}

/// What a person said to a question of their agent's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Answered {
    /// This.
    With(String),
    /// That they would rather not say.
    Declined,
    /// Nothing, or that they answer in the chat.
    InChat,
}

/// What `answer`, a form's that put `ask`, says: what they chose of what was offered and nothing else, and
/// their own words, both where they gave both.
pub(crate) fn answered(ask: &PersonAsk, answer: Option<&Value>) -> Answered {
    let Some(answer) = answer else {
        return Answered::InChat;
    };
    match answer["action"].as_str() {
        Some("decline") => return Answered::Declined,
        Some("accept") => {}
        _ => return Answered::InChat,
    }
    let word = |key: &str| {
        (answer["content"][key].as_str().map(str::trim)).filter(|word| !word.is_empty())
    };
    let choice = word("choice")
        .filter(|chosen| *chosen == IN_CHAT || ask.choices.iter().any(|choice| choice == chosen));
    match (choice, word("words")) {
        (Some(IN_CHAT), None) | (None, None) => Answered::InChat,
        (Some(IN_CHAT) | None, Some(words)) => Answered::With(words.to_owned()),
        (Some(choice), None) => Answered::With(choice.to_owned()),
        (Some(choice), Some(words)) => Answered::With(format!("{choice}. {words}")),
    }
}

/// What its person put off, by folder, until each is another thing: kept beside their other state, so
/// that opening a folder tomorrow asks nothing they said no to today.
#[derive(Debug, Default)]
pub(crate) struct PutOff {
    file: Option<PathBuf>,
    all: BTreeSet<String>,
}

/// The most that are remembered, the oldest forgotten with the rest where there are more. **Provisional**:
/// nobody has as many folders.
const MOST_PUT_OFF: usize = 1_000;

impl PutOff {
    /// Those kept in `file`; none where there is none, or it is not read.
    pub(crate) fn kept_in(file: Option<PathBuf>) -> Self {
        let all = (file.as_deref())
            .and_then(|file| std::fs::read(file).ok())
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        Self { file, all }
    }

    fn name(folder: &Path, key: &str) -> String {
        format!("{}\n{key}", folder.display())
    }

    /// Whether `key` is, in `folder`.
    pub(crate) fn has(&self, folder: &Path, key: &str) -> bool {
        self.all.contains(&Self::name(folder, key))
    }

    /// Put `key` off in `folder`. One that cannot be written holds for as long as the editor is open.
    pub(crate) fn put(&mut self, folder: &Path, key: &str) {
        use std::os::unix::fs::OpenOptionsExt as _;
        // With what another editor put off meanwhile.
        self.all.append(&mut Self::kept_in(self.file.clone()).all);
        if self.all.len() >= MOST_PUT_OFF {
            self.all.clear();
        }
        self.all.insert(Self::name(folder, key));
        let Some(file) = &self.file else { return };
        let written = serde_json::to_vec(&self.all)
            .map_err(std::io::Error::other)
            .and_then(|bytes| {
                let beside = file.with_extension(format!("{}.partial", std::process::id()));
                let mut made = std::fs::OpenOptions::new()
                    .create(true)
                    .truncate(true)
                    .write(true)
                    .mode(0o600)
                    .open(&beside)?;
                std::io::Write::write_all(&mut made, &bytes)?;
                std::fs::rename(&beside, file)
            });
        if let Err(error) = written {
            tracing::warn!(%error, "what was put off is not kept past this editor");
        }
    }
}

#[cfg(test)]
mod tests {
    use oath_core::ids::{ChangeSetId, ExtensionId, MemoryScopeQuestionId, OperationId, TurnId};
    use oath_protocol::dto::{PendingChangeset, PendingMemoryQuestion, UnknownOperationSummary};

    use super::*;

    fn snapshot() -> SessionSnapshot {
        let session = SessionId::generate();
        serde_json::from_value(json!({
            "session": { "session_id": session, "principal_id": oath_core::principal::LOCAL_USER,
                         "status": "ACTIVE", "created_at": "2026-01-01T00:00:00Z",
                         "updated_at": "2026-01-01T00:00:00Z", "workspace": "/home/me/it" },
            "agents": [], "active_tasks": [], "pending_approvals": [],
            "usage": oath_protocol::dto::UsageSummary::default(),
            "cursor": oath_protocol::cursor::EventCursor::BEGINNING, "taken_at": "2026-01-01T00:00:00Z",
            "changesets": [], "unknown_operations": []
        }))
        .unwrap()
    }

    fn answers(one: &Waits) -> Vec<&'static str> {
        one.choices.iter().map(|choice| choice.value).collect()
    }

    // Each kind is asked with every answer there is to it, and said with the commands for each; the one
    // of a changed thing is another, asked though the first was put off.
    #[test]
    fn each_thing_that_waits_is_asked_with_all_its_answers_and_said_with_their_commands() {
        let now = oath_core::time::Timestamp::UNIX_EPOCH;
        let mut of = snapshot();
        of.unknown_operations.push(UnknownOperationSummary {
            operation_id: OperationId::generate(),
            kind: "PROCESS".to_owned(),
            tool: Some("exec".to_owned()),
            target: Some("git push".to_owned()),
            started_at: None,
            reason: None,
        });
        of.pending_memory_questions.push(PendingMemoryQuestion {
            question_id: MemoryScopeQuestionId::generate(),
            content: "tests run with nextest".to_owned(),
            asked_at: now,
        });
        of.held_back_tools.push(HeldBackTool {
            integration_id: ExtensionId::generate(),
            integration: "issues".to_owned(),
            tool: "get; rm -rf ~".to_owned(),
            local_name: "mcp.issues.get".to_owned(),
            digest: "blake3:one".to_owned(),
        });
        let waits = of_snapshot(&of);
        let said = all(&of, &waits);
        let by = |key: &str| waits.iter().find(|one| one.key.starts_with(key)).unwrap();
        assert_eq!(answers(by("operation:")), ["happened", "did_not"]);
        assert!(by("operation:").title.contains("on git push happen?"));
        assert_eq!(answers(by("memory:")), ["project", "everywhere"]);
        assert_eq!(answers(by("tool:")), ["accept"]);
        assert!(matches!(by("tool:").shows, Some(Shows::Tool(_))));
        for command in [
            "--happened",
            "--did-not-happen",
            "--project",
            "--everywhere",
        ] {
            assert!(said.contains(command), "{command}: {said}");
        }
        assert!(said.contains("tests run with nextest"), "{said}");
        assert!(!said.contains("oath extension tools accept"), "{said}");

        let changed = |verified: bool| {
            let mut of = snapshot();
            of.changesets.push(PendingChangeset {
                changeset_id: "changeset_01a2cdee-57e3-7393-a2ac-9a0dad221f05"
                    .parse::<ChangeSetId>()
                    .unwrap(),
                status: oath_protocol::dto::ChangesetState::Reviewed,
                made_by: oath_core::ids::AgentId::generate(),
                program_task_id: None,
                verified,
            });
            of
        };
        let (before, after) = (of_snapshot(&changed(false)), of_snapshot(&changed(true)));
        assert_eq!(answers(&before[0]), ["reject"]);
        assert!(before[0].how.contains("oath changeset reject"));
        assert_eq!(answers(&after[0]), ["publish", "reject"]);
        assert_ne!(
            before[0].key, after[0].key,
            "asked again once a verifier passed it"
        );
        let mut at_work = changed(true);
        at_work.current_turn_id = Some(TurnId::generate());
        assert!(
            of_snapshot(&at_work).is_empty(),
            "its agent's to publish meanwhile"
        );
    }

    fn server() -> OfferedServerEntry {
        OfferedServerEntry {
            name: "GitHub (work)".to_owned(),
            called: "github-work".to_owned(),
            extension_id: Some(ExtensionId::generate()),
            digest: Some("blake3:one".to_owned()),
            command: vec!["npx".to_owned(), "-y".to_owned(), "a server".to_owned()],
            program: Some("/home/me/.local/bin/npx".to_owned()),
            sees: vec!["/home/me/.local/bin".to_owned()],
            toolchains: vec!["~/.cargo".to_owned()],
            runs_of_folder: vec!["tools/mcp.js".to_owned()],
            by_the_folder: Some("npm".to_owned()),
            loads_from_folder: vec!["src".to_owned()],
            names: vec!["/home/me/notes".to_owned(), "/home/me/key.pem".to_owned()],
            secret: vec!["/home/me/key.pem".to_owned(), ".env".to_owned()],
            variables: vec![
                oath_protocol::command::GivenVariable {
                    name: "GITHUB_TOKEN".to_owned(),
                    chooses_code: false,
                },
                oath_protocol::command::GivenVariable {
                    name: "NODE_OPTIONS".to_owned(),
                    chooses_code: true,
                },
            ],
            left_out: vec![oath_protocol::command::NotGiven {
                what: "PATH".to_owned(),
                why: "is the sandbox's own to set".to_owned(),
            }],
            ..OfferedServerEntry::default()
        }
    }

    // A server is let run by one form, which says what it runs, what it is run from and what it is
    // given; it may do what is ticked and nothing else, and one that is not answered for does nothing.
    #[test]
    fn a_server_is_let_do_what_is_ticked_and_nothing_else() {
        let waits = of_server(&server()).unwrap();
        for said in [
            "npx -y 'a server'",
            "/home/me/.local/bin",
            "That is /home/me/.local/bin/npx.",
            "It sees ~/.cargo too, which your settings show every command.",
            "It runs tools/mcp.js of this project, which whatever works here may change",
            "`npm` runs what this project says, whenever it starts.",
            "It loads code from src of this project, whatever is there whenever it starts.",
            "/home/me/key.pem and .env, which looks like a secret: it sees that too if you let it read",
            "GITHUB_TOKEN and NODE_OPTIONS, which says what code it loads",
            "not given PATH, which is the sandbox's own to set",
            "/home/me/notes, which it sees if you let it read",
        ] {
            assert!(waits.words.contains(said), "{said}\nin {}", waits.words);
        }
        let form = waits.form("s");
        let asked = &form["requestedSchema"]["properties"];
        for ticked in ["read", "write", "web", "own_network"] {
            assert_eq!(asked[ticked]["type"], "boolean");
            assert_eq!(asked[ticked]["default"], false);
        }
        let reach = |content: Value| {
            let answer = json!({ "action": "accept", "content": content });
            let Said::Chose(choice) = waits.said(Some(&answer)) else {
                return None;
            };
            let Request::ExtensionEnable(params) = choice.act() else {
                panic!("it is let run")
            };
            params.reach
        };
        let nothing = EditorServerReach::default();
        assert_eq!(reach(json!({ "answer": "run" })), Some(nothing));
        assert_eq!(
            reach(json!({ "answer": "run", "web": true, "write": "true", "read": 1 })),
            Some(EditorServerReach {
                web: true,
                ..nothing
            })
        );
        assert_eq!(reach(json!({ "web": true })), None);
        assert!(
            of_server(&OfferedServerEntry {
                takes_part: true,
                ..server()
            })
            .is_none()
        );
    }

    #[test]
    fn what_a_server_may_do_is_typed_where_no_form_is_shown() {
        let reach = |web, read| EditorServerReach {
            web,
            read,
            ..EditorServerReach::default()
        };
        for (typed, asks) in [
            ("", OfServers::List),
            (
                " enable github",
                OfServers::Enable("github".to_owned(), reach(false, false)),
            ),
            (
                " enable github with web, read",
                OfServers::Enable("github".to_owned(), reach(true, true)),
            ),
            (" disable github", OfServers::Disable("github".to_owned())),
        ] {
            assert_eq!(of_servers(typed), Ok(asks), "{typed}");
        }
        for none in [
            " enable",
            " enable github web",
            " enable github with",
            " enable x with sudo",
        ] {
            assert!(of_servers(none).is_err(), "{none}");
        }
    }

    // What was put off is, for its folder alone, whichever editor put it off, and what became another
    // thing is not.
    #[test]
    fn what_was_put_off_is_kept_by_folder_and_with_what_another_editor_put_off() {
        let folder = tempfile::tempdir().unwrap();
        let file = Some(folder.path().join("put-off.json"));
        let (mut one, mut other) = (PutOff::kept_in(file.clone()), PutOff::kept_in(file.clone()));
        one.put(Path::new("/a"), "trust:/a:AGENTS.md");
        other.put(Path::new("/a"), "tool:x");
        let kept = PutOff::kept_in(file);
        assert!(
            kept.has(Path::new("/a"), "trust:/a:AGENTS.md") && kept.has(Path::new("/a"), "tool:x")
        );
        assert!(!kept.has(Path::new("/b"), "tool:x"));
        assert!(!kept.has(Path::new("/a"), "trust:/a:AGENTS.md,CLAUDE.md"));
    }

    #[test]
    fn a_questions_answer_is_what_was_offered_or_their_own_words() {
        let ask = PersonAsk {
            id: oath_core::ids::PersonQuestionId::generate(),
            question: "Which?".to_owned(),
            choices: vec!["main".to_owned()],
            turn: None,
        };
        let said = |content: Value| {
            answered(
                &ask,
                Some(&json!({ "action": "accept", "content": content })),
            )
        };
        assert_eq!(
            said(json!({ "choice": "main" })),
            Answered::With("main".to_owned())
        );
        assert_eq!(
            said(json!({ "choice": "main", "words": " now " })),
            Answered::With("main. now".to_owned())
        );
        assert_eq!(said(json!({ "choice": "other" })), Answered::InChat);
        assert_eq!(said(json!({ "choice": 7, "words": "" })), Answered::InChat);
        assert_eq!(
            answered(&ask, Some(&json!({ "action": "decline" }))),
            Answered::Declined
        );
        assert_eq!(answered(&ask, Some(&json!("yes"))), Answered::InChat);
        assert_eq!(answered(&ask, None), Answered::InChat);
    }
}
