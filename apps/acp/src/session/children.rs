//! The children of an editor's session, each a session of its own where the editor shows sessions within one: the
//! agents its own gave tasks to, and the agent programs.
//!
//! A child is known to the editor by its own identity in the host's store, which is no session's and is given to
//! no other. It is announced in the session of the agent that gave it its task before anything of it is shown,
//! and from then on what it says and does, what is asked for it and how it is goes under that identity. The
//! editor may cancel it and nothing else: it is its giver's to speak to, and its person's by `/tell`.

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use oath_core::ids::{AgentId, ProgramTaskId, SessionId};
use oath_protocol::cursor::EventCursor;
use oath_protocol::dto::{
    AgentState, AssignmentSummary, PendingApproval, ProgramPauseName, ProgramPauseSummary,
    ProgramTaskState,
};
use oath_protocol::envelope::EventFrame;
use oath_protocol::event_name::PublicEvent;
use oath_protocol::program_words;
use serde_json::{Value, json};

use super::{Effect, Replay, Session, SessionSnapshot, Spent, bodies, body};
use crate::rpc::RpcError;
use crate::wire::{
    ConfigOption, ConfigValue, ContentBlock, PlanEntry, SessionUpdate, StateUpdate, StopReason,
    SubagentUpdate, ToolCall, ToolCallStatus, ToolCallUpdate, ToolKind,
};

/// How much of what a child is for its title shows, in characters. **Provisional**: a list's line.
const MOST_OF_TITLE: usize = 60;

/// The most events kept of children that are not known yet. **Provisional**: those of the moment a session is
/// opened in, before the host has said which children it has.
const MOST_HELD: usize = 2_000;

/// A child of a session's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Child {
    /// An agent.
    Agent(AgentId),
    /// An agent program, by its task.
    Program(ProgramTaskId),
}

impl fmt::Display for Child {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Agent(id) => id.fmt(f),
            Self::Program(id) => id.fmt(f),
        }
    }
}

impl FromStr for Child {
    type Err = ();

    fn from_str(named: &str) -> Result<Self, ()> {
        (named.parse().map(Self::Agent))
            .or_else(|_| named.parse().map(Self::Program))
            .map_err(|_| ())
    }
}

/// Where the editor shows something: in a session it opened, or in a child of one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Place {
    /// The session it opened.
    pub(crate) session: SessionId,
    /// The child, where it is in one.
    pub(crate) child: Option<Child>,
}

impl From<SessionId> for Place {
    fn from(session: SessionId) -> Self {
        Self {
            session,
            child: None,
        }
    }
}

impl fmt::Display for Place {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.child {
            Some(child) => child.fmt(f),
            None => self.session.fmt(f),
        }
    }
}

/// The children of a session, and what is known of each.
#[derive(Debug, Default)]
pub(crate) struct Children {
    /// Whether the editor shows them, which it says as it begins.
    pub(super) shown: bool,
    known: HashMap<Child, Known>,
    /// In the order they were given their tasks, a child's child after it.
    order: Vec<Child>,
    /// What came of those not known yet.
    held: Vec<EventFrame>,
}

/// One of them.
#[derive(Debug)]
struct Known {
    /// Whose child it is; the session's own agent's for none.
    parent: Option<Child>,
    /// It, as a session.
    is: Box<Session>,
    /// What it is called, and what it is for.
    title: String,
    description: String,
    /// Its folder, where that is not its parent's.
    folder: Option<String>,
    /// How it is, as the editor was last told.
    at: StateUpdate,
    /// How it is while it is paused, where a program is.
    paused: Option<StateUpdate>,
    /// Where it began, where that was seen.
    began: Option<EventCursor>,
    /// Whether the editor was told that it is there.
    is_told: bool,
    /// Whether it has ended, and is given nothing more.
    over: bool,
    /// What a program is at: each step's title, and the tool call it is shown as.
    steps: Vec<(String, String)>,
    /// What it is served by, as the editor was last told.
    served: Vec<(&'static str, String)>,
}

impl Known {
    /// All a client is told of it, as of now.
    fn announced(&self, child: Child) -> Effect {
        let mut update = SubagentUpdate::of(child.to_string());
        update.title = Some(self.title.clone());
        update.description = Some(self.description.clone());
        update.cwd = self.folder.clone().map(Some);
        update.capabilities = Some(if self.over {
            json!({})
        } else {
            json!({ "cancel": {} })
        });
        update.state = Some(self.at.clone());
        self.in_parent(SessionUpdate::SubagentUpdate(update))
    }

    /// `update`, in the session of whoever gave it its task.
    fn in_parent(&self, update: SessionUpdate) -> Effect {
        of(self.parent, Effect::Update(update))
    }

    /// It is `at` from now on: what the editor is told, where that is news.
    fn is_at(&mut self, child: Child, at: StateUpdate) -> Option<Effect> {
        if self.at == at {
            return None;
        }
        self.at = at.clone();
        let mut update = SubagentUpdate::of(child.to_string());
        update.state = Some(at);
        if self.over {
            // There is nothing more of it to cancel, and an agent's copy of the folder goes with it.
            update.capabilities = Some(json!({}));
            if matches!(child, Child::Agent(_)) && self.folder.take().is_some() {
                update.cwd = Some(None);
            }
        }
        Some(self.in_parent(SessionUpdate::SubagentUpdate(update)))
    }

    /// Say what it is told of nobody else for, as a message of its own: why it stopped, and what its person may do.
    fn notes(&self, child: Child, words: Option<String>, at: &str) -> Option<Effect> {
        let note = SessionUpdate::AgentMessageChunk {
            content: ContentBlock::text(format!("[{}]", words?)),
            message_id: Some(format!("{at}-note")),
        };
        Some(of(Some(child), Effect::Update(note)))
    }

    /// Whether its person is asked something for it.
    fn waits(&self) -> bool {
        !self.is.asked.is_empty() || !self.is.sign_ins.is_empty()
    }

    /// It does nothing more, `at` being how it ended.
    fn ends(&mut self, child: Child, at: StateUpdate) -> Vec<Effect> {
        self.over = true;
        // What was asked for it and not answered is asked no more.
        let mut effects: Vec<Effect> = (self.is.requests().into_iter())
            .map(Effect::Withdraw)
            .collect();
        self.is.asked.clear();
        self.is.sign_ins.clear();
        effects.extend(self.has_used(child));
        effects.extend(self.is_at(child, at));
        effects
    }

    /// What it has used, where the editor was told otherwise.
    fn has_used(&mut self, child: Child) -> Option<Effect> {
        let used = self.is.spent.update()?;
        Some(of(Some(child), Effect::Update(used)))
    }

    /// What it uses, as options of one value each, all of them.
    fn options(&self, child: Child) -> Option<Effect> {
        let config_options: Vec<ConfigOption> = (self.served.iter())
            .map(|(what, value)| match *what {
                "model" => only("model", "Model", "model", value),
                _ => only("reasoning", "Reasoning", "thought_level", value),
            })
            .collect();
        (!config_options.is_empty()).then(|| {
            let update = SessionUpdate::ConfigOptionUpdate { config_options };
            of(Some(child), Effect::Update(update))
        })
    }
}

/// `effect`, of `child` where it is of one.
fn of(child: Option<Child>, effect: Effect) -> Effect {
    match child {
        Some(child) => Effect::Of(child, Box::new(effect)),
        None => effect,
    }
}

/// Who an event is of.
enum Whose {
    /// The session's own, or of none of its agents.
    Own,
    /// A child's.
    Child(Child),
    /// Of one that is not known yet, or will never be.
    Unknown,
}

/// How a program is while it is paused: one that has nothing left waits for its person to say that it goes on, and what
/// it waits for otherwise comes without them.
fn at_a_pause(pause: &ProgramPauseSummary) -> StateUpdate {
    let theirs = matches!(
        pause.reason,
        ProgramPauseName::PlanSpent | ProgramPauseName::OutOfTime | ProgramPauseName::BudgetSpent
    );
    if theirs && pause.goes_on.is_none() {
        StateUpdate::requires_action()
    } else {
        StateUpdate::still()
    }
}

/// The beginning of `text`, on one line, as a title shows it.
fn begins(text: &str) -> String {
    let line = text.trim().lines().next().unwrap_or_default().trim();
    let shown = oath_core::text::reveal(line);
    if shown.chars().count() <= MOST_OF_TITLE {
        return shown.into_owned();
    }
    let cut: String = shown.chars().take(MOST_OF_TITLE).collect();
    format!("{}…", cut.trim_end())
}

/// What a worker was given to do, as it is said to it.
fn said_to_it(assignment: &AssignmentSummary) -> String {
    let mut said = assignment.objective.trim().to_owned();
    let mut lists = |name: &str, lines: &[String]| {
        if !lines.is_empty() {
            said.push_str(&format!("\n\n{name}:\n"));
            for line in lines {
                said.push_str(&format!("\n- {line}"));
            }
        }
    };
    lists("To deliver", assignment.deliverable.as_slice());
    lists("Done when", &assignment.success_criteria);
    lists("Held to", &assignment.constraints);
    lists("Files", &assignment.files);
    oath_core::text::reveal_keeping_lines(&said).into_owned()
}

/// An option that has one value, which the editor shows and may not change.
fn only(id: &str, name: &str, category: &str, value: &str) -> ConfigOption {
    ConfigOption {
        id: id.to_owned(),
        name: name.to_owned(),
        description: "What this worker uses. Its giver chose it, and it is not changed here."
            .to_owned(),
        category: category.to_owned(),
        kind: "select".to_owned(),
        current_value: value.to_owned(),
        options: vec![ConfigValue {
            value: value.to_owned(),
            name: value.to_owned(),
            description: None,
        }],
    }
}

/// The text a field of `frame`'s holds, or how it begins where it is kept apart.
fn text_of(frame: &EventFrame, field: &str) -> Option<String> {
    let content = frame.data.get(field)?;
    let text = (content.get("text").or_else(|| content.get("preview")))?;
    text.as_str().map(str::to_owned)
}

impl Children {
    /// None of a session's yet, `shown` being whether its editor shows them.
    pub(super) fn to_an_editor(shown: bool) -> Self {
        Self {
            shown,
            ..Self::default()
        }
    }

    fn get(&mut self, child: Child) -> Option<&mut Known> {
        self.known.get_mut(&child)
    }

    /// The children whose work `said` names, which the call that came to it leads to.
    pub(super) fn named_in(&self, said: &str) -> Vec<Child> {
        (self.order.iter().copied())
            .filter(|child| said.contains(&child.to_string()))
            .collect()
    }
}

impl Session {
    /// It, or the child of its.
    pub(crate) fn within(&mut self, child: Option<Child>) -> Option<&mut Self> {
        match child {
            None => Some(self),
            Some(child) => self.children.get(child).map(|known| known.is.as_mut()),
        }
    }

    /// Say whether the editor shows its children apart.
    pub(crate) fn shows_children(&mut self, shown: bool) {
        self.children.shown = shown;
    }

    /// Its children, as places of it.
    pub(crate) fn childrens_places(&self) -> Vec<Place> {
        (self.children.order.iter())
            .map(|child| Place {
                session: self.id,
                child: Some(*child),
            })
            .collect()
    }

    /// Whether `child` is one of its that an editor may cancel now.
    pub(crate) fn may_cancel(&self, child: Child) -> bool {
        (self.children.known.get(&child)).is_some_and(|known| !known.over)
    }

    /// The requests put to the editor for its children, unanswered.
    pub(crate) fn childrens_requests(&self) -> Vec<i64> {
        (self.children.known.values())
            .flat_map(|known| known.is.requests())
            .collect()
    }

    /// Nothing put to the editor for a child came to it, but what it has a request for.
    pub(super) fn nothing_is_presented_of_children(&mut self) {
        for known in self.children.known.values_mut() {
            known.is.nothing_is_presented();
        }
    }

    /// Whether what waits is asked for a child of its that is shown apart.
    pub(super) fn is_a_childs(&self, asked: &PendingApproval) -> bool {
        self.children.shown && self.child_asking(asked).is_some()
    }

    fn child_asking(&self, asked: &PendingApproval) -> Option<Child> {
        let program = asked.program_task_id.map(Child::Program);
        program.or_else(|| {
            (!self.is_root(Some(asked.agent_id))).then_some(Child::Agent(asked.agent_id))
        })
    }

    /// A child given a task by `parent`, working in `folder` where it has one of its own.
    fn given(
        &mut self,
        child: Child,
        parent: Option<Child>,
        (called, objective): (&str, &str),
        folder: Option<String>,
    ) {
        let mut is = Self::new(
            self.id,
            folder.as_deref().map_or_else(
                || (self.within(parent)).map_or_else(PathBuf::new, |parent| parent.cwd.clone()),
                |folder| Path::new(folder).to_path_buf(),
            ),
        );
        is.host = self.host;
        is.apart = true;
        // The editor knows of it from here on: what is its own comes after this.
        is.untold = None;
        if let Child::Agent(agent) = child {
            is.root = Some(agent);
        }
        let begins = begins(objective);
        let title = match begins.as_str() {
            "" => called.to_owned(),
            begins => format!("{called}: {begins}"),
        };
        if !self.children.known.contains_key(&child) {
            self.children.order.push(child);
        }
        self.children.known.insert(
            child,
            Known {
                parent,
                is: Box::new(is),
                title,
                description: oath_core::text::reveal_keeping_lines(objective.trim()).into_owned(),
                folder,
                at: StateUpdate::running(),
                paused: None,
                began: None,
                is_told: false,
                over: false,
                steps: Vec::new(),
                served: Vec::new(),
            },
        );
    }

    /// Who `frame` is of.
    fn whose(&self, frame: &EventFrame) -> Whose {
        let id = |name: &str| frame.data.get(name).and_then(Value::as_str);
        // What is asked or called is its asker's, whoever settles it.
        if let Some(approval) = id("approval_id").and_then(|id| id.parse().ok())
            && let Some((child, _)) = (self.children.known.iter())
                .find(|(_, known)| known.is.asked.contains_key(&approval))
        {
            return Whose::Child(*child);
        }
        if let Some(operation) = id("operation_id").and_then(|id| id.parse().ok())
            && let Some((child, _)) = (self.children.known.iter())
                .find(|(_, known)| known.is.calls.contains_key(&operation))
        {
            return Whose::Child(*child);
        }
        let known = |child: Child| {
            if self.children.known.contains_key(&child) {
                Whose::Child(child)
            } else {
                Whose::Unknown
            }
        };
        if let Some(task) = id("program_task_id").and_then(|id| id.parse().ok()) {
            return known(Child::Program(task));
        }
        let agent = (frame.agent_id).or_else(|| id("agent_id").and_then(|id| id.parse().ok()));
        match agent {
            Some(agent) if self.root.is_some() && !self.is_root(Some(agent)) => {
                known(Child::Agent(agent))
            }
            _ => Whose::Own,
        }
    }

    /// What `frame` means where it is of a child that is shown apart; none where it is the session's own.
    pub(super) fn of_a_child(&mut self, frame: &EventFrame, show: bool) -> Option<Vec<Effect>> {
        if !self.children.shown {
            return None;
        }
        // What its call used is counted once, whenever it is known whose that was.
        let mut counted = match self.whose(frame) {
            Whose::Own => Vec::new(),
            Whose::Child(_) | Whose::Unknown => self.counts(frame),
        };
        counted.extend(self.does(frame, show)?);
        Some(if show { counted } else { Vec::new() })
    }

    /// What `frame` shows of a child, its use apart.
    fn does(&mut self, frame: &EventFrame, show: bool) -> Option<Vec<Effect>> {
        let whose = self.whose(frame);
        let mut effects = match &frame.event {
            PublicEvent::AgentAdmitted => self.agent_begins(frame, show)?,
            PublicEvent::AgentMessageSent => self.passes_between(frame),
            PublicEvent::ProgramTaskCreated => self.program_begins(frame, show),
            _ => match whose {
                Whose::Own => return None,
                Whose::Unknown => {
                    self.holds_for(frame);
                    return Some(Vec::new());
                }
                Whose::Child(child) => {
                    match (child, &frame.event) {
                        (Child::Agent(_), PublicEvent::AgentEnded) => self.agent_ends(child, frame),
                        (Child::Program(task), event)
                            if event.as_str().starts_with("program_task.") =>
                        {
                            // What `/programs` and `/tell` go by.
                            self.program(frame, false);
                            self.program_does(task, frame)
                        }
                        _ => self.hears(child, frame),
                    }
                }
            },
        };
        // Nothing of one comes before that it is there, where it began as nothing was shown.
        if show
            && let Whose::Child(child) = self.whose(frame)
            && let Some(known) = self.children.get(child)
            && !std::mem::replace(&mut known.is_told, true)
        {
            effects.insert(0, known.announced(child));
        }
        Some(effects)
    }

    /// What `frame` means in every one of them: of what their person settled for them all at once.
    pub(super) fn all_hear(&mut self, frame: &EventFrame) -> Vec<Effect> {
        let children = self.children.order.clone();
        (children.into_iter())
            .flat_map(|child| self.hears(child, frame))
            .collect()
    }

    /// What a child's call used counts in what the session did.
    fn counts(&mut self, frame: &EventFrame) -> Vec<Effect> {
        if frame.event != PublicEvent::InferenceInvocationCompleted {
            return Vec::new();
        }
        let (Some(used), Some(at)) = (body::<bodies::Invocation>(frame), frame.cursor) else {
            return Vec::new();
        };
        self.spent.with(at, &used, false);
        let live = self.replay.is_none();
        (live.then(|| self.spent.update()).flatten())
            .map(Effect::Update)
            .into_iter()
            .collect()
    }

    /// What `frame` means in `child`, and how that one is since.
    fn hears(&mut self, child: Child, frame: &EventFrame) -> Vec<Effect> {
        let replay = self.replay.as_ref().map(|replay| Replay {
            by: replay.by,
            show: replay.show,
            done: None,
        });
        let given_back = self.given_back;
        let Some(known) = self.children.get(child) else {
            return Vec::new();
        };
        known.is.replay = replay;
        known.is.given_back = given_back;
        let waited = known.waits();
        let mut effects: Vec<Effect> = (known.is.observe(frame).into_iter())
            .map(|effect| of(Some(child), effect))
            .collect();
        effects.extend(known.is_served_by(child, frame));
        if !known.over {
            let at = match &known.paused {
                _ if known.waits() => StateUpdate::requires_action(),
                Some(paused) => paused.clone(),
                None if waited => StateUpdate::running(),
                None => known.at.clone(),
            };
            effects.extend(known.is_at(child, at));
        }
        self.given_back = known.is.given_back;
        effects
    }

    /// Keep `frame` until the host has said whose it is.
    fn holds_for(&mut self, frame: &EventFrame) {
        if self.children.held.len() < MOST_HELD {
            self.children.held.push(frame.clone());
        }
    }

    /// An agent was given a task: none where it is the session's own.
    fn agent_begins(&mut self, frame: &EventFrame, show: bool) -> Option<Vec<Effect>> {
        let field = |name: &str| frame.data.get(name).and_then(Value::as_str);
        let agent: AgentId = field("agent_id")?.parse().ok()?;
        let parent: AgentId = field("parent_agent_id")?.parse().ok()?;
        let parent = (!self.is_root(Some(parent))).then_some(Child::Agent(parent));
        if parent.is_some_and(|parent| !self.children.known.contains_key(&parent)) {
            // Whose it is, is not known yet: it is not said to be anybody else's.
            self.holds_for(frame);
            return Some(Vec::new());
        }
        let assignment = assignment(frame);
        let child = Child::Agent(agent);
        self.given(
            child,
            parent,
            (field("profile").unwrap_or("agent"), &assignment.objective),
            field("folder").map(str::to_owned),
        );
        Some(self.begun(child, &assignment, (frame, show)))
    }

    /// An agent program was given one.
    fn program_begins(&mut self, frame: &EventFrame, show: bool) -> Vec<Effect> {
        let field = |name: &str| frame.data.get(name).and_then(Value::as_str);
        self.program(frame, false);
        let Some(task) = field("program_task_id").and_then(|id| id.parse().ok()) else {
            return Vec::new();
        };
        let assignment = assignment(frame);
        let child = Child::Program(task);
        let giver = frame.agent_id.filter(|agent| !self.is_root(Some(*agent)));
        let parent = giver.map(Child::Agent);
        if parent.is_some_and(|parent| !self.children.known.contains_key(&parent)) {
            self.holds_for(frame);
            return Vec::new();
        }
        let called = oath_core::text::reveal(field("program").unwrap_or("agent program"));
        self.given(
            child,
            parent,
            (&called, &assignment.objective),
            field("folder").map(str::to_owned),
        );
        let model = ["model", "effort"].map(|name| (name, field(name).map(str::to_owned)));
        let mut effects = self.begun(child, &assignment, (frame, show));
        let not_run: Vec<&str> = (frame.data.get("not_run").and_then(Value::as_array))
            .map(|names| names.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        if !not_run.is_empty() {
            let names = oath_core::text::reveal(&not_run.join(", ")).into_owned();
            let words = format!("What this project sets for it is not started here: {names}");
            let at = frame.cursor.map(|at| at.to_string()).unwrap_or_default();
            let known = self.children.get(child);
            effects.extend(known.and_then(|known| known.notes(child, Some(words), &at)));
        }
        if let Some(known) = self.children.get(child) {
            effects.extend(known.uses(child, model));
        }
        effects
    }

    /// What a child that begins is shown by: that it is there, and what it was given to do, which its giver said
    /// to it.
    fn begun(
        &mut self,
        child: Child,
        assignment: &AssignmentSummary,
        (frame, show): (&EventFrame, bool),
    ) -> Vec<Effect> {
        let id = self.id.to_string();
        let Some(known) = self.children.get(child) else {
            return Vec::new();
        };
        if let Some(at) = frame.cursor {
            known.is.spent = Spent::since(at);
        }
        known.began = frame.cursor;
        known.is_told = show;
        let giver = known.parent.map_or(id, |parent| parent.to_string());
        vec![
            known.announced(child),
            of(
                Some(child),
                Effect::Update(SessionUpdate::SessionMessage {
                    message_id: format!("{child}-task"),
                    sender_session_id: Some(giver),
                    recipient_session_id: Some(child.to_string()),
                    sender_message_id: None,
                    recipient_message_id: None,
                    content: vec![ContentBlock::text(said_to_it(assignment))],
                }),
            ),
        ]
    }

    /// What one of the session's agents says to another, in each of the two sessions that is shown.
    fn passes_between(&mut self, frame: &EventFrame) -> Vec<Effect> {
        let field = |name: &str| frame.data.get(name).and_then(Value::as_str);
        let party = |name: &str| field(name).and_then(|id| id.parse::<AgentId>().ok());
        let (Some(id), Some(said)) = (field("message_id"), field("body")) else {
            return Vec::new();
        };
        self.said_between(
            id,
            party("from_agent_id").map(Child::Agent),
            party("to_agent_id").map(Child::Agent),
            said,
        )
    }

    /// `said`, the message `id`, from one worker to another.
    fn said_between(
        &self,
        id: &str,
        from: Option<Child>,
        to: Option<Child>,
        said: &str,
    ) -> Vec<Effect> {
        // Where each of the two is shown, if it is: the session itself for its own agent.
        let shown = |party: Option<Child>| -> Option<(Option<Child>, String)> {
            match party? {
                Child::Agent(agent) if self.is_root(Some(agent)) => {
                    Some((None, self.id.to_string()))
                }
                child => (self.children.known.contains_key(&child))
                    .then(|| (Some(child), child.to_string())),
            }
        };
        let (from, to) = (shown(from), shown(to));
        let name =
            |party: &Option<(Option<Child>, String)>| party.as_ref().map(|(_, id)| id.clone());
        let sent = format!("{id}-sent");
        let content = vec![ContentBlock::text(
            oath_core::text::reveal_keeping_lines(said).into_owned(),
        )];
        let mut effects = Vec::new();
        if let Some((at, _)) = &from {
            effects.push(of(
                *at,
                Effect::Update(SessionUpdate::SessionMessage {
                    message_id: sent.clone(),
                    sender_session_id: name(&from),
                    recipient_session_id: name(&to),
                    sender_message_id: None,
                    recipient_message_id: to.is_some().then(|| id.to_owned()),
                    content: content.clone(),
                }),
            ));
        }
        if let Some((at, _)) = &to {
            effects.push(of(
                *at,
                Effect::Update(SessionUpdate::SessionMessage {
                    message_id: id.to_owned(),
                    sender_session_id: name(&from),
                    recipient_session_id: name(&to),
                    sender_message_id: from.is_some().then_some(sent),
                    recipient_message_id: None,
                    content,
                }),
            ));
        }
        effects
    }

    /// An agent ended, as its last turn did where it says more.
    fn agent_ends(&mut self, child: Child, frame: &EventFrame) -> Vec<Effect> {
        let status = (frame.data.get("status"))
            .and_then(|status| serde_json::from_value::<AgentState>(status.clone()).ok());
        let Some(known) = self.children.get(child) else {
            return Vec::new();
        };
        let turn = known.is.endings.back().map(super::Ended::reason);
        let at = match (status, turn) {
            (Some(AgentState::Cancelled), _) => StateUpdate::idle(StopReason::Cancelled),
            (Some(AgentState::Lost), _) => StateUpdate::failed(&RpcError::internal(
                "the host stopped as it worked, and it is not known what became of its last step",
            )),
            (Some(AgentState::Failed), Some(Err(why))) => StateUpdate::failed(&why),
            (Some(AgentState::Failed), _) => {
                StateUpdate::failed(&RpcError::internal("it ended and its task is not done"))
            }
            (_, Some(Ok(Some(reason)))) => StateUpdate::idle(reason),
            _ => StateUpdate::idle(StopReason::EndTurn),
        };
        known.ends(child, at)
    }

    /// What an agent program did, in its own session.
    fn program_does(&mut self, task: ProgramTaskId, frame: &EventFrame) -> Vec<Effect> {
        let child = Child::Program(task);
        let field = |name: &str| frame.data.get(name).and_then(Value::as_str);
        let at = frame.cursor.map(|at| at.to_string()).unwrap_or_default();
        let words = program_words::words(frame, program_words::Typed::EDITOR)
            .map(|words| words.trim().to_owned());
        // The host's own words of its pause or its end, which are told as such.
        if frame.data.get("from_host").and_then(Value::as_bool) == Some(true) {
            return Vec::new();
        }
        // A message of its to an agent, or of one to it, is in both their sessions.
        if matches!(
            frame.event,
            PublicEvent::ProgramMessageReceived | PublicEvent::ProgramMessageSent
        ) {
            let agent = |name: &str| field(name).and_then(|id| id.parse().ok()).map(Child::Agent);
            let (from, to) = if frame.event == PublicEvent::ProgramMessageSent {
                (agent("from_agent_id"), Some(child))
            } else {
                (Some(child), agent("to_agent_id"))
            };
            let id = field("message_id").unwrap_or(&at);
            let mut effects = self.said_between(id, from, to, field("body").unwrap_or_default());
            let known = self.children.get(child);
            // Its giver answers what it asks, or its person, who is told how.
            if field("type") == Some("QUESTION")
                && frame.event == PublicEvent::ProgramMessageReceived
            {
                effects.extend(known.and_then(|known| known.notes(child, words, &at)));
            }
            return effects;
        }
        let Some(known) = self.children.get(child) else {
            return Vec::new();
        };
        let own = |update: SessionUpdate| of(Some(child), Effect::Update(update));
        let mut effects = Vec::new();
        match &frame.event {
            PublicEvent::ProgramConversationOpened => {
                let model = ["model", "effort"].map(|name| (name, field(name).map(str::to_owned)));
                effects.extend(known.uses(child, model));
            }
            PublicEvent::ProgramSaid => {
                let kept = frame
                    .data
                    .pointer("/content/artifact_id")
                    .and_then(Value::as_str);
                let text = text_of(frame, "content").unwrap_or_default();
                effects.push(of(
                    Some(child),
                    match kept.and_then(|id| id.parse().ok()) {
                        Some(artifact) => Effect::Stored {
                            artifact,
                            preview: text,
                            streamed: String::new(),
                            message_id: at,
                            user: false,
                        },
                        None => Effect::Update(SessionUpdate::AgentMessageChunk {
                            content: ContentBlock::text(text),
                            message_id: Some(at),
                        }),
                    },
                ));
            }
            // The person's words to it, by `/tell` or in another client.
            PublicEvent::ProgramPersonMessageSent => {
                effects.extend(text_of(frame, "content").map(|text| {
                    own(SessionUpdate::UserMessageChunk {
                        content: ContentBlock::text(text),
                        message_id: Some(at),
                    })
                }));
            }
            PublicEvent::ProgramPlanned => {
                let entries = (frame.data.get("entries").and_then(Value::as_array))
                    .map(|entries| entries.iter().filter_map(PlanEntry::of_a_program).collect())
                    .unwrap_or_default();
                effects.push(own(SessionUpdate::Plan { entries }));
            }
            PublicEvent::ProgramStepBegan => {
                let title = field("title").unwrap_or_default().to_owned();
                let id = format!("step-{at}");
                effects.push(own(SessionUpdate::ToolCall(step(
                    &id,
                    &title,
                    field("kind"),
                    ToolCallStatus::InProgress,
                ))));
                known.steps.push((title, id));
            }
            PublicEvent::ProgramStepEnded => {
                let title = field("title").unwrap_or_default();
                let status = match frame.data.get("failed").and_then(Value::as_bool) {
                    Some(true) => ToolCallStatus::Failed,
                    _ => ToolCallStatus::Completed,
                };
                let began = known.steps.iter().position(|(began, _)| began == title);
                effects.push(own(match began {
                    Some(at) => SessionUpdate::ToolCallUpdate(ToolCallUpdate {
                        tool_call_id: known.steps.remove(at).1,
                        status: Some(status),
                        ..ToolCallUpdate::default()
                    }),
                    None => SessionUpdate::ToolCall(step(
                        &format!("step-{at}"),
                        title,
                        field("kind"),
                        status,
                    )),
                }));
            }
            PublicEvent::ProgramTaskStarted => {
                known.paused = None;
                effects.extend(known.is_at(child, StateUpdate::running()));
            }
            PublicEvent::ProgramTaskPaused => {
                effects.extend(known.notes(child, words, &at));
                let pause = (frame.data.get("pause"))
                    .and_then(|pause| serde_json::from_value(pause.clone()).ok());
                let at = pause.as_ref().map_or_else(StateUpdate::still, at_a_pause);
                known.paused = Some(at.clone());
                effects.extend(known.is_at(child, at));
            }
            PublicEvent::ProgramTaskExtended => {
                effects.extend(known.notes(child, words, &at));
                let model = ["model", "effort"].map(|name| (name, field(name).map(str::to_owned)));
                effects.extend(known.uses(child, model));
                match field("goes_on") {
                    Some("NOW") => {
                        known.paused = None;
                        effects.extend(known.is_at(child, StateUpdate::running()));
                    }
                    // By itself, when what it waits for returns: nobody is waited for.
                    Some(_) if known.paused.is_some() => {
                        known.paused = Some(StateUpdate::still());
                        effects.extend(known.is_at(child, StateUpdate::still()));
                    }
                    _ => {}
                }
            }
            PublicEvent::ProgramTaskEnded => {
                // Steps whose end it told nobody are left as they were last shown.
                known.steps.clear();
                effects.extend(known.notes(child, words, &at));
                let state = (frame.data.get("state")).and_then(|state| {
                    serde_json::from_value::<ProgramTaskState>(state.clone()).ok()
                });
                let at = match state {
                    Some(ProgramTaskState::Finished) => StateUpdate::idle(StopReason::EndTurn),
                    Some(ProgramTaskState::Cancelled) => StateUpdate::idle(StopReason::Cancelled),
                    other => StateUpdate::failed(&RpcError::internal(match other {
                        Some(ProgramTaskState::OutOfTime) => "its time ran out",
                        Some(ProgramTaskState::Lost) => {
                            "the host stopped as it worked, and it could not be taken up again"
                        }
                        Some(ProgramTaskState::NotStarted) => "its program was never begun",
                        _ => "it gave no answer, or failed",
                    })),
                };
                effects.extend(known.ends(child, at));
            }
            _ => {}
        }
        effects
    }

    /// Take in the children `snapshot` shows that have not ended and were not known: announced, with what came
    /// of each meanwhile and what is asked for it.
    pub(crate) fn knows(&mut self, snapshot: &SessionSnapshot) -> Vec<Effect> {
        if !self.children.shown {
            return Vec::new();
        }
        let mut new = Vec::new();
        // One whose end is in no history of this session's, as where a fork's holds the beginning alone, is not at work here.
        let at_work: Vec<Child> = (snapshot.agents.iter())
            .filter(|agent| !has_ended(agent.status))
            .map(|agent| Child::Agent(agent.agent_id))
            .chain(
                (snapshot.program_tasks.iter())
                    .filter(|task| !is_settled(task.state))
                    .map(|task| Child::Program(task.program_task_id)),
            )
            .collect();
        for (child, known) in &mut self.children.known {
            let began_since = (known.began).is_some_and(|began| snapshot.cursor.is_before(began));
            if !began_since && !at_work.contains(child) {
                known.over = true;
            }
        }
        for agent in &snapshot.agents {
            let (child, Some(parent)) = (Child::Agent(agent.agent_id), agent.parent_agent_id)
            else {
                continue;
            };
            let over = has_ended(agent.status);
            let parent = (!self.is_root(Some(parent))).then_some(Child::Agent(parent));
            let is_known = |child: &Child| self.children.known.contains_key(child);
            if over || is_known(&child) || parent.is_some_and(|parent| !is_known(&parent)) {
                continue;
            }
            self.given(
                child,
                parent,
                (
                    agent.profile.as_deref().unwrap_or("agent"),
                    agent.objective.as_deref().unwrap_or_default(),
                ),
                agent.folder.clone(),
            );
            new.push(child);
        }
        for task in &snapshot.program_tasks {
            let child = Child::Program(task.program_task_id);
            let over = is_settled(task.state);
            if over || self.children.known.contains_key(&child) {
                continue;
            }
            let parent = (!self.is_root(Some(task.given_by)))
                .then_some(Child::Agent(task.given_by))
                .filter(|parent| self.children.known.contains_key(parent));
            let called = oath_core::text::reveal(&task.program).into_owned();
            self.given(
                child,
                parent,
                (&called, &task.objective),
                task.folder.clone(),
            );
            if let (Some(pause), Some(known)) = (&task.pause, self.children.get(child)) {
                known.at = at_a_pause(pause);
                known.paused = Some(known.at.clone());
            }
            new.push(child);
        }
        for asked in &snapshot.pending_approvals {
            if let Some(known) = self
                .child_asking(asked)
                .and_then(|it| self.children.get(it))
            {
                known.is.seed(std::slice::from_ref(asked));
            }
        }
        for held in &snapshot.pending_sign_ins {
            if let Some(known) = self.children.get(Child::Agent(held.agent_id)) {
                known.is.seed_sign_ins(std::slice::from_ref(held));
            }
        }
        let mut effects = Vec::new();
        // And those that began as nothing was shown yet.
        let untold = (self.children.known.iter())
            .filter(|(child, known)| !known.is_told && !known.over && !new.contains(child))
            .map(|(child, _)| *child);
        let untold: Vec<Child> = untold.collect();
        for child in untold {
            if let Some(known) = self.children.get(child) {
                known.is_told = true;
                effects.push(known.announced(child));
            }
        }
        for child in new {
            if let Some(known) = self.children.get(child) {
                // What it used before is not known here, and so neither what it has cost.
                known.is.spent = Spent::midway(snapshot.cursor);
                if known.waits() {
                    known.at = StateUpdate::requires_action();
                }
                known.is_told = true;
                effects.push(known.announced(child));
            }
        }
        // What came of them before they were known; of any other it is not known whose child it is.
        for frame in std::mem::take(&mut self.children.held) {
            let begins = matches!(
                frame.event,
                PublicEvent::AgentAdmitted | PublicEvent::ProgramTaskCreated
            );
            if begins || matches!(self.whose(&frame), Whose::Child(_)) {
                effects.extend(self.does(&frame, true).unwrap_or_default());
            }
        }
        self.children.held.clear();
        effects
    }

    /// Each child that has not ended, as it is now: what an editor that opened the session is told once it has,
    /// since what it was shown before was history.
    pub(crate) fn children_now(&mut self) -> Vec<Effect> {
        let mut effects = Vec::new();
        for child in &self.children.order {
            let Some(known) = self.children.known.get_mut(child) else {
                continue;
            };
            if known.over {
                // A copy of the folder that was kept for a while may be gone since.
                let gone = (known.folder.as_deref()).is_some_and(|at| !Path::new(at).exists());
                if gone {
                    known.folder = None;
                    let mut update = SubagentUpdate::of(child.to_string());
                    update.cwd = Some(None);
                    effects.push(known.in_parent(SessionUpdate::SubagentUpdate(update)));
                }
                continue;
            }
            effects.push(known.announced(*child));
            effects.extend(known.options(*child));
            known.is.spent.say_again();
            effects.extend(known.has_used(*child));
        }
        effects
    }

    /// Nobody can say how those at work are: the host is not reached, and they may go on or end there.
    pub(crate) fn children_unknown(&self) -> Vec<Effect> {
        (self.children.known.iter())
            .filter(|(_, known)| known.is_told && !known.over)
            .map(|(child, known)| {
                let mut update = SubagentUpdate::of(child.to_string());
                update.state = Some(StateUpdate::unknown());
                known.in_parent(SessionUpdate::SubagentUpdate(update))
            })
            .collect()
    }

    /// Forget them, as a load shows all there was of each again.
    pub(super) fn forget_children(&mut self) {
        self.children = Children::to_an_editor(self.children.shown);
    }
}

impl Known {
    /// What `frame` says it is served by, where that is news.
    fn is_served_by(&mut self, child: Child, frame: &EventFrame) -> Option<Effect> {
        if frame.event != PublicEvent::InferenceInvocationCompleted {
            return None;
        }
        let field = |name: &str| frame.data.get(name).and_then(Value::as_str);
        let level = field("reasoning").map(str::to_lowercase);
        self.uses(
            child,
            [
                ("model", field("model").map(str::to_owned)),
                ("effort", level),
            ],
        )
    }

    /// It uses `each` from now on, where it is known: the options the editor shows of it, all of them.
    fn uses(&mut self, child: Child, each: [(&'static str, Option<String>); 2]) -> Option<Effect> {
        let mut served = self.served.clone();
        for (what, value) in each {
            let Some(value) = value else { continue };
            served.retain(|(known, _)| *known != what);
            served.push((what, value));
        }
        served.sort_unstable_by_key(|(what, _)| std::cmp::Reverse(*what));
        if served == self.served {
            return None;
        }
        self.served = served;
        self.options(child)
    }
}

/// Whether an agent that is `at` this does nothing more.
const fn has_ended(at: AgentState) -> bool {
    matches!(
        at,
        AgentState::Completed | AgentState::Failed | AgentState::Cancelled | AgentState::Lost
    )
}

/// The same of a program's task.
const fn is_settled(at: ProgramTaskState) -> bool {
    !matches!(
        at,
        ProgramTaskState::Waiting | ProgramTaskState::Running | ProgramTaskState::Paused
    )
}

/// What the worker `frame` begins was given to do.
fn assignment(frame: &EventFrame) -> AssignmentSummary {
    (frame.data.get("assignment"))
        .and_then(|given| serde_json::from_value(given.clone()).ok())
        .unwrap_or_else(|| AssignmentSummary {
            // A host from before it said so tells what a program is for.
            objective: (frame.data.get("objective").and_then(Value::as_str))
                .unwrap_or_default()
                .to_owned(),
            ..AssignmentSummary::default()
        })
}

/// A step of a program's, as a tool call.
fn step(id: &str, title: &str, kind: Option<&str>, status: ToolCallStatus) -> ToolCall {
    ToolCall {
        tool_call_id: id.to_owned(),
        title: oath_core::text::reveal(title).into_owned(),
        kind: match kind {
            Some("READ") => ToolKind::Read,
            Some("EDIT") => ToolKind::Edit,
            Some("DELETE") => ToolKind::Delete,
            Some("MOVE") => ToolKind::Move,
            Some("EXECUTE") => ToolKind::Execute,
            Some("SEARCH") => ToolKind::Search,
            Some("FETCH") => ToolKind::Fetch,
            Some("THINK") => ToolKind::Think,
            _ => ToolKind::Other,
        },
        status,
        ..ToolCall::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_core::event::GlobalSeq;
    use oath_protocol::cursor::EventCursor;

    fn frame(event: PublicEvent, at: u64, agent: Option<AgentId>, data: Value) -> EventFrame {
        EventFrame {
            protocol: 1,
            cursor: Some(EventCursor::from_global_seq(GlobalSeq::new(at))),
            event,
            session_id: None,
            turn_id: None,
            agent_id: agent,
            recorded_at: None,
            data,
        }
    }

    fn session() -> (Session, AgentId) {
        let root = AgentId::generate();
        let mut session = Session::new(SessionId::generate(), PathBuf::from("/p"));
        session.rooted(Some(root));
        session.shows_children(true);
        (session, root)
    }

    /// Each of `effects` that is an update, with the child it is shown in, as the editor is sent it.
    fn sent(effects: &[Effect]) -> Vec<(Option<String>, Value)> {
        let update = |effect: &Effect| match effect {
            Effect::Update(update) => Some(serde_json::to_value(update).unwrap()),
            Effect::Tell(said) => Some(json!({ "told": said })),
            _ => None,
        };
        (effects.iter())
            .filter_map(|effect| match effect {
                Effect::Of(child, effect) => Some((Some(child.to_string()), update(effect)?)),
                effect => Some((None, update(effect)?)),
            })
            .collect()
    }

    // An agent program's task is a session within its giver's: announced, told its task, each thing it says, plans and does its
    // own, and what passes between the two in both; how it is, and how it ended, are told in its giver's.
    #[test]
    fn an_agent_programs_task_is_a_session_within_its_givers() {
        let (mut session, root) = session();
        let id = session.id.to_string();
        let task = ProgramTaskId::generate();
        let named = task.to_string();
        let mut at = 0;
        let mut does = |event, more: Value| {
            at += 1;
            let mut data = json!({ "program_task_id": task, "program": "agy" });
            (data.as_object_mut().unwrap()).extend(more.as_object().cloned().unwrap_or_default());
            sent(&session.observe(&frame(event, at, Some(root), data)))
        };
        let begun = does(
            PublicEvent::ProgramTaskCreated,
            json!({ "objective": "Port the", "folder": "/copies/1", "model": "neon",
                    "not_run": ["a hook"],
                    "assignment": { "objective": "Port the parser", "files": ["src/a.rs"] } }),
        );
        let [
            (None, announced),
            (Some(of), given),
            (Some(_), left),
            (Some(_), uses),
        ] = begun.as_slice()
        else {
            panic!("{begun:?}")
        };
        assert_eq!(announced["sessionId"], named.as_str());
        assert_eq!(announced["title"], "agy: Port the parser");
        assert_eq!(announced["cwd"], "/copies/1");
        assert_eq!(announced["state"], json!({ "state": "running" }));
        assert_eq!(*of, named);
        assert_eq!(given["sessionUpdate"], "session_message");
        assert_eq!(given["senderSessionId"], id.as_str());
        assert!(
            given["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("src/a.rs")
        );
        assert!(left["content"]["text"].as_str().unwrap().contains("a hook"));
        assert_eq!(uses["configOptions"][0]["currentValue"], "neon");

        let own = |sent: &[(Option<String>, Value)]| {
            assert!(
                sent.iter().all(|(of, _)| of.as_deref() == Some(&named)),
                "{sent:?}"
            );
            sent.iter()
                .map(|(_, update)| update.clone())
                .collect::<Vec<_>>()
        };
        let said = own(&does(
            PublicEvent::ProgramSaid,
            json!({ "content": { "text": "I begin" } }),
        ));
        assert_eq!(said[0]["sessionUpdate"], "agent_message_chunk");
        assert_eq!(said[0]["content"]["text"], "I begin");
        let planned = own(&does(
            PublicEvent::ProgramPlanned,
            json!({ "entries": [{ "title": "read", "status": "IN_PROGRESS" }] }),
        ));
        assert_eq!(
            planned[0]["entries"],
            json!([{ "content": "read", "priority": "medium", "status": "in_progress" }])
        );
        let began = own(&does(
            PublicEvent::ProgramStepBegan,
            json!({ "kind": "EXECUTE", "title": "cargo test" }),
        ));
        assert_eq!(began[0]["kind"], "execute");
        let over = own(&does(
            PublicEvent::ProgramStepEnded,
            json!({ "kind": "EXECUTE", "title": "cargo test", "failed": true, "began": true }),
        ));
        assert_eq!(over[0]["toolCallId"], began[0]["toolCallId"]);
        assert_eq!(over[0]["status"], "failed");

        // A call it has oath make is its own, by its own words.
        let called = own(&does(
            PublicEvent::ToolCallRequested,
            json!({ "operation_id": oath_core::ids::OperationId::generate(), "tool_name": "inspect.file",
                    "arguments": { "text": "{\"path\":\"a.rs\"}" } }),
        ));
        assert!(
            !called[0]["title"].as_str().unwrap().contains("agy"),
            "{called:?}"
        );

        let asks = does(
            PublicEvent::ProgramMessageReceived,
            json!({ "message_id": "m1", "to_agent_id": root, "type": "QUESTION", "body": "Which?" }),
        );
        let [(Some(_), out), (None, arrived), (Some(_), told)] = asks.as_slice() else {
            panic!("{asks:?}")
        };
        assert_eq!(out["recipientMessageId"], arrived["messageId"]);
        assert_eq!(arrived["senderMessageId"], out["messageId"]);
        assert_eq!(arrived["senderSessionId"], named.as_str());
        assert_eq!(told["sessionUpdate"], "agent_message_chunk");
        assert!(
            told["content"]["text"].as_str().unwrap().contains("/tell"),
            "its person is told how to answer, where a load shows it too"
        );

        let state = |sent: &[(Option<String>, Value)]| {
            let (_, last) = sent.iter().rfind(|(of, _)| of.is_none()).unwrap();
            last["state"].clone()
        };
        let paused = does(
            PublicEvent::ProgramTaskPaused,
            json!({ "pause": { "reason": "PLAN_SPENT", "since": "2027-01-01T00:00:00Z" } }),
        );
        assert_eq!(state(&paused), json!({ "state": "requires_action" }));
        // What its person settles for the session's others says nothing of it.
        let declined = does(
            PublicEvent::IntegrationSignInDeclined,
            json!({ "operation_ids": [] }),
        );
        assert!(declined.is_empty(), "{declined:?}");
        let again = does(PublicEvent::ProgramTaskStarted, json!({ "run": 2 }));
        assert_eq!(state(&again), json!({ "state": "running" }));
        let ended = does(
            PublicEvent::ProgramTaskEnded,
            json!({ "state": "CANCELLED", "worked_ms": 5 }),
        );
        assert_eq!(
            state(&ended),
            json!({ "state": "idle", "stopReason": "cancelled" })
        );
        assert!(!session.may_cancel(Child::Program(task)));
        // Its copy of the folder is there no more, which is all that is left to say of it.
        let now = sent(&session.children_now());
        assert_eq!(now.len(), 1);
        assert!(now[0].1.get("state").is_none() && now[0].1["cwd"].is_null());
        assert!(session.children_now().is_empty(), "once");
    }

    // What comes of an agent whose giver this does not know yet is said of nobody else, and is shown once the host has
    // said whose it is, after that it is there; what its calls used counts at once.
    #[test]
    fn what_a_child_does_before_it_is_known_is_held_and_never_shown_as_its_givers() {
        let (mut session, _root) = session();
        let child = AgentId::generate();
        let said = frame(
            PublicEvent::AssistantMessageCompleted,
            4,
            Some(child),
            json!({ "content": { "text": "found it" } }),
        );
        assert!(session.observe(&said).is_empty());
        let root = session.root.unwrap();
        let summary = |agent: AgentId, parent: Option<AgentId>, status: &str| {
            json!({ "agent_id": agent, "task_id": oath_core::ids::TaskId::generate(), "status": status,
                    "parent_agent_id": parent, "depth": u32::from(parent.is_some()),
                    "profile": "explorer", "objective": "find add" })
        };
        // One call of its, which the session's cost has at once and not again.
        session
            .spent
            .take(&super::super::tests::accounted(3, 1_000_000, None));
        let call = frame(
            PublicEvent::InferenceInvocationCompleted,
            5,
            Some(child),
            json!({ "invocation_id": oath_core::ids::InvocationId::generate(),
                    "usage": { "input_tokens": 5, "output_tokens": 1, "cost_micros": 500_000,
                               "priced": "PRICED" } }),
        );
        let cost = |session: &mut Session| {
            session.spent.say_again();
            serde_json::to_value(session.spent.update().unwrap()).unwrap()["cost"]["amount"]
                .as_f64()
        };
        session.observe(&call);
        assert_eq!(cost(&mut session), Some(1.5));
        let snapshot: SessionSnapshot = {
            let mut snapshot = super::super::tests::accounted(9, 0, None);
            snapshot.agents = serde_json::from_value(json!([
                summary(root, None, "RUNNING"),
                summary(child, Some(root), "RUNNING"),
                summary(AgentId::generate(), Some(root), "COMPLETED"),
            ]))
            .unwrap();
            snapshot
        };
        let shown = sent(&session.knows(&snapshot));
        let [(None, announced), (Some(of), words)] = shown.as_slice() else {
            panic!("{shown:?}")
        };
        assert_eq!(announced["title"], "explorer: find add");
        assert_eq!(*of, child.to_string());
        assert_eq!(words["content"]["text"], "found it");
        assert_eq!(cost(&mut session), Some(1.5));
        assert!(session.knows(&snapshot).is_empty(), "once");
        assert_eq!(session.children_now().len(), 1, "and no other that is over");

        // An editor that shows none has them as it had.
        session.shows_children(false);
        assert!(session.knows(&snapshot).is_empty());
        assert!(session.of_a_child(&said, true).is_none());
    }

    fn began(at: u64, child: AgentId, root: AgentId) -> EventFrame {
        frame(
            PublicEvent::AgentAdmitted,
            at,
            Some(child),
            json!({ "agent_id": child, "parent_agent_id": root, "root_agent_id": root, "depth": 1,
                    "profile": "explorer", "folder": "/copies/2",
                    "assignment": { "objective": "find add" } }),
        )
    }

    // A child that begins while nothing is shown yet, as in the moment a session is resumed, is told of before the first thing
    // of its that is shown, or as the session is there, and once.
    #[test]
    fn a_child_that_begins_unshown_is_told_of_before_anything_of_it() {
        let reads = || {
            Some(Replay {
                by: 0,
                show: false,
                done: None,
            })
        };
        let (mut session, root) = session();
        let (one, other) = (AgentId::generate(), AgentId::generate());
        session.replay = reads();
        assert!(session.observe(&began(3, one, root)).is_empty());
        assert!(session.observe(&began(4, other, root)).is_empty());
        session.replay = None;
        let said = frame(
            PublicEvent::AssistantMessageCompleted,
            5,
            Some(one),
            json!({ "content": { "text": "found it" } }),
        );
        let shown = sent(&session.observe(&said));
        assert_eq!(shown[0].1["sessionId"], one.to_string(), "{shown:?}");
        assert_eq!(shown[1].1["content"]["text"], "found it");
        // The snapshot was read before either began, which says nothing of them.
        let news = sent(&session.knows(&super::super::tests::accounted(2, 0, None)));
        let [(None, announced)] = news.as_slice() else {
            panic!("{news:?}")
        };
        assert_eq!(announced["sessionId"], other.to_string());
        assert_eq!(session.children_now().len(), 2);
    }

    // A worker that a history shows at work and the host does not is at work elsewhere, as one is whose beginning a fork holds:
    // what it is now is not told, and nothing is asked of it here.
    #[test]
    fn a_worker_whose_end_a_forks_history_does_not_hold_is_not_told_as_at_work() {
        let (mut session, root) = session();
        let task = ProgramTaskId::generate();
        for (at, event, more) in [
            (1, PublicEvent::ProgramTaskCreated, json!({})),
            (
                2,
                PublicEvent::ProgramTaskPaused,
                json!({ "pause": { "reason": "PLAN_SPENT", "since": "2027-01-01T00:00:00Z" } }),
            ),
        ] {
            let mut data = json!({ "program_task_id": task, "program": "agy" });
            (data.as_object_mut().unwrap()).extend(more.as_object().cloned().unwrap());
            session.observe(&frame(event, at, Some(root), data));
        }
        assert_eq!(session.children_now().len(), 1);
        session.knows(&super::super::tests::accounted(9, 0, None));
        assert!(session.children_now().is_empty());
        assert!(!session.may_cancel(Child::Program(task)));
    }

    // How a child is when its host is not reached is not known, and is told so; an agent that ends takes its copy of the folder
    // with it.
    #[test]
    fn a_child_is_told_as_unknown_while_no_host_says_how_it_is() {
        let (mut session, root) = session();
        let child = AgentId::generate();
        session.observe(&began(1, child, root));
        let unknown = sent(&session.children_unknown());
        assert_eq!(unknown[0].1["state"], json!({ "state": "unknown" }));
        assert!(unknown[0].1.get("capabilities").is_none());
        let now = sent(&session.children_now());
        assert_eq!(now[0].1["state"], json!({ "state": "running" }));
        let ended = frame(
            PublicEvent::AgentEnded,
            2,
            Some(child),
            json!({ "agent_id": child, "status": "LOST" }),
        );
        let ended = sent(&session.observe(&ended));
        let update = &ended.last().unwrap().1;
        assert_eq!(update["state"]["stopReason"], "error");
        assert_eq!(update["cwd"], Value::Null);
        assert!(update.as_object().unwrap().contains_key("cwd"));
        assert!(session.children_unknown().is_empty());
    }
}
