//! Host-supervised processes.
//!
//! Long-running processes belong to the execution runtime's process supervisor,
//! not solely to a Python `subprocess` object.
//!
//! **A stored PID is not a durable process identity.**
//! [`ProcessLifecycleClass`] therefore has exactly two members, and there is
//! deliberately no way to construct a `SupervisedDurable` process from a PID
//! alone.

use serde::{Deserialize, Serialize};

use crate::ids::{
    AgentId, ArtifactId, OperationId, PluginInstanceId, ProcessId, SandboxId, TaskId, WorkspaceId,
};
use crate::sandbox::SyscallFilter;
use crate::time::Timestamp;

/// How durable a registered host process is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProcessLifecycleClass {
    /// Survives context compaction, frontend disconnect, and Python-kernel
    /// restart, but is **not** promised to survive loss of the authoritative
    /// supervisor.
    Attached,
    /// Launched through a durable supervisor backend that can prove process
    /// identity across a daemon or worker restart.
    SupervisedDurable,
}

impl ProcessLifecycleClass {
    /// Whether this class may be reattached after the supervisor restarts.
    ///
    /// Only [`ProcessLifecycleClass::SupervisedDurable`] may, and only via a
    /// backend that can establish identity — never from a persisted PID.
    #[must_use]
    pub const fn may_reattach_across_supervisor_restart(self) -> bool {
        matches!(self, Self::SupervisedDurable)
    }
}

/// How a durable supervisor proves a process is the one it thinks it is.
///
/// Deliberately not a PID: PIDs are recycled, so a PID match is not identity.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SupervisorIdentity {
    /// Which supervisor backend owns the process.
    pub backend: String,
    /// The backend's own durable handle for it.
    pub handle: String,
}

/// Which supervisor owns a process.
///
/// **Provisional.** The topologies are known only as possibilities, so this is an
/// open list, not a closed vocabulary. The three below are that list and nothing
/// more, and a fourth arriving is a change to this enum rather than to a decision.
/// The supervisor offers only [`SupervisorBackend::DaemonService`]: one supervisor
/// serves the host runtime the daemon owns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum SupervisorBackend {
    /// A global service inside the `<daemon>`.
    DaemonService,
    /// A service the session worker is delegated.
    WorkerDelegated,
    /// A separate execution service.
    ExecutionService,
}

/// Lifecycle of a supervised process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProcessStatus {
    /// Being launched.
    Starting,
    /// Running.
    Running,
    /// Alive but idle.
    Waiting,
    /// Exited on its own, with an exit code.
    Exited,
    /// Ended by a signal the supervisor did not send, or could not be waited
    /// for.
    Failed,
    /// Ended by the supervisor: a timeout or a cancellation. A kill is this
    /// status, not an event of its own.
    Cancelled,
    /// The supervisor can no longer confirm its state.
    Lost,
}

impl ProcessStatus {
    /// Whether the process has finished and will not change again.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Exited | Self::Failed | Self::Cancelled | Self::Lost
        )
    }
}

/// Which of its sandbox's cgroup limits a process reached. Closed.
///
/// Read from the cgroup's `memory.events` and `pids.events` when the
/// process ends. A sandbox ended by its memory limit is recorded `FAILED`
/// with `MEMORY`, which removes ambiguity of 128 plus a signal for this one
/// cause and no other; a task limit hit is recorded `TASKS` whatever the
/// status, since a process may go on after a fork is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum LimitReached {
    /// The cgroup's `memory.max`: the kernel ended the sandbox.
    Memory,
    /// The cgroup's `pids.max`: a fork or a thread was refused.
    Tasks,
}

/// What a credential binding for processes records as what it is for:
/// `process:<name>`, its own name, a form no integration's, deployment's or
/// plugin's name takes, so none of their bindings can reach a process and
/// this one reaches nothing of theirs.
#[must_use]
pub fn process_binding_target(binding: &str) -> String {
    format!("{PROCESS_BINDING_PREFIX}{binding}")
}

/// The prefix of [`process_binding_target`]'s form.
pub const PROCESS_BINDING_PREFIX: &str = "process:";

/// Whether a binding's recorded `provider_or_integration` is a process's.
#[must_use]
pub fn is_process_binding_target(recorded: &str) -> bool {
    recorded.starts_with(PROCESS_BINDING_PREFIX)
}

/// The longest bare program name the host looks up on a sandbox's `PATH`
/// for a person's `oath doctor --run`, or for a program an evaluation case
/// requires.
///
/// **Provisional**: longer than any program's name a person would ask
/// about, short enough to show whole.
pub const PROGRAM_NAME_MAX: usize = 64;

/// Whether `name` is a program's bare name, looked up on the sandbox's own
/// `PATH`: of letters, digits, `-`, `_`, `.` and `+`, not beginning with
/// `-` or `.`, at most [`PROGRAM_NAME_MAX`] bytes. Never a path, so nothing
/// outside what a sandbox shows is named.
#[must_use]
pub fn valid_program_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= PROGRAM_NAME_MAX
        && !name.starts_with(['-', '.'])
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+'))
}

/// A command as an executable plus an argument vector.
///
/// The design requires argv-based launch rather than an implicit shell command
/// string. Shell interpretation is a separate execution path with its own
/// capability, and is not reachable from this type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct CommandLine {
    /// The executable.
    pub program: String,
    /// Arguments, already split. Never re-parsed by a shell.
    pub args: Vec<String>,
}

/// The shells whose `-c` script a check may name a command by
/// ([`CommandLine::is_named_by`]), by file name.
const SCRIPT_SHELLS: &[&str] = &["sh", "bash", "dash", "zsh"];

impl CommandLine {
    /// Whether `subject`, a verifier's check's words for what it ran, names
    /// this command, with runs of spaces and tabs taken as one space and the
    /// ends trimmed: its program and arguments joined by spaces, or split as a
    /// POSIX shell splits words, the program as given or by its file name; or,
    /// for a shell given `-c` and a script, that script; or, for the checks of a page
    /// ([`crate::browser::CHECKS`]), the page by its address. A line break is never
    /// taken as a space: a script of two lines is named only by its two lines,
    /// so a subject cannot show one command where the run held two, as `cargo
    /// test #` and `exit 0` on the next line would.
    ///
    /// A comparison of words, never a way to run them: the command is still
    /// the argv it was launched with, and `subject` is only read. A subject
    /// that names it some other way names nothing, so a miss costs a
    /// question to a person and never a publish.
    #[must_use]
    pub fn is_named_by(&self, subject: &str) -> bool {
        let said = collapsed(subject);
        if said.is_empty() {
            return false;
        }
        let file_name = self.program.rsplit('/').next().unwrap_or(&self.program);
        let words = shell_words(subject);
        for program in [self.program.as_str(), file_name] {
            let joined = std::iter::once(program)
                .chain(self.args.iter().map(String::as_str))
                .collect::<Vec<_>>()
                .join(" ");
            if collapsed(&joined) == said {
                return true;
            }
            if let Some(words) = &words
                && words.first().map(String::as_str) == Some(program)
                && words[1..] == self.args[..]
            {
                return true;
            }
        }
        if self.program == crate::browser::CHECKS
            && let ([page], Some(("browser", said))) = (self.args.as_slice(), said.split_once(' '))
        {
            return crate::browser::page_of(said) == *page;
        }
        SCRIPT_SHELLS.contains(&file_name)
            && self.args.len() >= 2
            && self.args[0] == "-c"
            && collapsed(&self.args[1]) == said
    }
}

/// `text` with each line's runs of spaces and tabs as one space and its
/// ends trimmed, its line breaks kept (a carriage return before one dropped)
/// and blank lines at either end left out.
fn collapsed(text: &str) -> String {
    let lines: Vec<String> = text
        .split('\n')
        .map(|line| {
            line.split([' ', '\t', '\r'])
                .filter(|word| !word.is_empty())
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect();
    lines.join("\n").trim_matches('\n').to_owned()
}

/// `text` split into words as a POSIX shell splits them, quoting only:
/// single quotes keep everything literally, double quotes keep everything
/// but a `\` before `"`, `\`, `$` or `` ` ``, and a `\` outside quotes keeps
/// the next character. No expansion of any kind. `None` for a quote left
/// open or a trailing `\`.
#[must_use]
pub fn shell_words(text: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut in_word = false;
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match c {
            c if c.is_whitespace() => {
                if in_word {
                    words.push(std::mem::take(&mut word));
                    in_word = false;
                }
            }
            '\'' => {
                in_word = true;
                loop {
                    match chars.next()? {
                        '\'' => break,
                        c => word.push(c),
                    }
                }
            }
            '"' => {
                in_word = true;
                loop {
                    match chars.next()? {
                        '"' => break,
                        '\\' => match chars.next()? {
                            c @ ('"' | '\\' | '$' | '`') => word.push(c),
                            c => {
                                word.push('\\');
                                word.push(c);
                            }
                        },
                        c => word.push(c),
                    }
                }
            }
            '\\' => {
                in_word = true;
                word.push(chars.next()?);
            }
            c => {
                in_word = true;
                word.push(c);
            }
        }
    }
    if in_word {
        words.push(word);
    }
    Some(words)
}

/// A host-supervised execution object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct Process {
    /// Stable identity.
    pub id: ProcessId,
    /// The agent that owns it: present, with its task and its workspace,
    /// exactly when no plugin owns it.
    pub owner_agent_id: Option<AgentId>,
    /// The task it belongs to, for an agent's process.
    pub task_id: Option<TaskId>,
    /// The workspace it runs against, for an agent's process.
    pub workspace_id: Option<WorkspaceId>,
    /// The run of a runtime plugin that owns it, with no task and no
    /// workspace: present exactly when no agent owns it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin_instance_id: Option<PluginInstanceId>,
    /// The sandbox confining it.
    ///
    /// Required. A registered `Process` is run for an agent, on a task,
    /// against a workspace, or for a plugin's run, inside a sandbox. The
    /// permissive case is not a `Process` with fields unset: a raw descendant
    /// is an unregistered `EPHEMERAL_DESCENDANT` child with no handle.
    pub sandbox_id: SandboxId,
    /// The operation that ran it.
    ///
    /// Always set for an `exec`. Optional because a process something other
    /// than an operation launches, such as a persistent kernel, has none.
    pub operation_id: Option<OperationId>,
    /// What was run.
    pub command: CommandLine,
    /// How durable it is.
    pub lifecycle_class: ProcessLifecycleClass,
    /// Which supervisor owns it.
    pub supervisor_backend: Option<SupervisorBackend>,
    /// How the supervisor identifies it, for durable processes.
    pub supervisor_identity: Option<SupervisorIdentity>,
    /// Lifecycle state.
    pub status: ProcessStatus,
    /// When it started.
    pub started_at: Timestamp,
    /// When it ended.
    pub ended_at: Option<Timestamp>,
    /// Captured stdout, as an artifact rather than inline.
    pub stdout_artifact_id: Option<ArtifactId>,
    /// Captured stderr, as an artifact rather than inline.
    pub stderr_artifact_id: Option<ArtifactId>,
    /// Exit code, once known.
    pub exit_code: Option<i32>,
    /// Whether the person whose session it is stopped it: an end that is no fault of its.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub by_person: bool,
    /// Which cgroup limit it reached, once ended, if any.
    ///
    /// Absent for every process launched before sandboxes had a cgroup of
    /// their own, and for one that reached none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit_reached: Option<LimitReached>,
    /// The syscall filter applied to it, by name and version, when one was
    /// (so that a record never overstates).
    ///
    /// Its sandbox's spec says what the sandbox was asked to apply; this
    /// says what its launch delivered. **Absent means none was applied**,
    /// which is true of every process launched before launches delivered the
    /// filter: its program is built and checked before each launch, and the
    /// trampoline delivers it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied_syscall_filter: Option<SyscallFilter>,
}

impl Process {
    /// Refuse a record whose owner is not exactly one of an agent, with its
    /// task and its workspace, or a plugin's run.
    ///
    /// # Errors
    ///
    /// Returns [`crate::error::DomainError::Malformed`] naming the rule.
    pub fn validate(&self) -> Result<(), crate::error::DomainError> {
        let agents =
            self.owner_agent_id.is_some() && self.task_id.is_some() && self.workspace_id.is_some();
        let nobody =
            self.owner_agent_id.is_none() && self.task_id.is_none() && self.workspace_id.is_none();
        let plugin = self.plugin_instance_id.is_some();
        if !((agents && !plugin) || (nobody && plugin)) {
            return Err(crate::error::DomainError::Malformed {
                field: "process.owner",
                reason: "a process is an agent's, on a task, against a workspace, or a plugin's run's",
            });
        }
        match self.limit_reached {
            Some(_) if !self.status.is_terminal() => Err(crate::error::DomainError::Malformed {
                field: "process.limit_reached",
                reason: "a limit is recorded on a process's ending",
            }),
            Some(LimitReached::Memory) if self.status != ProcessStatus::Failed => {
                Err(crate::error::DomainError::Malformed {
                    field: "process.limit_reached",
                    reason: "a process ended by its memory limit is FAILED",
                })
            }
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_durable_processes_may_reattach() {
        assert!(!ProcessLifecycleClass::Attached.may_reattach_across_supervisor_restart());
        assert!(ProcessLifecycleClass::SupervisedDurable.may_reattach_across_supervisor_restart());
    }

    fn process() -> Process {
        Process {
            id: ProcessId::generate(),
            owner_agent_id: Some(AgentId::generate()),
            task_id: Some(TaskId::generate()),
            workspace_id: Some(WorkspaceId::generate()),
            plugin_instance_id: None,
            sandbox_id: SandboxId::generate(),
            operation_id: None,
            command: CommandLine {
                program: "true".into(),
                args: Vec::new(),
            },
            lifecycle_class: ProcessLifecycleClass::Attached,
            supervisor_backend: None,
            supervisor_identity: None,
            status: ProcessStatus::Running,
            started_at: Timestamp::UNIX_EPOCH,
            ended_at: None,
            stdout_artifact_id: None,
            stderr_artifact_id: None,
            exit_code: None,
            limit_reached: None,
            by_person: false,
            applied_syscall_filter: None,
        }
    }

    #[test]
    fn a_limit_is_recorded_on_an_ending_and_memory_only_on_a_failure() {
        // A sandbox ended by its memory limit is `FAILED` with `MEMORY`;
        // `TASKS` is recorded on the ending whatever the status; and a running
        // process has reached nothing yet.
        let mut running = process();
        running.limit_reached = Some(LimitReached::Tasks);
        assert!(running.validate().is_err());

        let mut failed = process();
        failed.status = ProcessStatus::Failed;
        failed.limit_reached = Some(LimitReached::Memory);
        failed.validate().unwrap();

        let mut exited = process();
        exited.status = ProcessStatus::Exited;
        exited.exit_code = Some(137);
        exited.limit_reached = Some(LimitReached::Memory);
        assert!(exited.validate().is_err());
        exited.limit_reached = Some(LimitReached::Tasks);
        exited.validate().unwrap();
    }

    #[test]
    fn a_process_recorded_before_filters_and_limits_reads_back_with_neither() {
        // Absent means no filter was applied, which is what every process
        // launched before delivery ran with, and the two fields are left out
        // when absent.
        let text = serde_json::to_string(&process()).unwrap();
        assert!(!text.contains("applied_syscall_filter"), "{text}");
        assert!(!text.contains("limit_reached"), "{text}");
        let read: Process = serde_json::from_str(&text).unwrap();
        assert_eq!(read.applied_syscall_filter, None);
        assert_eq!(read.limit_reached, None);
    }

    #[test]
    fn a_process_binding_is_recorded_in_a_form_no_other_bindings_name_takes() {
        // `process:<name>`, beside `deployment:` and `plugin:`, and never an
        // integration's bare name.
        assert_eq!(process_binding_target("gh-token"), "process:gh-token");
        assert!(is_process_binding_target("process:gh-token"));
        for other in ["github", "deployment:sonnet", "plugin:otel"] {
            assert!(!is_process_binding_target(other));
        }
    }

    #[test]
    fn a_command_is_argv_not_a_shell_string() {
        let cmd = CommandLine {
            program: "cargo".into(),
            args: vec!["test".into(), "-p".into(), "oath-core".into()],
        };
        let json = serde_json::to_string(&cmd).unwrap();
        assert!(json.contains("\"args\""));
        // There is no field a shell string could be smuggled through.
        assert!(!json.contains("shell"));
    }

    fn command(argv: &[&str]) -> CommandLine {
        CommandLine {
            program: argv[0].to_owned(),
            args: argv[1..].iter().map(|a| (*a).to_owned()).collect(),
        }
    }

    // A check names a command by its argv joined, quoted as a shell would quote
    // it or not, the program as given or by its file name, or by the script a
    // shell was given with `-c`.
    #[test]
    fn a_check_names_a_command_as_a_person_would_write_it() {
        let cargo = command(&["/usr/bin/cargo", "test", "--workspace"]);
        for named in [
            "cargo test --workspace",
            "/usr/bin/cargo test --workspace",
            "  cargo   test\t--workspace ",
            "cargo 'test' \"--workspace\"",
        ] {
            assert!(cargo.is_named_by(named), "{named:?}");
        }
        let script = command(&["/bin/sh", "-c", "cat notes.txt && ls"]);
        assert!(script.is_named_by("cat notes.txt && ls"));
        assert!(script.is_named_by("/bin/sh -c 'cat notes.txt && ls'"));
        assert!(script.is_named_by("sh -c \"cat notes.txt && ls\""));
        let spaced = command(&["grep", "-r", "two words", "src"]);
        assert!(spaced.is_named_by("grep -r 'two words' src"));
        assert!(spaced.is_named_by("grep -r two\\ words src"));
    }

    // Anything else names nothing, so a miss is a question to the person, never
    // a publish.
    #[test]
    fn a_check_that_names_a_command_some_other_way_names_nothing() {
        let cargo = command(&["cargo", "test", "--workspace"]);
        for other in [
            "",
            "   ",
            "cargo test",
            "cargo test --workspace --release",
            "run the tests",
            "cargo 'test --workspace'",
            "cargo test '--workspace",
            "bin/cargo test --workspace",
        ] {
            assert!(!cargo.is_named_by(other), "{other:?}");
        }
        // Only a shell's `-c` script is a command's other name: a program
        // that is not a shell, given `-c`, is named by its argv alone.
        let python = command(&["python3", "-c", "print(1)"]);
        assert!(!python.is_named_by("print(1)"));
        assert!(python.is_named_by("python3 -c 'print(1)'"));
        // A shell given a file, not a script, is named by its argv.
        let file = command(&["sh", "check.sh"]);
        assert!(!file.is_named_by("check.sh"));
        // A line break is never a space: a script whose second line hides
        // behind a comment on its first is named only by both lines.
        let hidden = command(&["sh", "-c", "cargo test --workspace #\nexit 0"]);
        for flattened in [
            "cargo test --workspace # exit 0",
            "cargo test --workspace #",
        ] {
            assert!(!hidden.is_named_by(flattened), "{flattened:?}");
        }
        assert!(hidden.is_named_by("cargo test --workspace #\nexit 0"));
        assert!(hidden.is_named_by("  cargo   test --workspace #\r\nexit 0\n"));
    }

    #[test]
    fn shell_words_keep_quotes_and_refuse_what_is_left_open() {
        assert_eq!(
            shell_words("a 'b c' \"d \\\" e\" f\\ g h\\$").unwrap(),
            ["a", "b c", "d \" e", "f g", "h$"]
        );
        assert_eq!(shell_words("\"a\\nb\"").unwrap(), ["a\\nb"]);
        assert_eq!(shell_words("''").unwrap(), [""]);
        assert!(shell_words("'open").is_none());
        assert!(shell_words("\"open").is_none());
        assert!(shell_words("trailing\\").is_none());
    }
}
