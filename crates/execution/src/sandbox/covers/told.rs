//! What is recorded of a cover that changed, and how the process it happened to is named.

use oath_core::event::{CoverChange, SandboxCoverChanged};
use oath_core::ids::{OperationId, ProcessId};
use oath_core::process::CommandLine;
use oath_core::sandbox::CoverKind;

use super::watch::{Fell, What};

/// The record of `fell`, of the process `process_id`, which runs `command`.
pub(crate) fn changed(
    fell: Fell,
    process_id: ProcessId,
    operation_id: Option<OperationId>,
    command: String,
) -> SandboxCoverChanged {
    let micros = |time: std::time::Duration| u64::try_from(time.as_micros()).unwrap_or(u64::MAX);
    SandboxCoverChanged {
        process_id,
        operation_id,
        command,
        outcome: fell.outcome,
        covers: fell
            .covers
            .iter()
            .map(|cover| CoverChange {
                path: place(&cover.path),
                kind: match cover.what {
                    What::Secret => CoverKind::Secret,
                    What::Configuration => CoverKind::Credential,
                    What::ReadOnly => CoverKind::ReadOnly,
                    What::Channel => CoverKind::Channel,
                    What::Shown(_) => CoverKind::Program,
                },
            })
            .collect(),
        count: 0,
        exposed_micros: micros(fell.open_for),
        paused_micros: micros(fell.paused_for),
        reason: fell.ended,
        kept_in: None,
    }
    .bounded()
}

/// What of a sandbox's was replaced while it ran and may not be written, and what it ran.
#[derive(Debug, Clone, Default)]
pub(crate) struct Replaced {
    /// Each path, as its person knows it.
    pub paths: std::collections::BTreeSet<String>,
    /// What it ran.
    pub command: String,
}

impl Replaced {
    /// The record of those of `found`, set aside once the process ended, that were replaced while
    /// it ran, which are its person's as likely as not; `None` where none was.
    pub(crate) fn set_aside(
        &self,
        found: &[oath_core::event::ProtectedPathFound],
        process_id: ProcessId,
        operation_id: Option<OperationId>,
        kept_in: Option<&std::path::Path>,
    ) -> Option<SandboxCoverChanged> {
        use oath_core::sandbox::{CoverOutcome, QuarantineOutcome};
        let moved = found.iter().filter(|found| {
            found.outcome != QuarantineOutcome::LeftInPlace && self.paths.contains(&found.path)
        });
        let covers: Vec<CoverChange> = moved
            .map(|found| CoverChange {
                path: found.path.clone(),
                kind: CoverKind::ReadOnly,
            })
            .collect();
        (!covers.is_empty()).then(|| {
            SandboxCoverChanged {
                process_id,
                operation_id,
                command: self.command.clone(),
                outcome: CoverOutcome::SetAside,
                covers,
                count: 0,
                exposed_micros: 0,
                paused_micros: 0,
                reason: None,
                kept_in: kept_in.map(|folder| folder.display().to_string()),
            }
            .bounded()
        })
    }
}

/// A place inside a sandbox as a person knows it: from their folder, or from `~`.
pub(crate) fn place(inside: &str) -> String {
    let below = |top: &str| inside.strip_prefix(top)?.strip_prefix('/');
    if let Some(relative) = below(crate::sandbox::WORKSPACE_TARGET) {
        return relative.to_owned();
    }
    match below(crate::sandbox::HOME_TARGET) {
        Some(relative) => format!("~/{relative}"),
        None => inside.to_owned(),
    }
}

/// What `command` runs, as a person would type it: a shell's words for one that is given them, and
/// a program by its name.
pub(crate) fn command(command: &CommandLine) -> String {
    let name = |program: &str| program.rsplit('/').next().unwrap_or(program).to_owned();
    // What the host puts there itself is a kernel's, whose words are the host's own.
    if command.program.starts_with("/opt/oath/") {
        return "its Python".to_owned();
    }
    let program = name(&command.program);
    let shell = matches!(
        program.as_str(),
        "sh" | "bash" | "dash" | "zsh" | "fish" | "ksh"
    );
    match command.args.as_slice() {
        [given, words, ..] if shell && given.starts_with('-') && given.ends_with('c') => {
            words.lines().next().unwrap_or_default().to_owned()
        }
        arguments => std::iter::once(program.as_str())
            .chain(arguments.iter().map(String::as_str))
            .collect::<Vec<_>>()
            .join(" "),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_process_and_a_path_are_named_as_their_person_knows_them() {
        let run = |program: &str, args: &[&str]| {
            command(&CommandLine {
                program: program.to_owned(),
                args: args.iter().map(|a| (*a).to_owned()).collect(),
            })
        };
        assert_eq!(run("npm", &["run", "dev"]), "npm run dev");
        assert_eq!(run("/usr/bin/npm", &["start"]), "npm start");
        assert_eq!(
            run("/bin/sh", &["-c", "npm run dev\nsleep 1"]),
            "npm run dev"
        );
        assert_eq!(run("bash", &["-lc", "make watch"]), "make watch");
        assert_eq!(
            run("/opt/oath/python/bin/python3", &["-m", "x"]),
            "its Python"
        );
        for (inside, known) in [
            ("/workspace/web/.env", "web/.env"),
            (
                "/home/agent/.cargo/credentials.toml",
                "~/.cargo/credentials.toml",
            ),
            ("/srv/tools/.env", "/srv/tools/.env"),
        ] {
            assert_eq!(place(inside), known);
        }
    }
}
