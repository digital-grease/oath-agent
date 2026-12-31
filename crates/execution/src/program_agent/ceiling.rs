//! What a task given to an agent program may hold here.
//!
//! The program's own tools read and edit its view, inside its own sandbox.
//! Whatever else it does, this host does for it: runs its commands, reads
//! memory, history and artifacts, calls what it was handed. That is asked for
//! under what the task holds, derived at its delegation from what the
//! delegating agent does and never more than the list here for its role: a
//! child's of the same role, less what only an agent of this host's does, its
//! notes, proposals and messages, and with processes that stay running, which
//! a program tests a server with.
//!
//! The file capabilities are here though the host edits no file for it, since
//! what a command of its may write in its view is read from them.

use oath_core::agent::{CapabilityCeiling, EpistemicRole};
use oath_core::capability::DelegationPolicy;

/// What one that only reads may hold: a site is asked for by the browser it reads pages in.
const READING: &[&str] = &[
    "filesystem.read",
    "artifact.read",
    "memory.read",
    "history.read",
    "web.search",
    "browser.read",
    "browser.signed_in",
    "network.connect",
    "network.lan",
    "integration.skill.read",
    "integration.mcp.read",
    "integration.program.search",
];

/// What one that runs commands holds besides.
const RUNNING: &[&str] = &[
    "process.exec",
    "process.spawn_background",
    "process.signal",
    "browser.act",
    "browser.send",
    "browser.send_secret",
    "browser.trust",
    "secrets.use",
];

/// What one that changes files holds besides that.
const CHANGING: &[&str] = &[
    "filesystem.create",
    "filesystem.write",
    "filesystem.delete",
    "filesystem.rename",
    "integration.mcp.write",
    "integration.skill.invoke",
];

/// The most a program's task of `role` may hold, by name.
#[must_use]
pub fn names(role: EpistemicRole) -> Vec<&'static str> {
    let lists: &[&[&str]] = match role {
        EpistemicRole::Implementer => &[READING, RUNNING, CHANGING],
        EpistemicRole::Verifier => &[READING, RUNNING],
        _ => &[READING],
    };
    lists.concat()
}

/// The most a program's task of `role` may hold. It passes nothing on.
///
/// # Panics
///
/// Never: every name is a constant here, and a test parses each.
#[must_use]
pub fn ceiling(role: EpistemicRole) -> CapabilityCeiling {
    CapabilityCeiling {
        allowed: names(role)
            .into_iter()
            .map(|name| name.parse().expect("a constant capability is valid"))
            .collect(),
        delegation: DelegationPolicy::default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Each role holds what the one below it does and more, none may be given a
    // secret's value, reach another workspace or start work of its own, and one
    // that only reads runs nothing.
    #[test]
    fn a_role_holds_no_more_than_its_work_needs() {
        let of = |role| ceiling(role).allowed;
        let (reads, checks, changes) = (
            of(EpistemicRole::Explorer),
            of(EpistemicRole::Verifier),
            of(EpistemicRole::Implementer),
        );
        assert!(reads.iter().all(|c| checks.contains(c)));
        assert!(checks.iter().all(|c| changes.contains(c)));
        assert!(!reads.iter().any(|c| c.to_string().starts_with("process.")));
        assert!(
            !checks
                .iter()
                .any(|c| c.to_string().contains("write") || c.to_string().contains("invoke"))
        );
        for never in [
            "secrets.reveal",
            "workspace.publish",
            "workspace.secret_path_read",
            "workspace.protected_path_write",
            "integration.program.delegate",
            "integration.a2a.delegate",
            "memory.propose",
        ] {
            assert!(!changes.contains(&never.parse().unwrap()), "{never}");
        }
        assert!(!ceiling(EpistemicRole::Implementer).delegation.allowed);
    }
}
