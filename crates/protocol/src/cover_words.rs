//! What a client says when something a process is kept from changes while it runs: a secret that was
//! saved, a repository made anew, a program ended for it. One wording for every client.

use crate::dto::CoverChanged;
use crate::envelope::EventFrame;

/// What `frame` says of it, to be shown as the host's words; nothing for any other frame.
#[must_use]
pub fn words(frame: &EventFrame) -> Option<String> {
    if frame.event.as_str() != "sandbox.cover.changed" {
        return None;
    }
    let changed: CoverChanged = serde_json::from_value(frame.data.clone()).ok()?;
    Some(oath_core::event::SandboxCoverChanged::from(changed).words())
}
