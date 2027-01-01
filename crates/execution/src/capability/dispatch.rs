//! The dispatch mark.
//!
//! An operation's row is its outbox item: its intent is committed before
//! anything happens, and a second commit marks it dispatched immediately before
//! its effect leaves the host's hands. A host that finds an operation `STARTED`
//! and unmarked knows its effect never left, and settles it `CANCELLED`; one
//! marked may have reached its effect, and is settled by its strategy,
//! `UNKNOWN` where nothing local says.
//!
//! The capability that performs an effect knows where it leaves: after a
//! sandbox is built and its process registered, just before the spawn; after
//! a patch's content is computed, just before its first file is written. It
//! calls [`DispatchMark::dispatched`] there, and what records the mark is the
//! caller's, since only the caller holds the operation's place in the ledger.
//! An effect that ends before that point, refused by the sandbox's
//! construction for example, ends `FAILED` with nothing marked.

use oath_core::event::DispatchedFile;

use crate::error::CapabilityResult;

/// What records that a call's effect is about to leave the host.
pub trait DispatchMark: Send {
    /// Record the mark, in its own commit, before returning; `files` are a
    /// patch's, each with its content's digest before and after and the file
    /// its write reaches through the folder's links, and empty for every other
    /// effect.
    ///
    /// # Errors
    ///
    /// Returns an error when the mark could not be recorded. The caller then
    /// performs nothing: an effect whose dispatch the ledger does not hold
    /// would be settled `CANCELLED` by the next host though it happened.
    fn dispatched(&mut self, files: Vec<DispatchedFile>) -> CapabilityResult<()>;

    /// The effect is a command, under way, and `printing` is what it prints as it does: for a
    /// caller that may be asked how it goes before it ends. One that waits for its end keeps
    /// nothing.
    fn printing(&mut self, printing: Printing) {
        drop(printing);
    }
}

/// What a command, or an execution's code, has printed so far, its secrets' values already taken out of it.
#[derive(Clone)]
pub struct Printing(std::sync::Arc<dyn Fn(usize) -> String + Send + Sync>);

impl std::fmt::Debug for Printing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("what is printed")
    }
}

impl Printing {
    /// What `latest` gives of it: at most about as many bytes as it is asked for, its secrets' values taken out.
    pub fn new(latest: impl Fn(usize) -> String + Send + Sync + 'static) -> Self {
        Self(std::sync::Arc::new(latest))
    }

    /// The last of it, at most about `bytes`, from the start of a line where one begins there.
    #[must_use]
    pub fn latest(&self, bytes: usize) -> String {
        (self.0)(bytes)
    }
}

/// `tail`, the end of something longer where it is `cut`, from the start of a line where one begins there.
pub(crate) fn from_a_line(tail: &[u8], cut: bool) -> &[u8] {
    match tail.iter().position(|byte| *byte == b'\n') {
        Some(line) if cut && line + 1 < tail.len() => &tail[line + 1..],
        _ => tail,
    }
}

/// No mark, for an effect no operation journals: a kernel's own launch, which
/// is not the effect of the execution that uses it, and a caller outside the
/// runtime's loop, such as a test.
#[derive(Debug, Default, Clone, Copy)]
pub struct Unjournaled;

impl DispatchMark for Unjournaled {
    fn dispatched(&mut self, _files: Vec<DispatchedFile>) -> CapabilityResult<()> {
        Ok(())
    }
}
