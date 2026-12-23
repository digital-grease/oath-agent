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
