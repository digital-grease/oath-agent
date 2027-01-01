//! What a host holds of its person's settings, in one place.
//!
//! A host starts with what its person's files say, and every part of it that acts by a
//! setting reads it here, at the moment it acts: none keeps a copy of its own, so a
//! setting taken up while the host runs holds everywhere at once. A turn reads what it is
//! bounded and asked by as it begins, and holds to that to its end.
//!
//! [`Held::now`] is what holds, whole, as one moment had it. [`Held::take`] changes it, and
//! nothing else does: a file edited beside a running host changes nothing here until its
//! person says so.

use std::sync::{Arc, Mutex, PoisonError, RwLock};

use tokio::sync::Notify;

/// The settings a host acts by.
#[derive(Debug, Clone)]
pub struct Holding {
    /// The bounds one turn runs under: an interactive root turn's, and a
    /// child's own limits are carved from its root turn's.
    pub limits: crate::budget::TurnLimits,
    /// The bounds an unattended root turn runs under.
    pub unattended_limits: crate::budget::TurnLimits,
    /// Whether [`Holding::limits`] are a person's `[turn]`, so a root turn
    /// stopped at one names the key that raises it; `false` for limits an
    /// embedding or an evaluation sets, which no key of theirs changes.
    pub limits_from_settings: bool,
    /// The level the host's sessions' turns prefer to reason at where a session
    /// sets none: a person's `[turn] reasoning`. None in a host an embedding or a
    /// test builds, which asks a deployment for the least it offers.
    pub reasoning: Option<oath_core::inference::ReasoningIntensity>,
    /// How long a failed invocation's chain waits before trying its route again,
    /// and for a provider's limit, `[turn] max_waiting_minutes`.
    pub retry_timing: oath_inference::chain::RetryTiming,
    /// The host's bounds on its kernels, `[python]`'s.
    pub kernels: crate::kernels::KernelBounds,
    /// The capabilities the host grants a session: `[grants] default`'s, or the
    /// command's own. Empty by default.
    pub granted: Vec<oath_core::capability::Capability>,
    /// The person's bell and notifier, `[notify]`'s.
    pub notify: crate::settings::NotifySettings,
    /// Who searches the web for an agent, `[search]`'s.
    pub search: crate::settings::SearchSettings,
    /// The browsers the host's agents have, `[browser]`'s.
    pub browser: crate::browsers::BrowserSettings,
    /// The checks a pass must have run, by folder, before a person's standing
    /// answer publishes it, `[verify]`'s.
    pub required_checks: crate::required_checks::VerifySettings,
    /// The project instruction files a session's work reads: `AGENTS.md`, and
    /// the compatible names the system's or the person's files list.
    pub instruction_names: crate::instructions::InstructionNames,
    /// How long a session goes without work before a daemon consolidates it into
    /// memory, `[memory] idle_consolidation_minutes`; never for `None`.
    pub idle_consolidation: Option<std::time::Duration>,
    /// The harness policy: the built-in one by default; what a person's `harness.toml`
    /// files give, or a lab's variant carries.
    pub harness: oath_core::harness::HarnessPolicy,
    /// Undo of the main agent's edits, `[undo]`'s: whether, and within what, a
    /// root turn's spans take restore points. `None` in a host that keeps none.
    pub undo: Option<crate::restore_points::UndoSettings>,
}

impl Default for Holding {
    /// What a host built with nothing said holds: no undo, no checks, no names but
    /// `AGENTS.md`, and every number its own.
    fn default() -> Self {
        Self {
            limits: crate::budget::TurnLimits::default(),
            unattended_limits: crate::budget::TurnLimits::unattended(),
            limits_from_settings: false,
            reasoning: None,
            retry_timing: oath_inference::chain::RetryTiming::default(),
            kernels: crate::kernels::KernelBounds::default(),
            granted: Vec::new(),
            notify: crate::settings::NotifySettings::default(),
            search: crate::settings::SearchSettings::default(),
            browser: crate::browsers::BrowserSettings::default(),
            required_checks: crate::required_checks::VerifySettings::none(),
            instruction_names: crate::instructions::InstructionNames::agents_only(),
            idle_consolidation: None,
            harness: oath_core::harness::HarnessPolicy::BUILTIN,
            undo: None,
        }
    }
}

/// The settings a command's own flags set: no file changes one while the host they started runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Flagged {
    /// `grants.default`.
    pub grants: bool,
    /// `memory.embedding`.
    pub embedding: bool,
    /// `memory.idle_consolidation_minutes`.
    pub idle_consolidation: bool,
}

impl Holding {
    /// Hold what `files` give, but for what a flag set.
    ///
    /// # Errors
    ///
    /// For a grant that names no capability.
    pub fn follow(
        &mut self,
        files: &crate::instructions::Loaded,
        flagged: Flagged,
    ) -> crate::RuntimeResult<()> {
        let settings = &files.settings;
        self.instruction_names = files.names.clone();
        self.undo = Some(files.undo.clone());
        self.kernels = settings.python.bounds();
        self.limits = settings.turn.limits();
        self.limits_from_settings = true;
        self.unattended_limits = settings.turn.unattended_limits();
        self.retry_timing.patience = settings
            .turn
            .longest_wait()
            .or(oath_inference::chain::RetryTiming::default().patience);
        self.reasoning = Some(settings.turn.reasoning);
        self.notify = settings.notify.clone();
        self.search = settings.search.clone();
        self.browser = settings.browser.clone();
        self.required_checks = settings.verify.clone();
        if !flagged.idle_consolidation {
            let minutes = settings.memory.idle_consolidation_minutes;
            self.idle_consolidation =
                (minutes > 0).then(|| std::time::Duration::from_secs(minutes.saturating_mul(60)));
        }
        if !flagged.grants {
            self.granted = crate::config::capabilities_of(settings.granted())?;
        }
        Ok(())
    }
    /// The limits a root turn admitted as `intent` runs within.
    #[must_use]
    pub const fn limits_for(
        &self,
        intent: oath_core::session::TurnIntent,
    ) -> crate::budget::TurnLimits {
        match intent {
            oath_core::session::TurnIntent::Interactive => self.limits,
            oath_core::session::TurnIntent::Unattended => self.unattended_limits,
        }
    }
}

/// The one place a host's settings are held, shared by every part of it.
#[derive(Debug, Clone, Default)]
pub struct Held(Arc<Place>);

#[derive(Debug, Default)]
struct Place {
    holding: RwLock<Arc<Holding>>,
    /// Told when what is held changes, and when one of the host's [`Places`] is given back:
    /// whoever waits for either looks again.
    changed: Notify,
}

impl Held {
    /// A place that holds `holding`.
    #[must_use]
    pub fn of(holding: Holding) -> Self {
        Self(Arc::new(Place {
            holding: RwLock::new(Arc::new(holding)),
            changed: Notify::new(),
        }))
    }

    /// What is held now, whole.
    #[must_use]
    pub fn now(&self) -> Arc<Holding> {
        Arc::clone(
            &self
                .0
                .holding
                .read()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }

    /// Change what is held: whoever read it before keeps what they read, and
    /// whoever reads it next reads this.
    pub fn take(&self, change: impl FnOnce(&mut Holding)) {
        {
            let mut held = self
                .0
                .holding
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            let mut next = Holding::clone(&held);
            change(&mut next);
            *held = Arc::new(next);
        }
        self.0.changed.notify_waiters();
    }

    /// Told when what is held changes, or a place of the host's is given back.
    pub(crate) fn changed(&self) -> &Notify {
        &self.0.changed
    }

    /// The checks a pass must have run, as they are held each time they are asked for.
    #[must_use]
    pub fn checks(&self) -> crate::required_checks::VerifySettings {
        crate::required_checks::VerifySettings::following(self.clone())
    }

    /// Another place, that begins with what this one holds and `change`, and
    /// follows it no further: for a host being put together.
    #[must_use]
    pub(crate) fn apart(&self, change: impl FnOnce(&mut Holding)) -> Self {
        let mut next = Holding::clone(&self.now());
        change(&mut next);
        Self::of(next)
    }
}

/// Places for what a host runs a bounded number of at once, a browser or a kernel: as many as
/// what is held says when one is asked for. Fewer being held than are taken ends none of them, and
/// gives no more until enough are given back.
#[derive(Debug)]
pub(crate) struct Places {
    held: Held,
    most: fn(&Holding) -> usize,
    taken: Mutex<usize>,
}

/// One of them, given back when dropped.
#[derive(Debug)]
pub(crate) struct Taken(Arc<Places>);

impl Places {
    /// As many as `most` reads of `held`.
    pub(crate) fn new(held: Held, most: fn(&Holding) -> usize) -> Arc<Self> {
        Arc::new(Self {
            held,
            most,
            taken: Mutex::new(0),
        })
    }

    /// One, if one is free.
    pub(crate) fn take(self: &Arc<Self>) -> Option<Taken> {
        let mut taken = self.taken.lock().unwrap_or_else(PoisonError::into_inner);
        if *taken >= (self.most)(&self.held.now()) {
            return None;
        }
        *taken += 1;
        Some(Taken(Arc::clone(self)))
    }

    /// How many are taken.
    pub(crate) fn taken(&self) -> usize {
        *self.taken.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Told when one may be free that was not.
    pub(crate) fn changed(&self) -> &Notify {
        self.held.changed()
    }
}

impl Drop for Taken {
    fn drop(&mut self) {
        {
            let mut taken = self.0.taken.lock().unwrap_or_else(PoisonError::into_inner);
            *taken = taken.saturating_sub(1);
        }
        self.0.changed().notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // What one part read stands for it, and every part that reads after reads the new.
    #[test]
    fn what_is_taken_up_is_read_by_every_part_that_reads_next() {
        let held = Held::default();
        let (one, another) = (held.clone(), held.clone());
        let before = one.now();
        held.take(|holding| holding.kernels.max_live = 9);
        assert_ne!(before.kernels.max_live, 9);
        assert_eq!(
            (one.now().kernels.max_live, another.now().kernels.max_live),
            (9, 9)
        );
        // A host put together from another's follows it no further.
        let apart = held.apart(|holding| holding.kernels.max_live = 2);
        held.take(|holding| holding.kernels.max_live = 3);
        assert_eq!(apart.now().kernels.max_live, 2);
    }
}
