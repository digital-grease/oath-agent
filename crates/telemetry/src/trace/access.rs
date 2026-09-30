//! Who may see a trace, decided when it is read.
//!
//! Export enforces the caller's current principal, visibility, resource scope and
//! sensitivity **at query and content-read time**, not only when a bundle is
//! created. A [`TraceAccess`] is therefore an argument to every read, never a
//! property a bundle carries forward: the bundle records the access it was
//! *produced* under, and a reader is shown the stricter of that and its own.
//!
//! # Where the value comes from
//!
//! The host builds it, the way it builds a session's granted capabilities
//! (`RuntimeConfig::granting`): every widening is a deliberate act by whoever
//! constructs it. [`TraceAccess::new`] starts at [`TraceVisibility::Metadata`]
//! because makes `FULL` require explicit policy, and nothing here can widen an
//! access it was handed. [`TraceAccess::attenuate`] only narrows, which is the
//! whole "scope attenuation applies to subagents and offline proposers".
//!
//! # What it deliberately does not do
//!
//! It is not a capability, and it grants nothing. Inventing a new capability as a
//! convenience, and a trace level is not a way around a grant: reading a bundle
//! never authorizes dereferencing an artifact the bundle names, which is checked
//! separately at the read.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use oath_core::ids::{PrincipalId, SessionId};
use oath_core::sensitivity::Sensitivity;

use crate::redaction::TraceVisibility;

/// Which of the caller's own sessions it may see.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind")]
pub enum SessionScope {
    /// Every session the principal owns.
    Owned,
    /// Only these, and only those of them the principal owns.
    Only {
        /// The sessions in scope.
        sessions: BTreeSet<SessionId>,
    },
}

impl SessionScope {
    fn contains(&self, session_id: SessionId) -> bool {
        match self {
            Self::Owned => true,
            Self::Only { sessions } => sessions.contains(&session_id),
        }
    }

    fn intersect(&self, narrower: Option<&BTreeSet<SessionId>>) -> Self {
        match (self, narrower) {
            (scope, None) => scope.clone(),
            (Self::Owned, Some(sessions)) => Self::Only {
                sessions: sessions.clone(),
            },
            (Self::Only { sessions }, Some(narrower)) => Self::Only {
                sessions: sessions.intersection(narrower).copied().collect(),
            },
        }
    }
}

/// A caller's authority to read traces, evaluated at every read.
///
/// `Clone` deliberately drops held-out authority: a copy of an access is how
/// one would hand it to someone else, and held-out authority is never handed
/// on. [`TraceAccess::attenuate`] drops it too.
#[derive(Debug, PartialEq, Eq)]
pub struct TraceAccess {
    principal_id: PrincipalId,
    visibility: TraceVisibility,
    scope: SessionScope,
    held_out: Option<HeldOutScope>,
}

impl Clone for TraceAccess {
    fn clone(&self) -> Self {
        Self {
            principal_id: self.principal_id,
            visibility: self.visibility,
            scope: self.scope.clone(),
            held_out: None,
        }
    }
}

/// What a held-out authority covers, copied into the access that uses it.
///
/// Private: the only way to get one is from a [`HeldOutAuthority`] for the same
/// principal, through [`TraceAccess::with_held_out`].
#[derive(Debug, PartialEq, Eq)]
struct HeldOutScope {
    cases: BTreeSet<(String, u32)>,
    purpose: String,
}

/// Authority to read held-out evaluation material, for one principal and one
/// evaluation run.
///
/// The evaluator boundary behind [`crate::eval::HELD_OUT_READ_CAPABILITY`],
/// decided by the maintainer on 2026-09-29 to stay a host-only token until
/// evaluation crosses the local-host trust boundary, when a first-class
/// principal grant replaces it. Until then it is:
///
/// * **host-only**: constructed by host code, as [`TraceAccess`] is, never by a
///   request or anything a model produced;
/// * **principal-bound**: it adds nothing to another principal's access;
/// * **run-scoped**: it names the held-out cases one evaluation run covers, and
///   reaches no other held-out case or record;
/// * **non-delegable**: not `Clone`, and dropped by any copy or attenuation of
///   the access carrying it, so the agent under evaluation, or any delegate,
///   never receives it;
/// * **non-serializable**: it has no wire or file form, so it cannot be stored,
///   sent or replayed;
/// * **auditable**: every held-out decision made under it, granted or refused,
///   is appended to the export directory's held-out audit log, with its
///   principal and purpose.
///
/// ```compile_fail
/// fn persist(authority: &oath_telemetry::trace::HeldOutAuthority) {
///     let _ = serde_json::to_string(authority);
/// }
/// ```
///
/// ```compile_fail
/// fn copyable<T: Clone>() {}
/// copyable::<oath_telemetry::trace::HeldOutAuthority>();
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct HeldOutAuthority {
    principal_id: PrincipalId,
    cases: BTreeSet<(String, u32)>,
    purpose: String,
}

impl HeldOutAuthority {
    /// Held-out authority for `principal_id` over exactly `cases`, each an id
    /// and a version, for `purpose`, which the audit log records.
    #[must_use]
    pub fn for_run(
        principal_id: PrincipalId,
        cases: impl IntoIterator<Item = (String, u32)>,
        purpose: impl Into<String>,
    ) -> Self {
        Self {
            principal_id,
            cases: cases.into_iter().collect(),
            purpose: purpose.into(),
        }
    }

    /// Whose authority this is.
    #[must_use]
    pub const fn principal_id(&self) -> PrincipalId {
        self.principal_id
    }
}

impl TraceAccess {
    /// Metadata-only access to `principal_id`'s own sessions.
    ///
    /// `METADATA` is the floor because it is the only level at which no user
    /// content can escape by accident.
    #[must_use]
    pub const fn new(principal_id: PrincipalId) -> Self {
        Self {
            principal_id,
            visibility: TraceVisibility::Metadata,
            scope: SessionScope::Owned,
            held_out: None,
        }
    }

    /// The same access, carrying `authority` if it is this principal's.
    /// Another principal's authority adds nothing.
    #[must_use]
    pub fn with_held_out(mut self, authority: &HeldOutAuthority) -> Self {
        self.held_out = (authority.principal_id == self.principal_id).then(|| HeldOutScope {
            cases: authority.cases.clone(),
            purpose: authority.purpose.clone(),
        });
        self
    }

    /// Whether this access carries any held-out authority it may use.
    #[must_use]
    pub fn may_read_held_out(&self) -> bool {
        self.held_out.is_some() && self.visibility != TraceVisibility::Off
    }

    /// Whether this access's held-out authority covers case `id` at `version`.
    #[must_use]
    pub fn held_out_covers(&self, id: &str, version: u32) -> bool {
        self.may_read_held_out()
            && self
                .held_out
                .as_ref()
                .is_some_and(|h| h.cases.contains(&(id.to_owned(), version)))
    }

    /// The held-out cases this access covers, in order.
    #[must_use]
    pub fn held_out_cases(&self) -> Vec<(String, u32)> {
        if !self.may_read_held_out() {
            return Vec::new();
        }
        self.held_out
            .as_ref()
            .map(|h| h.cases.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// The purpose the held-out authority was granted for, for the audit log.
    #[must_use]
    pub fn held_out_purpose(&self) -> Option<&str> {
        self.held_out.as_ref().map(|h| h.purpose.as_str())
    }

    /// The same access at `visibility`.
    ///
    /// The host's act, not a caller's request: makes `FULL` require explicit
    /// policy, and this is where that policy is expressed.
    #[must_use]
    pub const fn at(mut self, visibility: TraceVisibility) -> Self {
        self.visibility = visibility;
        self
    }

    /// A narrower access for a delegate: never more visible, never wider.
    ///
    /// `visibility` above this access's own is clamped to it, and `sessions`
    /// is intersected with the current scope, so no argument can widen what the
    /// delegate sees (and the same attenuation authority).
    #[must_use]
    pub fn attenuate(
        &self,
        visibility: TraceVisibility,
        sessions: Option<&BTreeSet<SessionId>>,
    ) -> Self {
        Self {
            principal_id: self.principal_id,
            visibility: self.visibility.min(visibility),
            scope: self.scope.intersect(sessions),
            // Never inherited.
            held_out: None,
        }
    }

    /// Whose traces these are.
    #[must_use]
    pub const fn principal_id(&self) -> PrincipalId {
        self.principal_id
    }

    /// How much content this access may see.
    #[must_use]
    pub const fn visibility(&self) -> TraceVisibility {
        self.visibility
    }

    /// Whether a session's trace may be discovered at all.
    ///
    /// Discovery is the question before content: an undiscoverable bundle is
    /// indistinguishable from one that does not exist, because even an
    /// excluded candidate's existence can be sensitive.
    #[must_use]
    pub fn may_discover(&self, owner: PrincipalId, session_id: SessionId) -> bool {
        self.visibility != TraceVisibility::Off
            && owner == self.principal_id
            && self.scope.contains(session_id)
    }

    /// Whether content classified `sensitivity` may be shown.
    #[must_use]
    pub fn may_read(&self, sensitivity: Sensitivity) -> bool {
        self.visibility.may_emit(sensitivity)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_core::testing::DeterministicWorld;

    // One world per identity, so `principal(1)` is the same value every call and
    // differs from `principal(2)`.
    fn principal(seed: u64) -> PrincipalId {
        DeterministicWorld::new(seed).next_id()
    }

    fn session(seed: u64) -> SessionId {
        DeterministicWorld::new(seed).next_id()
    }

    #[test]
    fn access_starts_at_metadata_and_sees_no_content() {
        let access = TraceAccess::new(principal(1));
        assert_eq!(access.visibility(), TraceVisibility::Metadata);
        assert!(!access.may_read(Sensitivity::PublicMetadata));
    }

    #[test]
    fn another_principal_s_session_is_not_discoverable_at_any_level() {
        let access = TraceAccess::new(principal(1)).at(TraceVisibility::Full);
        assert!(access.may_discover(principal(1), session(9)));
        assert!(!access.may_discover(principal(2), session(9)));
    }

    #[test]
    fn off_discovers_nothing_even_for_the_owner() {
        let access = TraceAccess::new(principal(1)).at(TraceVisibility::Off);
        assert!(!access.may_discover(principal(1), session(9)));
    }

    fn authority(p: u64) -> HeldOutAuthority {
        HeldOutAuthority::for_run(principal(p), [("sealed".to_owned(), 1)], "release gate")
    }

    #[test]
    fn held_out_authority_is_never_inherited_copied_or_borrowed() {
        // 85 and the ruling of 2026-09-29: the agent under evaluation must not
        // hold it, and nothing passes it on.
        let evaluator = TraceAccess::new(principal(1))
            .at(TraceVisibility::Full)
            .with_held_out(&authority(1));
        assert!(evaluator.may_read_held_out());
        assert!(
            !evaluator
                .attenuate(TraceVisibility::Full, None)
                .may_read_held_out(),
            "a delegate does not receive it"
        );
        assert!(
            !evaluator.clone().may_read_held_out(),
            "nor does a copy of the access carrying it"
        );
        let borrowed = TraceAccess::new(principal(2))
            .at(TraceVisibility::Full)
            .with_held_out(&authority(1));
        assert!(
            !borrowed.may_read_held_out(),
            "another principal's adds nothing"
        );
    }

    #[test]
    fn held_out_authority_reaches_only_the_cases_of_its_run() {
        let evaluator = TraceAccess::new(principal(1))
            .at(TraceVisibility::Full)
            .with_held_out(&authority(1));
        assert!(evaluator.held_out_covers("sealed", 1));
        assert!(!evaluator.held_out_covers("sealed", 2), "another version");
        assert!(!evaluator.held_out_covers("other", 1), "another case");
        assert_eq!(evaluator.held_out_purpose(), Some("release gate"));
    }

    #[test]
    fn attenuation_never_widens_visibility_or_scope() {
        // 85: scope attenuation applies to subagents and offline proposers.
        let parent = TraceAccess::new(principal(1))
            .at(TraceVisibility::Safe)
            .attenuate(
                TraceVisibility::Full,
                Some(&BTreeSet::from([session(1), session(2)])),
            );
        assert_eq!(
            parent.visibility(),
            TraceVisibility::Safe,
            "FULL was clamped"
        );

        let child = parent.attenuate(
            TraceVisibility::Full,
            Some(&BTreeSet::from([session(2), session(3)])),
        );
        assert_eq!(child.visibility(), TraceVisibility::Safe);
        assert!(child.may_discover(principal(1), session(2)));
        assert!(
            !child.may_discover(principal(1), session(3)),
            "a session outside the parent's scope stays out"
        );
        assert!(!child.may_discover(principal(1), session(1)));
    }
}
