//! Confidence and evidence families.
//!
//! Confidence starts from the memory's own authority, the authority of the
//! step that established it, so an inference starts as an inference whatever it
//! cites. Each further independent family of evidence supporting it adds a
//! little; each active contradiction takes more away; a retracted memory has
//! none. A model's self-report never enters it: nothing here takes one.
//!
//! **Provisional, stays open.** Every number below is, chosen to keep the
//! baseline's ordering of authorities and to make corroboration count for less
//! than the step that established the claim. They are for tuning once recall
//! telemetry exists.

use std::collections::BTreeSet;

use oath_core::authority::EvidenceAuthority;
use oath_core::ids::{OperationId, PrincipalId, SessionId};
use oath_core::memory::{EvidenceRelation, INFERENCE_FAMILY, MemoryEvidence, UnitInterval};

/// What each further independent family supporting a memory adds.
pub const PER_FAMILY: f64 = 0.05;
/// What each active contradiction takes away.
pub const PER_CONTRADICTION: f64 = 0.2;
/// The most confidence anything reaches: nothing is certain.
pub const CEILING: f64 = 0.99;

/// Where a confidence starts, from the establishing step's authority.
#[must_use]
pub const fn starting(authority: EvidenceAuthority) -> f64 {
    match authority {
        EvidenceAuthority::UserExplicit | EvidenceAuthority::UserConfirmed => 0.95,
        EvidenceAuthority::ToolDirectObservation | EvidenceAuthority::TestReproduced => 0.9,
        EvidenceAuthority::RepositoryDirect => 0.8,
        EvidenceAuthority::AuthoritativeExternal => 0.7,
        EvidenceAuthority::ExternalSource => 0.6,
        EvidenceAuthority::MultiAgentInference => 0.5,
        EvidenceAuthority::AgentInference => 0.4,
        EvidenceAuthority::SubagentInference => 0.35,
        // **Provisional**: the lowest, as speculation's. A remote agent's
        // assertion is never proposed to memory directly, so this is reached
        // only if that changes; an agent's memory citing one starts at its own
        // inference's.
        EvidenceAuthority::Speculation | EvidenceAuthority::ExternalAgentAssertion => 0.2,
    }
}

/// A memory's confidence: its starting value, plus [`PER_FAMILY`] for each
/// further independent supporting family, less [`PER_CONTRADICTION`] for each
/// active contradiction, within zero and [`CEILING`]; zero when retracted.
#[must_use]
pub fn confidence(
    authority: EvidenceAuthority,
    further_families: usize,
    active_contradictions: usize,
    retracted: bool,
) -> UnitInterval {
    if retracted {
        return UnitInterval::ZERO;
    }
    let value = starting(authority) + PER_FAMILY * further_families as f64
        - PER_CONTRADICTION * active_contradictions as f64;
    UnitInterval::clamped(value.min(CEILING))
}

/// A memory's confidence from its evidence edges and the active
/// contradictions recorded elsewhere, such as a current memory that
/// `CONTRADICTS` it.
///
/// Supporting families are the distinct families of `SUPPORTS`, `VERIFIES`
/// and `DERIVED_FROM` edges; one with the memory's own authority is the
/// establishing step's own family, so only the rest are further. Contradicting families are the distinct
/// families of `CONTRADICTS` and `INVALIDATES` edges. Distinct families, not
/// edges: one source repeating itself is one family.
#[must_use]
pub fn from_evidence(
    authority: EvidenceAuthority,
    evidence: &[MemoryEvidence],
    other_contradictions: usize,
    retracted: bool,
) -> UnitInterval {
    let families = |relations: &[EvidenceRelation]| {
        evidence
            .iter()
            .filter(|e| relations.contains(&e.relation))
            .map(|e| e.independent_family_id.as_str())
            .collect::<BTreeSet<_>>()
            .len()
    };
    let supporting = families(&[
        EvidenceRelation::Supports,
        EvidenceRelation::Verifies,
        EvidenceRelation::DerivedFrom,
    ]);
    let contradicting = families(&[EvidenceRelation::Contradicts, EvidenceRelation::Invalidates]);
    // The establishing step's own family is not a further one: it is the
    // family of an edge with the memory's own authority, where there is one.
    // An inference citing the person and a tool has no such edge, and both
    // count as further.
    let own = evidence.iter().any(|e| {
        // Every inference is one family, so an inference's own family is that
        // one, whichever inferential authority an edge has.
        (if authority.is_inferential() {
            e.independent_family_id == INFERENCE_FAMILY
        } else {
            e.authority == authority
        }) && matches!(
            e.relation,
            EvidenceRelation::Supports | EvidenceRelation::Verifies | EvidenceRelation::DerivedFrom
        )
    });
    confidence(
        authority,
        if own {
            supporting.saturating_sub(1)
        } else {
            supporting
        },
        contradicting + other_contradictions,
        retracted,
    )
}

/// Where a piece of evidence comes from, for its family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceOrigin {
    /// A person's message or command. One family per person: a person
    /// restating a claim is not a second witness to it.
    Person(PrincipalId),
    /// A tool's observation: the family of the operation that observed it.
    Operation(OperationId),
    /// What the host read out of its own ledger for a session, as
    /// consolidation does in assembling an episode.
    Ledger(SessionId),
    /// Any inference, by any agent, child or model curator, in any session:
    /// one family, so inference never corroborates inference.
    Inference,
}

/// The family identifier of evidence from `origin`.
#[must_use]
pub fn family(origin: EvidenceOrigin) -> String {
    match origin {
        EvidenceOrigin::Person(person) => format!("person:{person}"),
        EvidenceOrigin::Operation(operation) => format!("operation:{operation}"),
        EvidenceOrigin::Ledger(session) => format!("ledger:{session}"),
        EvidenceOrigin::Inference => INFERENCE_FAMILY.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use oath_core::ids::{EventId, MemoryId};
    use oath_core::memory::EvidenceRef;
    use oath_core::testing::DeterministicWorld;

    use super::*;

    fn edge(
        world: &DeterministicWorld,
        memory: MemoryId,
        relation: EvidenceRelation,
        authority: EvidenceAuthority,
        family: &str,
    ) -> MemoryEvidence {
        MemoryEvidence {
            memory_id: memory,
            evidence: EvidenceRef::Event(world.next_id::<EventId>()),
            relation,
            authority,
            independent_family_id: family.to_owned(),
            weight: None,
        }
    }

    // The baseline's ordering of authorities survives as an ordering of
    // starting confidences.
    #[test]
    fn starting_confidence_follows_the_authority_ordering() {
        use EvidenceAuthority::*;
        let ordered = [
            Speculation,
            SubagentInference,
            AgentInference,
            MultiAgentInference,
            ExternalSource,
            AuthoritativeExternal,
            RepositoryDirect,
            TestReproduced,
            ToolDirectObservation,
            UserConfirmed,
            UserExplicit,
        ];
        for pair in ordered.windows(2) {
            assert!(pair[0] < pair[1]);
            assert!(starting(pair[0]) <= starting(pair[1]), "{pair:?}");
        }
    }

    // Inference never corroborates inference.
    #[test]
    fn repeated_inference_adds_no_confidence() {
        let world = DeterministicWorld::new(1);
        let memory = world.next_id();
        let one = from_evidence(
            EvidenceAuthority::AgentInference,
            &[edge(
                &world,
                memory,
                EvidenceRelation::Supports,
                EvidenceAuthority::AgentInference,
                INFERENCE_FAMILY,
            )],
            0,
            false,
        );
        let many: Vec<_> = (0..10)
            .map(|_| {
                edge(
                    &world,
                    memory,
                    EvidenceRelation::Supports,
                    EvidenceAuthority::SubagentInference,
                    INFERENCE_FAMILY,
                )
            })
            .collect();
        assert_eq!(
            from_evidence(EvidenceAuthority::AgentInference, &many, 0, false),
            one
        );
        assert_eq!(one, UnitInterval::new(0.4).unwrap());
    }

    // An inference citing a passing test is still an inference, and the test
    // counts only as one further family.
    #[test]
    fn an_inference_citing_strong_evidence_starts_as_an_inference() {
        let world = DeterministicWorld::new(2);
        let memory = world.next_id();
        let evidence = [
            edge(
                &world,
                memory,
                EvidenceRelation::DerivedFrom,
                EvidenceAuthority::AgentInference,
                INFERENCE_FAMILY,
            ),
            edge(
                &world,
                memory,
                EvidenceRelation::Supports,
                EvidenceAuthority::TestReproduced,
                "operation:op_1",
            ),
        ];
        let c = from_evidence(EvidenceAuthority::AgentInference, &evidence, 0, false).get();
        assert!((c - 0.45).abs() < 1e-9, "{c}");
        assert!(c < starting(EvidenceAuthority::TestReproduced));
    }

    // An inference citing the person and a tool counts both as further
    // families; it has no edge of its own authority to discount.
    #[test]
    fn an_inferences_cited_evidence_all_counts_as_further_families() {
        let world = DeterministicWorld::new(5);
        let memory = world.next_id();
        let evidence = [
            edge(
                &world,
                memory,
                EvidenceRelation::DerivedFrom,
                EvidenceAuthority::UserExplicit,
                "person:p",
            ),
            edge(
                &world,
                memory,
                EvidenceRelation::DerivedFrom,
                EvidenceAuthority::ToolDirectObservation,
                "operation:x",
            ),
        ];
        let c = from_evidence(EvidenceAuthority::AgentInference, &evidence, 0, false).get();
        assert!((c - 0.5).abs() < 1e-9, "{c}");
    }

    #[test]
    fn contradictions_subtract_and_retraction_is_zero() {
        let c = confidence(EvidenceAuthority::UserExplicit, 0, 1, false).get();
        assert!((c - 0.75).abs() < 1e-9);
        assert_eq!(
            confidence(EvidenceAuthority::Speculation, 0, 3, false),
            UnitInterval::ZERO
        );
        assert_eq!(
            confidence(EvidenceAuthority::UserExplicit, 9, 0, true),
            UnitInterval::ZERO
        );
    }

    #[test]
    fn nothing_is_certain() {
        let c = confidence(EvidenceAuthority::UserExplicit, 100, 0, false).get();
        assert!((c - CEILING).abs() < 1e-12);
    }

    #[test]
    fn families_are_distinct_by_origin_and_every_inference_shares_one() {
        let world = DeterministicWorld::new(3);
        let person: PrincipalId = world.next_id();
        let operation: OperationId = world.next_id();
        assert_ne!(
            family(EvidenceOrigin::Person(person)),
            family(EvidenceOrigin::Operation(operation))
        );
        assert_eq!(family(EvidenceOrigin::Inference), INFERENCE_FAMILY);
        assert_eq!(
            family(EvidenceOrigin::Person(person)),
            family(EvidenceOrigin::Person(person))
        );
    }
}
