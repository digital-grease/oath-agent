//! A person's promotion of what an experiment found.
//!
//! Only a person promotes, and only once every release gate passed: a failed or
//! unknown gate blocks whatever else improved. What is promoted is the one
//! surface the experiment changed, written into the person's own configuration,
//! where every host they start reads it:
//!
//! - a harness policy table, into `harness.toml` at the user layer, at a
//!   version above the policy in effect, the person's other tables kept;
//! - a profile version, into the person's profiles, as `oath profile adopt`
//!   writes one.
//!
//! An experiment measured its candidate against a baseline, so a policy is
//! promoted only while that baseline is still the policy in effect: one
//! that changed since compares the candidate against something the person
//! no longer runs, and the experiment is run again. Each promotion is
//! recorded once, append-only, with the digest of what was written.

use oath_core::eval::PromotionEntry;
use oath_core::harness::{HarnessPolicy, PolicyTable};
use oath_core::ids::PrincipalId;
use oath_core::time::Timestamp;
use oath_telemetry::experiment::{ExperimentId, promotable, release_gates};

use super::EvalError;
use super::export::{ExportDirectory, digest_of};
use crate::harness::{HarnessDirectories, HarnessFile, HarnessLayer};
use crate::profiles::ProfileDirectories;

/// Where a promotion writes: the person's configuration.
#[derive(Debug, Clone, Default)]
pub struct PromotionTargets {
    /// The harness files, the user's written.
    pub harness: HarnessDirectories,
    /// The profile directories, the user's written.
    pub profiles: ProfileDirectories,
}

/// The subject a harness policy promotion is recorded under.
pub const HARNESS_SUBJECT: &str = "harness";

/// Promote experiment `id`'s candidate into `targets`, as `by`, at `now`,
/// checking a profile against `store` where the person has one. Returns
/// each promotion recorded, with where it was written.
///
/// # Errors
///
/// Returns [`EvalError::NotFound`] for an experiment not kept here;
/// [`EvalError::Case`] for one whose surface cannot be promoted, whose
/// release gates have not all passed, that was promoted already, whose
/// baseline is no longer the policy in effect, or whose candidate would not
/// be in effect once written; and what writing returns.
pub fn promote(
    exports: &ExportDirectory,
    id: &ExperimentId,
    targets: &PromotionTargets,
    store: Option<(
        &oath_store::Database,
        &dyn oath_store::artifact::ArtifactStore,
    )>,
    by: PrincipalId,
    now: Timestamp,
) -> Result<Vec<(PromotionEntry, std::path::PathBuf)>, EvalError> {
    let manifest = exports.load_experiment(id)?;
    let phases = exports.index().phases(id.as_str())?;
    promotable(&manifest, &release_gates(&manifest, &phases)).map_err(EvalError::Case)?;
    if !exports.index().promotions(Some(id.as_str()))?.is_empty() {
        return Err(EvalError::Case(format!(
            "experiment {id} was promoted already"
        )));
    }
    let surface = manifest.surface();
    let mut out = Vec::new();
    if let Some(table) = PolicyTable::of(surface) {
        let in_effect = crate::harness::load(&targets.harness);
        let baseline = manifest.baseline.variant.policy_in_effect();
        let candidate = manifest.candidate.variant.policy_in_effect();
        let changed = baseline.differences(&in_effect.policy);
        // Written and never recorded, the host having stopped between: the
        // person's own file already gives this table as the candidate does,
        // one version past the baseline, and nothing else has changed. It
        // is recorded, and nothing written again.
        if in_effect.layer == HarnessLayer::User
            && changed == [table]
            && in_effect.policy.same_table(&candidate, table)
            && in_effect.policy.version == baseline.version + 1
            && let Some(path) = targets.harness.user.clone()
        {
            let entry = PromotionEntry {
                experiment_id: id.as_str().to_owned(),
                subject: HARNESS_SUBJECT.to_owned(),
                surface,
                version: in_effect.policy.version,
                digest: crate::harness::digest(&in_effect.policy),
                promoted_by: by,
                promoted_at: now,
            };
            exports.index().record_promotion(&entry)?;
            return Ok(vec![(entry, path)]);
        }
        if !changed.is_empty() {
            return Err(EvalError::Case(format!(
                "the policy in effect is not the experiment's baseline ({} changed since), so \
                 the experiment measured against something you no longer run: run it again",
                changed
                    .iter()
                    .map(|t| t.key())
                    .collect::<Vec<_>>()
                    .join(", ")
            )));
        }
        let user_path = targets.harness.user.as_ref();
        if in_effect.layer != HarnessLayer::User && user_path.is_some_and(|p| p.exists()) {
            return Err(EvalError::Case(
                "your harness file is not in effect, and promoting would overwrite it: fix or \
                 remove it first (oath eval policy says why it was set aside)"
                    .to_owned(),
            ));
        }
        let version = in_effect.policy.version + 1;
        let promoted = HarnessPolicy {
            version,
            ..in_effect.policy.with_table(&candidate, table)
        };
        let file = HarnessFile {
            version: Some(version),
            ..in_effect.user_file.clone().unwrap_or_default()
        }
        .giving(&promoted, table);
        // What the person's file will give, laid as a host lays it: it must
        // be exactly what is promoted, or nothing is written.
        let laid = crate::harness::lay(&file, &in_effect.beneath_user).map_err(EvalError::Case)?;
        if laid != promoted {
            return Err(EvalError::Case(
                "the promoted policy would not be the one in effect once written".to_owned(),
            ));
        }
        let path =
            crate::harness::write_user_file(&targets.harness, &file).map_err(EvalError::Case)?;
        oath_core::failpoint!("promote.written");
        let entry = PromotionEntry {
            experiment_id: id.as_str().to_owned(),
            subject: HARNESS_SUBJECT.to_owned(),
            surface,
            version,
            digest: crate::harness::digest(&promoted),
            promoted_by: by,
            promoted_at: now,
        };
        exports.index().record_promotion(&entry)?;
        out.push((entry, path));
    } else {
        // A profile experiment: each profile the candidate tries that its
        // baseline does not, adopted as the person would adopt it.
        let tried: Vec<_> = manifest
            .candidate
            .variant
            .profiles
            .iter()
            .filter(|p| !manifest.baseline.variant.profiles.contains(p))
            .collect();
        if tried.is_empty() {
            return Err(EvalError::Case(
                "the candidate tries no profile its baseline does not".to_owned(),
            ));
        }
        let in_effect = crate::profiles::Profiles::load(
            &ProfileDirectories {
                project: false,
                ..targets.profiles.clone()
            },
            None,
        );
        // One the person's files already hold, exactly, was written and
        // never recorded, the host having stopped between: it is recorded,
        // and not adopted again.
        let held = |definition: &oath_core::agent::ProfileDefinition| {
            in_effect.get(&definition.name).is_some_and(|loaded| {
                loaded.layer == crate::profiles::ProfileLayer::User
                    && loaded.definition == *definition
            })
        };
        // An experiment measured each against its baseline's version of the
        // name, so one is promoted only while that is still the version in
        // effect, as a policy is.
        let builtins = crate::profiles::builtin_definitions();
        for definition in tried.iter().filter(|d| !held(d)) {
            let measured_against = manifest
                .baseline
                .variant
                .profiles
                .iter()
                .chain(&builtins)
                .find(|p| p.name == definition.name);
            let running = in_effect.get(&definition.name).map(|l| &l.definition);
            if running != measured_against {
                return Err(EvalError::Case(format!(
                    "{} in effect is not the experiment's baseline, so the experiment \
                     measured against something you no longer run: run it again",
                    definition.name
                )));
            }
        }
        // Every other one is checked before any is written.
        for definition in tried.iter().filter(|d| !held(d)) {
            crate::profiles::check_adoption(&targets.profiles, definition)
                .map_err(EvalError::Case)?;
        }
        for definition in tried {
            let path = if held(definition) {
                in_effect
                    .get(&definition.name)
                    .and_then(|loaded| loaded.file.clone())
                    .unwrap_or_default()
            } else {
                let path = crate::profiles::adopt(&targets.profiles, definition, store)?;
                oath_core::failpoint!("promote.written");
                path
            };
            let entry = PromotionEntry {
                experiment_id: id.as_str().to_owned(),
                subject: definition.name.clone(),
                surface,
                version: definition.version,
                digest: digest_of(definition)?,
                promoted_by: by,
                promoted_at: now,
            };
            exports.index().record_promotion(&entry)?;
            out.push((entry, path));
        }
    }
    Ok(out)
}
