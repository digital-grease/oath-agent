//! `oath model probe`: the provider contract suite run against a configured
//! deployment, and what it found recorded on it.
//!
//! A person's explicit act, never a host's at start. The deployment is the
//! one `models.toml` declares, recorded as a host start records it, and its
//! adapter is opened to every capability the suite asks for, whatever is
//! declared, since a probe is how an undeclared capability is found.
//!
//! - **Policy.** A probe sends nothing of anyone's work, but it does send,
//!   so it obeys the routing settings the host's own layers set, system and
//!   person, with no project and no session to add theirs: a provider denied
//!   is not probed, and with `inference.routing.cloud` denied only a
//!   deployment last placed on this host's network is, every call confined
//!   to it as a turn's is. Policy that cannot be read permits nothing.
//! - **What is recorded.** For each capability, what was found, `DISCOVERED`,
//!   either way: a capability found absent narrows a declaration. Where every
//!   check of it passed, `VERIFIED` with the suite's version as well; where
//!   one did not, a verification the deployment held is withdrawn. One commit,
//!   so a run is recorded whole or not at all.
//! - **What is not.** A run that concluded nothing, its deployment
//!   unreachable or its credential refused, records nothing: that is not
//!   evidence of a capability. Nor does a probe touch health or a lease,
//!   which are routing's, or the deployment's place.
//! - **When it is read.** A host reads its deployments' claims as it starts,
//!   as it reads `models.toml`, so a probe in process, with no daemon
//!   serving, takes effect at the next start.

use std::sync::Arc;

use oath_core::event::{
    DomainEvent, InferenceCapabilityRecorded, InferenceCapabilityWithdrawn, NewEvent, StreamRef,
};
use oath_core::ids::PrincipalId;
use oath_core::inference::{
    CapabilityClaim, CapabilityClaimSource, ClaimSubject, DeploymentDescriptor, PolicyTag,
    ProviderKind,
};
use oath_core::time::Clock;
use oath_inference::credential::CredentialResolver;
use oath_inference::probe::{ProbeReport, SUITE_VERSION};
use oath_store::repository::catalog;
use oath_store::{Database, EventWriter, StateMutation};

use crate::config::RuntimeConfig;
use crate::error::{RuntimeError, RuntimeResult};

/// What a probe found and recorded.
#[derive(Debug, Clone)]
pub struct Probed {
    /// The deployment probed, as recorded.
    pub deployment: DeploymentDescriptor,
    /// Its model's configured name.
    pub model: String,
    /// Whether its calls were confined to this host's network.
    pub confined: bool,
    /// The suite's version.
    pub suite_version: &'static str,
    /// Every check and every finding.
    pub report: ProbeReport,
    /// The claims recorded, in the order committed.
    pub recorded: Vec<CapabilityClaim>,
    /// The capabilities whose verification was withdrawn.
    pub withdrawn: Vec<String>,
    /// For a Chat Completions deployment, the window probe's finding: the
    /// window it serves beside the one it declares. Reported, never recorded:
    /// what a probe records is its claims. Nothing for any other provider,
    /// which refuses an overlong prompt rather than cutting it.
    pub window: Option<oath_inference::probe::WindowReport>,
}

/// Probe the deployment `name` as `by` and record what was found.
///
/// # Errors
///
/// Returns [`RuntimeError::NotFound`] for a deployment `models.toml` does
/// not declare; [`RuntimeError::Configuration`] for one that cannot be built,
/// or a host routing the flags' shorthand; [`RuntimeError::Refused`] for one
/// policy keeps a probe from; [`RuntimeError::Probe`] for a run that
/// concluded nothing; and the store's error.
pub async fn probe(
    db: &Arc<Database>,
    writer: &Arc<EventWriter>,
    clock: &dyn Clock,
    config: &RuntimeConfig,
    resolver: &Arc<dyn CredentialResolver>,
    by: PrincipalId,
    name: &str,
) -> RuntimeResult<Probed> {
    let target = crate::models::probe_target(db, writer, clock, config, resolver, name)?;
    let confined = admitted(db, by, &target.deployment)?;
    let (mut report, window) = suite(&target, confined).await.map_err(probe_words)?;
    // What each check saw quotes a refusal's words, which are the
    // provider's.
    for check in &mut report.checks {
        check.detail = crate::turn::scrubbed_words(&check.detail);
    }
    let (recorded, withdrawn) = record(db, writer, clock, by, &target.deployment, &report)?;
    Ok(Probed {
        deployment: target.deployment,
        model: target.model.name,
        confined,
        suite_version: SUITE_VERSION,
        report,
        recorded,
        withdrawn,
        window,
    })
}

/// The suite's run of `target`, and for a Chat Completions deployment the
/// window it serves.
async fn suite(
    target: &crate::models::ProbeTarget,
    confined: bool,
) -> Result<
    (ProbeReport, Option<oath_inference::probe::WindowReport>),
    oath_inference::probe::ProbeError,
> {
    let report = oath_inference::probe::run(target.adapter.as_ref(), confined).await?;
    // The window a Chat Completions server serves, asked only now, when a
    // person probes, since it spends a window's tokens; a run whose window call
    // failed for availability concludes nothing, and records nothing, as any
    // check's would.
    let window = if target.deployment.provider == ProviderKind::OpenaiCompatible {
        Some(oath_inference::probe::window(target.adapter.as_ref(), confined).await?)
    } else {
        None
    };
    Ok((report, window))
}

/// `error`, a probe's run that concluded nothing, its provider's words as
/// the host keeps them (`crate::turn::provider_words`).
fn probe_words(error: oath_inference::probe::ProbeError) -> oath_inference::probe::ProbeError {
    use oath_inference::probe::ProbeError;
    match error {
        ProbeError::Basic(seen) => ProbeError::Basic(crate::turn::scrubbed_words(&seen)),
        ProbeError::Inconclusive { check, error } => ProbeError::Inconclusive {
            check,
            error: crate::turn::provider_words(error),
        },
    }
}

/// Whether host policy lets `deployment` be probed, and if so whether its
/// calls are confined to this host's network.
fn admitted(
    db: &Database,
    by: PrincipalId,
    deployment: &DeploymentDescriptor,
) -> RuntimeResult<bool> {
    if deployment.provider == ProviderKind::Scripted {
        return Ok(false);
    }
    let permissions = crate::models::permissions(
        db,
        oath_execution::setting::SettingContext {
            principal_id: by,
            session_id: None,
            task_id: None,
            workspace_id: None,
        },
        false,
    );
    let provider_permitted = match deployment.provider {
        ProviderKind::Anthropic => permissions.anthropic,
        ProviderKind::Openai => permissions.openai,
        ProviderKind::Google => permissions.google,
        ProviderKind::OpenaiCompatible => permissions.openai_compatible,
        ProviderKind::Scripted => true,
    };
    if !provider_permitted {
        return Err(RuntimeError::Refused(format!(
            "the policy setting inference.provider.{} denies it",
            deployment.provider.config_name()
        )));
    }
    if permissions.cloud {
        return Ok(false);
    }
    match deployment.place() {
        Some(PolicyTag::Local | PolicyTag::Lan) => Ok(true),
        _ => Err(RuntimeError::Refused(
            "the policy setting inference.routing.cloud denies it, and it was last placed \
             outside this host's network"
                .to_owned(),
        )),
    }
}

/// Record `report`'s findings on `deployment` in one commit, returning the
/// claims recorded and the capabilities whose verification was withdrawn.
fn record(
    db: &Database,
    writer: &EventWriter,
    clock: &dyn Clock,
    by: PrincipalId,
    deployment: &DeploymentDescriptor,
    report: &ProbeReport,
) -> RuntimeResult<(Vec<CapabilityClaim>, Vec<String>)> {
    let subject = ClaimSubject::Deployment {
        deployment_id: deployment.id,
    };
    let held = catalog::claims(&db.reader()?, subject)?;
    let now = clock.now();
    let mut batch = Vec::new();
    let mut recorded = Vec::new();
    let mut withdrawn = Vec::new();
    let event = |payload: DomainEvent| {
        NewEvent::builder(StreamRef::system(), now, payload)
            .principal(by)
            .build()
    };
    for finding in &report.findings {
        let mut claim = CapabilityClaim {
            subject,
            capability: finding.capability.to_owned(),
            value: finding.discovered.clone(),
            source: CapabilityClaimSource::Discovered,
            observed_at: now,
            test_version: None,
        };
        let mut claims = vec![claim.clone()];
        match &finding.verified {
            Some(value) => {
                claim.value = value.clone();
                claim.source = CapabilityClaimSource::Verified;
                claim.test_version = Some(SUITE_VERSION.to_owned());
                claims.push(claim);
            }
            None if held.iter().any(|c| {
                c.capability == finding.capability && c.source == CapabilityClaimSource::Verified
            }) =>
            {
                batch.push((
                    event(DomainEvent::InferenceCapabilityWithdrawn(
                        InferenceCapabilityWithdrawn {
                            subject,
                            capability: finding.capability.to_owned(),
                            test_version: SUITE_VERSION.to_owned(),
                        },
                    )),
                    vec![StateMutation::WithdrawVerifiedClaim {
                        subject,
                        capability: finding.capability.to_owned(),
                    }],
                ));
                withdrawn.push(finding.capability.to_owned());
            }
            None => {}
        }
        for claim in claims {
            batch.push((
                event(DomainEvent::InferenceCapabilityRecorded(
                    InferenceCapabilityRecorded {
                        claim: claim.clone(),
                    },
                )),
                vec![StateMutation::RecordCapabilityClaim(Box::new(
                    claim.clone(),
                ))],
            ));
            recorded.push(claim);
        }
    }
    writer.commit_all(batch)?;
    Ok((recorded, withdrawn))
}
