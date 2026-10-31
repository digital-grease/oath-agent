//! A process's secret references: the bindings it names, the record that a
//! value was asked for, and the value itself.
//!
//! An `exec` or a `process.start` names, in `env_refs`, environment
//! variables and the `process:<name>` bindings to put in them. A binding that
//! declares `destinations` gives a stand-in, under `secrets.use`, which only
//! the process's egress gateway swaps for the credential, in the form the
//! binding declares; one declared for revealing gives the value, under
//! `secrets.reveal`, asked of the person for each process. Only system or user
//! configuration declares a binding, so nothing a repository holds names one
//! into being.
//!
//! [`ProcessSecrets`] is what the process capability asks: the binding a
//! name refers to, recording that a value is asked for, and the value once
//! authorized. [`StoredProcessSecrets`] answers from the store and the
//! host's credential resolver.

use std::sync::Arc;

use oath_core::egress::NetworkDestination;
use oath_core::event::{DomainEvent, NewEvent, SecretRevealRequested, StreamRef};
use oath_core::ids::CredentialBindingId;
use oath_core::inference::{CredentialBinding, CredentialInjection, CredentialStatus};
use oath_core::secret::{CredentialResolver, Secret};
use oath_core::time::Clock;
use oath_store::repository::credential;
use oath_store::{Database, EventQuery, EventStore as _, EventWriter, SqliteEventStore};

use crate::capability::CapabilityContext;
use crate::error::{CapabilityError, CapabilityResult};

/// The most bytes one value may hold.
///
/// **Provisional.** A value goes in a process's environment, which the
/// kernel bounds at 128 KiB a variable; 64 KiB holds any key or token a tool
/// reads from its environment, a PEM private key included, with room to
/// spare.
pub const MAX_SECRET_VALUE_BYTES: usize = 64 * 1024;

/// What the process capability asks of the host about secret references.
pub trait ProcessSecrets: Send + Sync + std::fmt::Debug {
    /// The `process:<name>` binding `name` refers to, in whatever status, or
    /// `None` when no binding for processes has that name.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::Storage`] when the store cannot be read.
    fn binding(&self, name: &str) -> CapabilityResult<Option<CredentialBinding>>;

    /// Record that `context`'s operation asks for `binding`'s value in
    /// `variable` (`secret.reveal.requested`), on the operation's stream,
    /// before the decision. Once an operation: a call asked again after a
    /// person answered another question records nothing more.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::InvalidArguments`] for a context made for
    /// no operation, and [`CapabilityError::Storage`] when it cannot be
    /// recorded, in which case nothing is asked.
    fn reveal_requested(
        &self,
        context: &CapabilityContext,
        binding: CredentialBindingId,
        variable: &str,
    ) -> CapabilityResult<()>;

    /// The value of `binding`, read at the moment of the launch, while it is
    /// still `ACTIVE`.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::InvalidArguments`] for a binding revoked
    /// since it was authorized, or not for processes, and
    /// [`CapabilityError::ProcessFailed`] when its material cannot be read;
    /// neither carries any material.
    fn value(&self, binding: CredentialBindingId) -> CapabilityResult<Secret>;

    /// What a stand-in for `binding` stands for, read at the moment of the
    /// launch, while it is still `ACTIVE`: the form its credential takes in
    /// a request, the destinations it may be swapped at, and the credential,
    /// which only the process's egress gateway is given.
    ///
    /// # Errors
    ///
    /// As [`ProcessSecrets::value`], and [`CapabilityError::InvalidArguments`]
    /// for a binding that declares no destinations or no form, and
    /// [`CapabilityError::ProcessFailed`] for a credential its form cannot
    /// write into a request; none carries any material.
    fn stand_in(
        &self,
        binding: CredentialBindingId,
    ) -> CapabilityResult<(CredentialInjection, Vec<NetworkDestination>, Secret)>;
}

/// The host's answers: bindings from the store, values from the host's
/// credential resolver.
pub struct StoredProcessSecrets {
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    clock: Arc<dyn Clock>,
    resolver: Arc<dyn CredentialResolver>,
}

impl std::fmt::Debug for StoredProcessSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredProcessSecrets")
            .finish_non_exhaustive()
    }
}

impl StoredProcessSecrets {
    /// Answers from `db`, recording through `writer`, reading values through
    /// `resolver`.
    #[must_use]
    pub fn new(
        db: Arc<Database>,
        writer: Arc<EventWriter>,
        clock: Arc<dyn Clock>,
        resolver: Arc<dyn CredentialResolver>,
    ) -> Self {
        Self {
            db,
            writer,
            clock,
            resolver,
        }
    }

    fn by_id(&self, id: CredentialBindingId) -> CapabilityResult<Option<CredentialBinding>> {
        let reader = self.db.reader()?;
        Ok(credential::get(&reader, id)?)
    }
}

/// Whether `binding` is the `process:<name>` binding `name` refers to.
fn for_processes(binding: &CredentialBinding) -> bool {
    binding.provider_or_integration == oath_core::process::process_binding_target(&binding.name)
}

impl ProcessSecrets for StoredProcessSecrets {
    fn binding(&self, name: &str) -> CapabilityResult<Option<CredentialBinding>> {
        let reader = self.db.reader()?;
        Ok(credential::find(&reader, name)?.filter(for_processes))
    }

    fn reveal_requested(
        &self,
        context: &CapabilityContext,
        binding: CredentialBindingId,
        variable: &str,
    ) -> CapabilityResult<()> {
        let Some(operation) = context.operation else {
            return Err(CapabilityError::InvalidArguments {
                detail: "a secret's value is asked for by an operation".to_owned(),
            });
        };
        let stream = StreamRef::operation(operation.operation_id);
        let events = SqliteEventStore::from_writer(&self.writer);
        let asked_before = events
            .read(&EventQuery::for_stream(stream.clone()))?
            .iter()
            .any(|event| {
                matches!(&event.payload, DomainEvent::SecretRevealRequested(asked)
                    if asked.binding_id == binding && asked.variable == variable)
            });
        if asked_before {
            return Ok(());
        }
        let event = NewEvent::builder(
            stream,
            self.clock.now(),
            DomainEvent::SecretRevealRequested(SecretRevealRequested {
                operation_id: operation.operation_id,
                binding_id: binding,
                variable: variable.to_owned(),
            }),
        )
        .principal(context.principal_id)
        .session(context.session_id)
        .task(context.task_id)
        .agent(context.agent_id)
        .workspace(context.workspace_id)
        .caused_by(operation.requested_by)
        .build();
        self.writer.commit(event, Vec::new())?;
        Ok(())
    }

    fn stand_in(
        &self,
        binding: CredentialBindingId,
    ) -> CapabilityResult<(CredentialInjection, Vec<NetworkDestination>, Secret)> {
        let found = self.active(binding, "its stand-in was allowed")?;
        let Some(injection) = found
            .injection
            .clone()
            .filter(|_| !found.destinations.is_empty())
        else {
            return Err(CapabilityError::InvalidArguments {
                detail: format!(
                    "credential binding {} declares no destinations and form for a stand-in",
                    found.name
                ),
            });
        };
        let secret = self
            .resolver
            .resolve(&found.name, &found.storage_ref)
            .map_err(|error| CapabilityError::ProcessFailed {
                detail: error.to_string(),
            })?;
        check_value(&found.name, &secret)?;
        if !crate::egress::stand_in::writable(secret.expose_to_send(), &injection) {
            return Err(CapabilityError::ProcessFailed {
                detail: format!(
                    "credential binding {}'s value cannot be written into a request's header as \
                     its form says",
                    found.name
                ),
            });
        }
        Ok((injection, found.destinations, secret))
    }

    fn value(&self, binding: CredentialBindingId) -> CapabilityResult<Secret> {
        let found = self.active(binding, "its value was allowed")?;
        let secret = self
            .resolver
            .resolve(&found.name, &found.storage_ref)
            .map_err(|error| CapabilityError::ProcessFailed {
                detail: error.to_string(),
            })?;
        check_value(&found.name, &secret)?;
        Ok(secret)
    }
}

impl StoredProcessSecrets {
    /// `binding`, for processes and still `ACTIVE`.
    fn active(
        &self,
        binding: CredentialBindingId,
        since: &str,
    ) -> CapabilityResult<CredentialBinding> {
        let Some(found) = self.by_id(binding)?.filter(for_processes) else {
            return Err(CapabilityError::InvalidArguments {
                detail: format!("credential binding {binding} is not one for processes"),
            });
        };
        if found.status != CredentialStatus::Active {
            return Err(CapabilityError::InvalidArguments {
                detail: format!(
                    "credential binding {} was revoked after {since}",
                    found.name
                ),
            });
        }
        Ok(found)
    }
}

/// Refuse a value no environment variable can hold, or larger than
/// [`MAX_SECRET_VALUE_BYTES`], naming the binding and never the value.
///
/// # Errors
///
/// Returns [`CapabilityError::ProcessFailed`].
pub fn check_value(binding: &str, secret: &Secret) -> CapabilityResult<()> {
    let value = secret.expose_to_send();
    if value.contains('\0') {
        return Err(CapabilityError::ProcessFailed {
            detail: format!(
                "credential binding {binding}'s value holds a NUL byte, which no environment variable can"
            ),
        });
    }
    if value.len() > MAX_SECRET_VALUE_BYTES {
        return Err(CapabilityError::ProcessFailed {
            detail: format!(
                "credential binding {binding}'s value is {} bytes, more than {MAX_SECRET_VALUE_BYTES}",
                value.len()
            ),
        });
    }
    Ok(())
}
