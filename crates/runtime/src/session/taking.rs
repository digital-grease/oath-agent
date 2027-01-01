//! Taking up what a person's files say while the host runs.
//!
//! A file edited beside a running host changes nothing in it: it goes on by what it holds
//! until its person has it read their files again, `oath config reload`, or a daemon starts
//! again. [`super::SessionRuntime::take_files`] is that: every file is read and judged as a
//! start reads and judges it, and then all of them are held at once; one that is not read,
//! those a start would go on without among them, leaves everything as it was, said with its line. A turn at work goes on by what it began
//! with, and the next begins by the new.

use std::sync::Arc;

use super::InProcessSessionRuntime;
use crate::config::RuntimeConfig;
use crate::error::{RuntimeError, RuntimeResult};

impl InProcessSessionRuntime {
    /// Read the person's files again and hold what they say from now on. What reading them
    /// warned about is given back.
    ///
    /// # Errors
    ///
    /// [`RuntimeError::Configuration`] for a file that would refuse a start, nothing taken up
    /// then; and [`RuntimeError::Refused`] on a host that reads no files of its person's.
    pub(super) fn take_up_files(&self) -> RuntimeResult<Vec<String>> {
        let Some(files) = &self.config.config_files else {
            return Err(RuntimeError::Refused(
                "this host reads no configuration files".to_owned(),
            ));
        };
        self.take_up_from(files, None)
    }

    /// Go by the three files `layers` are, and by whatever else is held as it is held.
    ///
    /// # Errors
    ///
    /// As [`Self::take_up_files`].
    pub(super) fn take_up_texts(
        &self,
        layers: &crate::layers::Layers,
    ) -> RuntimeResult<Vec<String>> {
        let state = (self.config.state_dir.as_deref()).ok_or_else(|| {
            RuntimeError::Refused("this host has no folder of its own".to_owned())
        })?;
        let laid = super::proposals::Laid::of(state, layers)
            .map_err(|e| RuntimeError::Refused(format!("it could not be read again: {e}")))?;
        let config = |system: bool| Some(laid.folder(system).join(crate::first_run::CONFIG_FILE));
        let files = crate::instructions::ConfigFiles {
            system: config(true),
            user: config(false),
        };
        let directories = oath_extensions::ExtensionDirectories {
            system: Some(laid.folder(true)),
            user: Some(laid.folder(false)),
            project: false,
        };
        self.take_up_from(&files, Some(&directories))
    }

    /// Go by what `harness.toml` says now, and by whatever else is held as it is held.
    ///
    /// # Errors
    ///
    /// As [`Self::take_up_files`], for it alone.
    pub(super) fn take_up_harness(&self) -> RuntimeResult<()> {
        let Some(files) = &self.config.harness_files else {
            return Ok(());
        };
        let read = crate::harness::load(files);
        if let Some(refusal) = read.notices.first() {
            return Err(RuntimeError::Configuration(refusal.clone()));
        }
        self.go_by_harness(&read.policy);
        self.config.held.take(|now| now.harness = read.policy);
        Ok(())
    }

    fn go_by_harness(&self, harness: &oath_core::harness::HarnessPolicy) {
        if let Some(extensions) = &self.extensions {
            extensions.take_tool_policy(harness.tools);
        }
        self.memory
            .recalls
            .take(crate::memory::Recalls::by(harness));
    }

    /// Go by `files`, and by the models and bindings in `declared`, or, with none, by those of the
    /// host's own folders and everything else a person has in them.
    fn take_up_from(
        &self,
        files: &crate::instructions::ConfigFiles,
        declared: Option<&oath_extensions::ExtensionDirectories>,
    ) -> RuntimeResult<Vec<String>> {
        // One at a time: two would each judge what the other was replacing.
        let _one = self
            .taking
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let loaded = crate::instructions::load(files);
        // A start goes on without a file it sets aside, by the defaults. Here that would put back
        // every default in place of what is held, for one wrong line.
        let aside = loaded.files.iter().find_map(|file| match &file.state {
            crate::instructions::FileState::SetAside { error, .. } => Some(error),
            _ => None,
        });
        if let Some(refusal) = loaded.refusal.as_ref().or(aside) {
            return Err(RuntimeError::Configuration(refusal.to_string()));
        }
        let harness = (self.config.harness_files.as_ref())
            .filter(|_| declared.is_none())
            .map(crate::harness::load);
        if let Some(refusal) = harness.as_ref().and_then(|read| read.notices.first()) {
            return Err(RuntimeError::Configuration(refusal.clone()));
        }
        // Everything is read before anything is held.
        let mut next = crate::models::with_host_credentials(
            RuntimeConfig::clone(&self.config).following(&loaded)?,
        );
        if let Some(declared) = declared {
            next.extension_directories = declared.clone();
            if let crate::config::ModelSource::Declared(of) = &mut next.model {
                of.directories = declared.clone();
            }
        }
        crate::models::judge(&next)?;
        let embedder = next
            .embedding
            .as_ref()
            .filter(|_| next.runs(oath_core::eval::Subsystem::SemanticRetrieval))
            .map(|source| super::build_embedder(source, Arc::clone(&self.resolver)))
            .transpose()?;
        let reserved = crate::roots::reserved_for(&next);
        let toolchain = next
            .judged_toolchain
            .clone()
            .or_else(|| Some(Arc::new(next.toolchain.as_ref()?.judge(&reserved))));
        // The person's own rules, profiles and extensions, and with these the bindings a
        // deployment names; put back where no deployment can be built by them after all.
        let own = match declared {
            None => Some(self.roots.take_own()?),
            // The bindings alone, which a deployment beside them may name.
            Some(declared) => self.roots.take_credentials(declared)?,
        };
        let (notices, before) = own.map_or_else(
            || (crate::roots::Notices::default(), None),
            |(notices, before)| (notices, Some(before)),
        );
        let models = crate::models::load(
            &self.db,
            &self.writer,
            self.clock.as_ref(),
            &next,
            &self.resolver,
        );
        match models {
            Ok(models) => self.models.take(models),
            Err(error) => {
                if let Some(Err(also)) = before.map(|before| self.roots.hold(before)) {
                    tracing::warn!(error = %also, "what was held before was not wholly put back");
                }
                return Err(error);
            }
        }
        self.roots.reserve(reserved.clone());
        self.supervisor.take(toolchain, reserved);
        let stays_near = next
            .embedding
            .as_ref()
            .is_some_and(crate::config::EmbeddingConfig::stays_near);
        self.browsers
            .take_meaning(embedder.clone().filter(|_| stays_near));
        self.memory.take_embedder(embedder);
        let mut held = crate::held::Holding::clone(&next.held.now());
        let told: Vec<String> = loaded.notices.iter().map(ToString::to_string).collect();
        if let Some(harness) = harness {
            held.harness = harness.policy;
        }
        self.go_by_harness(&held.harness);
        self.config.held.take(|now| *now = held);
        Ok(told
            .into_iter()
            .chain(notices.policy)
            .chain(notices.extensions)
            .collect())
    }
}
