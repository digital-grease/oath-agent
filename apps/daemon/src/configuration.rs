//! `config.inspect`'s answer: the host's effective configuration and its
//! provenance, as the wire carries it.
//!
//! One projection of [`oath_runtime::effective::Inspection`], used by the
//! daemon's answer and by `oath config show` in process, so the two cannot
//! differ.

use oath_protocol::command::ConfigInspectResult;
use oath_protocol::dto::{
    ConfigDirectories, ConfigErrorSummary, ConfigFileEntry, ConfigFileKind, ConfigFileState,
    ConfigValueEntry, ConfigValueLayer, ValueSource,
};
use oath_runtime::effective::{FileKind, FileStatus, Inspection};

/// `inspection` as `config.inspect` answers it.
#[must_use]
pub fn config_inspect_result(inspection: &Inspection) -> ConfigInspectResult {
    let shown = |path: &Option<std::path::PathBuf>| path.as_ref().map(|p| p.display().to_string());
    let d = &inspection.directories;
    ConfigInspectResult {
        files: inspection
            .files
            .iter()
            .map(|file| ConfigFileEntry {
                path: file.path.display().to_string(),
                layer: file.layer.into(),
                kind: match file.kind {
                    FileKind::Config => ConfigFileKind::Config,
                    FileKind::Models => ConfigFileKind::Models,
                    FileKind::Credentials => ConfigFileKind::Credentials,
                    FileKind::Harness => ConfigFileKind::Harness,
                    FileKind::Eval => ConfigFileKind::Eval,
                    FileKind::Policy => ConfigFileKind::Policy,
                    FileKind::Profile => ConfigFileKind::Profile,
                    FileKind::Integration => ConfigFileKind::Integration,
                    FileKind::Plugin => ConfigFileKind::Plugin,
                    FileKind::Plugins => ConfigFileKind::Plugins,
                },
                state: match file.status {
                    FileStatus::Found => ConfigFileState::Found,
                    FileStatus::Absent => ConfigFileState::Absent,
                    FileStatus::SetAside => ConfigFileState::SetAside,
                },
                reasons: file.reasons.iter().map(ConfigErrorSummary::from).collect(),
                refuses_start: file.refuses_start,
                digest: file.digest.clone(),
                changed: file.changed,
            })
            .collect(),
        values: inspection
            .values
            .iter()
            .map(|value| ConfigValueEntry {
                key: value.key.clone(),
                effective: value.effective.clone(),
                layers: value
                    .layers
                    .iter()
                    .map(|(source, value)| ConfigValueLayer {
                        source: match source {
                            oath_runtime::effective::ValueSource::Default => ValueSource::Default,
                            oath_runtime::effective::ValueSource::System => ValueSource::System,
                            oath_runtime::effective::ValueSource::Person => ValueSource::Person,
                            oath_runtime::effective::ValueSource::Flag => ValueSource::Flag,
                        },
                        value: value.clone(),
                    })
                    .collect(),
            })
            .collect(),
        directories: ConfigDirectories {
            config_system: shown(&d.config_system),
            config_person: shown(&d.config_person),
            data: shown(&d.data),
            state: shown(&d.state),
            runtime: shown(&d.runtime),
            socket: shown(&d.socket),
            cache: shown(&d.cache),
            log: shown(&d.log),
        },
    }
}
