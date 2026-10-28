//! `oath profile`: the agent profiles in effect, and adopting a version.
//!
//! A person adopts a profile version by writing it into their own
//! configuration directory, `$XDG_CONFIG_HOME/oath/profiles/<name>.toml`,
//! where every host they run reads it. Nothing else writes a profile: an
//! evaluation may propose a version, and only this command adopts one. A
//! version adopted is checked first: a profile file, at a version higher than
//! the one in effect, within the ceiling of every layer above the person's,
//! and not a version the person's store recorded with other content.

use std::path::PathBuf;
use std::sync::Arc;

use clap::Subcommand;

use oath_runtime::profiles::{LoadedProfile, ProfileDirectories, ProfileLayer, Profiles};
use oath_store::paths;

use crate::{Cli, CliError};

#[derive(Debug, Subcommand)]
pub(crate) enum ProfileCommand {
    /// The profiles in effect: built in, the system's and yours.
    List,
    /// One profile in effect: its definition, where it came from, and its
    /// instructions.
    Show {
        /// The profile's name.
        name: String,
    },
    /// Adopt a profile version: check it, and write it to your profiles.
    Adopt {
        /// A profile file, as `oath profile show` and an evaluation's
        /// proposal write one.
        file: PathBuf,
    },
}

fn in_effect() -> Profiles {
    // The host's layers; a project's are a root's, read when a session
    // opens it and only for a folder the person trusts.
    let directories = ProfileDirectories {
        project: false,
        ..ProfileDirectories::host()
    };
    Profiles::load(&directories, None)
}

const fn layer_word(layer: ProfileLayer) -> &'static str {
    match layer {
        ProfileLayer::Builtin => "built in",
        ProfileLayer::System => "system",
        ProfileLayer::User => "yours",
        ProfileLayer::Project => "project",
        ProfileLayer::Variant => "variant",
    }
}

fn describe(loaded: &LoadedProfile) -> String {
    let d = &loaded.definition;
    format!(
        "{}@{}  {:?}  {}{}",
        d.name,
        d.version,
        d.epistemic_role,
        layer_word(loaded.layer),
        loaded
            .file
            .as_ref()
            .map_or_else(String::new, |f| format!("  {}", f.display()))
    )
}

pub(crate) fn run(cli: &Cli, command: &ProfileCommand) -> Result<(), CliError> {
    let refused = |why: String| CliError::Runtime(oath_runtime::RuntimeError::Refused(why));
    match command {
        ProfileCommand::List => {
            let profiles = in_effect();
            for loaded in profiles.iter() {
                println!("{}", describe(loaded));
            }
            for notice in profiles.notices() {
                println!("not read: {notice}");
            }
            Ok(())
        }
        ProfileCommand::Show { name } => {
            let profiles = in_effect();
            let loaded = profiles
                .get(name)
                .ok_or_else(|| refused(format!("no profile `{name}` is in effect")))?;
            println!("# {}", describe(loaded));
            print!("{}", oath_runtime::profiles::render(&loaded.definition));
            Ok(())
        }
        ProfileCommand::Adopt { file } => {
            let definition = oath_runtime::profiles::read_file(file, false)
                .map_err(|why| refused(format!("{}: {why}", file.display())))?;
            let path = adopt(cli, &definition)?;
            println!(
                "adopted {}@{} into {}",
                definition.name,
                definition.version,
                path.display()
            );
            Ok(())
        }
    }
}

/// Adopt `definition` into the person's profiles, checked against the
/// person's store where there is one.
pub(crate) fn adopt(
    cli: &Cli,
    definition: &oath_core::agent::ProfileDefinition,
) -> Result<PathBuf, CliError> {
    let directories = ProfileDirectories::host();
    if let Some(data) = paths::data_dir(cli.data_dir.clone())
        && paths::database_path(&data).exists()
    {
        let db = Arc::new(crate::open_database(cli)?);
        let artifacts = oath_store::artifact::LocalCasArtifactStore::open(
            paths::artifact_root(&data),
            Arc::clone(&db),
            Arc::new(oath_core::time::SystemClock),
        )
        .map_err(CliError::Store)?;
        return oath_runtime::profiles::adopt(&directories, definition, Some((&db, &artifacts)))
            .map_err(CliError::Runtime);
    }
    oath_runtime::profiles::adopt(&directories, definition, None).map_err(CliError::Runtime)
}
