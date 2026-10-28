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
            // Held as the person's own file would be: a higher version than
            // the one in effect, within every higher layer's ceiling.
            let checked = in_effect()
                .with_overrides(std::slice::from_ref(&definition))
                .map_err(refused)?;
            let effective = checked
                .get(&definition.name)
                .map(|l| l.definition.clone())
                .unwrap_or_else(|| definition.clone());
            if effective.capability_ceiling != definition.capability_ceiling {
                return Err(refused(format!(
                    "{}@{} asks for capabilities beyond a higher layer's ceiling; within it, \
                     its ceiling would be {:?}",
                    definition.name,
                    definition.version,
                    effective
                        .capability_ceiling
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                )));
            }
            // A version the person's store recorded is that content for
            // good.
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
                oath_runtime::profiles::recorded(&db, &artifacts, &definition)
                    .map_err(CliError::Runtime)?;
            }
            let dir = ProfileDirectories::host()
                .user
                .ok_or_else(|| refused("no configuration directory: set HOME".to_owned()))?;
            std::fs::create_dir_all(&dir).map_err(|source| CliError::Io {
                what: dir.display().to_string(),
                source,
            })?;
            let path = dir.join(format!("{}.toml", definition.name));
            let tmp = path.with_extension("toml.tmp");
            std::fs::write(&tmp, oath_runtime::profiles::render(&definition)).map_err(
                |source| CliError::Io {
                    what: tmp.display().to_string(),
                    source,
                },
            )?;
            std::fs::rename(&tmp, &path).map_err(|source| CliError::Io {
                what: path.display().to_string(),
                source,
            })?;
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
