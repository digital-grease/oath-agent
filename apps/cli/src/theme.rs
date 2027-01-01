//! `oath theme`, and the themes the full-screen client is handed.
//!
//! The command line reads the theme files, the system's in
//! `/etc/oath/themes/` and the person's in `$XDG_CONFIG_HOME/oath/themes/`,
//! never a project's, and `config.toml`'s `[theme]` of each layer, and
//! hands the client every theme already read, with the function that reads
//! them again for `:theme reload`: the client reads no configuration file. The
//! theme's model, its reader and its check are the client's
//! (`oath_tui::theme`), so what this command says of a theme is what the client
//! does with it.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::Subcommand;
use oath_core::config_error::{ConfigError, ConfigErrorKind, ConfigLayer};
use oath_runtime::settings::{ColorDepth, ShellSettings};
use oath_tui::client::themed::{Chosen, ThemeSettings, ThemeSource};
use oath_tui::theme::{self, Catalog, Depth, Found, FoundOverlay, Origin};

use crate::CliError;

/// The themes directory's name, beside `config.toml`.
const THEMES_DIR: &str = "themes";

/// The variable a connection sets the depth.
pub(crate) const DEPTH_VARIABLE: &str = "OATH_COLOR_DEPTH";

#[derive(Debug, Subcommand)]
pub(crate) enum ThemeCommand {
    /// The themes: built in, the system's and yours, each with where it
    /// comes from and what it says it is, and each refused with why.
    List,
    /// One theme resolved, every element, mark and colour of it, each
    /// value marked with the theme and line that set it: a theme file to
    /// start a new one from.
    Show {
        /// The theme's name.
        name: String,
    },
    /// Read a theme file as the full-screen client would, and check it at
    /// every depth. Exits non-zero where the client would refuse it.
    Check {
        /// The theme file.
        file: PathBuf,
    },
}

/// The system's themes directory and the person's, as the host's
/// configuration files lie (`ConfigFiles::host`).
fn directories() -> Vec<(ConfigLayer, PathBuf)> {
    oath_runtime::instructions::ConfigFiles::host()
        .each()
        .into_iter()
        .filter_map(|(layer, path)| path.parent().map(|dir| (layer, dir.join(THEMES_DIR))))
        .collect()
}

/// The text of the file at `path`, within the theme's bound, or why it
/// cannot be read: it is set aside whole, as a `config.toml` is.
fn read_bounded(path: &Path, layer: ConfigLayer) -> Result<String, ConfigError> {
    use std::io::Read as _;
    let limit = u64::try_from(theme::reader::MAX_THEME_BYTES).unwrap_or(u64::MAX);
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| file.take(limit + 1).read_to_end(&mut bytes))
        .map_err(|error| {
            ConfigError::of_file(
                path,
                Some(layer),
                ConfigErrorKind::Syntax,
                format!("cannot be read: {error}"),
            )
        })?;
    if bytes.len() > theme::reader::MAX_THEME_BYTES {
        return Err(ConfigError::of_file(
            path,
            Some(layer),
            ConfigErrorKind::TooLarge,
            format!(
                "is larger than {} KiB",
                theme::reader::MAX_THEME_BYTES / 1024
            ),
        ));
    }
    String::from_utf8(bytes).map_err(|_| {
        ConfigError::of_file(path, Some(layer), ConfigErrorKind::Syntax, "is not UTF-8")
    })
}

/// Every theme file in `dir`, of `layer`: each `.toml` file in it, by its
/// stem, read or set aside. A directory that is not there holds none.
fn found_in(dir: &Path, layer: ConfigLayer) -> Vec<Found> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "toml") && path.is_file())
        .collect();
    paths.sort();
    paths
        .into_iter()
        .map(|path| {
            let name = path
                .file_stem()
                .map(|stem| stem.to_string_lossy().into_owned())
                .unwrap_or_default();
            let text = read_bounded(&path, layer);
            let origin = match layer {
                ConfigLayer::System => Origin::System(path),
                _ => Origin::Person(path),
            };
            Found { name, origin, text }
        })
        .collect()
}

/// Every theme there is, read: the built-ins, the system's and the
/// person's files, and `config.toml`'s `[theme]` of each layer, the
/// system's first.
pub(crate) fn catalog() -> Catalog {
    let mut found = Vec::new();
    for (layer, dir) in directories() {
        found.extend(found_in(&dir, layer));
    }
    let overlays = oath_runtime::instructions::ConfigFiles::host()
        .each()
        .into_iter()
        .filter_map(|(layer, path)| {
            let text = read_bounded(path, layer).ok()?;
            Some(FoundOverlay {
                path: path.to_owned(),
                layer,
                text,
            })
        })
        .collect();
    Catalog::new(found, overlays)
}

/// The depth the client draws at, the first that says: no colour for `colour`
/// false (`[shell] color = false`, or `NO_COLOR`); then `OATH_COLOR_DEPTH`;
/// then `[shell] color_depth`; then what `COLORTERM` and `TERM` say. A value of
/// `OATH_COLOR_DEPTH` it does not take is passed over, and said.
pub(crate) fn depth(
    colour: bool,
    variable: Option<&str>,
    configured: ColorDepth,
    colorterm: Option<&str>,
    term: Option<&str>,
) -> (Option<Depth>, Option<String>) {
    if !colour {
        return (None, None);
    }
    let mut note = None;
    if let Some(word) = variable.filter(|word| !word.is_empty()) {
        match Depth::parse(word) {
            Some(depth) => return (Some(depth), None),
            None => {
                note = Some(format!(
                    "{DEPTH_VARIABLE} is not one of 16, 256 or truecolor, so it is passed over"
                ));
            }
        }
    }
    let depth = match configured {
        ColorDepth::Sixteen => Depth::Sixteen,
        ColorDepth::TwoFiftySix => Depth::TwoFiftySix,
        ColorDepth::TrueColor => Depth::TrueColour,
        ColorDepth::Auto => Depth::detected(colorterm, term),
    };
    (Some(depth), note)
}

/// How the host reads a theme that is proposed, and which there are.
pub(crate) const READER: oath_runtime::other_files::ThemeReader =
    oath_runtime::other_files::ThemeReader {
        read: |text| {
            let read = theme::reader::read(text);
            // A key it does not know is refused here, where nobody has written it yet.
            let wrong = read.refusals.first().or_else(|| read.notices.first());
            wrong.map_or(Ok(()), |why| Err(why.to_string()))
        },
        names: || {
            (catalog().entries().iter())
                .map(|entry| entry.name.clone())
                .collect()
        },
    };

/// `folder` written as `[shell.folder_themes]` writes it, `~` the home.
fn expanded(folder: &str, home: Option<&Path>) -> Option<PathBuf> {
    let path = if folder == "~" {
        home?.to_owned()
    } else if let Some(rest) = folder.strip_prefix("~/") {
        home?.join(rest)
    } else {
        PathBuf::from(folder)
    };
    Some(path.components().collect())
}

/// The theme chosen for the session's folder: the folder's, the longest of
/// `[shell.folder_themes]` that is or holds it; else `[shell] theme`; else the
/// default.
pub(crate) fn chosen(
    shell: &ShellSettings,
    folder: Option<&str>,
    home: Option<&Path>,
) -> (String, Chosen) {
    let folder = folder.map(|folder| PathBuf::from(folder).components().collect::<PathBuf>());
    let by_folder = folder.as_ref().and_then(|folder| {
        shell
            .folder_themes
            .iter()
            .filter_map(|(key, name)| {
                let path = expanded(key, home)?;
                folder
                    .starts_with(&path)
                    .then(|| (path.components().count(), key.clone(), name.clone()))
            })
            .max_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)))
    });
    if let Some((_, key, name)) = by_folder {
        return (name, Chosen::Folder(key));
    }
    match &shell.theme {
        Some(name) => (name.clone(), Chosen::Config),
        None => (theme::DEFAULT.to_owned(), Chosen::Default),
    }
}

/// What the client is handed of themes, for a session in `folder`.
pub(crate) fn settings(shell: &ShellSettings, colour: bool, folder: Option<&str>) -> ThemeSettings {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let (name, chosen) = chosen(shell, folder, home.as_deref());
    let (depth, note) = depth(
        colour,
        std::env::var(DEPTH_VARIABLE).ok().as_deref(),
        shell.color_depth,
        std::env::var("COLORTERM").ok().as_deref(),
        std::env::var("TERM").ok().as_deref(),
    );
    ThemeSettings {
        catalog: Arc::new(catalog()),
        name,
        chosen,
        depth,
        banner: shell.banner,
        animate: shell.animate,
        reload: Some(ThemeSource(Arc::new(catalog))),
        notes: note.into_iter().collect(),
    }
}

fn refused(why: String) -> CliError {
    CliError::Runtime(oath_runtime::RuntimeError::Refused(why))
}

/// `errors`, one to a line.
fn listed(errors: &[ConfigError]) -> String {
    errors
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n")
}

pub(crate) fn run(command: &ThemeCommand) -> Result<(), CliError> {
    match command {
        ThemeCommand::List => {
            let catalog = catalog();
            for entry in catalog.entries() {
                let from = match &entry.origin {
                    Origin::BuiltIn => "built-in".to_owned(),
                    origin => format!("{}, {}", origin.word(), origin.path(&entry.name).display()),
                };
                let shadows = entry
                    .shadows
                    .as_ref()
                    .map(|path| format!("; in place of {}", path.display()))
                    .unwrap_or_default();
                println!("{}  ({from}{shadows})  {}", entry.name, entry.description());
            }
            for unnamed in catalog.unnamed() {
                println!("refused: {unnamed}");
            }
            for notice in catalog.notices() {
                println!("not read: {notice}");
            }
            Ok(())
        }
        ThemeCommand::Show { name } => {
            let shown = catalog()
                .show(name)
                .map_err(|errors| refused(listed(&errors)))?;
            print!("{shown}");
            Ok(())
        }
        ThemeCommand::Check { file } => check(file),
    }
}

/// `oath theme check`: the file read as the client reads a person's
/// theme, beside every other theme there is, resolved, and checked at
/// each depth, each protected element's contrast printed.
fn check(file: &Path) -> Result<(), CliError> {
    let name = file
        .file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .unwrap_or_default();
    let path = std::path::absolute(file).unwrap_or_else(|_| file.to_owned());
    let text =
        read_bounded(&path, ConfigLayer::Person).map_err(|error| refused(error.to_string()))?;
    let mut found: Vec<Found> = directories()
        .into_iter()
        .flat_map(|(layer, dir)| found_in(&dir, layer))
        .filter(|found| found.origin.path(&found.name) != path)
        .collect();
    found.push(Found {
        name: name.clone(),
        origin: Origin::Person(path.clone()),
        text: Ok(text),
    });
    let catalog = Catalog::new(found, Vec::new());
    if let Some(refused_name) = catalog.unnamed().iter().find(|error| error.path == path) {
        return Err(refused(refused_name.to_string()));
    }
    let entry = catalog
        .entry(&name)
        .ok_or_else(|| refused(format!("{}: is no theme", path.display())))?;
    for notice in &entry.notices {
        println!("not read: {notice}");
    }
    let resolved = catalog
        .resolve(&name)
        .map_err(|errors| refused(listed(&errors)))?;
    let mut problems = Vec::new();
    for depth in Depth::ALL {
        println!("at {depth}:");
        for (element, ratio) in theme::contrasts(&resolved, depth) {
            match ratio {
                Some(ratio) => println!("  {:<14} {ratio:.2} to 1", element.name()),
                None => println!(
                    "  {:<14} the terminal's own colours, compared by name",
                    element.name()
                ),
            }
        }
        if let Err(errors) = catalog.usable(&name, Some(depth)) {
            problems.extend(errors);
        }
    }
    if problems.is_empty() {
        println!("{name}: the client takes it at every depth");
        Ok(())
    } else {
        Err(refused(listed(&problems)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // No colour beats the variable, which beats the setting, which beats
    // detection.
    #[test]
    fn the_depth_is_no_colour_then_the_variable_then_the_setting_then_detection() {
        let at = |colour, variable, configured, colorterm, term| {
            depth(colour, variable, configured, colorterm, term).0
        };
        assert_eq!(
            at(
                false,
                Some("truecolor"),
                ColorDepth::TrueColor,
                Some("truecolor"),
                None
            ),
            None
        );
        assert_eq!(
            at(
                true,
                Some("256"),
                ColorDepth::TrueColor,
                Some("truecolor"),
                None
            ),
            Some(Depth::TwoFiftySix)
        );
        assert_eq!(
            at(true, None, ColorDepth::Sixteen, Some("truecolor"), None),
            Some(Depth::Sixteen)
        );
        assert_eq!(
            at(true, None, ColorDepth::Auto, None, Some("tmux-256color")),
            Some(Depth::TwoFiftySix)
        );
        assert_eq!(
            at(true, None, ColorDepth::Auto, Some("24bit"), Some("xterm")),
            Some(Depth::TrueColour)
        );
        let (depth, note) = depth(true, Some("lots"), ColorDepth::Auto, None, Some("xterm"));
        assert_eq!(depth, Some(Depth::Sixteen));
        assert!(note.is_some_and(|note| note.contains("passed over") && !note.contains("lots")));
    }

    // The folder's theme, the longest that holds it, over `[shell] theme`, `~`
    // the home.
    #[test]
    fn a_folders_theme_wins_the_longest_folder_first_and_tilde_is_the_home() {
        let mut shell = ShellSettings {
            theme: Some("nord".to_owned()),
            ..ShellSettings::default()
        };
        shell
            .folder_themes
            .insert("~/git".to_owned(), "dracula".to_owned());
        shell
            .folder_themes
            .insert("~/git/site".to_owned(), "warm".to_owned());
        shell
            .folder_themes
            .insert("/srv/".to_owned(), "light".to_owned());
        let home = Some(Path::new("/home/me"));
        assert_eq!(
            chosen(&shell, Some("/home/me/git/site/pages"), home),
            ("warm".to_owned(), Chosen::Folder("~/git/site".to_owned()))
        );
        assert_eq!(
            chosen(&shell, Some("/home/me/git/other"), home).0,
            "dracula"
        );
        assert_eq!(chosen(&shell, Some("/srv"), home).0, "light");
        assert_eq!(
            chosen(&shell, Some("/home/me/gitlab"), home),
            ("nord".to_owned(), Chosen::Config)
        );
        assert_eq!(
            chosen(&ShellSettings::default(), Some("/x"), home),
            ("default".to_owned(), Chosen::Default)
        );
    }

    // The runtime's rule for a theme's name is the client's.
    #[test]
    fn the_runtimes_theme_name_rule_is_the_clients() {
        for name in [
            "nord",
            "tokyo-night",
            "2bit",
            "Nord",
            "-x",
            "",
            "a_b",
            "a b",
            "x".repeat(33).as_str(),
        ] {
            assert_eq!(
                oath_runtime::settings::theme_name(name),
                theme::reader::theme_name(name),
                "{name}"
            );
        }
    }
}
