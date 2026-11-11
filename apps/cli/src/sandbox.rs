//! `oath sandbox`: the person's build cache.
//!
//! `oath sandbox cache clear` empties `$XDG_CACHE_HOME/oath/build-cache`,
//! the one directory every sandbox that runs a command or a kernel binds
//! writable when `[sandbox] cache = true`. Nothing bounds the cache, and
//! `oath doctor` reports its size (`build_cache_size`); this is how a
//! person gives the space back. Each entry is removed through no link, a
//! directory a build tool made read-only (Go's module cache makes its
//! own so) first given back its owner's bits through the host's handle
//! walk. The directory itself is kept, the person's alone. A sandbox
//! running meanwhile sees its files go, as it would by any removal the
//! person made.

use std::path::Path;

use clap::Subcommand;

use crate::CliError;

/// What `oath sandbox` does.
#[derive(Debug, Subcommand)]
pub(crate) enum SandboxCommand {
    /// The build cache every sandbox shares, `$XDG_CACHE_HOME/oath/build-cache`.
    #[command(subcommand)]
    Cache(CacheCommand),
}

/// What `oath sandbox cache` does.
#[derive(Debug, Subcommand)]
pub(crate) enum CacheCommand {
    /// Empty the build cache, keeping its directory. A build needs its
    /// dependencies again afterwards, and asks for the network to fetch
    /// them.
    Clear,
}

/// Run `command`.
pub(crate) fn run(command: &SandboxCommand) -> Result<(), CliError> {
    match command {
        SandboxCommand::Cache(CacheCommand::Clear) => {
            let Some(dir) = oath_runtime::settings::build_cache_dir() else {
                println!("no build cache: neither XDG_CACHE_HOME nor HOME names a place for one");
                return Ok(());
            };
            let removed = clear(&dir)?;
            match removed {
                None => println!("no build cache at {}: nothing to clear", dir.display()),
                Some(count) => println!(
                    "cleared the build cache at {}: {count} entr{} removed",
                    dir.display(),
                    if count == 1 { "y" } else { "ies" }
                ),
            }
            Ok(())
        }
    }
}

/// Empty the build cache at `dir`, keeping it: how many of its entries
/// were removed, or `None` when there is none.
///
/// # Errors
///
/// When it is a link or not a directory, or an entry cannot be removed,
/// named.
pub(crate) fn clear(dir: &Path) -> Result<Option<usize>, CliError> {
    let io = |what: String| move |source: std::io::Error| CliError::Io { what, source };
    let metadata = match std::fs::symlink_metadata(dir) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(CliError::Io {
                what: dir.display().to_string(),
                source,
            });
        }
    };
    if !metadata.is_dir() {
        return Err(CliError::Io {
            what: dir.display().to_string(),
            source: std::io::Error::other("the build cache is a link or not a directory"),
        });
    }
    let mut removed = 0;
    for entry in std::fs::read_dir(dir).map_err(io(dir.display().to_string()))? {
        let entry = entry.map_err(io(dir.display().to_string()))?;
        let path = entry.path();
        let directory = entry
            .file_type()
            .map_err(io(path.display().to_string()))?
            .is_dir();
        let gone = if directory {
            std::fs::remove_dir_all(&path).or_else(|_| {
                // A directory a build tool made read-only: its owner's
                // bits given back through the handle walk, then removed.
                oath_runtime::make_removable(&path)?;
                std::fs::remove_dir_all(&path)
            })
        } else {
            std::fs::remove_file(&path)
        };
        gone.map_err(io(path.display().to_string()))?;
        removed += 1;
    }
    Ok(Some(removed))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Clearing the cache removes everything in it, a read-only directory a
    // build tool made among it, and keeps the directory, the person's alone; a
    // link inside is removed, never followed, and what it named is left whole.
    #[test]
    fn clearing_the_build_cache_empties_it_and_follows_no_link() {
        use std::os::unix::fs::PermissionsExt as _;
        let top = tempfile::tempdir().unwrap();
        let cache = top.path().join("build-cache");
        let outside = top.path().join("outside");
        std::fs::create_dir_all(cache.join("go/mod/pkg@v1")).unwrap();
        std::fs::create_dir_all(cache.join("cargo/registry")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("kept"), b"kept").unwrap();
        std::fs::write(cache.join("go/mod/pkg@v1/go.mod"), b"module m").unwrap();
        std::fs::write(cache.join("cargo/registry/index"), b"i").unwrap();
        std::fs::write(cache.join("loose"), b"l").unwrap();
        std::os::unix::fs::symlink(&outside, cache.join("link")).unwrap();
        for read_only in ["go/mod/pkg@v1", "go/mod", "go"] {
            std::fs::set_permissions(
                cache.join(read_only),
                std::fs::Permissions::from_mode(0o555),
            )
            .unwrap();
        }
        assert_eq!(clear(&cache).unwrap(), Some(4));
        assert!(cache.is_dir());
        assert_eq!(std::fs::read_dir(&cache).unwrap().count(), 0);
        assert_eq!(std::fs::read(outside.join("kept")).unwrap(), b"kept");
        assert_eq!(clear(&cache).unwrap(), Some(0));
        assert_eq!(clear(&top.path().join("none")).unwrap(), None);
        let link = top.path().join("cache-link");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        assert!(clear(&link).is_err());
        assert_eq!(std::fs::read(outside.join("kept")).unwrap(), b"kept");
    }
}
