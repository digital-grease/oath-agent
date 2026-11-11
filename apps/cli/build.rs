//! What `oath version` says of the build: the commit it was built from, its
//! target and its profile, given to the compiler as `OATH_BUILD_COMMIT`,
//! `OATH_BUILD_TARGET` and `OATH_BUILD_PROFILE`.
//!
//! The commit is `OATH_BUILD_COMMIT` where the build's environment names
//! one, as the release workflow does from the tag's commit; otherwise
//! Git's own for the source tree, when it is a checkout; otherwise
//! `unknown`, as for a build from a source archive. A tree with changes
//! not committed still names its commit: telling the two apart would mean
//! reading the whole tree at every build.

// A build script speaks to cargo on its standard output.
#![allow(clippy::print_stdout)]

use std::path::Path;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=OATH_BUILD_COMMIT");
    let manifest = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default();
    let commit = std::env::var("OATH_BUILD_COMMIT")
        .ok()
        .filter(|c| !c.trim().is_empty())
        .or_else(|| git(&manifest, &["rev-parse", "--short=12", "HEAD"]))
        .unwrap_or_else(|| "unknown".to_owned());
    // Built again when the checkout moves to another commit. Only a file
    // that is there is named: cargo runs this again at every build for one
    // that is not.
    if let Some(dir) = git(&manifest, &["rev-parse", "--absolute-git-dir"]) {
        let dir = Path::new(&dir);
        let mut watched = vec![dir.join("HEAD"), dir.join("packed-refs")];
        if let Some(reference) = git(&manifest, &["symbolic-ref", "-q", "HEAD"]) {
            watched.push(dir.join(reference));
        }
        for path in watched.iter().filter(|path| path.is_file()) {
            println!("cargo:rerun-if-changed={}", path.display());
        }
    }
    println!("cargo:rustc-env=OATH_BUILD_COMMIT={}", commit.trim());
    println!(
        "cargo:rustc-env=OATH_BUILD_TARGET={}",
        std::env::var("TARGET").unwrap_or_else(|_| "unknown".to_owned())
    );
    println!(
        "cargo:rustc-env=OATH_BUILD_PROFILE={}",
        std::env::var("PROFILE").unwrap_or_else(|_| "unknown".to_owned())
    );
}

/// Git's answer to `arguments` in `dir`, when there is one.
fn git(dir: &str, arguments: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(arguments)
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_owned())
        .filter(|answer| !answer.is_empty())
}
