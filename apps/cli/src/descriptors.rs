//! Descriptors this process inherited, kept from every process it starts
//! (child inheritance).
//!
//! Rust opens every descriptor close-on-exec, so nothing this host opens
//! reaches a child. A descriptor it *inherited* open is another matter: a
//! shell's redirection, a CI runner's pipes, or a service manager's listening
//! socket arrives without close-on-exec, and is passed on to every process
//! started from here, through bubblewrap and into the sandbox. So the binary
//! marks every inherited descriptor above the standard streams close-on-exec
//! before it does anything else, and no later launch can pass one on.
//!
//! This is done here, at the host's start, rather than in `crates/execution`
//! where the sandbox is built: touching a descriptor this process never opened
//! takes `unsafe` code, and the execution crate forbids it, as every library
//! crate of the workspace does. The consequence is that every other binary
//! which drives `crates/execution` must do the same, first in its `main`.
//! `oath-bench`, which starts real sandboxes, does, compiling this file into
//! itself by path (`tests/benchmarks/src/main.rs`); a binary added later that
//! starts one must too.

use std::os::fd::{BorrowedFd, RawFd};

use rustix::io::{FdFlags, fcntl_getfd, fcntl_setfd};

/// Mark every descriptor above the standard streams close-on-exec, and
/// return how many were not already.
///
/// Must be called first in `main`, while the process has one thread, so
/// nothing opens or closes a descriptor between listing and marking.
pub(crate) fn close_inherited_on_exec() -> usize {
    // Listed first and the listing closed before any is touched, so the
    // directory's own descriptor is gone and answers `EBADF` below.
    let listed: Vec<RawFd> = match std::fs::read_dir("/proc/self/fd") {
        Ok(entries) => entries
            .flatten()
            .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
            .filter(|fd| *fd > 2)
            .collect(),
        // Without /proc there is nothing to list, and nothing better to do
        // than to go on: refusing to start would not make a child safer.
        Err(_) => return 0,
    };
    let mut marked = 0;
    for fd in listed {
        // SAFETY: `fd` was listed as open a moment ago, the process has one
        // thread, and nothing between the listing and here closes a
        // descriptor except the listing's own, for which the calls below
        // fail with `EBADF` and change nothing. The borrow lives only for
        // these two calls, and neither closes or takes ownership of it.
        #[allow(unsafe_code)]
        let borrowed = unsafe { BorrowedFd::borrow_raw(fd) };
        if let Ok(flags) = fcntl_getfd(borrowed)
            && !flags.contains(FdFlags::CLOEXEC)
            && fcntl_setfd(borrowed, flags | FdFlags::CLOEXEC).is_ok()
        {
            marked += 1;
        }
    }
    marked
}

/// Let this process hold as many descriptors open as the system lets it ask for: a host holds one for
/// each folder of a workspace that something is hidden in, for every program it runs there. What it
/// starts in a sandbox is given limits of its own.
pub(crate) fn hold_as_many_as_allowed() {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
    let limit = getrlimit(Resource::Nofile);
    if limit.current != limit.maximum {
        let _ = setrlimit(
            Resource::Nofile,
            Rlimit {
                current: limit.maximum,
                maximum: limit.maximum,
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;

    // A descriptor this process holds without close-on-exec, as an inherited
    // one is, is marked, and a child started afterwards does not have it.
    #[test]
    fn an_inherited_descriptor_is_kept_from_every_child() {
        // Far above anything a child opens for itself, so a child's own
        // descriptor cannot be mistaken for it.
        let file = rustix::io::fcntl_dupfd_cloexec(tempfile::tempfile().unwrap(), 200).unwrap();
        fcntl_setfd(&file, FdFlags::empty()).unwrap();
        let fd = file.as_raw_fd();
        let leaked = |file: &std::os::fd::OwnedFd| {
            let listing = std::process::Command::new("ls")
                .arg("/proc/self/fd")
                .output()
                .unwrap();
            let _ = file;
            String::from_utf8_lossy(&listing.stdout)
                .split_whitespace()
                .any(|n| n == fd.to_string())
        };
        assert!(leaked(&file), "without the marking a child has it");

        assert!(close_inherited_on_exec() >= 1);
        assert!(fcntl_getfd(&file).unwrap().contains(FdFlags::CLOEXEC));
        assert!(!leaked(&file), "after it, no child has it");
    }
}
