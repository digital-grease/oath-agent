//! Delivering a process's secret values to its environment, and nowhere
//! else.
//!
//! A value in a process's environment is the reveal a person allowed; a
//! value on a command line is a reveal to every user of the machine, since
//! `/proc/<pid>/cmdline` is world-readable. bubblewrap sets a sandbox's
//! environment from its own arguments (`--clearenv`, then `--setenv NAME
//! VALUE`), and reads further arguments from a descriptor with `--args FD`,
//! NUL-separated. So the host writes each value's `--setenv` into a memfd,
//! sealed against every change once written, as the syscall filter's
//! program is ([`super::syscall_filter::SealedFilter`]), and the host opens
//! it again and maps it onto the launch's trampoline's descriptor 4 for
//! `--args 4`: the command line says `--args 4` and nothing more. bubblewrap
//! reads it while it parses its arguments, before it builds the sandbox,
//! and closes it, so the command never inherits it.
//!
//! The memfd is close-on-exec, so no other process the host starts inherits
//! it, and sealed, so nothing can add an argument to it between the host's
//! write and bubblewrap's read: a written `--bind` would be a sandbox
//! escape. The host is non-dumpable from its start, so no other process of its
//! user reads it through `/proc`, as the trampoline once did. It is held until
//! its process ends.

use std::os::fd::AsRawFd as _;

/// The descriptor the trampoline opens the arguments on, which bubblewrap's
/// `--args` reads.
pub const SECRETS_FD: &str = "4";

/// A process's secrets' `--setenv` arguments, sealed in a memfd.
pub struct SealedSecrets {
    _fd: std::os::fd::OwnedFd,
    path: std::path::PathBuf,
    variables: Vec<String>,
}

impl std::fmt::Debug for SealedSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SealedSecrets")
            .field("variables", &self.variables)
            .finish_non_exhaustive()
    }
}

impl SealedSecrets {
    /// `secrets`, each a variable and its value, as bubblewrap's
    /// `--setenv NAME VALUE` arguments, NUL-separated, sealed.
    ///
    /// # Errors
    ///
    /// Returns the failure to make, write or seal the memfd, and
    /// [`std::io::ErrorKind::InvalidInput`] for a variable or a value
    /// holding a NUL byte, which would end the argument early, or a
    /// variable holding `=`.
    pub fn seal(secrets: &[(&str, &oath_core::secret::Secret)]) -> std::io::Result<Self> {
        use rustix::fs::{MemfdFlags, SealFlags};
        use std::io::Write as _;
        let mut bytes = zeroize::Zeroizing::new(Vec::new());
        let mut variables = Vec::with_capacity(secrets.len());
        for (variable, value) in secrets {
            let value = value.expose_to_send();
            if variable.is_empty() || variable.contains(['\0', '=']) || value.contains('\0') {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("{variable:?} cannot be put in an environment"),
                ));
            }
            for part in ["--setenv", variable, value] {
                bytes.extend_from_slice(part.as_bytes());
                bytes.push(0);
            }
            variables.push((*variable).to_owned());
        }
        let fd = rustix::fs::memfd_create(
            "oath-secret-environment",
            MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
        )?;
        let mut file = std::fs::File::from(fd);
        file.write_all(&bytes)?;
        rustix::fs::fcntl_add_seals(
            &file,
            SealFlags::WRITE | SealFlags::SHRINK | SealFlags::GROW | SealFlags::SEAL,
        )?;
        let fd = std::os::fd::OwnedFd::from(file);
        let path = std::path::PathBuf::from(format!("/proc/self/fd/{}", fd.as_raw_fd()));
        Ok(Self {
            _fd: fd,
            path,
            variables,
        })
    }

    /// Where the host opens it again: its own descriptor, through its own
    /// `/proc/self`.
    #[must_use]
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    /// A description of its own, read-only and close-on-exec, reading from
    /// the start: what a launch maps onto the launcher's descriptor 4.
    ///
    /// # Errors
    ///
    /// Returns the failure to open it.
    pub fn reopen(&self) -> std::io::Result<std::os::fd::OwnedFd> {
        super::syscall_filter::reopen(&self.path)
    }

    /// The variables it sets, in order.
    #[must_use]
    pub fn variables(&self) -> &[String] {
        &self.variables
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_core::secret::Secret;

    #[test]
    fn the_arguments_are_setenv_triples_sealed_against_every_change() {
        let token = Secret::new("t0ken value\nwith a line".to_owned());
        let sealed = SealedSecrets::seal(&[("API_TOKEN", &token)]).unwrap();
        let read = std::fs::read(sealed.path()).unwrap();
        assert_eq!(
            read,
            b"--setenv\0API_TOKEN\0t0ken value\nwith a line\0".to_vec()
        );
        assert_eq!(sealed.variables(), ["API_TOKEN"]);
        // Sealed: no write, through the host's descriptor or a new one.
        let written = std::fs::OpenOptions::new()
            .write(true)
            .open(sealed.path())
            .and_then(|mut f| std::io::Write::write_all(&mut f, b"--bind / /host\0"));
        assert!(written.is_err(), "a sealed memfd refuses a write");
        assert!(!format!("{sealed:?}").contains("t0ken"));
    }

    #[test]
    fn a_value_or_a_variable_that_would_end_its_argument_is_refused() {
        let nul = Secret::new("a\0b".to_owned());
        assert!(SealedSecrets::seal(&[("A", &nul)]).is_err());
        let fine = Secret::new("x".to_owned());
        assert!(SealedSecrets::seal(&[("A=B", &fine)]).is_err());
        assert!(SealedSecrets::seal(&[("", &fine)]).is_err());
    }
}
