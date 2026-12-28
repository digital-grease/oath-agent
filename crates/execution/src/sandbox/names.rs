//! The names a sandbox resolves by itself.
//!
//! A sandbox reaches no name service, and with no names of its own not even
//! `localhost` means anything in it: a test that starts a server and asks for
//! `http://localhost:3000` fails before it connects. So every sandbox has a
//! hosts file of the host's, with the names of itself and nothing else. The
//! system's own is never shown, since it names what is on the person's network.

use std::sync::{Arc, Mutex, PoisonError};

use super::syscall_filter::SealedFilter;

/// Where it is shown.
pub const TARGET: &str = "/etc/hosts";

/// The descriptor each launch maps it onto, which bubblewrap copies it from.
pub(super) const DESCRIPTOR: std::os::fd::RawFd = 9;

/// Its content: loopback, by its own name and the sandbox's.
const NAMES: &str = "127.0.0.1 localhost oath-sandbox\n::1 localhost ip6-localhost ip6-loopback\n";

/// The one copy every launch of this host reads.
static SEALED: Mutex<Option<Arc<SealedFilter>>> = Mutex::new(None);

/// A descriptor of its own for one launch, reading from the start.
pub(super) fn descriptor() -> std::io::Result<std::os::fd::OwnedFd> {
    let mut sealed = SEALED.lock().unwrap_or_else(PoisonError::into_inner);
    let names = match sealed.as_ref() {
        Some(names) => Arc::clone(names),
        None => {
            let made = Arc::new(SealedFilter::seal("oath-names", NAMES.as_bytes())?);
            *sealed = Some(Arc::clone(&made));
            made
        }
    };
    names.reopen()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sandbox_is_named_as_it_names_itself_and_nothing_else_is() {
        assert!(NAMES.contains(super::super::bubblewrap::HOSTNAME));
        for line in NAMES.lines() {
            let address = line.split(' ').next().unwrap();
            assert!(
                address
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|a| a.is_loopback()),
                "{line}"
            );
        }
    }

    #[test]
    fn every_launch_reads_it_from_the_start() {
        use std::io::Read as _;
        for _ in 0..2 {
            let mut read = String::new();
            std::fs::File::from(descriptor().unwrap())
                .read_to_string(&mut read)
                .unwrap();
            assert_eq!(read, NAMES);
        }
    }
}
