//! What pauses a sandbox, ends it, and says whether anything of it is left: its cgroup's own files,
//! opened before anything runs in it, so that a host short of descriptors can still end what it
//! can no longer watch.

use std::fs::File;
use std::path::Path;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, poll};

/// How long a sandbox may take to be paused. **Provisional**: filling 2 GiB of memory took 0.3
/// seconds; a process that holds the pause off is ended at the bound.
const PAUSED_WITHIN: Duration = Duration::from_secs(2);

/// How long ending one is waited for. **Provisional**: what is killed ends in milliseconds.
const ENDED_WITHIN: Duration = Duration::from_secs(5);

#[derive(Debug)]
pub(super) struct Reins {
    kill: File,
    freeze: File,
    events: File,
    threads: File,
}

impl Reins {
    pub(super) fn of(cgroup: &Path) -> std::io::Result<Self> {
        let write = |name: &str| File::options().write(true).open(cgroup.join(name));
        Ok(Self {
            kill: write("cgroup.kill")?,
            freeze: write("cgroup.freeze")?,
            events: File::open(cgroup.join("cgroup.events"))?,
            threads: File::open(cgroup.join("cgroup.threads"))?,
        })
    }

    /// What one of its files says now, read from its start.
    fn read(file: &File) -> rustix::io::Result<String> {
        let mut said = Vec::new();
        let mut buffer = [0; 4096];
        loop {
            match rustix::io::pread(file, &mut buffer, said.len() as u64) {
                Ok(0) => return Ok(String::from_utf8_lossy(&said).into_owned()),
                Ok(read) => said.extend_from_slice(&buffer[..read]),
                Err(rustix::io::Errno::INTR) => {}
                Err(errno) => return Err(errno),
            }
        }
    }

    /// Whether any process is left in it. One that cannot be asked is taken to hold some, but for
    /// one removed, which only an empty one can be.
    pub(super) fn populated(&self) -> bool {
        match Self::read(&self.events) {
            Ok(events) => !events.contains("populated 0"),
            Err(errno) => errno != rustix::io::Errno::NODEV,
        }
    }

    /// Every thread in it.
    pub(super) fn threads(&self) -> std::io::Result<Vec<u32>> {
        Ok(Self::read(&self.threads)?
            .lines()
            .filter_map(|line| line.trim().parse().ok())
            .collect())
    }

    /// End everything in it: whether nothing is left.
    pub(super) fn kill(&self) -> bool {
        let until = Instant::now() + ENDED_WITHIN;
        loop {
            let _ = rustix::io::pwrite(&self.kill, b"1", 0);
            if !self.populated() {
                return true;
            }
            if Instant::now() > until {
                tracing::error!("a sandbox that is to be ended does not end");
                return false;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Have it paused, or let it go on.
    pub(super) fn pause(&self, paused: bool) -> Result<(), String> {
        let (write, said) = if paused {
            (b"1", "frozen 1")
        } else {
            (b"0", "frozen 0")
        };
        let refused = |errno: rustix::io::Errno| {
            format!("it cannot be paused: {}", std::io::Error::from(errno))
        };
        rustix::io::pwrite(&self.freeze, write, 0).map_err(refused)?;
        let until = Instant::now() + PAUSED_WITHIN;
        loop {
            if Self::read(&self.events).map_err(refused)?.contains(said) {
                return Ok(());
            }
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err("something in it kept it from being paused".to_owned());
            }
            let wait = rustix::time::Timespec::try_from(left).map_err(|e| e.to_string())?;
            let _ = poll(
                &mut [PollFd::new(&self.events, PollFlags::PRI)],
                Some(&wait),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A cgroup that cannot be asked is not taken for an empty one, which would leave what is in it
    // running with nothing watching it; one that was removed held nothing.
    #[test]
    fn a_cgroup_that_cannot_be_read_is_not_taken_for_an_empty_one() {
        let dir = tempfile::tempdir().unwrap();
        for file in ["cgroup.kill", "cgroup.freeze", "cgroup.threads"] {
            std::fs::write(dir.path().join(file), "").unwrap();
        }
        let events = dir.path().join("cgroup.events");
        for (says, populated) in [
            ("populated 1\nfrozen 0\n", true),
            ("populated 0\nfrozen 0\n", false),
            ("", true),
        ] {
            std::fs::write(&events, says).unwrap();
            assert_eq!(
                Reins::of(dir.path()).unwrap().populated(),
                populated,
                "{says}"
            );
        }
        // Read, a folder answers with an error.
        std::fs::remove_file(&events).unwrap();
        std::fs::create_dir(&events).unwrap();
        assert!(Reins::of(dir.path()).unwrap().populated());
    }
}
