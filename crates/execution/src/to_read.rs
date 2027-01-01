//! A file to be looked at: its bytes, or, where it may be too large to hold, a handle on it.
//!
//! A recording or a video may be gigabytes, of which a look shows some minutes. So one is held
//! open and never whole in memory: what it is is told by what it begins with, what it holds is
//! known by its digest, taken a piece at a time, and what reads it is given the handle.
//!
//! Whether it has changed since is asked before each of a model's calls, and is answered by
//! what its filesystem says of it: the digest is taken again only where that differs
//! ([`HeldOpen::digest`]).

use std::collections::HashMap;
use std::io::{Read as _, Result};
use std::os::unix::fs::{FileExt as _, MetadataExt as _};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, SystemTime};

use oath_core::look::{MAX_FILE_BYTES, MAX_RECORDING_BYTES, TOLD_BY, is_a_recording};

/// What a filesystem says of one file, by which it is known to be as it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Standing {
    device: u64,
    inode: u64,
    size: u64,
    /// When it was last written, and when anything of it last changed: in seconds, and in
    /// thousand-millionths of one past them.
    written: (i64, i64),
    changed: (i64, i64),
}

impl Standing {
    fn of(file: &std::fs::File) -> Result<Self> {
        let about = file.metadata()?;
        Ok(Self {
            device: about.dev(),
            inode: about.ino(),
            size: about.size(),
            written: (about.mtime(), about.mtime_nsec()),
            changed: (about.ctime(), about.ctime_nsec()),
        })
    }

    /// Whether it last changed long enough ago that another change would show: one in the
    /// same tick of its filesystem's clock does not.
    fn is_settled(&self) -> bool {
        /// **Provisional**: the coarsest clock of a filesystem in use, FAT's.
        const TICK: Duration = Duration::from_secs(2);
        let changed = u64::try_from(self.changed.0).unwrap_or(0);
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH + Duration::from_secs(changed))
            .is_ok_and(|ago| ago > TICK)
    }
}

/// The digests taken, the last of each file's by its device and inode, and how it stood then.
type Digests = Mutex<HashMap<(u64, u64), Taken>>;

/// A digest, and how the file it is of stood as it was taken.
#[derive(Debug, Clone, Copy)]
struct Taken {
    was: Standing,
    digest: [u8; 32],
    /// Whether another change would have shown, so that it is the file's while nothing does.
    holds: bool,
}

fn digests() -> &'static Digests {
    static DIGESTS: OnceLock<Digests> = OnceLock::new();
    DIGESTS.get_or_init(Digests::default)
}

/// Do `work`, which may take a while, letting whatever else this thread does go on elsewhere
/// where it can: a digest is asked for in the middle of other things.
fn aside<T>(work: impl FnOnce() -> T) -> T {
    use tokio::runtime::{Handle, RuntimeFlavor};
    match Handle::try_current() {
        Ok(host) if host.runtime_flavor() == RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(work)
        }
        _ => work(),
    }
}

/// The most digests remembered.
///
/// **Provisional**: more files than a session looks at.
const REMEMBERED: usize = 256;

/// A file held open, and what it begins with.
#[derive(Clone)]
pub struct HeldOpen {
    file: Arc<std::fs::File>,
    head: Arc<[u8]>,
    was: Standing,
}

/// Written by hand: a file's words are in no log.
impl std::fmt::Debug for HeldOpen {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeldOpen")
            .field("size", &self.was.size)
            .finish_non_exhaustive()
    }
}

/// The same file, held by the same handle.
impl PartialEq for HeldOpen {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.file, &other.file)
    }
}

impl Eq for HeldOpen {}

impl HeldOpen {
    /// Hold `file`, a regular file open to be read.
    ///
    /// # Errors
    ///
    /// Returns the I/O error of one that cannot be read.
    pub fn new(file: std::fs::File) -> Result<Self> {
        let was = Standing::of(&file)?;
        let mut head = vec![0; TOLD_BY];
        let mut read = 0;
        while read < head.len() {
            match file.read_at(&mut head[read..], read as u64) {
                Ok(0) => break,
                Ok(more) => read += more,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        head.truncate(read);
        Ok(Self {
            file: Arc::new(file),
            head: head.into(),
            was,
        })
    }

    /// The handle.
    #[must_use]
    pub fn file(&self) -> &std::fs::File {
        &self.file
    }

    /// How many bytes it was as it was opened.
    #[must_use]
    pub const fn size(&self) -> u64 {
        self.was.size
    }

    /// Whether anything of it has changed since it was opened, what it is called among it, or
    /// cannot be asked.
    #[must_use]
    pub fn has_changed(&self) -> bool {
        Standing::of(&self.file).ok() != Some(self.was)
    }

    /// Whether it was written to since it was opened.
    #[must_use]
    pub fn was_written_to(&self) -> bool {
        let now = Standing::of(&self.file).ok();
        now.is_none_or(|now| (now.size, now.written) != (self.was.size, self.was.written))
    }

    /// Read it from its beginning, whatever else reads from the same handle, as far as it went
    /// when it was opened: one still written to has no end.
    #[must_use]
    pub fn reader(&self) -> Reader<'_> {
        Reader {
            file: &self.file,
            at: 0,
            end: self.was.size,
        }
    }

    /// The digest of what it holds: as it was last taken, where its filesystem says that
    /// nothing of it has changed since.
    ///
    /// # Errors
    ///
    /// Returns the I/O error that kept it from being read.
    pub fn digest(&self) -> Result<[u8; 32]> {
        let known = digests().lock().unwrap_or_else(PoisonError::into_inner);
        let key = (self.was.device, self.was.inode);
        let held = known
            .get(&key)
            .filter(|one| one.holds && one.was == self.was);
        if let Some(one) = held {
            return Ok(one.digest);
        }
        drop(known);
        let digest = aside(|| {
            let mut hasher = blake3::Hasher::new();
            hasher.update_reader(self.reader())?;
            Ok::<_, std::io::Error>(*hasher.finalize().as_bytes())
        })?;
        let mut known = digests().lock().unwrap_or_else(PoisonError::into_inner);
        if known.len() >= REMEMBERED {
            known.clear();
        }
        let holds = self.was.is_settled() && !self.has_changed();
        let was = self.was;
        known.insert(key, Taken { was, digest, holds });
        Ok(digest)
    }

    /// Whether what its digest was last taken of was of another size, so that no digest need
    /// be taken to know that it holds something else.
    #[must_use]
    pub fn is_another_size(&self) -> bool {
        digests()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(self.was.device, self.was.inode))
            .is_some_and(|one| one.was.size != self.was.size)
    }
}

/// A file read from its beginning, by a place of its own.
#[derive(Debug)]
pub struct Reader<'f> {
    file: &'f std::fs::File,
    at: u64,
    end: u64,
}

impl std::io::Read for Reader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> Result<usize> {
        let left = usize::try_from(self.end.saturating_sub(self.at)).unwrap_or(usize::MAX);
        let most = buffer.len().min(left);
        let read = self.file.read_at(&mut buffer[..most], self.at)?;
        self.at += read as u64;
        Ok(read)
    }
}

/// A file to be looked at.
#[derive(Debug, Clone)]
pub enum ToRead {
    /// Its bytes.
    Bytes(Arc<[u8]>),
    /// One held open: a recording, or a video.
    Open(HeldOpen),
}

/// Why a file is not one to be looked at.
#[derive(Debug, thiserror::Error)]
pub enum NotRead {
    /// It is past the most read of one of its kind.
    #[error("is larger than the {} read of {}", of_bytes(*.most), of_what(*.most))]
    TooLarge {
        /// The most, in bytes.
        most: u64,
    },
    /// It could not be read.
    #[error("could not be read: {0}")]
    Io(#[from] std::io::Error),
}

/// What no more than `most` bytes are read of.
const fn of_what(most: u64) -> &'static str {
    if most == MAX_RECORDING_BYTES {
        "a recording"
    } else {
        "one"
    }
}

/// `bytes`, a bound, as a person says it.
fn of_bytes(bytes: u64) -> String {
    if bytes >= 1 << 30 {
        format!("{} GiB", bytes >> 30)
    } else {
        format!("{} MiB", bytes >> 20)
    }
}

impl ToRead {
    /// `file`, a regular file open to be read and called `name`: held open where it is a
    /// recording or a video, and its bytes otherwise.
    ///
    /// # Errors
    ///
    /// Returns [`NotRead`] for one past the most read of its kind, or that cannot be read.
    pub fn of(file: std::fs::File, name: &str) -> std::result::Result<Self, NotRead> {
        let held = HeldOpen::new(file)?;
        let recorded = is_a_recording(&held.head, name);
        let most = if recorded {
            MAX_RECORDING_BYTES
        } else {
            MAX_FILE_BYTES
        };
        if held.size() > most {
            return Err(NotRead::TooLarge { most });
        }
        if recorded {
            return Ok(Self::Open(held));
        }
        Self::Open(held).whole(most).map(Self::Bytes)
    }

    /// What it begins with: enough to tell what it is by.
    #[must_use]
    pub fn head(&self) -> &[u8] {
        match self {
            Self::Bytes(bytes) => &bytes[..bytes.len().min(TOLD_BY)],
            Self::Open(held) => &held.head,
        }
    }

    /// How many bytes it is.
    #[must_use]
    pub fn size(&self) -> u64 {
        match self {
            Self::Bytes(bytes) => bytes.len() as u64,
            Self::Open(held) => held.size(),
        }
    }

    /// The digest of what it holds.
    ///
    /// # Errors
    ///
    /// Returns the I/O error that kept it from being read.
    pub fn digest(&self) -> Result<[u8; 32]> {
        match self {
            Self::Bytes(bytes) => Ok(*blake3::hash(bytes).as_bytes()),
            Self::Open(held) => held.digest(),
        }
    }

    /// Whether it has changed since it was opened: never, of bytes.
    #[must_use]
    pub fn has_changed(&self) -> bool {
        match self {
            Self::Bytes(_) => false,
            Self::Open(held) => held.has_changed(),
        }
    }

    /// Whether it was written to since it was opened: never, of bytes.
    #[must_use]
    pub fn was_written_to(&self) -> bool {
        match self {
            Self::Bytes(_) => false,
            Self::Open(held) => held.was_written_to(),
        }
    }

    /// All of its bytes, where they are no more than `most`.
    ///
    /// # Errors
    ///
    /// Returns [`NotRead`] where they are more, or cannot be read.
    pub fn whole(&self, most: u64) -> std::result::Result<Arc<[u8]>, NotRead> {
        let too_large = || NotRead::TooLarge { most };
        if self.size() > most {
            return Err(too_large());
        }
        match self {
            Self::Bytes(bytes) => Ok(Arc::clone(bytes)),
            Self::Open(held) => {
                let mut bytes = Vec::new();
                held.reader().take(most + 1).read_to_end(&mut bytes)?;
                // It may have grown since its size was asked.
                if bytes.len() as u64 > most {
                    return Err(too_large());
                }
                Ok(bytes.into())
            }
        }
    }
}

impl From<Vec<u8>> for ToRead {
    fn from(bytes: Vec<u8>) -> Self {
        Self::Bytes(bytes.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Seek as _, Write as _};

    /// What begins as a WAV does, and holds `more` bytes past that.
    fn sound(more: usize) -> Vec<u8> {
        let mut bytes = b"RIFF\0\0\0\0WAVEfmt ".to_vec();
        bytes.resize(bytes.len() + more, 7);
        bytes
    }

    fn opened(path: &std::path::Path) -> ToRead {
        ToRead::of(std::fs::File::open(path).unwrap(), "call.wav").unwrap()
    }

    // A recording is held open and none of it kept but its beginning, whatever its size, and
    // what it holds is known as the same bytes' would be; anything else is its bytes, and past
    // the most read of one is refused before a byte of it is.
    #[test]
    fn a_recording_is_held_open_and_known_by_the_digest_of_what_it_holds() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("call.wav");
        std::fs::write(&path, sound(200_000)).unwrap();
        let held = opened(&path);
        assert!(matches!(held, ToRead::Open(_)));
        assert_eq!(held.size(), 200_016);
        assert_eq!(held.head().len(), TOLD_BY);
        assert_eq!(
            held.digest().unwrap(),
            ToRead::from(sound(200_000)).digest().unwrap()
        );
        assert_eq!(*held.whole(1 << 20).unwrap(), *sound(200_000));
        assert!(matches!(held.whole(1_000), Err(NotRead::TooLarge { .. })));

        let of = |name: &str, size: u64| {
            let file = std::fs::File::create_new(folder.path().join(name)).unwrap();
            (&file).write_all(&sound(0)).unwrap();
            file.set_len(size).unwrap();
            let file = std::fs::File::open(folder.path().join(name)).unwrap();
            ToRead::of(file, name)
        };
        assert!(matches!(
            of("long.wav", MAX_FILE_BYTES * 3),
            Ok(ToRead::Open(_))
        ));
        let refused = of("longest.wav", MAX_RECORDING_BYTES + 1).unwrap_err();
        assert_eq!(
            refused.to_string(),
            "is larger than the 4 GiB read of a recording"
        );
        let text = std::fs::File::create(folder.path().join("notes.txt")).unwrap();
        text.set_len(MAX_FILE_BYTES + 1).unwrap();
        let text = std::fs::File::open(folder.path().join("notes.txt")).unwrap();
        let refused = ToRead::of(text, "notes.txt").unwrap_err();
        assert_eq!(
            refused.to_string(),
            "is larger than the 100 MiB read of one"
        );
    }

    // A digest is taken again only where something of the file has changed: what was written
    // in the moment it was taken is no exception.
    #[test]
    fn a_digest_is_kept_while_nothing_of_the_file_has_changed() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("call.wav");
        let mut file = std::fs::File::create(&path).unwrap();
        file.write_all(&sound(10)).unwrap();
        let first = opened(&path);
        let was = first.digest().unwrap();
        // Written over in the same breath, of the same size.
        file.seek(std::io::SeekFrom::End(-1)).unwrap();
        file.write_all(&[8]).unwrap();
        let now = opened(&path).digest().unwrap();
        assert_ne!(was, now);

        let ToRead::Open(held) = opened(&path) else {
            panic!("a recording");
        };
        assert!(!held.has_changed() && !held.is_another_size());
        // As one whose digest was taken long since is known.
        let key = (held.was.device, held.was.inode);
        let was = held.was;
        let long_since = Taken {
            was,
            digest: [1; 32],
            holds: true,
        };
        digests().lock().unwrap().insert(key, long_since);
        assert_eq!(held.digest().unwrap(), [1; 32], "not taken again");
        file.write_all(&[8]).unwrap();
        assert!(held.has_changed() && held.was_written_to());
        let ToRead::Open(longer) = opened(&path) else {
            panic!("a recording");
        };
        assert!(longer.is_another_size());
        let as_opened = longer.digest().unwrap();
        // One that goes on growing is read as far as it went, and not taken for what it was.
        file.write_all(&[9; 1_000]).unwrap();
        assert_eq!(longer.digest().unwrap(), as_opened);
        let ToRead::Open(longest) = opened(&path) else {
            panic!("a recording");
        };
        assert!(longest.is_another_size(), "whatever was last taken of it");
        let mut bytes = sound(11);
        let end = bytes.len();
        bytes[end - 2..].fill(8);
        assert_eq!(
            longer.digest().unwrap(),
            ToRead::from(bytes).digest().unwrap()
        );
        assert!(!longer.is_another_size());
    }
}
