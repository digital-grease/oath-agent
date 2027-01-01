//! Reads one file from outside: a document, a picture in a form no model takes, a
//! recording.
//!
//! A file like these is a program for whatever reads it, written by whoever made the
//! file. So nothing here runs in the host: it is the installed binary's hidden
//! subcommand ([`oath_core::look::SUBCOMMAND`]), run in a sandbox of its own that holds
//! the file and nothing else of the person's: no network, no folder, no key, and bounds
//! on its memory, its processes and its time. The host reads what it writes as it
//! would the file itself, held to a form and to bounds ([`oath_core::look`]). No crate of
//! the host's depends on this one, so no parser of a stranger's file is ever linked
//! where the host's state is.
//!
//! Every reader is memory-safe Rust and needs nothing of the machine's. What only
//! another program can do is asked of that program where the machine has it, in the same
//! sandbox.
//!
//! - `pdf`: words in the order a page draws them, those a reader would not see said to
//!   be; a page as a picture; pages cut out.
//! - `office`: what office programs write, a zip of XML (`package`, `xml`) set out as
//!   words (`paper`): documents (`writing`), slides (`slides`), and both
//!   as LibreOffice writes them (`open`).
//! - `rich`: rich text.
//! - `sheets`: spreadsheets, as rows of cells.
//! - `pictures`: pictures of the kinds no model takes, drawn as one it does.
//! - `sound`: recordings and videos, read where they are since one may be gigabytes: a
//!   part of one as sound, as frames, or cut out and made small.
//! - `programs`: what is asked of another program.

#![forbid(unsafe_code)]

mod office;
mod open;
mod package;
mod paper;
mod pdf;
mod pictures;
mod programs;
mod rich;
mod sheets;
mod slides;
mod sound;
mod writing;
mod xml;

use std::io::{Read, Write};
use std::path::Path;

use oath_core::look::{
    Answer, Asked, Found, Given, MAX_FILE_BYTES, Refused, TO_THE_LAST, TOLD_BY, What,
};

/// How a zip begins, which is what an office document is.
const ZIP: &[u8] = b"PK\x03\x04";

/// What was read of a file: what is said of it, and what is given.
pub type Taken = Result<(Found, Vec<Vec<u8>>), Refused>;

/// Read what is asked, in JSON, from `asking`, and answer on `out` what `file` holds.
///
/// # Errors
///
/// Returns the I/O error that kept it from being asked or from answering. A file that
/// cannot be read is an answer.
pub fn run(asking: &mut impl Read, file: &Path, out: &mut impl Write) -> std::io::Result<()> {
    let mut said = Vec::new();
    asking.take(64 * 1024).read_to_end(&mut said)?;
    let asked: Asked = serde_json::from_slice(&said).map_err(std::io::Error::other)?;
    let (answer, parts) = match look_at(file, &asked)? {
        Ok((found, parts)) => (Answer::Found(found), parts),
        Err(refused) => (Answer::Refused(refused), Vec::new()),
    };
    oath_core::look::write(&answer, &parts, out)
}

/// What the file at `file` holds of what is `asked`: a recording or a video read where it
/// is, and anything else whole.
///
/// # Errors
///
/// Returns the I/O error that kept it from being opened or read.
pub fn look_at(file: &Path, asked: &Asked) -> std::io::Result<Taken> {
    let mut opened = std::fs::File::open(file)?;
    let mut bytes = Vec::new();
    Read::by_ref(&mut opened)
        .take(TOLD_BY as u64)
        .read_to_end(&mut bytes)?;
    if !asked.unlocked && is_a_recording(&bytes) {
        return Ok(sound::read(file, &bytes, asked));
    }
    opened.take(MAX_FILE_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Ok(Err(Refused::TooMuch {
            detail: format!("it is larger than {} MiB", MAX_FILE_BYTES >> 20),
        }));
    }
    Ok(look(bytes, asked))
}

/// Whether what begins with `head` is a PDF.
fn is_a_pdf(head: &[u8]) -> bool {
    head.windows(5).take(1_024).any(|w| w == b"%PDF-")
}

/// Whether what begins with `head` is a recording or a video, and nothing else read here.
fn is_a_recording(head: &[u8]) -> bool {
    !is_a_pdf(head) && !programs::is_heif(head) && sound::is_a_recording(head)
}

/// What `bytes`, a file, hold of what is `asked`.
///
/// # Errors
///
/// Returns why it was not read.
pub fn look(bytes: Vec<u8>, asked: &Asked) -> Taken {
    if asked.unlocked {
        return opened(bytes, asked);
    }
    if is_a_pdf(&bytes) {
        return pdf::read(bytes, asked);
    }
    if bytes.starts_with(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1") {
        let bytes = office::unlocked(bytes, asked.password.as_deref())?;
        if bytes.starts_with(ZIP) {
            return office::read(bytes, asked);
        }
        // What Excel wrote before it wrote zips; or Word, or PowerPoint.
        return match sheets::read(&bytes, asked) {
            Err(Refused::Damaged { .. }) => office::old(&bytes, asked),
            read => read,
        };
    }
    if bytes.starts_with(ZIP) {
        return office::read(bytes, asked);
    }
    if bytes.starts_with(b"{\\rtf") {
        return office::given(rich::read(&bytes)?, "rtf", None, &bytes, asked);
    }
    if programs::is_heif(&bytes) {
        let opened = programs::photograph(&bytes)?;
        let (mut found, parts) = pictures::read(&opened, "png", asked)?;
        found.format = "heic".to_owned();
        return Ok((found, parts));
    }
    if is_a_recording(&bytes) {
        let (_bench, file) = programs::Bench::with(&bytes, "recording")?;
        return sound::read(&file, &bytes[..bytes.len().min(TOLD_BY)], asked);
    }
    if let Some(format) = pictures::kind(&bytes, &asked.name) {
        return pictures::read(&bytes, format, asked);
    }
    Err(Refused::Unknown)
}

/// What is asked of `bytes`, and they, without the password they open by.
fn opened(bytes: Vec<u8>, asked: &Asked) -> Taken {
    let (essence, bytes) = if is_a_pdf(&bytes) {
        let password = asked.password.as_deref().unwrap_or_default();
        ("application/pdf", pdf::unlocked(bytes, password)?)
    } else {
        (
            "application/octet-stream",
            office::unlocked(bytes, asked.password.as_deref())?,
        )
    };
    let (mut found, mut parts) = look(
        bytes.clone(),
        &Asked {
            unlocked: false,
            password: None,
            ..asked.clone()
        },
    )?;
    found.given.push(Given {
        what: What::Unlocked,
        media_type: essence.to_owned(),
        bytes: bytes.len() as u64,
    });
    parts.push(bytes);
    Ok((found, parts))
}

/// `words` as a thing given.
fn words(words: String) -> (Given, Vec<u8>) {
    let bytes = words.into_bytes();
    (
        Given {
            what: What::Words,
            media_type: "text/plain; charset=utf-8".to_owned(),
            bytes: bytes.len() as u64,
        },
        bytes,
    )
}

/// The first and the last of the `there` parts, each called `part`, that `asked` names.
///
/// # Errors
///
/// Returns [`Refused::NotThere`] for one that is not.
fn pages(asked: Option<(u32, u32)>, there: u32, part: &str) -> Result<(u32, u32), Refused> {
    let (first, last) = asked.unwrap_or((1, there));
    let last = if last == TO_THE_LAST { there } else { last };
    if first == 0 || first > last || last > there {
        let detail = match there {
            0 => format!("has no {part}"),
            1 => format!("has one {part}"),
            _ => format!("has {there} {part}s"),
        };
        return Err(Refused::NotThere { detail });
    }
    Ok((first, last))
}

/// `text` on one line, at most `most` characters of it.
fn brief(text: &str, most: usize) -> String {
    let mut out = String::new();
    for word in text.split_whitespace() {
        if out.chars().count() + word.chars().count() >= most {
            out.push('…');
            break;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(word);
    }
    out
}

/// `count` of a thing called `one`, in words.
fn counted(count: usize, one: &str) -> String {
    if count == 1 {
        format!("1 {one}")
    } else {
        format!("{count} {one}s")
    }
}
