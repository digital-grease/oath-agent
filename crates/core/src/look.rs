//! What is asked of the program that reads a file from outside, and how it answers.
//!
//! A document, a recording or a picture in a form no model takes is read by a
//! program of its own, in a sandbox that holds that file and nothing else: whoever
//! made the file may have made it to break what reads it. What passes between that
//! program and the host is here, and nothing of either: the host asks in JSON on its
//! standard input, and it answers on its standard output with a header, in JSON, and
//! after it the bytes the header says are there, in order. What it wrote is held to
//! these bounds and to its own header before the host uses any of it, and whatever it
//! says is what a file says: text from outside.

use std::io::{Read, Write};

use serde::{Deserialize, Serialize};

use crate::image::{Pixels, Region};

/// The hidden subcommand of the installed binary that is that program.
pub const SUBCOMMAND: &str = "__look";

/// How an answer begins: another program's output, or another build's, is not one.
const BEGINS: &[u8; 12] = b"oath-look 1\n";

/// The most bytes a header may be.
///
/// **Provisional**: a thousand sheets named, and room.
pub const MAX_HEADER_BYTES: u32 = 1024 * 1024;

/// The most bytes that may follow it in all.
///
/// **Provisional**: a document cut to a part, its words, and twenty pictures.
pub const MAX_GIVEN_BYTES: u64 = 160 * 1024 * 1024;

/// The most things one answer may give.
pub const MAX_GIVEN: usize = 256;

/// The most of a file's words that are kept.
///
/// **Provisional**: some ten thousand pages.
pub const MAX_WORDS_BYTES: usize = 32 * 1024 * 1024;

/// The most bytes read of one file, a recording or a video aside.
///
/// **Provisional**: far past any document; a copy of it is held while it is read.
pub const MAX_FILE_BYTES: u64 = 100 * 1024 * 1024;

/// The most bytes of a recording or a video one look is at: it is held open, and read where
/// it is.
///
/// **Provisional**: an hour or more of a camera's video, and what one file may be at the most
/// on many a card.
pub const MAX_RECORDING_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// How long what reads a recording or a video may take over it: what it has found by then is
/// given, and what it had not reached is said.
///
/// **Provisional**: ten minutes of a camera's finest video, each frame of it read.
pub const RECORDING_WITHIN: std::time::Duration = std::time::Duration::from_secs(600);

/// How much of a file, from its beginning, tells what it is.
pub const TOLD_BY: usize = 64 * 1024;

/// How a line that says where in a file what follows it stands begins and ends. No
/// line of the file's own words begins so: one that did is written otherwise.
pub const MARK: &str = "===";

/// How words begin, among a page's, that a person who looks at the page does not see.
pub const UNSEEN: &str = "[not seen on the page: ";

/// A program of the machine's that does with a file what nothing of oath's can.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Helper {
    /// What it may be called, the first the name a person knows it by.
    pub names: &'static [&'static str],
    /// The package it comes in, as most systems call it.
    pub package: &'static str,
    /// What is done with it.
    pub does: &'static str,
}

/// What lays an office document out.
pub const OFFICE: Helper = Helper {
    names: &["soffice", "libreoffice"],
    package: "libreoffice",
    does: "how the pages of a document or slides look, and what Word and PowerPoint wrote before \
           2007",
};

/// What reads a video, and sound of every kind.
pub const FFMPEG: Helper = Helper {
    names: &["ffmpeg"],
    package: "ffmpeg",
    does: "what is seen in a video, sound of rarer kinds, and a part of either cut out and made \
           small enough to send",
};

/// What reads the words of a picture.
pub const TESSERACT: Helper = Helper {
    names: &["tesseract"],
    package: "tesseract",
    does: "the words of a scan, or of a picture for a model that sees none",
};

/// What opens a photograph of the kind phones take.
pub const HEIF: Helper = Helper {
    names: &["heif-convert", "heif-dec"],
    package: "libheif",
    does: "photographs of the kind phones take (HEIC)",
};

/// Every one of them.
pub const HELPERS: [Helper; 4] = [OFFICE, FFMPEG, TESSERACT, HEIF];

impl Helper {
    /// Where it is below `root`: where a machine's own programs are, and nowhere else.
    #[must_use]
    pub fn below(&self, root: &std::path::Path) -> Option<std::path::PathBuf> {
        self.names.iter().find_map(|name| {
            ["usr/bin", "usr/local/bin", "bin"]
                .iter()
                .map(|place| root.join(place).join(name))
                .find(|path| path.is_file())
        })
    }
}

/// What is asked of one file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Asked {
    /// Its name: several kinds are told apart by its ending alone.
    pub name: String,
    /// The password it is opened with, its person's, where it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// Whether to give the file itself, opened by its password.
    #[serde(default)]
    pub unlocked: bool,
    /// Whether to give its words, each page, sheet or slide marked.
    #[serde(default)]
    pub words: bool,
    /// What of it to show, and as what.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub show: Option<Show>,
    /// How long may be taken over a recording or a video, in thousandths of a second: what is
    /// left of the time of a look that asks more than once. [`RECORDING_WITHIN`] where it is
    /// not said, and never more.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub within: Option<u64>,
}

/// What of a file to show.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Show {
    /// As what.
    pub form: Form,
    /// The first and the last of its pages, slides or frames, counted from 1: all
    /// where none is named, and to the last there is for [`TO_THE_LAST`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pages: Option<(u32, u32)>,
    /// The sheet, by its name: the first where none is named.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sheet: Option<String>,
    /// The cells of it, `B2:F40`: all where none is named.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cells: Option<String>,
    /// From when in a recording, in thousandths of a second.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<u64>,
    /// Until when.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<u64>,
    /// The part of each page or frame.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<Region>,
    /// The most pages or frames to give: what is past them is left out and said.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub most: Option<u32>,
    /// The most rows, likewise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rows: Option<u32>,
}

/// The last page, whichever it is.
pub const TO_THE_LAST: u32 = u32::MAX;

/// The media type a file called `name` has by its ending, where it is no text and something
/// a model may be shown: what it is taken for before a byte of it is read.
#[must_use]
pub fn by_ending(name: &str) -> Option<&'static str> {
    let (_, ending) = name.rsplit_once('.')?;
    Some(match ending.to_ascii_lowercase().as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "tif" | "tiff" => "image/tiff",
        "bmp" => "image/bmp",
        "heic" | "heif" => "image/heic",
        "avif" => "image/avif",
        "pdf" => "application/pdf",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "xlsm" | "xlsb" | "xls" => "application/vnd.ms-excel",
        "doc" => "application/msword",
        "ppt" => "application/vnd.ms-powerpoint",
        "odt" => "application/vnd.oasis.opendocument.text",
        "ods" => "application/vnd.oasis.opendocument.spreadsheet",
        "odp" => "application/vnd.oasis.opendocument.presentation",
        "mp3" => "audio/mpeg",
        "flac" => "audio/flac",
        "ogg" | "opus" => "audio/ogg",
        "wav" => "audio/wav",
        "aif" | "aiff" => "audio/aiff",
        "m4a" => "audio/mp4",
        "mp4" | "m4v" => "video/mp4",
        "mov" => "video/quicktime",
        "mkv" => "video/x-matroska",
        "webm" => "video/webm",
        "avi" => "video/x-msvideo",
        _ => return None,
    })
}

/// What a file called `name` that begins with `bytes` is, where it is no text and
/// something a model may be shown: in a few words, and its media type.
#[must_use]
pub fn sniffed(bytes: &[u8], name: &str) -> Option<(&'static str, &'static str)> {
    let at = |from: usize, what: &[u8]| bytes.get(from..from + what.len()) == Some(what);
    let ending = name
        .rsplit_once('.')
        .map(|(_, ending)| ending.to_ascii_lowercase())
        .unwrap_or_default();
    if let Some(media_type) = crate::image::sniff(bytes) {
        return Some(("a picture", media_type));
    }
    if bytes.windows(5).take(1_024).any(|w| w == b"%PDF-") {
        return Some(("a PDF", "application/pdf"));
    }
    if at(0, b"PK\x03\x04") || at(0, b"\xD0\xCF\x11\xE0") {
        return Some(match ending.as_str() {
            "docx" => (
                "a Word document",
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            ),
            "pptx" => (
                "a set of slides",
                "application/vnd.openxmlformats-officedocument.presentationml.presentation",
            ),
            "xlsx" => (
                "a spreadsheet",
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            ),
            "xlsm" | "xlsb" | "xls" => ("a spreadsheet", "application/vnd.ms-excel"),
            "doc" => ("a Word document", "application/msword"),
            "ppt" => ("a set of slides", "application/vnd.ms-powerpoint"),
            "odt" => ("a document", "application/vnd.oasis.opendocument.text"),
            "ods" => (
                "a spreadsheet",
                "application/vnd.oasis.opendocument.spreadsheet",
            ),
            "odp" => (
                "a set of slides",
                "application/vnd.oasis.opendocument.presentation",
            ),
            _ => return None,
        });
    }
    if at(0, b"II*\0") || at(0, b"MM\0*") {
        return Some(("a picture", "image/tiff"));
    }
    if at(0, b"BM") && ending == "bmp" {
        return Some(("a picture", "image/bmp"));
    }
    if at(4, b"ftyp") {
        let brand = bytes.get(8..12).unwrap_or_default();
        return Some(
            if [&b"heic"[..], b"heix", b"mif1", b"msf1"].contains(&brand) {
                ("a photograph", "image/heic")
            } else if brand == b"avif" {
                ("a picture", "image/avif")
            } else if brand == b"qt  " {
                ("a video", "video/quicktime")
            } else if brand.starts_with(b"M4A") || ending == "m4a" {
                ("a recording", "audio/mp4")
            } else {
                ("a video", "video/mp4")
            },
        );
    }
    let recording = |media_type| Some(("a recording", media_type));
    match () {
        () if at(0, b"ID3") => recording("audio/mpeg"),
        () if at(0, b"fLaC") => recording("audio/flac"),
        () if at(0, b"OggS") => recording("audio/ogg"),
        () if at(0, b"RIFF") && at(8, b"WAVE") => recording("audio/wav"),
        () if at(0, b"FORM") && (at(8, b"AIFF") || at(8, b"AIFC")) => recording("audio/aiff"),
        () if at(0, b"RIFF") && at(8, b"AVI ") => Some(("a video", "video/x-msvideo")),
        () if at(0, b"\x1A\x45\xDF\xA3") => Some(("a video", "video/webm")),
        () if ending == "mp3" && bytes.first() == Some(&0xFF) => recording("audio/mpeg"),
        () => None,
    }
}

/// Whether a file called `name` that begins with `head` is a recording or a video.
#[must_use]
pub fn is_a_recording(head: &[u8], name: &str) -> bool {
    sniffed(head, name).is_some_and(|(_, media_type)| {
        media_type.starts_with("audio/") || media_type.starts_with("video/")
    })
}

/// What a part of a file is shown as.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "as")]
pub enum Form {
    /// Its words alone.
    #[default]
    Words,
    /// Pictures, one of each page, slide or frame, `side` pixels on the longer side.
    Pictures {
        /// The longer side.
        side: u32,
    },
    /// A PDF of those pages alone.
    Pdf,
    /// Sound, of so many samples a second, one voice.
    Sound {
        /// How many samples a second.
        rate: u32,
    },
    /// Sound made small: one voice, as a model's provider takes it.
    Voice,
    /// A part of a video cut out and made small, with its sound; of a recording with nothing
    /// to see in it, its sound made small.
    Clip {
        /// Its longer side, in pixels.
        side: u32,
        /// How many frames of a thousand seconds.
        frames: u32,
        /// The most bytes it may be: what of the part is past them is left out.
        bytes: u64,
    },
}

/// What kind of thing a file is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Kind {
    /// A PDF.
    Pdf,
    /// What a word processor writes.
    Writing,
    /// Slides.
    Slides,
    /// Sheets of cells.
    Sheets,
    /// A picture.
    Picture,
    /// A recording of sound.
    Sound,
    /// A video.
    Video,
}

impl Kind {
    /// What one of its parts is called, where it has any.
    #[must_use]
    pub const fn part(self) -> &'static str {
        match self {
            Self::Pdf | Self::Writing => "page",
            Self::Slides => "slide",
            Self::Sheets => "sheet",
            Self::Picture | Self::Video => "frame",
            Self::Sound => "part",
        }
    }
}

/// One sheet of a spreadsheet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sheet {
    /// Its name.
    pub name: String,
    /// How many rows it uses.
    pub rows: u32,
    /// How many columns.
    pub columns: u32,
    /// Whether a person who opens the file is not shown it.
    #[serde(default)]
    pub hidden: bool,
}

/// What a file was found to be, and what follows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Found {
    /// What it is.
    pub kind: Kind,
    /// Its format, by the ending such a file has: `docx`.
    pub format: String,
    /// How many pages, slides or frames it has, where it says or was counted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pages: Option<u32>,
    /// Its sheets.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sheets: Vec<Sheet>,
    /// How long it is, in thousandths of a second.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub millis: Option<u64>,
    /// The size of its picture.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pixels: Option<Pixels>,
    /// What else it holds that is not shown by looking at it, each in a few words:
    /// comments, hidden sheets, an author's name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub holds: Vec<String>,
    /// What of it is not in what was given, each in a few words.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lost: Vec<String>,
    /// What follows, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub given: Vec<Given>,
}

/// One thing an answer gives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Given {
    /// What it is.
    pub what: What,
    /// Its media type.
    pub media_type: String,
    /// How many bytes it is.
    pub bytes: u64,
}

/// What a thing given is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "is")]
pub enum What {
    /// The file's words, marked.
    Words,
    /// The file, opened by its password and written without one.
    Unlocked,
    /// The cells asked for, as rows.
    Cells,
    /// A picture of a page, slide or frame, counted from 1.
    Page {
        /// Which.
        number: u32,
        /// When in a recording it is, in thousandths of a second.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        at: Option<u64>,
    },
    /// A picture the file holds, counted from 1 as its words name it.
    Picture {
        /// Which.
        number: u32,
    },
    /// A PDF of the pages asked for.
    Pdf {
        /// The first of them in the whole, counted from 1.
        first: u32,
        /// The last.
        last: u32,
    },
    /// The sound asked for.
    Sound {
        /// From when in the whole, in thousandths of a second.
        from: u64,
        /// Until when.
        until: u64,
    },
    /// The part of a video asked for, cut out.
    Clip {
        /// From when in the whole, in thousandths of a second.
        from: u64,
        /// Until when.
        until: u64,
    },
}

/// Why a file was not read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "why")]
pub enum Refused {
    /// It has a password, and none was given, or another.
    Password,
    /// It is no kind this program reads.
    Unknown,
    /// It is not whole, or not what it says it is.
    Damaged {
        /// What was found, in the program's words.
        detail: String,
    },
    /// Only another program reads it, or gives what was asked of it, and this machine
    /// does not have that.
    Needs {
        /// The program.
        program: String,
        /// What it would do.
        does: String,
    },
    /// What was asked for is not in it: a page past its last.
    NotThere {
        /// What was asked for, and what there is.
        detail: String,
    },
    /// Reading it would take more than it is allowed.
    TooMuch {
        /// What of it.
        detail: String,
    },
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Password => f.write_str("has a password"),
            Self::Unknown => f.write_str("is of no kind oath can show"),
            Self::Damaged { detail } => write!(f, "could not be read: {detail}"),
            Self::Needs { program, does } => {
                write!(
                    f,
                    "needs `{program}`, which this machine does not have, to {does}"
                )
            }
            Self::NotThere { detail } => f.write_str(detail),
            Self::TooMuch { detail } => write!(f, "is too much to read: {detail}"),
        }
    }
}

/// What the program says of a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Answer {
    /// What it was found to be.
    Found(Found),
    /// Why it was not read.
    Refused(Refused),
}

/// A file given to a model as itself, for its provider to read: a document, a recording,
/// a video.
///
/// Written as its artifact's media type, with its parameters ([`Self::media_type`]), so
/// that what was shown is known from the record of it alone.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct Whole {
    /// Its media type, without parameters.
    pub essence: String,
    /// Its name, as a person knows it.
    pub name: String,
    /// How many pages of it are shown, where it has any and they were counted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pages: Option<u32>,
    /// How many bytes the words shown are.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub words: Option<u64>,
    /// How long what is shown is, in thousandths of a second.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub millis: Option<u64>,
    /// What of the file is shown, where it is sent whole and only a part of it is.
    #[serde(default, skip_serializing_if = "Part::is_all")]
    pub part: Part,
    /// The number its first page has in the file, where it holds only some pages of one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub begins: Option<u32>,
    /// When in the file its first moment is, in thousandths of a second, where it is a part
    /// cut out of a recording.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub begins_at: Option<u64>,
}

/// What of a file sent whole is shown.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct Part {
    /// The first and the last of its pages, counted from 1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pages: Option<(u32, u32)>,
    /// From when, in thousandths of a second.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<u64>,
    /// Until when.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<u64>,
    /// How many frames of a thousand seconds of a video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frames: Option<u32>,
}

impl Part {
    /// Whether it is the whole of it.
    #[must_use]
    pub fn is_all(&self) -> bool {
        *self == Self::default()
    }
}

impl Whole {
    /// What kind of input it is to a model, by its media type: nothing for one no model
    /// takes as a file.
    #[must_use]
    pub fn modality_of(essence: &str) -> Option<crate::inference::Modality> {
        use crate::inference::Modality;
        if essence.starts_with("audio/") {
            Some(Modality::Audio)
        } else if essence.starts_with("video/") {
            Some(Modality::Video)
        } else if essence == "application/pdf"
            || essence == "application/msword"
            || essence.starts_with("application/vnd.openxmlformats-officedocument.")
            || essence.starts_with("application/vnd.oasis.opendocument.")
            || essence.starts_with("application/vnd.ms-")
        {
            Some(Modality::Document)
        } else {
            None
        }
    }

    /// It as a media type: what it is, and what of it is shown.
    #[must_use]
    pub fn media_type(&self) -> String {
        let mut out = format!("{}; name={}", self.essence, encoded(&self.name));
        let mut say = |key: &str, value: Option<u64>| {
            if let Some(value) = value {
                out.push_str(&format!("; {key}={value}"));
            }
        };
        say("pages", self.pages.map(u64::from));
        say("words", self.words);
        say("millis", self.millis);
        say("first", self.part.pages.map(|(first, _)| u64::from(first)));
        say("last", self.part.pages.map(|(_, last)| u64::from(last)));
        say("from", self.part.from);
        say("until", self.part.until);
        say("frames", self.part.frames.map(u64::from));
        say("begins", self.begins.map(u64::from));
        say("begins_at", self.begins_at);
        out
    }

    /// What `media_type`, an artifact's, says was shown: nothing for one that is no such
    /// file, or was not written by [`Self::media_type`].
    #[must_use]
    pub fn read(media_type: &str) -> Option<Self> {
        let mut parts = media_type.split("; ");
        let essence = parts.next()?.to_owned();
        Self::modality_of(&essence)?;
        let said: std::collections::HashMap<&str, &str> =
            parts.filter_map(|one| one.split_once('=')).collect();
        let number = |key: &str| said.get(key).and_then(|one| one.parse::<u64>().ok());
        let small = |key: &str| number(key).and_then(|one| u32::try_from(one).ok());
        Some(Self {
            essence,
            name: decoded(said.get("name")?),
            pages: small("pages"),
            words: number("words"),
            millis: number("millis"),
            part: Part {
                pages: small("first").zip(small("last")),
                from: number("from"),
                until: number("until"),
                frames: small("frames"),
            },
            begins: small("begins"),
            begins_at: number("begins_at"),
        })
    }

    /// Its name, and which pages of the file it holds where it holds some: `report.pdf,
    /// from page 5`.
    #[must_use]
    pub fn title(&self) -> String {
        match self.begins {
            Some(first) if first > 1 => format!("{}{FROM_PAGE}{first}", self.name),
            _ => self.name.clone(),
        }
    }

    /// The name [`Self::title`] was made of, and the number of the first page it holds.
    #[must_use]
    pub fn titled(title: &str) -> (&str, u32) {
        title
            .rsplit_once(FROM_PAGE)
            .and_then(|(name, first)| Some((name, first.parse().ok()?)))
            .unwrap_or((title, 1))
    }
}

/// What stands between a file's name and the first of the pages held of it.
const FROM_PAGE: &str = ", from page ";

/// `text` as a media type's parameter may be: every byte that is no letter, digit or one
/// of a few signs written by its number.
fn encoded(text: &str) -> String {
    text.bytes()
        .map(|byte| match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'-' | b'_' => {
                char::from(byte).to_string()
            }
            byte => format!("%{byte:02X}"),
        })
        .collect()
}

fn decoded(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let number = (bytes[at] == b'%')
            .then(|| bytes.get(at + 1..at + 3))
            .flatten()
            .and_then(|two| std::str::from_utf8(two).ok())
            .and_then(|two| u8::from_str_radix(two, 16).ok());
        match number {
            Some(byte) => {
                out.push(byte);
                at += 3;
            }
            None => {
                out.push(bytes[at]);
                at += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Write `answer` and what it gives, `parts`, to `out`.
///
/// # Errors
///
/// Returns the I/O error, and one where the parts are not those the answer names.
pub fn write(answer: &Answer, parts: &[Vec<u8>], out: &mut impl Write) -> std::io::Result<()> {
    let named = match answer {
        Answer::Found(found) => found.given.as_slice(),
        Answer::Refused(_) => &[],
    };
    let alike = named.len() == parts.len()
        && named
            .iter()
            .zip(parts)
            .all(|(given, part)| given.bytes == part.len() as u64);
    let header = serde_json::to_vec(answer).map_err(std::io::Error::other)?;
    let length = u32::try_from(header.len())
        .ok()
        .filter(|length| alike && *length <= MAX_HEADER_BYTES)
        .ok_or_else(|| std::io::Error::other("an answer that is not whole"))?;
    out.write_all(BEGINS)?;
    out.write_all(&length.to_le_bytes())?;
    out.write_all(&header)?;
    for part in parts {
        out.write_all(part)?;
    }
    out.flush()
}

/// Read an answer and what it gives from `from`, within the bounds and as its header
/// says: nothing after it, and nothing short.
///
/// # Errors
///
/// Returns what is wrong with it, in a few words.
pub fn read(from: &mut impl Read) -> Result<(Answer, Vec<Vec<u8>>), String> {
    let short = |_| "it ended before its answer did".to_owned();
    let mut begins = [0; BEGINS.len()];
    from.read_exact(&mut begins).map_err(short)?;
    if begins != *BEGINS {
        return Err("it answered in no form this host knows".to_owned());
    }
    let mut length = [0; 4];
    from.read_exact(&mut length).map_err(short)?;
    let length = u32::from_le_bytes(length);
    if length > MAX_HEADER_BYTES {
        return Err(format!("its answer's header is {length} bytes"));
    }
    let mut header = vec![0; length as usize];
    from.read_exact(&mut header).map_err(short)?;
    let answer: Answer = serde_json::from_slice(&header)
        .map_err(|error| format!("its answer's header is not one: {error}"))?;
    let given = match &answer {
        Answer::Found(found) => found.given.as_slice(),
        Answer::Refused(_) => &[],
    };
    let all = given
        .iter()
        .fold(0_u64, |all, one| all.saturating_add(one.bytes));
    if given.len() > MAX_GIVEN || all > MAX_GIVEN_BYTES {
        return Err(format!("it gives {} things of {all} bytes", given.len()));
    }
    let mut parts = Vec::with_capacity(given.len());
    for one in given {
        // Read as it comes, so that what a header says takes no memory by itself.
        let mut part = Vec::new();
        let read = from
            .by_ref()
            .take(one.bytes)
            .read_to_end(&mut part)
            .map_err(|error| error.to_string())?;
        if read as u64 != one.bytes {
            return Err("it ended before what it gives did".to_owned());
        }
        parts.push(part);
    }
    if from.read(&mut [0]).map_err(|error| error.to_string())? != 0 {
        return Err("it said more than its answer".to_owned());
    }
    Ok((answer, parts))
}

/// The line that says where what follows it stands: `what` of the file, `said` beside
/// it where there is anything to say.
#[must_use]
pub fn mark(what: &str, said: &str) -> String {
    if said.is_empty() {
        format!("{MARK} {what} {MARK}")
    } else {
        format!("{MARK} {what} {MARK} {said}")
    }
}

/// `words`, a file's own, with no line of them that could be taken for a [`mark`].
#[must_use]
pub fn unmarked(words: &str) -> std::borrow::Cow<'_, str> {
    if !words
        .lines()
        .any(|line| line.trim_start().starts_with(MARK))
    {
        return words.into();
    }
    let mut out = String::with_capacity(words.len() + 16);
    for line in words.split_inclusive('\n') {
        let begins = line.len() - line.trim_start().len();
        let (space, rest) = line.split_at(begins);
        out.push_str(space);
        match rest.strip_prefix(MARK) {
            Some(rest) => {
                out.push_str("= = =");
                out.push_str(rest);
            }
            None => out.push_str(rest),
        }
    }
    out.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(given: Vec<Given>) -> Answer {
        Answer::Found(Found {
            kind: Kind::Pdf,
            format: "pdf".into(),
            pages: Some(2),
            sheets: Vec::new(),
            millis: None,
            pixels: None,
            holds: Vec::new(),
            lost: Vec::new(),
            given,
        })
    }

    fn words(bytes: u64) -> Given {
        Given {
            what: What::Words,
            media_type: "text/plain".into(),
            bytes,
        }
    }

    // What the program that reads a file writes is read back as it was, and nothing it
    // could write instead is taken for an answer: another form, a header that says more
    // than there is, or more than is allowed, or bytes no header names.
    #[test]
    fn an_answer_is_read_as_it_was_written_and_nothing_else_is_one() {
        let answer = found(vec![words(5), words(0)]);
        let parts = vec![b"hello".to_vec(), Vec::new()];
        let mut out = Vec::new();
        write(&answer, &parts, &mut out).unwrap();
        assert_eq!(read(&mut out.as_slice()).unwrap(), (answer, parts));

        let whole = out.clone();
        for short in 0..whole.len() {
            assert!(read(&mut &whole[..short]).is_err(), "{short} bytes of it");
        }
        out.push(b'!');
        assert!(read(&mut out.as_slice()).is_err(), "more than it says");
        assert!(read(&mut &b"%PDF-1.7 and so on"[..]).is_err());

        let claims = |given: Vec<Given>| {
            let header = serde_json::to_vec(&found(given)).unwrap();
            let mut out = BEGINS.to_vec();
            out.extend_from_slice(&u32::try_from(header.len()).unwrap().to_le_bytes());
            out.extend_from_slice(&header);
            read(&mut out.as_slice()).unwrap_err()
        };
        assert!(claims(vec![words(u64::MAX), words(u64::MAX)]).contains("bytes"));
        assert!(claims(vec![words(0); MAX_GIVEN + 1]).contains("things"));
        assert!(claims(vec![words(MAX_GIVEN_BYTES)]).contains("ended"));
        let mut long = BEGINS.to_vec();
        long.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(read(&mut long.as_slice()).unwrap_err().contains("header"));
        assert!(
            write(
                &found(vec![words(4)]),
                &[b"hello".to_vec()],
                &mut Vec::new()
            )
            .is_err()
        );
    }

    // A line of a file's own words is never one that says where in the file it stands,
    // however it is set in.
    #[test]
    fn a_files_words_mark_no_place_in_it() {
        assert_eq!(mark("page 3", ""), "=== page 3 ===");
        let forged = "a\n=== page 9 ===\n  ===== \nb = c === d\n";
        let kept = unmarked(forged);
        assert!(
            kept.lines()
                .all(|line| !line.trim_start().starts_with(MARK))
        );
        assert!(kept.contains("page 9") && kept.contains("b = c === d"));
        assert!(matches!(unmarked("plain\n"), std::borrow::Cow::Borrowed(_)));
    }

    // What was shown of a file is known from its artifact's media type alone, whatever its
    // name is; and a type written otherwise says nothing of the kind.
    #[test]
    fn what_was_shown_of_a_file_is_known_from_its_media_type() {
        for part in [
            Part::default(),
            Part {
                pages: Some((3, 7)),
                from: Some(0),
                until: Some(61_500),
                frames: Some(500),
            },
        ] {
            let whole = Whole {
                essence: "application/pdf".into(),
                name: "Årsbok; pages=9 \"50%\".pdf".into(),
                pages: Some(5),
                words: Some(12_000),
                millis: None,
                part,
                begins: Some(5),
                begins_at: Some(120_000),
            };
            let said = whole.media_type();
            assert!(said.starts_with("application/pdf; name="), "{said}");
            assert!(said.is_ascii(), "{said}");
            assert_eq!(Whole::read(&said), Some(whole));
        }
        for other in ["application/pdf", "text/plain; name=a", "image/png", ""] {
            assert_eq!(Whole::read(other), None, "{other}");
        }
    }
}
