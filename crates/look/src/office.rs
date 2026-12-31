//! Office documents: which kind one is, and what every kind has in common.

use oath_core::look::{Asked, Form, Found, Given, Kind, MAX_WORDS_BYTES, Refused, What};

use crate::package::Package;
use crate::paper::Named;
use crate::{Taken, brief, pages, programs, words};

/// What one was read as.
pub(crate) struct Document {
    pub(crate) kind: Kind,
    /// Its words, each part marked.
    pub(crate) words: String,
    /// How many pages or slides it has, where that is known.
    pub(crate) pages: Option<u32>,
    /// The pictures its words name.
    pub(crate) pictures: Vec<Named>,
    /// What it holds that is not seen by looking at it.
    pub(crate) holds: Vec<String>,
}

/// Read the zip `bytes` are as an office document.
pub(crate) fn read(bytes: Vec<u8>, asked: &Asked) -> Taken {
    let mut package = Package::open(bytes.clone())?;
    let sheets = ["xl/workbook.xml", "xl/workbook.bin"];
    if sheets.iter().any(|file| package.has(file))
        || package
            .file("mimetype")?
            .is_some_and(|kind| kind.starts_with(b"application/vnd.oasis.opendocument.spreadsheet"))
    {
        return crate::sheets::read(&bytes, asked);
    }
    let (document, format) = if package.has("word/document.xml") {
        (crate::writing::read(&mut package)?, "docx")
    } else if package.has("ppt/presentation.xml") {
        (crate::slides::read(&mut package)?, "pptx")
    } else if let Some(format) = open_format(&mut package)? {
        (crate::open::read(&mut package, format)?, format)
    } else {
        return Err(Refused::Unknown);
    };
    given(document, format, Some(package), &bytes, asked)
}

/// Read `bytes`, what Word or PowerPoint wrote before they wrote zips, as LibreOffice
/// reads it.
pub(crate) fn old(bytes: &[u8], asked: &Asked) -> Taken {
    let holds = |name: &str| {
        let name: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        bytes.windows(name.len()).any(|w| w == name)
    };
    let (format, now) = if holds("PowerPoint Document") {
        ("ppt", "pptx")
    } else if holds("WordDocument") {
        ("doc", "docx")
    } else {
        return Err(Refused::Unknown);
    };
    let does = "open what Office wrote before 2007";
    let (mut found, parts) = read(programs::converted(bytes, format, now, does)?, asked)?;
    found.format = format.to_owned();
    Ok((found, parts))
}

/// What is said and given of `document`, a file of the `format` that ending names, its
/// pictures out of `package` where it has one.
pub(crate) fn given(
    document: Document,
    format: &str,
    package: Option<Package>,
    bytes: &[u8],
    asked: &Asked,
) -> Taken {
    let mut found = Found {
        kind: document.kind,
        format: format.to_owned(),
        pages: document.pages,
        sheets: Vec::new(),
        millis: None,
        pixels: None,
        holds: document.holds,
        lost: Vec::new(),
        given: Vec::new(),
    };
    let mut package = package;
    let about = match &mut package {
        Some(package) if package.has("meta.xml") => package.xml("meta.xml")?,
        Some(package) => package.xml("docProps/core.xml")?,
        None => crate::xml::Node::default(),
    };
    for (name, called) in [("title", "title"), ("creator", "author")] {
        let said = about.all(name).first().map(|one| brief(&one.text(), 120));
        if let Some(said) = said.filter(|said| !said.is_empty()) {
            found.holds.push(format!("{called}: {said}"));
        }
    }
    let mut parts = Vec::new();
    if asked.words {
        let mut said = document.words;
        if said.len() > MAX_WORDS_BYTES {
            let mut end = MAX_WORDS_BYTES;
            while !said.is_char_boundary(end) {
                end -= 1;
            }
            said.truncate(end);
            found
                .lost
                .push("the last of its words: they are too many".to_owned());
        }
        let (given, bytes) = words(said);
        found.given.push(given);
        parts.push(bytes);
    }
    if let Some(show) = &asked.show
        && matches!(show.form, Form::Pictures { .. } | Form::Pdf)
        && programs::lays_out()
    {
        // As LibreOffice lays it out, which says how many pages it has too.
        let does = "show how its pages look";
        let laid_out = programs::converted(bytes, format, "pdf", does)?;
        let (of_it, given) = crate::pdf::read(
            laid_out,
            &Asked {
                show: Some(show.clone()),
                ..Asked::default()
            },
        )?;
        found.pages = of_it.pages;
        found.lost.extend(of_it.lost);
        found.given.extend(of_it.given);
        parts.extend(given);
    } else if let Some(show) = &asked.show
        && matches!(show.form, Form::Pictures { .. } | Form::Pdf)
    {
        let part = document.kind.part();
        let there = document.pages.unwrap_or(1);
        let (first, last) = pages(show.pages, there, part)?;
        found.lost.push(format!(
            "how its {part}s look, which LibreOffice would show were it on this machine: the \
             pictures in them are given, each named in its words"
        ));
        let most = show.most.map_or(usize::MAX, |most| most as usize);
        for (number, named) in (1..).zip(&document.pictures) {
            if named.part < first || named.part > last {
                continue;
            }
            if parts.len() - usize::from(asked.words) >= most {
                found
                    .lost
                    .push(format!("picture {number} and those after it"));
                break;
            }
            let bytes = match &mut package {
                Some(package) => package.file(&named.file)?,
                None => None,
            };
            let Some(bytes) = bytes else {
                continue;
            };
            let Some(media_type) = oath_core::image::sniff(&bytes) else {
                found
                    .lost
                    .push(format!("picture {number}, of a kind no model is shown"));
                continue;
            };
            found.given.push(Given {
                what: What::Picture { number },
                media_type: media_type.to_owned(),
                bytes: bytes.len() as u64,
            });
            parts.push(bytes);
        }
    }
    Ok((found, parts))
}

/// Which of LibreOffice's kinds `package` is, by what it says it is: nothing where it is
/// none, or sheets, which are read as sheets.
fn open_format(package: &mut Package) -> Result<Option<&'static str>, Refused> {
    let said = package.file("mimetype")?.unwrap_or_default();
    let said = String::from_utf8_lossy(&said).into_owned();
    Ok([
        ("application/vnd.oasis.opendocument.text", "odt"),
        ("application/vnd.oasis.opendocument.presentation", "odp"),
    ]
    .into_iter()
    .find(|(kind, _)| said.trim().starts_with(kind))
    .map(|(_, format)| format))
}

/// `bytes`, what Office once wrote everything in and still writes what has a password in,
/// opened with `password` where it has one: what is within, which is a zip again for
/// what is written now.
pub(crate) fn unlocked(bytes: Vec<u8>, password: Option<&str>) -> Result<Vec<u8>, Refused> {
    use msoffice_crypto::{Family, classify, decrypt_binary_office, decrypt_ooxml};
    let family = classify(&bytes).family;
    if family == Family::Unencrypted {
        return Ok(bytes);
    }
    // Neither locked nor not: whatever it is, it is read as it is.
    let locked = matches!(
        family,
        Family::Agile
            | Family::Standard
            | Family::Rc4CryptoApi
            | Family::Rc4
            | Family::XorObfuscation
    );
    if !locked {
        return Ok(bytes);
    }
    let password = password.ok_or(Refused::Password)?;
    match family {
        Family::Agile | Family::Standard => decrypt_ooxml(&bytes, password),
        _ => decrypt_binary_office(&bytes, password),
    }
    .map_err(|error| match error {
        msoffice_crypto::Error::WrongPassword => Refused::Password,
        _ => Refused::Damaged {
            detail: "its lock is of a kind that could not be opened".to_owned(),
        },
    })
}
