//! The zip an office document is, its files unpacked within bounds.

use std::io::{Cursor, Read as _};

use oath_core::look::Refused;

use crate::xml::{self, Node};

/// The most one file within may unpack to.
///
/// **Provisional**: the words of a very long book, or a large picture.
const MOST_OF_ONE: u64 = 128 * 1024 * 1024;

/// The most they may all.
const MOST_OF_ALL: u64 = 768 * 1024 * 1024;

/// An office document's files.
pub(crate) struct Package {
    zip: zip::ZipArchive<Cursor<Vec<u8>>>,
    unpacked: u64,
}

impl Package {
    /// Open `bytes`.
    pub(crate) fn open(bytes: Vec<u8>) -> Result<Self, Refused> {
        let zip = zip::ZipArchive::new(Cursor::new(bytes)).map_err(|_| Refused::Damaged {
            detail: "it is no whole archive, which such a file is".to_owned(),
        })?;
        Ok(Self { zip, unpacked: 0 })
    }

    /// Whether it holds the file `name`.
    pub(crate) fn has(&self, name: &str) -> bool {
        self.zip.index_for_name(name).is_some()
    }

    /// The names of its files.
    pub(crate) fn names(&self) -> Vec<String> {
        self.zip
            .file_names()
            .filter_map(|name| Some(name.ok()?.into_owned()))
            .collect()
    }

    /// The file `name`, unpacked; nothing where it is not there, or cannot be.
    ///
    /// # Errors
    ///
    /// Returns [`Refused::TooMuch`] for one that unpacks past the bounds, whatever it
    /// says of its size.
    pub(crate) fn file(&mut self, name: &str) -> Result<Option<Vec<u8>>, Refused> {
        let Ok(packed) = self.zip.by_name(name.trim_start_matches('/')) else {
            return Ok(None);
        };
        let mut out = Vec::new();
        let read = packed.take(MOST_OF_ONE + 1).read_to_end(&mut out);
        self.unpacked += out.len() as u64;
        if out.len() as u64 > MOST_OF_ONE || self.unpacked > MOST_OF_ALL {
            return Err(Refused::TooMuch {
                detail: format!("{name} within it unpacks to more than such a file holds"),
            });
        }
        Ok(read.is_ok().then_some(out))
    }

    /// The file `name` as XML, empty where it is not there.
    pub(crate) fn xml(&mut self, name: &str) -> Result<Node, Refused> {
        Ok(self
            .file(name)?
            .map(|bytes| xml::parse(&bytes))
            .unwrap_or_default())
    }

    /// What the file `name` names by an identity: each with the file it is, or the
    /// address where it is outside.
    pub(crate) fn relations(&mut self, name: &str) -> Result<Relations, Refused> {
        let (folder, file) = name.rsplit_once('/').unwrap_or(("", name));
        let node = self.xml(&format!("{folder}/_rels/{file}.rels"))?;
        Ok(Relations(
            node.nodes()
                .filter_map(|one| {
                    let target = one.get("Target")?;
                    let outside = one.get("TargetMode") == Some("External");
                    Some(Relation {
                        id: one.get("Id")?.to_owned(),
                        kind: one
                            .get("Type")
                            .and_then(|kind| kind.rsplit('/').next())
                            .unwrap_or_default()
                            .to_owned(),
                        target: if outside {
                            target.to_owned()
                        } else {
                            joined(folder, target)
                        },
                        outside,
                    })
                })
                .collect(),
        ))
    }
}

/// `target` as a name in the package, read from `folder`.
fn joined(folder: &str, target: &str) -> String {
    if let Some(whole) = target.strip_prefix('/') {
        return whole.to_owned();
    }
    let mut parts: Vec<&str> = folder.split('/').filter(|part| !part.is_empty()).collect();
    for part in target.split('/') {
        match part {
            ".." => {
                parts.pop();
            }
            "" | "." => {}
            part => parts.push(part),
        }
    }
    parts.join("/")
}

/// What one file of a package names.
#[derive(Debug, Default)]
pub(crate) struct Relations(Vec<Relation>);

/// One of them.
#[derive(Debug)]
pub(crate) struct Relation {
    id: String,
    /// What it is to the file: `notesSlide`.
    pub(crate) kind: String,
    /// The file it is, or its address outside.
    pub(crate) target: String,
    /// Whether it is outside.
    pub(crate) outside: bool,
}

impl Relations {
    /// The one called `id`.
    pub(crate) fn get(&self, id: Option<&str>) -> Option<&Relation> {
        let id = id?;
        self.0.iter().find(|one| one.id == id)
    }

    /// Those that are a `kind`.
    pub(crate) fn of(&self, kind: &str) -> impl Iterator<Item = &Relation> {
        self.0.iter().filter(move |one| one.kind == kind)
    }
}
