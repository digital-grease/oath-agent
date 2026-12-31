//! XML, as a tree of what it says: elements by their names without a prefix, their
//! attributes and their text.
//!
//! No entity but XML's own five and a character by its number is known, so a file can
//! name no other file and grow by none; and what a file may hold is bounded in depth and
//! in how many elements, as its size is where it was unpacked.

use quick_xml::events::{BytesStart, Event};
use quick_xml::{Reader, XmlVersion};

/// How deep elements may lie within one another: what is deeper stands beside.
const DEEPEST: usize = 200;

/// The most elements of one file.
///
/// **Provisional**: a book of a thousand pages is about a million.
const MOST: usize = 8_000_000;

/// One element.
#[derive(Debug, Default)]
pub(crate) struct Node {
    /// Its name, without what stands before a colon.
    pub(crate) name: Box<str>,
    attributes: Vec<(Box<str>, Box<str>)>,
    /// What it holds, in order.
    pub(crate) holds: Vec<Held>,
}

/// What an element holds.
#[derive(Debug)]
pub(crate) enum Held {
    /// Another.
    Node(Node),
    /// Text.
    Text(String),
}

impl Node {
    /// The attribute `name`, whatever stands before its colon.
    pub(crate) fn get(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(one, _)| &**one == name)
            .map(|(_, value)| &**value)
    }

    /// Every attribute `name`, whatever stands before the colon of each.
    pub(crate) fn all_of(&self, name: &str) -> impl Iterator<Item = &str> {
        self.attributes
            .iter()
            .filter(move |(one, _)| &**one == name)
            .map(|(_, value)| &**value)
    }

    /// The elements it holds, in order.
    pub(crate) fn nodes(&self) -> impl Iterator<Item = &Self> {
        self.holds.iter().filter_map(|held| match held {
            Held::Node(node) => Some(node),
            Held::Text(_) => None,
        })
    }

    /// The first element it holds called `name`.
    pub(crate) fn node(&self, name: &str) -> Option<&Self> {
        self.nodes().find(|node| &*node.name == name)
    }

    /// The first element called the last of `names`, within the one before it, and so on.
    pub(crate) fn within(&self, names: &[&str]) -> Option<&Self> {
        names.iter().try_fold(self, |node, name| node.node(name))
    }

    /// Every element called `name` within it, at any depth, in order.
    pub(crate) fn all<'n>(&'n self, name: &str) -> Vec<&'n Self> {
        let mut found = Vec::new();
        self.gather(name, &mut found);
        found
    }

    fn gather<'n>(&'n self, name: &str, found: &mut Vec<&'n Self>) {
        for node in self.nodes() {
            if &*node.name == name {
                found.push(node);
            }
            node.gather(name, found);
        }
    }

    /// All the text within it.
    pub(crate) fn text(&self) -> String {
        let mut out = String::new();
        self.say(&mut out);
        out
    }

    fn say(&self, out: &mut String) {
        for held in &self.holds {
            match held {
                Held::Node(node) => node.say(out),
                Held::Text(text) => out.push_str(text),
            }
        }
    }
}

fn begun(tag: &BytesStart<'_>) -> Node {
    let name = |name: &str| -> Box<str> { name.rsplit(':').next().unwrap_or(name).into() };
    Node {
        name: name(tag.name().as_ref()),
        attributes: tag
            .attributes()
            .flatten()
            .filter_map(|one| {
                let value = one.normalized_value(XmlVersion::Implicit1_0).ok()?;
                Some((name(one.key.as_ref()), value.as_ref().into()))
            })
            .collect(),
        holds: Vec::new(),
    }
}

/// `bytes`, XML, as what its first element is; what of it was read before it stopped
/// being XML, where it did.
pub(crate) fn parse(bytes: &[u8]) -> Node {
    let mut reader = Reader::from_reader(bytes);
    let mut open = vec![Node::default()];
    let mut skipped = 0_usize;
    let mut count = 0;
    let mut space = Vec::new();
    loop {
        space.clear();
        let Ok(event) = reader.read_event_into(&mut space) else {
            break;
        };
        match event {
            Event::Start(tag) => {
                count += 1;
                if open.len() >= DEEPEST {
                    skipped += 1;
                } else {
                    open.push(begun(&tag));
                }
            }
            Event::Empty(tag) => {
                count += 1;
                if let Some(within) = open.last_mut() {
                    within.holds.push(Held::Node(begun(&tag)));
                }
            }
            Event::End(_) => {
                if skipped > 0 {
                    skipped -= 1;
                } else if open.len() > 1
                    && let (Some(node), Some(within)) = (open.pop(), open.last_mut())
                {
                    within.holds.push(Held::Node(node));
                }
            }
            Event::Text(text) => say(&mut open, &text.xml10_content()),
            Event::CData(text) => say(&mut open, &text.xml10_content()),
            Event::GeneralRef(named) => {
                let said = match named.resolve_char_ref() {
                    Ok(Some(one)) => Some(one.to_string()),
                    _ => match &*named {
                        "amp" => Some("&".to_owned()),
                        "lt" => Some("<".to_owned()),
                        "gt" => Some(">".to_owned()),
                        "quot" => Some("\"".to_owned()),
                        "apos" => Some("'".to_owned()),
                        _ => None,
                    },
                };
                if let Some(said) = said {
                    say(&mut open, &said);
                }
            }
            Event::Eof => break,
            Event::Comment(_) | Event::Decl(_) | Event::PI(_) | Event::DocType(_) => {}
        }
        if count > MOST {
            break;
        }
    }
    while open.len() > 1
        && let (Some(node), Some(within)) = (open.pop(), open.last_mut())
    {
        within.holds.push(Held::Node(node));
    }
    let mut all = open.pop().unwrap_or_default();
    let first = all
        .holds
        .iter()
        .position(|held| matches!(held, Held::Node(_)));
    match first.map(|at| all.holds.swap_remove(at)) {
        Some(Held::Node(node)) => node,
        _ => Node::default(),
    }
}

/// The numbers of the rows of `bytes`, a sheet of Excel's, that are hidden: read as it
/// goes, since a sheet may hold more cells than are worth a tree.
pub(crate) fn hidden_rows(bytes: &[u8]) -> Vec<u32> {
    let mut reader = Reader::from_reader(bytes);
    let mut space = Vec::new();
    let mut rows = Vec::new();
    let mut row = 0;
    loop {
        space.clear();
        match reader.read_event_into(&mut space) {
            Ok(Event::Start(tag) | Event::Empty(tag)) if tag.local_name().as_ref() == "row" => {
                let node = begun(&tag);
                row = node
                    .get("r")
                    .and_then(|r| r.parse().ok())
                    .unwrap_or(row + 1);
                if matches!(node.get("hidden"), Some("1" | "true")) && rows.len() < 100_000 {
                    rows.push(row);
                }
            }
            Ok(Event::Eof) | Err(_) => return rows,
            Ok(_) => {}
        }
    }
}

fn say(open: &mut [Node], said: &str) {
    let Some(within) = open.last_mut() else {
        return;
    };
    match within.holds.last_mut() {
        Some(Held::Text(text)) => text.push_str(said),
        _ => within.holds.push(Held::Text(said.to_owned())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Only XML's own entities are known, so a file grows by none of its own and names no
    // other file; and one that is cut short, or lies too deep, is read as far as it goes.
    #[test]
    fn a_file_expands_nothing_of_its_own_and_is_read_as_far_as_it_goes() {
        let hostile = br#"<?xml version="1.0"?><!DOCTYPE a [<!ENTITY x "ten times more">
            <!ENTITY f SYSTEM "file:///etc/passwd">]>
            <w:a w:b="1 &amp; 2">one &x;&f;&amp; &#x41;<c/><![CDATA[<two>]]></w:a>"#;
        let node = parse(hostile);
        assert_eq!(&*node.name, "a");
        assert_eq!(node.get("b"), Some("1 & 2"));
        assert_eq!(node.text(), "one & A<two>");
        assert!(node.node("c").is_some());

        let cut = parse(b"<a><b>said</b><c>half");
        assert_eq!(cut.text(), "saidhalf");
        let deep = "<a>".repeat(100_000) + "end";
        assert_eq!(parse(deep.as_bytes()).text(), "end");
        assert_eq!(parse(b"no xml").text(), "");
    }
}
