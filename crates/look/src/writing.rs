//! What Word writes, `docx`: its words in the order they are read, headings, lists and
//! tables as such, and what a reader may not see said to be there: words struck out and
//! put in by those who revised it, comments, notes, words hidden.

use std::collections::HashMap;

use oath_core::look::{Kind, Refused};

use crate::office::Document;
use crate::package::{Package, Relations};
use crate::paper::{Paper, row};
use crate::xml::{Held, Node};
use crate::{brief, counted};

/// Read a Word document.
pub(crate) fn read(package: &mut Package) -> Result<Document, Refused> {
    let main = main_file(package)?;
    let relations = package.relations(&main)?;
    let folder = main.rsplit_once('/').map_or("", |(folder, _)| folder);
    let beside = |name: &str| format!("{folder}/{name}");
    let styles = package.xml(&beside("styles.xml"))?;
    let numbering = package.xml(&beside("numbering.xml"))?;
    let mut writer = Writer {
        paper: Paper::default(),
        relations: &relations,
        levels: heading_levels(&styles),
        lists: Lists::of(&numbering),
        page: 1,
        revised: 0,
        hidden: 0,
        footnotes: Vec::new(),
        endnotes: Vec::new(),
        cell: 0,
    };
    let document = package.xml(&main)?;
    let body = document.node("body").ok_or_else(|| Refused::Damaged {
        detail: "it holds no document".to_owned(),
    })?;
    // Word says where its pages ended when it last laid the document out; another
    // program may not.
    let laid_out = !document.all("lastRenderedPageBreak").is_empty();
    writer.paper.begin(
        "page 1",
        if laid_out {
            ""
        } else {
            "the file does not say where its pages end"
        },
    );
    writer.blocks(body);
    let (footnotes, endnotes) = (
        std::mem::take(&mut writer.footnotes),
        std::mem::take(&mut writer.endnotes),
    );
    let pages = writer.page;
    let mut holds = Vec::new();

    let mut notes = 0;
    for (file, one, wanted, called) in [
        ("footnotes.xml", "footnote", footnotes, "note"),
        ("endnotes.xml", "endnote", endnotes, "endnote"),
    ] {
        if wanted.is_empty() {
            continue;
        }
        let node = package.xml(&beside(file))?;
        for (at, id) in (1..).zip(wanted) {
            if let Some(note) = node
                .nodes()
                .find(|note| &*note.name == one && note.get("id") == Some(&id))
            {
                if notes == 0 {
                    writer.paper.begin("notes", "");
                }
                notes += 1;
                writer.paper.say(&format!("[{called} {at}] "));
                writer.blocks(note);
            }
        }
    }

    let comments = package.xml(&beside("comments.xml"))?;
    let said = comments.nodes().filter(|one| &*one.name == "comment");
    let mut count = 0;
    for comment in said {
        if count == 0 {
            writer.paper.begin("comments", "");
        }
        count += 1;
        let by = comment.get("author").unwrap_or("someone");
        writer.paper.say(&format!(
            "[comment {} by {}] ",
            comment.get("id").unwrap_or("?"),
            brief(by, 80)
        ));
        writer.blocks(comment);
    }
    if count > 0 {
        holds.push(counted(count, "comment"));
    }

    let mut repeated: Vec<String> = Vec::new();
    for kind in ["header", "footer"] {
        for relation in relations.of(kind) {
            let said = crate::brief(&package.xml(&relation.target)?.text(), 500);
            if !said.is_empty() && !repeated.contains(&said) {
                repeated.push(said);
            }
        }
    }
    if !repeated.is_empty() {
        writer.paper.begin("headers and footers", "");
        for said in repeated {
            writer.paper.say(&said);
            writer.paper.end_line();
        }
    }
    if writer.revised > 0 {
        holds.push(counted(writer.revised, "tracked change"));
    }
    if writer.hidden > 0 {
        holds.push("hidden words".to_owned());
    }
    let (words, pictures) = writer.paper.finish();
    Ok(Document {
        kind: Kind::Writing,
        words,
        pages: laid_out.then_some(pages),
        pictures,
        holds,
    })
}

/// The file within the package that is the document.
fn main_file(package: &mut Package) -> Result<String, Refused> {
    let relations = package.relations("")?;
    Ok(relations
        .of("officeDocument")
        .next()
        .map_or_else(|| "word/document.xml".to_owned(), |one| one.target.clone()))
}

/// Which style is a heading, and how deep, by each style's identity: its name is Word's
/// own in every language, where its identity is not.
fn heading_levels(styles: &Node) -> HashMap<String, usize> {
    styles
        .nodes()
        .filter(|one| &*one.name == "style")
        .filter_map(|style| {
            let name = style.node("name")?.get("val")?.to_lowercase();
            let level = if name == "title" {
                1
            } else {
                name.strip_prefix("heading ")?.parse().ok()?
            };
            Some((style.get("styleId")?.to_owned(), level))
        })
        .collect()
}

/// How the document's lists count.
#[derive(Debug, Default)]
struct Lists {
    /// By a list's number and how deep: what begins an item, `None` for a bullet.
    counted: HashMap<(String, usize), String>,
    /// Where each has come to.
    at: HashMap<(String, usize), u32>,
}

impl Lists {
    fn of(numbering: &Node) -> Self {
        let mut counted = HashMap::new();
        for list in numbering.nodes().filter(|one| &*one.name == "num") {
            let (Some(id), Some(like)) = (
                list.get("numId"),
                list.node("abstractNumId").and_then(|one| one.get("val")),
            ) else {
                continue;
            };
            let like = numbering
                .nodes()
                .find(|one| &*one.name == "abstractNum" && one.get("abstractNumId") == Some(like));
            for level in like
                .into_iter()
                .flat_map(Node::nodes)
                .filter(|one| &*one.name == "lvl")
            {
                let form = level
                    .node("numFmt")
                    .and_then(|one| one.get("val"))
                    .unwrap_or("bullet");
                if let Some(depth) = level.get("ilvl").and_then(|one| one.parse().ok())
                    && form != "bullet"
                    && form != "none"
                {
                    counted.insert((id.to_owned(), depth), form.to_owned());
                }
            }
        }
        Self {
            counted,
            at: HashMap::new(),
        }
    }

    /// What begins the next item of the list `id`, so deep.
    fn next(&mut self, id: &str, depth: usize) -> String {
        let set_in = "  ".repeat(depth.min(12));
        let key = (id.to_owned(), depth);
        // A deeper list begins again under each item.
        self.at
            .retain(|(list, deep), _| list != id || *deep <= depth);
        let Some(form) = self.counted.get(&key) else {
            return format!("{set_in}- ");
        };
        let at = self.at.entry(key).or_insert(0);
        *at += 1;
        let letter = |first: u8| {
            let which = u8::try_from((*at - 1) % 26).unwrap_or(0);
            char::from(first + which).to_string()
        };
        let number = match form.as_str() {
            "lowerLetter" => letter(b'a'),
            "upperLetter" => letter(b'A'),
            _ => at.to_string(),
        };
        format!("{set_in}{number}. ")
    }
}

struct Writer<'p> {
    paper: Paper,
    relations: &'p Relations,
    levels: HashMap<String, usize>,
    lists: Lists,
    page: u32,
    revised: usize,
    hidden: usize,
    /// The notes its words name, by their identities, in the order they do.
    footnotes: Vec<String>,
    endnotes: Vec<String>,
    /// How many tables it is within.
    cell: usize,
}

impl Writer<'_> {
    /// The paragraphs and tables `node` holds.
    fn blocks(&mut self, node: &Node) {
        for one in node.nodes() {
            match &*one.name {
                "p" => self.paragraph(one),
                "tbl" => self.table(one),
                "sdt" => {
                    if let Some(content) = one.node("sdtContent") {
                        self.blocks(content);
                    }
                }
                "ins" | "moveTo" | "customXml" | "smartTag" | "sdtContent" => self.blocks(one),
                "AlternateContent" => self.blocks(alternative(one)),
                _ => {}
            }
        }
    }

    fn paragraph(&mut self, node: &Node) {
        let properties = node.node("pPr");
        let style = properties
            .and_then(|p| p.node("pStyle"))
            .and_then(|style| style.get("val"));
        let level = properties
            .and_then(|p| p.node("outlineLvl"))
            .and_then(|level| level.get("val"))
            .and_then(|level| level.parse::<usize>().ok())
            .filter(|level| *level < 9)
            .map(|level| level + 1)
            .or_else(|| self.levels.get(style?).copied());
        if let Some(level) = level {
            if self.cell == 0 {
                self.paper.end_line();
            }
            self.paper
                .say(&format!("{} ", "#".repeat(level.clamp(1, 6))));
        } else if let Some(list) = properties.and_then(|p| p.node("numPr")) {
            let of = |name: &str| list.node(name).and_then(|one| one.get("val"));
            let depth = of("ilvl").and_then(|one| one.parse().ok()).unwrap_or(0);
            if let Some(id) = of("numId").filter(|id| *id != "0") {
                let begins = self.lists.next(id, depth);
                self.paper.say(&begins);
            }
        }
        self.inline(node);
        self.end_paragraph();
    }

    /// End a paragraph, or, in a cell, begin its next line.
    fn end_paragraph(&mut self) {
        if self.cell > 0 {
            self.paper.say("\n");
        } else {
            self.paper.end_line();
        }
    }

    fn table(&mut self, node: &Node) {
        let within = self.cell > 0;
        for line in node.nodes().filter(|one| &*one.name == "tr") {
            let kept = self.paper.take_line();
            self.cell += 1;
            let mut cells = Vec::new();
            for cell in line.nodes().filter(|one| &*one.name == "tc") {
                self.blocks(cell);
                cells.push(self.paper.take_line());
            }
            self.cell -= 1;
            self.paper.say(&kept);
            if !within && !kept.is_empty() {
                self.paper.end_line();
            }
            self.paper.say(&row(&cells));
            self.end_paragraph();
        }
        if !within {
            self.paper.end_line();
        }
    }

    /// What stands in a line.
    fn inline(&mut self, node: &Node) {
        for one in node.nodes() {
            match &*one.name {
                "r" => self.run(one),
                "ins" | "moveTo" => self.change("added", one),
                "del" | "moveFrom" => self.change("struck out", one),
                "hyperlink" => {
                    self.inline(one);
                    if let Some(to) = self.relations.get(one.get("id")).filter(|to| to.outside) {
                        let to = format!(" <{}>", brief(&to.target, 500));
                        self.paper.say(&to);
                    }
                }
                "sdt" => {
                    if let Some(content) = one.node("sdtContent") {
                        self.inline(content);
                    }
                }
                "fldSimple" | "smartTag" | "customXml" | "sdtContent" | "bdo" | "dir" => {
                    self.inline(one);
                }
                "oMath" | "oMathPara" => self.paper.say(&one.text()),
                "AlternateContent" => self.inline(alternative(one)),
                "commentReference" => self.reference("comment", one),
                _ => {}
            }
        }
    }

    fn change(&mut self, what: &str, node: &Node) {
        self.revised += 1;
        let by = node.get("author").unwrap_or("someone");
        self.paper.say(&format!("[{what} by {}: ", brief(by, 80)));
        self.inline(node);
        self.paper.say("]");
    }

    fn reference(&mut self, called: &str, node: &Node) {
        if let Some(id) = node.get("id") {
            self.paper.say(&format!("[{called} {}]", brief(id, 20)));
        }
    }

    fn run(&mut self, node: &Node) {
        let hidden = node
            .within(&["rPr", "vanish"])
            .is_some_and(|one| !matches!(one.get("val"), Some("0" | "false")));
        if hidden {
            self.hidden += 1;
            self.paper.say("[hidden: ");
        }
        self.pieces(node);
        if hidden {
            self.paper.say("]");
        }
    }

    fn pieces(&mut self, node: &Node) {
        for held in &node.holds {
            let Held::Node(one) = held else {
                continue;
            };
            match &*one.name {
                "t" | "delText" => self.paper.say(&one.text()),
                "tab" | "ptab" => self.paper.say("\t"),
                "noBreakHyphen" => self.paper.say("-"),
                "cr" => self.paper.say("\n"),
                "br" if one.get("type") == Some("page") => {}
                "br" => self.paper.say("\n"),
                "lastRenderedPageBreak" if self.cell == 0 => {
                    let begun = self.paper.take_line();
                    if !begun.trim().is_empty() {
                        self.paper.say(&begun);
                    }
                    self.page += 1;
                    self.paper.begin(&format!("page {}", self.page), "");
                }
                "lastRenderedPageBreak" => self.page += 1,
                "sym" => {
                    let said = one
                        .get("char")
                        .and_then(|code| u32::from_str_radix(code, 16).ok())
                        .and_then(char::from_u32)
                        .filter(|one| !('\u{E000}'..='\u{F8FF}').contains(one));
                    self.paper.say(&said.map_or("•".to_owned(), String::from));
                }
                "footnoteReference" => {
                    self.footnotes.extend(one.get("id").map(str::to_owned));
                    let at = self.footnotes.len();
                    self.paper.say(&format!("[note {at}]"));
                }
                "endnoteReference" => {
                    self.endnotes.extend(one.get("id").map(str::to_owned));
                    let at = self.endnotes.len();
                    self.paper.say(&format!("[endnote {at}]"));
                }
                "commentReference" => self.reference("comment", one),
                "drawing" | "pict" | "object" => self.drawn(one),
                "AlternateContent" => self.pieces(alternative(one)),
                _ => {}
            }
        }
    }

    /// A picture, or a box with words in it.
    fn drawn(&mut self, node: &Node) {
        let shows = node
            .all("docPr")
            .first()
            .and_then(|one| one.get("descr").or_else(|| one.get("title")))
            .unwrap_or_default()
            .to_owned();
        for picture in node.all("blip").into_iter().chain(node.all("imagedata")) {
            let id = picture.get("embed").or_else(|| picture.get("id"));
            if let Some(file) = self.relations.get(id).filter(|one| !one.outside) {
                let file = file.target.clone();
                self.paper.picture(&file, &shows);
            }
        }
        for words in node.all("txbxContent") {
            self.cell += 1;
            let kept = self.paper.take_line();
            self.blocks(words);
            let said = self.paper.take_line();
            self.cell -= 1;
            self.paper.say(&kept);
            self.paper.say(&format!("[in a box: {}]", said.trim()));
        }
    }
}

/// Of what is written twice, for a program that knows a thing and one that does not, the
/// first: the second says the same.
fn alternative(node: &Node) -> &Node {
    node.node("Choice")
        .or_else(|| node.node("Fallback"))
        .unwrap_or(node)
}
