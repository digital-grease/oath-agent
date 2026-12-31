//! What LibreOffice writes, documents and slides alike: `odt` and `odp`.

use oath_core::look::{Kind, Refused};

use crate::office::Document;
use crate::package::Package;
use crate::paper::{Paper, row};
use crate::xml::{Held, Node};
use crate::{brief, counted};

/// The most times one cell or row stands for as many: past it is the empty rest of a
/// sheet.
const REPEATED: usize = 64;

/// Read a document or slides.
pub(crate) fn read(package: &mut Package, format: &str) -> Result<Document, Refused> {
    let content = package.xml("content.xml")?;
    if package.has("META-INF/manifest.xml")
        && !package
            .xml("META-INF/manifest.xml")?
            .all("encryption-data")
            .is_empty()
    {
        return Err(Refused::Password);
    }
    let slides = format == "odp";
    let body = content.node("body").ok_or_else(|| Refused::Damaged {
        detail: "it holds no document".to_owned(),
    })?;
    let mut writer = Writer {
        paper: Paper::default(),
        page: 1,
        notes: Vec::new(),
        comments: 0,
        noted: 0,
        cell: 0,
    };
    let mut holds = Vec::new();
    let pages = if slides {
        let all: Vec<&Node> = body
            .nodes()
            .flat_map(Node::nodes)
            .filter(|one| &*one.name == "page")
            .collect();
        for (number, slide) in (1..).zip(&all) {
            writer.paper.begin(&format!("slide {number}"), "");
            writer.blocks(slide);
            writer.end_notes();
        }
        Some(u32::try_from(all.len()).unwrap_or(u32::MAX))
    } else {
        let laid_out = !body.all("soft-page-break").is_empty();
        writer.paper.begin(
            "page 1",
            if laid_out {
                ""
            } else {
                "the file does not say where its pages end"
            },
        );
        let changes = body.all("changed-region").len();
        if changes > 0 {
            holds.push(counted(changes, "tracked change"));
        }
        for one in body.nodes() {
            writer.blocks(one);
        }
        if !writer.notes.is_empty() {
            writer.paper.begin("notes", "");
            writer.end_notes();
        }
        laid_out.then_some(writer.page)
    };
    if writer.comments > 0 {
        holds.push(counted(writer.comments, "comment"));
    }
    if writer.noted > 0 {
        holds.push("notes beside its slides".to_owned());
    }
    let (words, pictures) = writer.paper.finish();
    Ok(Document {
        kind: if slides { Kind::Slides } else { Kind::Writing },
        words,
        pages,
        pictures,
        holds,
    })
}

struct Writer {
    paper: Paper,
    page: u32,
    notes: Vec<String>,
    comments: usize,
    noted: usize,
    cell: usize,
}

impl Writer {
    fn end_notes(&mut self) {
        for (number, said) in (1..).zip(std::mem::take(&mut self.notes)) {
            self.paper.say(&format!("[note {number}] {said}"));
            self.paper.end_line();
        }
    }

    fn end_paragraph(&mut self) {
        if self.cell > 0 {
            self.paper.say("\n");
        } else {
            self.paper.end_line();
        }
    }

    fn blocks(&mut self, node: &Node) {
        for one in node.nodes() {
            match &*one.name {
                "h" => {
                    let level = one
                        .get("outline-level")
                        .and_then(|one| one.parse::<usize>().ok())
                        .unwrap_or(1);
                    self.paper
                        .say(&format!("{} ", "#".repeat(level.clamp(1, 6))));
                    self.inline(one);
                    self.end_paragraph();
                }
                "p" => {
                    self.inline(one);
                    self.end_paragraph();
                }
                "list" => self.list(one, 0),
                "table" => self.table(one),
                "notes" => {
                    // What is read beside a slide, not shown with it.
                    self.cell += 1;
                    self.blocks(one);
                    let said = self.paper.take_line();
                    self.cell -= 1;
                    let said = brief(&said, 4_000);
                    if !said.is_empty() {
                        self.noted += 1;
                        self.paper.say(&format!("[notes, not shown: {said}]"));
                        self.paper.end_line();
                    }
                }
                "tracked-changes" | "forms" | "sequence-decls" => {}
                "soft-page-break" => self.break_page(),
                "image" => self.picture(one, ""),
                _ => self.blocks(one),
            }
        }
    }

    fn break_page(&mut self) {
        self.page += 1;
        if self.cell == 0 {
            self.paper.begin(&format!("page {}", self.page), "");
        }
    }

    fn list(&mut self, node: &Node, deep: usize) {
        for item in node.nodes() {
            for one in item.nodes() {
                match &*one.name {
                    "list" => self.list(one, deep + 1),
                    "p" | "h" => {
                        self.paper.say(&"  ".repeat(deep.min(12)));
                        self.paper.say("- ");
                        self.inline(one);
                        self.end_paragraph();
                    }
                    _ => {}
                }
            }
        }
    }

    fn table(&mut self, node: &Node) {
        for one in node.nodes() {
            match &*one.name {
                "table-row" => {
                    let kept = self.paper.take_line();
                    self.cell += 1;
                    let mut cells = Vec::new();
                    for cell in one.nodes().filter(|one| &*one.name == "table-cell") {
                        self.blocks(cell);
                        let said = self.paper.take_line();
                        let times = cell
                            .get("number-columns-repeated")
                            .and_then(|one| one.parse().ok())
                            .unwrap_or(1_usize);
                        cells.extend(std::iter::repeat_n(said, times.min(REPEATED)));
                    }
                    self.cell -= 1;
                    self.paper.say(&kept);
                    self.paper.say(&row(&cells));
                    self.end_paragraph();
                }
                "table-header-rows" | "table-rows" | "table-row-group" => self.table(one),
                "soft-page-break" => self.break_page(),
                _ => {}
            }
        }
    }

    fn picture(&mut self, node: &Node, shows: &str) {
        if let Some(file) = node.get("href").filter(|file| !file.contains("://")) {
            self.paper.picture(file.trim_start_matches("./"), shows);
        }
    }

    fn inline(&mut self, node: &Node) {
        for held in &node.holds {
            let one = match held {
                Held::Text(text) => {
                    self.paper.say(text);
                    continue;
                }
                Held::Node(one) => one,
            };
            match &*one.name {
                "s" => {
                    let count = one.get("c").and_then(|one| one.parse().ok()).unwrap_or(1);
                    self.paper.say(&" ".repeat(count.min(80)));
                }
                "tab" => self.paper.say("\t"),
                "line-break" => self.paper.say("\n"),
                "soft-page-break" => {
                    let begun = self.paper.take_line();
                    self.paper.say(&begun);
                    self.break_page();
                }
                "note" => {
                    let said = one.node("note-body").map(Node::text).unwrap_or_default();
                    self.notes.push(brief(&said, 4_000));
                    let at = self.notes.len();
                    self.paper.say(&format!("[note {at}]"));
                }
                "annotation" => {
                    self.comments += 1;
                    let by = one.node("creator").map(Node::text).unwrap_or_default();
                    let said: Vec<String> = one.all("p").into_iter().map(Node::text).collect();
                    self.paper.say(&format!(
                        "[comment by {}: {}]",
                        brief(&by, 80),
                        brief(&said.join(" "), 600)
                    ));
                }
                "a" => {
                    self.inline(one);
                    if let Some(to) = one.get("href").filter(|to| to.contains(':')) {
                        self.paper.say(&format!(" <{}>", brief(to, 500)));
                    }
                }
                "frame" => {
                    let shows = one
                        .node("desc")
                        .or_else(|| one.node("title"))
                        .map(Node::text)
                        .unwrap_or_default();
                    for image in one.nodes().filter(|one| &*one.name == "image") {
                        self.picture(image, &shows);
                    }
                    for words in one.nodes().filter(|one| &*one.name == "text-box") {
                        let kept = self.paper.take_line();
                        self.cell += 1;
                        self.blocks(words);
                        self.cell -= 1;
                        let said = self.paper.take_line();
                        self.paper.say(&kept);
                        self.paper.say(&format!("[in a box: {}]", said.trim()));
                    }
                }
                "annotation-end" | "bookmark" | "change" | "change-start" | "change-end" => {}
                _ => self.inline(one),
            }
        }
    }
}
