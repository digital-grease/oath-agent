//! A document's words being written out: paragraphs, tables, what stands apart from
//! them, and each place marked.

use oath_core::look::{mark, unmarked};

/// The words of a document as they are gathered.
#[derive(Debug, Default)]
pub(crate) struct Paper {
    /// What was gathered whole, each part marked.
    done: String,
    /// The part being gathered: what its mark says, and its words.
    part: Option<(String, String)>,
    /// The paragraph being gathered.
    line: String,
    /// How many parts were begun.
    parts: u32,
    /// The pictures named so far.
    pictures: Vec<Named>,
}

/// A picture a document's words name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Named {
    /// The file it is in the document.
    pub(crate) file: String,
    /// The first part of the document it stands in, counted from 1.
    pub(crate) part: u32,
}

impl Paper {
    /// Begin a part, `what` of the document, with `said` beside its mark.
    pub(crate) fn begin(&mut self, what: &str, said: &str) {
        self.end_line();
        self.finish_part();
        self.parts += 1;
        self.part = Some((mark(what, said), String::new()));
    }

    fn finish_part(&mut self) {
        if let Some((mark, words)) = self.part.take() {
            self.done.push_str(&mark);
            self.done.push('\n');
            self.done.push_str(&unmarked(words.trim_end()));
            self.done.push_str("\n\n");
        }
    }

    /// Say `words` in the paragraph.
    pub(crate) fn say(&mut self, words: &str) {
        self.line.push_str(words);
    }

    /// End the paragraph.
    pub(crate) fn end_line(&mut self) {
        let line = std::mem::take(&mut self.line);
        if let Some((_, words)) = &mut self.part {
            let line = line.trim_end();
            // No more than one empty line stands between two that are not.
            if !(line.is_empty() && (words.is_empty() || words.ends_with("\n\n"))) {
                words.push_str(line);
                words.push('\n');
            }
        }
    }

    /// What was said since the paragraph began, taken out of it: a cell's words.
    pub(crate) fn take_line(&mut self) -> String {
        std::mem::take(&mut self.line)
    }

    /// A picture, the file `name` of the document, named where it stands by its number;
    /// what it is said to show beside it.
    pub(crate) fn picture(&mut self, name: &str, shows: &str) {
        let at = self
            .pictures
            .iter()
            .position(|one| one.file == name)
            .unwrap_or_else(|| {
                self.pictures.push(Named {
                    file: name.to_owned(),
                    part: self.parts,
                });
                self.pictures.len() - 1
            });
        let shows = crate::brief(shows, 300);
        let number = at + 1;
        self.say(&if shows.is_empty() {
            format!("[picture {number}]")
        } else {
            format!("[picture {number}: {shows}]")
        });
    }

    /// The words, and the pictures they name, in order.
    pub(crate) fn finish(mut self) -> (String, Vec<Named>) {
        self.end_line();
        self.finish_part();
        (self.done, self.pictures)
    }
}

/// `cells`, a row, on one line: each cell's own lines beside one another.
pub(crate) fn row(cells: &[String]) -> String {
    let cells: Vec<String> = cells
        .iter()
        .map(|cell| {
            cell.split('\n')
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .collect::<Vec<_>>()
                .join(" / ")
        })
        .collect();
    format!("| {} |", cells.join(" | "))
}
