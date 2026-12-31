//! Spreadsheets of every kind Excel and LibreOffice write: each sheet as rows of its
//! cells' values, a formula beside the value it came to, under the letters of its columns
//! and beside the numbers of its rows, so that a cell is named as a person names it.

use std::io::Cursor;

use calamine::{Data, Range, Reader as _, SheetVisible, Sheets, open_workbook_auto_from_rs};
use oath_core::look::{
    Asked, Found, Given, Kind, MAX_WORDS_BYTES, Refused, Sheet, What, mark, unmarked,
};

use crate::package::Package;
use crate::paper::row;
use crate::xml::Node;
use crate::{Taken, brief, counted, words, xml};

/// The most of one cell's words kept.
const MOST_OF_A_CELL: usize = 4_000;

/// Some of a sheet's cells: from which row and column, to which, counted from 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Cells {
    from: (u32, u32),
    to: (u32, u32),
}

/// Read a spreadsheet.
pub(crate) fn read(bytes: &[u8], asked: &Asked) -> Taken {
    let mut book = open_workbook_auto_from_rs(Cursor::new(bytes)).map_err(|error| {
        if error.to_string().contains("password") {
            Refused::Password
        } else {
            Refused::Damaged {
                detail: "it is no whole spreadsheet".to_owned(),
            }
        }
    })?;
    let format = match &book {
        Sheets::Xls(_) => "xls",
        Sheets::Xlsx(_) => "xlsx",
        Sheets::Xlsb(_) => "xlsb",
        Sheets::Ods(_) => "ods",
    };
    let beside = if format == "xlsx" {
        Beside::of(bytes)?
    } else {
        Beside::default()
    };
    let mut found = Found {
        kind: Kind::Sheets,
        format: format.to_owned(),
        pages: None,
        sheets: Vec::new(),
        millis: None,
        pixels: None,
        holds: Vec::new(),
        lost: Vec::new(),
        given: Vec::new(),
    };
    let metadata = book.sheets_metadata().to_vec();
    let mut said = String::new();
    let mut ranges = Vec::new();
    for sheet in &metadata {
        let range = book.worksheet_range(&sheet.name).unwrap_or_default();
        let formulas = book.worksheet_formula(&sheet.name).unwrap_or_default();
        let (rows, columns) = range
            .end()
            .map_or((0, 0), |(row, column)| (row + 1, column + 1));
        let hidden = sheet.visible != SheetVisible::Visible;
        found.sheets.push(Sheet {
            name: brief(&sheet.name, 200),
            rows,
            columns,
            hidden,
        });
        if asked.words && said.len() < MAX_WORDS_BYTES {
            let mut about = Vec::new();
            if hidden {
                about.push("hidden".to_owned());
            }
            if let Some(rows) = beside.hidden_rows(&sheet.name) {
                about.push(format!("rows {rows} are hidden"));
            }
            said.push_str(&mark(
                &format!("sheet \"{}\"", brief(&sheet.name, 200)),
                &about.join("; "),
            ));
            said.push('\n');
            let whole = range
                .start()
                .zip(range.end())
                .map(|(_, to)| Cells { from: (0, 0), to });
            let mut table = String::new();
            let kept = whole.is_none_or(|cells| {
                set(
                    &range,
                    &formulas,
                    cells,
                    u32::MAX,
                    MAX_WORDS_BYTES,
                    &mut table,
                )
            });
            said.push_str(&unmarked(&table));
            for comment in beside.comments_on(&sheet.name) {
                said.push_str(&unmarked(comment));
                said.push('\n');
            }
            said.push('\n');
            if !kept || said.len() >= MAX_WORDS_BYTES {
                found.lost.push(format!(
                    "the cells after those of sheet \"{}\": they are too many",
                    brief(&sheet.name, 80)
                ));
            }
        }
        ranges.push((sheet.name.clone(), range, formulas));
    }
    for (count, one) in [
        (
            found.sheets.iter().filter(|sheet| sheet.hidden).count(),
            "hidden sheet",
        ),
        (beside.comments.len(), "comment"),
        (beside.charts.len(), "chart"),
    ] {
        if count > 0 {
            found.holds.push(counted(count, one));
        }
    }
    if beside.hidden.iter().any(|(_, rows)| !rows.is_empty()) {
        found.holds.push("hidden rows".to_owned());
    }
    let mut parts = Vec::new();
    if asked.words {
        for chart in &beside.charts {
            said.push_str(&mark("chart", ""));
            said.push('\n');
            said.push_str(&unmarked(chart));
            said.push_str("\n\n");
        }
        let (given, bytes) = words(said);
        found.given.push(given);
        parts.push(bytes);
    }
    // Whatever it was to be shown as: a sheet has no look but its cells.
    if let Some(show) = &asked.show {
        let (name, range, formulas) = match &show.sheet {
            Some(wanted) => ranges
                .iter()
                .find(|(name, _, _)| name.trim().eq_ignore_ascii_case(wanted.trim()))
                .ok_or_else(|| {
                    let names: Vec<String> =
                        ranges.iter().map(|(name, _, _)| brief(name, 80)).collect();
                    Refused::NotThere {
                        detail: format!(
                            "has no sheet \"{}\": it has {}",
                            brief(wanted, 80),
                            names.join(", ")
                        ),
                    }
                })?,
            None => ranges
                .iter()
                .zip(&found.sheets)
                .find(|(_, sheet)| !sheet.hidden)
                .map(|(one, _)| one)
                .or(ranges.first())
                .ok_or_else(|| Refused::NotThere {
                    detail: "has no sheet".to_owned(),
                })?,
        };
        let used = range.end().unwrap_or((0, 0));
        let cells = match &show.cells {
            Some(asked) => cells(asked, used).ok_or_else(|| Refused::NotThere {
                detail: format!(
                    "has no cells \"{}\": ask as `B2:F40`, or `B:F`, or `2:40`",
                    brief(asked, 40)
                ),
            })?,
            None => Cells {
                from: (0, 0),
                to: used,
            },
        };
        let mut table = format!("sheet \"{}\"\n", brief(name, 200));
        let most = show.rows.unwrap_or(u32::MAX);
        if !set(range, formulas, cells, most, MAX_WORDS_BYTES, &mut table) {
            found.lost.push(format!(
                "the rows after {}: ask for them by their cells",
                cells.from.0.saturating_add(most)
            ));
        }
        let bytes = table.into_bytes();
        found.given.push(Given {
            what: What::Cells,
            media_type: "text/plain; charset=utf-8".to_owned(),
            bytes: bytes.len() as u64,
        });
        parts.push(bytes);
    }
    Ok((found, parts))
}

/// Set `cells` out as rows into `out`: at most `rows` of them and `bytes` in all; whether
/// that was every one.
fn set(
    range: &Range<Data>,
    formulas: &Range<String>,
    cells: Cells,
    rows: u32,
    bytes: usize,
    out: &mut String,
) -> bool {
    let columns = cells.from.1..=cells.to.1;
    let mut letters = vec![String::new()];
    letters.extend(columns.clone().map(letter));
    out.push_str(&row(&letters));
    out.push('\n');
    let mut given = 0;
    for at in cells.from.0..=cells.to.0 {
        let mut line = vec![(at + 1).to_string()];
        let mut empty = true;
        for column in columns.clone() {
            let value = range.get_value((at, column)).map(cell).unwrap_or_default();
            let formula = formulas
                .get_value((at, column))
                .filter(|formula| !formula.is_empty());
            let said = match formula {
                Some(formula) => format!("{value} {{={}}}", brief(formula, MOST_OF_A_CELL)),
                None => value,
            };
            empty &= said.is_empty();
            line.push(said.replace('|', "\\|"));
        }
        if empty {
            continue;
        }
        if given >= rows || out.len() >= bytes {
            return false;
        }
        given += 1;
        out.push_str(&row(&line));
        out.push('\n');
    }
    true
}

/// What a cell says.
fn cell(value: &Data) -> String {
    match value {
        Data::Empty => String::new(),
        Data::String(said) => {
            let mut said = said.trim().to_owned();
            if said.len() > MOST_OF_A_CELL {
                let mut end = MOST_OF_A_CELL;
                while !said.is_char_boundary(end) {
                    end -= 1;
                }
                said.truncate(end);
                said.push('…');
            }
            said
        }
        Data::DateTime(when) => {
            let (year, month, day, hour, minute, second, _) = when.to_ymd_hms_milli();
            if when.is_duration() {
                let seconds = (when.as_f64() * 86_400.0).round();
                let of = |unit: f64| (seconds / unit).trunc();
                format!(
                    "{}:{:02}:{:02}",
                    of(3_600.0),
                    of(60.0) % 60.0,
                    seconds % 60.0
                )
            } else if when.as_f64() < 1.0 {
                format!("{hour:02}:{minute:02}:{second:02}")
            } else if (hour, minute, second) == (0, 0, 0) {
                format!("{year}-{month:02}-{day:02}")
            } else {
                format!("{year}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}")
            }
        }
        other => other.to_string(),
    }
}

/// The letters of the column `at`, counted from 0.
fn letter(mut at: u32) -> String {
    let mut out = Vec::new();
    loop {
        out.push(b'A' + u8::try_from(at % 26).unwrap_or(0));
        if at < 26 {
            break;
        }
        at = at / 26 - 1;
    }
    out.reverse();
    String::from_utf8(out).unwrap_or_default()
}

/// The cells `asked` names, `B2:F40`, `B:F`, `2:40` or `C7`, within those `used`.
fn cells(asked: &str, used: (u32, u32)) -> Option<Cells> {
    let one = |said: &str| -> Option<(Option<u32>, Option<u32>)> {
        let said: String = said.trim().chars().filter(|c| *c != '$').collect();
        let split = said
            .find(|c: char| c.is_ascii_digit())
            .unwrap_or(said.len());
        let (column, number) = said.split_at(split);
        if column.len() > 3 || (column.is_empty() && number.is_empty()) {
            return None;
        }
        let mut at = None;
        for letter in column.bytes() {
            if !letter.is_ascii_alphabetic() {
                return None;
            }
            let value = u32::from(letter.to_ascii_uppercase() - b'A');
            at = Some(at.map_or(value, |before: u32| (before + 1) * 26 + value));
        }
        let row = match number {
            "" => None,
            number => Some(number.parse::<u32>().ok()?.checked_sub(1)?),
        };
        Some((row, at))
    };
    let (from, to) = asked.split_once(':').unwrap_or((asked, asked));
    let (from, to) = (one(from)?, one(to)?);
    let cells = Cells {
        from: (from.0.unwrap_or(0), from.1.unwrap_or(0)),
        to: (
            to.0.unwrap_or(used.0).min(used.0),
            to.1.unwrap_or(used.1).min(used.1),
        ),
    };
    (cells.from.0 <= cells.to.0 && cells.from.1 <= cells.to.1).then_some(cells)
}

/// What Excel keeps beside a sheet's cells.
#[derive(Debug, Default)]
struct Beside {
    /// The rows of each sheet that are hidden, counted from 1.
    hidden: Vec<(String, Vec<u32>)>,
    /// What was written on a cell, each with its sheet.
    comments: Vec<(String, String)>,
    /// What each chart is drawn from.
    charts: Vec<String>,
}

impl Beside {
    fn of(bytes: &[u8]) -> Result<Self, Refused> {
        let mut package = Package::open(bytes.to_vec())?;
        let main = "xl/workbook.xml";
        let relations = package.relations(main)?;
        let book = package.xml(main)?;
        let mut beside = Self::default();
        for sheet in book.node("sheets").into_iter().flat_map(Node::nodes) {
            let (Some(name), Some(file)) = (sheet.get("name"), relations.get(sheet.get("id")))
            else {
                continue;
            };
            let file = file.target.clone();
            if let Some(bytes) = package.file(&file)? {
                beside
                    .hidden
                    .push((name.to_owned(), xml::hidden_rows(&bytes)));
            }
            for relation in package.relations(&file)?.of("comments") {
                let comments = package.xml(&relation.target)?;
                for comment in comments.all("comment") {
                    let said = brief(&comment.text(), 600);
                    beside.comments.push((
                        name.to_owned(),
                        format!("[comment on {}: {said}]", comment.get("ref").unwrap_or("?")),
                    ));
                }
            }
        }
        for file in package.names() {
            if file.starts_with("xl/charts/chart") && file.ends_with(".xml") {
                let chart = package.xml(&file)?;
                beside
                    .charts
                    .push(crate::slides::charted(&chart).join("\n"));
            }
        }
        Ok(beside)
    }

    fn comments_on(&self, sheet: &str) -> impl Iterator<Item = &str> {
        self.comments
            .iter()
            .filter(move |(on, _)| on == sheet)
            .map(|(_, said)| said.as_str())
    }

    /// The rows of `sheet` that are hidden, in few words.
    fn hidden_rows(&self, sheet: &str) -> Option<String> {
        let (_, rows) = self.hidden.iter().find(|(name, _)| name == sheet)?;
        let mut spans: Vec<(u32, u32)> = Vec::new();
        for row in rows {
            match spans.last_mut() {
                Some((_, last)) if *last + 1 == *row => *last = *row,
                _ => spans.push((*row, *row)),
            }
        }
        let said: Vec<String> = spans
            .iter()
            .take(20)
            .map(|(first, last)| {
                if first == last {
                    first.to_string()
                } else {
                    format!("{first} to {last}")
                }
            })
            .collect();
        (!said.is_empty()).then(|| said.join(", "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A cell is named as a person names it, and what is named is held to what is used.
    #[test]
    fn cells_are_named_as_a_person_names_them() {
        assert_eq!(
            [0, 25, 26, 51, 52, 701, 702, 16_383].map(letter),
            ["A", "Z", "AA", "AZ", "BA", "ZZ", "AAA", "XFD"]
        );
        let used = (99, 9);
        let of = |asked| cells(asked, used).map(|cells| (cells.from, cells.to));
        assert_eq!(of("B2:F40"), Some(((1, 1), (39, 5))));
        assert_eq!(of("$b$2:$f$40"), Some(((1, 1), (39, 5))));
        assert_eq!(of("C7"), Some(((6, 2), (6, 2))));
        assert_eq!(of("B:D"), Some(((0, 1), (99, 3))));
        assert_eq!(of("90:4000"), Some(((89, 0), (99, 9))));
        for wrong in ["", ":", "2B", "ABCD1", "F2:B1", "A0", "K1", "A200"] {
            assert_eq!(of(wrong), None, "{wrong}");
        }
        assert_eq!(cells("AA10", (99, 99)).map(|c| c.from), Some((9, 26)));
    }
}
