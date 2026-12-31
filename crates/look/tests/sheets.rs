//! Spreadsheets.

use oath_core::look::{Asked, Form, Kind, Show, What};

use super::{words, zipped};

pub(crate) fn accounts() -> Vec<u8> {
    let relationship = |id: &str, kind: &str, target: &str| {
        format!(
            "<Relationship Id=\"{id}\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/{kind}\" Target=\"{target}\"/>"
        )
    };
    let namespaces = "xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\" \
        xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\"";
    let sheet =
        |rows: &str| format!("<worksheet {namespaces}><sheetData>{rows}</sheetData></worksheet>");
    let text =
        |at: &str, said: &str| format!("<c r=\"{at}\" t=\"inlineStr\"><is><t>{said}</t></is></c>");
    let first = sheet(&format!(
        "<row r=\"1\">{}{}{}</row>\
         <row r=\"2\">{}<c r=\"B2\"><v>12.5</v></c><c r=\"C2\" s=\"1\"><v>46000</v></c></row>\
         <row r=\"3\" hidden=\"1\">{}<c r=\"B3\"><v>7</v></c></row>\
         <row r=\"6\">{}<c r=\"B6\"><f>SUM(B2:B3)</f><v>19.5</v></c></row>",
        text("A1", "Item"),
        text("B1", "Cost"),
        text("C1", "Due"),
        text("A2", "=== Rope | twine"),
        text("A3", "Bribe"),
        text("A6", "All"),
    ));
    let second = sheet(&format!("<row r=\"1\">{}</row>", text("A1", "Margins")));
    zipped(&[
        (
            "[Content_Types].xml",
            &b"<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"/>"[..],
        ),
        (
            "_rels/.rels",
            format!(
                "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">{}</Relationships>",
                relationship("rId1", "officeDocument", "xl/workbook.xml")
            )
            .as_bytes(),
        ),
        (
            "xl/workbook.xml",
            format!(
                "<workbook {namespaces}><sheets><sheet name=\"Costs\" sheetId=\"1\" r:id=\"rId1\"/>\
                 <sheet name=\"Private\" sheetId=\"2\" state=\"hidden\" r:id=\"rId2\"/></sheets></workbook>"
            )
            .as_bytes(),
        ),
        (
            "xl/_rels/workbook.xml.rels",
            format!(
                "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">{}{}{}</Relationships>",
                relationship("rId1", "worksheet", "worksheets/sheet1.xml"),
                relationship("rId2", "worksheet", "worksheets/sheet2.xml"),
                relationship("rId3", "styles", "styles.xml"),
            )
            .as_bytes(),
        ),
        (
            "xl/styles.xml",
            format!(
                "<styleSheet {namespaces}><cellXfs><xf numFmtId=\"0\"/><xf numFmtId=\"14\" applyNumberFormat=\"1\"/></cellXfs></styleSheet>"
            )
            .as_bytes(),
        ),
        ("xl/worksheets/sheet1.xml", first.as_bytes()),
        ("xl/worksheets/sheet2.xml", second.as_bytes()),
        (
            "xl/worksheets/_rels/sheet1.xml.rels",
            format!(
                "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">{}</Relationships>",
                relationship("rId1", "comments", "../comments1.xml")
            )
            .as_bytes(),
        ),
        (
            "xl/comments1.xml",
            format!(
                "<comments {namespaces}><commentList><comment ref=\"B2\"><text><t>Check this</t></text></comment></commentList></comments>"
            )
            .as_bytes(),
        ),
    ])
}

// A sheet is read as rows under the letters of its columns, each cell its value, a
// formula beside what it came to, a date a date; and what a person who opens it is not
// shown, a sheet, a row, is said to be hidden.
#[test]
fn a_sheet_is_read_as_its_cells_are_named() {
    let (found, said) = words("costs.xlsx", accounts());
    assert_eq!(found.kind, Kind::Sheets);
    let sheets: Vec<_> = found
        .sheets
        .iter()
        .map(|sheet| (sheet.name.as_str(), sheet.rows, sheet.columns, sheet.hidden))
        .collect();
    assert_eq!(sheets, [("Costs", 6, 3, false), ("Private", 1, 1, true)]);
    assert_eq!(found.holds, ["1 hidden sheet", "1 comment", "hidden rows"]);
    assert_eq!(
        said,
        "=== sheet \"Costs\" === rows 3 are hidden\n\
         |  | A | B | C |\n\
         | 1 | Item | Cost | Due |\n\
         | 2 | === Rope \\| twine | 12.5 | 2025-12-09 |\n\
         | 3 | Bribe | 7 |  |\n\
         | 6 | All | 19.5 {=SUM(B2:B3)} |  |\n\
         [comment on B2: Check this]\n\n\
         === sheet \"Private\" === hidden\n\
         |  | A |\n\
         | 1 | Margins |\n\n"
    );
}

// Some of its cells are given as they are named, no more rows at once than are asked for,
// and what is left out is said; one that is not there is said not to be.
#[test]
fn some_cells_of_a_sheet_are_given_as_they_are_named() {
    let of = |sheet: Option<&str>, cells: Option<&str>, rows| {
        let asked = Asked {
            name: "costs.xlsx".into(),
            show: Some(Show {
                form: Form::Words,
                sheet: sheet.map(str::to_owned),
                cells: cells.map(str::to_owned),
                rows,
                ..Show::default()
            }),
            ..Asked::default()
        };
        oath_look::look(accounts(), &asked).map(|(found, mut parts)| {
            assert_eq!(found.given[0].what, What::Cells);
            (found.lost, String::from_utf8(parts.remove(0)).unwrap())
        })
    };
    let (lost, said) = of(None, Some("A2:B6"), None).unwrap();
    assert_eq!(
        said,
        "sheet \"Costs\"\n|  | A | B |\n| 2 | === Rope \\| twine | 12.5 |\n| 3 | Bribe | 7 |\n\
         | 6 | All | 19.5 {=SUM(B2:B3)} |\n"
    );
    assert!(lost.is_empty());
    let (lost, said) = of(Some("costs"), None, Some(2)).unwrap();
    assert_eq!(said.lines().count(), 4);
    assert_eq!(lost, ["the rows after 2: ask for them by their cells"]);
    assert_eq!(
        of(Some("private"), None, None).unwrap().1.lines().count(),
        3
    );
    let refused = of(Some("Totals"), None, None).unwrap_err();
    assert_eq!(
        refused.to_string(),
        "has no sheet \"Totals\": it has Costs, Private"
    );
    assert!(of(None, Some("ZZ9000"), None).is_err());
}
