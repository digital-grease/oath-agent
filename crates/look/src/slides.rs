//! What PowerPoint writes, `pptx`: each slide's words as its boxes stand, its tables, what
//! its charts are drawn from, the pictures on it, and what the one who shows it reads
//! beside it.

use oath_core::look::{Kind, Refused};

use crate::office::Document;
use crate::package::{Package, Relations};
use crate::paper::{Paper, row};
use crate::xml::Node;
use crate::{brief, counted};

/// Read a presentation.
pub(crate) fn read(package: &mut Package) -> Result<Document, Refused> {
    let main = "ppt/presentation.xml";
    let relations = package.relations(main)?;
    let presentation = package.xml(main)?;
    let order: Vec<String> = presentation
        .node("sldIdLst")
        .into_iter()
        .flat_map(Node::nodes)
        // It has an identity of its own beside the one its file is named by, and both
        // are `id` but for what stands before.
        .filter_map(|one| one.all_of("id").find_map(|id| relations.get(Some(id))))
        .map(|one| one.target.clone())
        .collect();
    let mut paper = Paper::default();
    let (mut noted, mut hidden, mut comments) = (0, 0, 0);
    for (number, file) in (1_u32..).zip(&order) {
        let slide = package.xml(file)?;
        let beside = package.relations(file)?;
        let unshown = matches!(slide.get("show"), Some("0" | "false"));
        hidden += usize::from(unshown);
        paper.begin(
            &format!("slide {number}"),
            if unshown {
                "hidden: skipped when shown"
            } else {
                ""
            },
        );
        if let Some(tree) = slide.within(&["cSld", "spTree"]) {
            shapes(&mut paper, tree, &beside, package)?;
        }
        for relation in beside.of("notesSlide") {
            let notes = package.xml(&relation.target)?;
            let said: Vec<String> = notes
                .all("sp")
                .into_iter()
                .filter(|shape| {
                    // Its own number and the slide's picture stand on that page too.
                    shape
                        .within(&["nvSpPr", "nvPr", "ph"])
                        .is_none_or(|place| place.get("type") == Some("body"))
                })
                .flat_map(|shape| shape.all("p"))
                .map(line)
                .filter(|said| !said.trim().is_empty())
                .collect();
            if !said.is_empty() {
                noted += 1;
                paper.say(&format!("[notes, not shown: {}]", said.join(" / ")));
                paper.end_line();
            }
        }
        for relation in beside.of("comments") {
            for comment in package.xml(&relation.target)?.nodes() {
                let said = brief(&comment.text(), 600);
                if !said.is_empty() {
                    comments += 1;
                    paper.say(&format!("[comment: {said}]"));
                    paper.end_line();
                }
            }
        }
    }
    let mut holds = Vec::new();
    for (count, one) in [
        (hidden, "hidden slide"),
        (noted, "slide with notes"),
        (comments, "comment"),
    ] {
        if count > 0 {
            holds.push(counted(count, one).replace("slide with notess", "slides with notes"));
        }
    }
    let (words, pictures) = paper.finish();
    Ok(Document {
        kind: Kind::Slides,
        words,
        pages: Some(u32::try_from(order.len()).unwrap_or(u32::MAX)),
        pictures,
        holds,
    })
}

/// What the boxes `tree` holds say, in the order they lie.
fn shapes(
    paper: &mut Paper,
    tree: &Node,
    beside: &Relations,
    package: &mut Package,
) -> Result<(), Refused> {
    for shape in tree.nodes() {
        match &*shape.name {
            "sp" | "cxnSp" => {
                let title = shape
                    .within(&["nvSpPr", "nvPr", "ph"])
                    .is_some_and(|place| matches!(place.get("type"), Some("title" | "ctrTitle")));
                let Some(body) = shape.node("txBody") else {
                    continue;
                };
                for paragraph in body.nodes().filter(|one| &*one.name == "p") {
                    let said = line(paragraph);
                    if said.trim().is_empty() {
                        continue;
                    }
                    let deep = paragraph
                        .node("pPr")
                        .and_then(|one| one.get("lvl"))
                        .and_then(|one| one.parse::<usize>().ok())
                        .unwrap_or(0);
                    if title {
                        paper.say("# ");
                    } else if deep > 0 {
                        paper.say(&"  ".repeat(deep.min(8)));
                        paper.say("- ");
                    }
                    paper.say(&said);
                    paper.end_line();
                }
            }
            "grpSp" => shapes(paper, shape, beside, package)?,
            "AlternateContent" => {
                if let Some(one) = shape.node("Choice").or_else(|| shape.node("Fallback")) {
                    shapes(paper, one, beside, package)?;
                }
            }
            "pic" => {
                let shows = shape
                    .within(&["nvPicPr", "cNvPr"])
                    .and_then(|one| one.get("descr"))
                    .unwrap_or_default();
                let picture = shape.within(&["blipFill", "blip"]);
                if let Some(file) = picture.and_then(|one| beside.get(one.get("embed"))) {
                    paper.picture(&file.target, shows);
                    paper.end_line();
                }
            }
            "graphicFrame" => {
                for table in shape.all("tbl") {
                    for one in table.nodes().filter(|one| &*one.name == "tr") {
                        let cells: Vec<String> = one
                            .nodes()
                            .filter(|one| &*one.name == "tc")
                            .map(|cell| {
                                let lines: Vec<String> =
                                    cell.all("p").into_iter().map(line).collect();
                                lines.join("\n")
                            })
                            .collect();
                        paper.say(&row(&cells));
                        paper.end_line();
                    }
                }
                for chart in shape.all("chart") {
                    if let Some(file) = beside.get(chart.get("id")) {
                        let chart = package.xml(&file.target)?;
                        for said in charted(&chart) {
                            paper.say(&said);
                            paper.end_line();
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// One paragraph's words.
fn line(paragraph: &Node) -> String {
    let mut out = String::new();
    for one in paragraph.nodes() {
        match &*one.name {
            "r" | "fld" => {
                for text in one.nodes().filter(|one| &*one.name == "t") {
                    out.push_str(&text.text());
                }
            }
            "br" => out.push('\n'),
            "m" | "AlternateContent" => out.push_str(&one.text()),
            _ => {}
        }
    }
    out
}

/// What a chart is drawn from: its title, and a row of values for each of its series.
pub(crate) fn charted(chart: &Node) -> Vec<String> {
    let points = |node: Option<&Node>| -> Vec<String> {
        node.into_iter()
            .flat_map(|node| node.all("pt"))
            .take(1_000)
            .map(|point| {
                point
                    .node("v")
                    .map(|value| brief(&value.text(), 80))
                    .unwrap_or_default()
            })
            .collect()
    };
    let title: String = chart
        .within(&["chart", "title"])
        .map(|title| title.all("t").into_iter().map(Node::text).collect())
        .unwrap_or_default();
    let mut out = vec![format!("[chart: {}]", brief(&title, 200))];
    let mut before: Vec<String> = Vec::new();
    for series in chart.all("ser") {
        let along = points(series.node("cat").or_else(|| series.node("xVal")));
        if !along.is_empty() && along != before {
            let mut cells = vec![String::new()];
            cells.extend(along.iter().cloned());
            out.push(row(&cells));
            before = along;
        }
        let mut cells = vec![points(series.node("tx")).join(" ")];
        cells.extend(points(series.node("val").or_else(|| series.node("yVal"))));
        out.push(row(&cells));
    }
    out
}
