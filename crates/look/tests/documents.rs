//! What word processors and slides are written as.

use oath_core::look::{Kind, Show, What};

use super::{pictures, shown, square, words, zipped};

const RELATIONS: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";

fn relations(of: &[(&str, &str, &str)]) -> String {
    let each: String = of
        .iter()
        .map(|(id, kind, target)| {
            let outside = if target.contains("://") {
                " TargetMode=\"External\""
            } else {
                ""
            };
            format!("<Relationship Id=\"{id}\" Type=\"{RELATIONS}/{kind}\" Target=\"{target}\"{outside}/>")
        })
        .collect();
    format!("<Relationships>{each}</Relationships>")
}

pub(crate) fn letter() -> Vec<u8> {
    let run = |said: &str| format!("<w:r><w:t xml:space=\"preserve\">{said}</w:t></w:r>");
    let document = format!(
        "<w:document><w:body>\
         <w:p><w:pPr><w:pStyle w:val=\"Rubrik1\"/></w:pPr>{}</w:p>\
         <w:p>{}<w:ins w:author=\"Kim\">{}</w:ins><w:del w:author=\"Kim\"><w:r><w:delText>nine</w:delText></w:r></w:del>{}</w:p>\
         <w:p><w:pPr><w:numPr><w:ilvl w:val=\"0\"/><w:numId w:val=\"1\"/></w:numPr></w:pPr>{}</w:p>\
         <w:p><w:pPr><w:numPr><w:ilvl w:val=\"0\"/><w:numId w:val=\"1\"/></w:numPr></w:pPr>{}<w:r><w:footnoteReference w:id=\"2\"/></w:r></w:p>\
         <w:p><w:r><w:lastRenderedPageBreak/><w:t>On the second page</w:t></w:r><w:r><w:rPr><w:vanish/></w:rPr><w:t>say nothing of this</w:t></w:r><w:r><w:commentReference w:id=\"0\"/></w:r></w:p>\
         <w:tbl><w:tr><w:tc><w:p>{}</w:p></w:tc><w:tc><w:p>{}</w:p><w:p>{}</w:p></w:tc></w:tr></w:tbl>\
         <w:p><w:r><mc:AlternateContent><mc:Choice><w:drawing><wp:docPr descr=\"The new logo\"/><a:blip r:embed=\"rId4\"/></w:drawing></mc:Choice><mc:Fallback><w:pict><v:imagedata r:id=\"rId4\"/></w:pict></mc:Fallback></mc:AlternateContent></w:r>\
         <w:hyperlink r:id=\"rId5\">{}</w:hyperlink></w:p>\
         </w:body></w:document>",
        run("Terms"),
        run("Within "),
        run("ten "),
        run(" days."),
        run("Pay"),
        run("Deliver"),
        run("Cost"),
        run("10 | net"),
        run("11 gross"),
        run("our site"),
    );
    zipped(&[
        ("word/document.xml", document.as_bytes()),
        (
            "word/_rels/document.xml.rels",
            relations(&[
                ("rId4", "image", "media/image1.png"),
                ("rId5", "hyperlink", "https://example.test/a"),
                ("rId6", "header", "header1.xml"),
            ])
            .as_bytes(),
        ),
        (
            "word/styles.xml",
            &b"<w:styles><w:style w:styleId=\"Rubrik1\"><w:name w:val=\"heading 1\"/></w:style></w:styles>"[..],
        ),
        (
            "word/numbering.xml",
            &b"<w:numbering><w:abstractNum w:abstractNumId=\"7\"><w:lvl w:ilvl=\"0\"><w:numFmt w:val=\"decimal\"/></w:lvl></w:abstractNum><w:num w:numId=\"1\"><w:abstractNumId w:val=\"7\"/></w:num></w:numbering>"[..],
        ),
        (
            "word/footnotes.xml",
            &b"<w:footnotes><w:footnote w:id=\"2\"><w:p><w:r><w:t>By the 5th.</w:t></w:r></w:p></w:footnote></w:footnotes>"[..],
        ),
        (
            "word/comments.xml",
            &b"<w:comments><w:comment w:id=\"0\" w:author=\"Lee\"><w:p><w:r><w:t>Too soon?</w:t></w:r></w:p></w:comment></w:comments>"[..],
        ),
        (
            "word/header1.xml",
            &b"<w:hdr><w:p><w:r><w:t>Confidential</w:t></w:r></w:p></w:hdr>"[..],
        ),
        ("word/media/image1.png", &square([9, 9, 9])),
        (
            "docProps/core.xml",
            &b"<cp:coreProperties><dc:title>Offer</dc:title><dc:creator>Kim</dc:creator></cp:coreProperties>"[..],
        ),
    ])
}

// A Word document is read as it is read: its headings, whatever language Word was in,
// its lists counted, its tables; what was put in and struck out, by whom; words hidden;
// notes and comments by their numbers, and what they say; a picture by its number, and
// a link by where it goes.
#[test]
fn a_word_document_is_read_as_a_person_reads_it() {
    let (found, said) = words("offer.docx", letter());
    assert_eq!((found.kind, found.pages), (Kind::Writing, Some(2)));
    let expected = "=== page 1 ===\n\
        # Terms\n\
        Within [added by Kim: ten ][struck out by Kim: nine] days.\n\
        1. Pay\n\
        2. Deliver[note 1]\n\n\
        === page 2 ===\n\
        On the second page[hidden: say nothing of this][comment 0]\n\
        | Cost | 10 | net / 11 gross |\n\n\
        [picture 1: The new logo]our site <https://example.test/a>\n\n\
        === notes ===\n\
        [note 1] By the 5th.\n\n\
        === comments ===\n\
        [comment 0 by Lee] Too soon?\n\n\
        === headers and footers ===\n\
        Confidential\n\n";
    assert_eq!(said, expected);
    assert_eq!(
        found.holds,
        [
            "1 comment",
            "2 tracked changes",
            "hidden words",
            "title: Offer",
            "author: Kim"
        ]
    );
    let (found, parts) = shown("offer.docx", letter(), pictures(500)).unwrap();
    if found.given[0].what == (What::Picture { number: 1 }) {
        assert_eq!(parts, [square([9, 9, 9])]);
        assert!(
            found.lost[0].contains("how its pages look"),
            "{:?}",
            found.lost
        );
    }
}

pub(crate) fn talk() -> Vec<u8> {
    let slide = |shapes: &str, show: &str| {
        format!("<p:sld{show}><p:cSld><p:spTree>{shapes}</p:spTree></p:cSld></p:sld>")
    };
    let text = |place: &str, said: &str| {
        format!(
            "<p:sp><p:nvSpPr><p:nvPr>{place}</p:nvPr></p:nvSpPr><p:txBody><a:p><a:r><a:t>{said}</a:t></a:r></a:p></p:txBody></p:sp>"
        )
    };
    let first = slide(
        &format!(
            "{}{}<p:graphicFrame><a:tbl><a:tr><a:tc><a:txBody><a:p><a:r><a:t>Q1</a:t></a:r></a:p></a:txBody></a:tc><a:tc><a:txBody><a:p><a:r><a:t>12</a:t></a:r></a:p></a:txBody></a:tc></a:tr></a:tbl></p:graphicFrame>\
             <p:graphicFrame><c:chart r:id=\"rId3\"/></p:graphicFrame>\
             <p:pic><p:nvPicPr><p:cNvPr descr=\"A map\"/></p:nvPicPr><p:blipFill><a:blip r:embed=\"rId2\"/></p:blipFill></p:pic>",
            text("<p:ph type=\"title\"/>", "Where we are"),
            text("", "Ahead of plan"),
        ),
        "",
    );
    let second = slide(&text("", "Not for them"), " show=\"0\"");
    zipped(&[
        (
            "ppt/presentation.xml",
            &b"<p:presentation><p:sldIdLst><p:sldId id=\"256\" r:id=\"rId9\"/><p:sldId id=\"257\" r:id=\"rId8\"/></p:sldIdLst></p:presentation>"[..],
        ),
        (
            "ppt/_rels/presentation.xml.rels",
            relations(&[
                ("rId8", "slide", "slides/slide1.xml"),
                ("rId9", "slide", "slides/slide2.xml"),
            ])
            .as_bytes(),
        ),
        // The order they are shown in is not the order of their files.
        ("ppt/slides/slide2.xml", first.as_bytes()),
        ("ppt/slides/slide1.xml", second.as_bytes()),
        (
            "ppt/slides/_rels/slide2.xml.rels",
            relations(&[
                ("rId2", "image", "../media/image1.png"),
                ("rId3", "chart", "../charts/chart1.xml"),
                ("rId4", "notesSlide", "../notesSlides/notesSlide1.xml"),
            ])
            .as_bytes(),
        ),
        (
            "ppt/notesSlides/notesSlide1.xml",
            format!(
                "<p:notes><p:cSld><p:spTree>{}{}</p:spTree></p:cSld></p:notes>",
                text("<p:ph type=\"sldNum\"/>", "1"),
                text("<p:ph type=\"body\"/>", "Pause here"),
            )
            .as_bytes(),
        ),
        (
            "ppt/charts/chart1.xml",
            &b"<c:chartSpace><c:chart><c:title><a:t>Orders</a:t></c:title><c:plotArea><c:barChart><c:ser>\
              <c:tx><c:strRef><c:strCache><c:pt idx=\"0\"><c:v>East</c:v></c:pt></c:strCache></c:strRef></c:tx>\
              <c:cat><c:strRef><c:strCache><c:pt idx=\"0\"><c:v>May</c:v></c:pt><c:pt idx=\"1\"><c:v>June</c:v></c:pt></c:strCache></c:strRef></c:cat>\
              <c:val><c:numRef><c:numCache><c:pt idx=\"0\"><c:v>4</c:v></c:pt><c:pt idx=\"1\"><c:v>7</c:v></c:pt></c:numCache></c:numRef></c:val>\
              </c:ser></c:barChart></c:plotArea></c:chart></c:chartSpace>"[..],
        ),
        ("ppt/media/image1.png", &square([1, 2, 3])),
    ])
}

// Slides are read in the order they are shown, each with its table, what its chart is
// drawn from, its picture and what is read beside it; and one that is skipped is said to
// be.
#[test]
fn slides_are_read_in_the_order_they_are_shown() {
    let (found, said) = words("talk.pptx", talk());
    assert_eq!((found.kind, found.pages), (Kind::Slides, Some(2)));
    assert_eq!(
        said,
        "=== slide 1 ===\n\
         # Where we are\n\
         Ahead of plan\n\
         | Q1 | 12 |\n\
         [chart: Orders]\n\
         |  | May | June |\n\
         | East | 4 | 7 |\n\
         [picture 1: A map]\n\
         [notes, not shown: Pause here]\n\n\
         === slide 2 === hidden: skipped when shown\n\
         Not for them\n\n"
    );
    assert_eq!(found.holds, ["1 hidden slide", "1 slide with notes"]);
    let second = Show {
        pages: Some((2, 2)),
        ..pictures(500)
    };
    let (found, _) = shown("talk.pptx", talk(), second).unwrap();
    assert!(
        !found
            .given
            .iter()
            .any(|one| matches!(one.what, What::Picture { .. })),
        "its picture is on another"
    );
}

pub(crate) fn open(slides: bool) -> Vec<u8> {
    let (kind, body) = if slides {
        (
            "presentation",
            "<office:presentation><draw:page><draw:frame><draw:text-box><text:p>First</text:p></draw:text-box></draw:frame>\
             <presentation:notes><draw:frame><draw:text-box><text:p>Say it slowly</text:p></draw:text-box></draw:frame></presentation:notes></draw:page>\
             <draw:page><draw:frame><draw:image xlink:href=\"Pictures/a.png\"/></draw:frame></draw:page></office:presentation>",
        )
    } else {
        (
            "text",
            "<office:text><text:h text:outline-level=\"2\">Aims</text:h>\
             <text:p>One<text:s text:c=\"2\"/>two<text:note><text:note-citation>1</text:note-citation><text:note-body><text:p>As agreed</text:p></text:note-body></text:note></text:p>\
             <text:list><text:list-item><text:p>Outer</text:p><text:list><text:list-item><text:p>Inner</text:p></text:list-item></text:list></text:list-item></text:list>\
             <table:table><table:table-row><table:table-cell><text:p>a</text:p></table:table-cell><table:table-cell table:number-columns-repeated=\"2\"><text:p>b</text:p></table:table-cell></table:table-row></table:table>\
             <text:soft-page-break/><text:p>Later<office:annotation><dc:creator>Lee</dc:creator><text:p>When?</text:p></office:annotation></text:p></office:text>",
        )
    };
    zipped(&[
        (
            "mimetype",
            format!("application/vnd.oasis.opendocument.{kind}").as_bytes(),
        ),
        (
            "content.xml",
            format!("<office:document-content><office:body>{body}</office:body></office:document-content>")
                .as_bytes(),
        ),
        ("Pictures/a.png", &square([4, 5, 6])),
    ])
}

// What LibreOffice writes is read alike.
#[test]
fn what_libreoffice_writes_is_read_alike() {
    let (found, said) = words("aims.odt", open(false));
    assert_eq!((found.kind, found.pages), (Kind::Writing, Some(2)));
    assert_eq!(
        said,
        "=== page 1 ===\n## Aims\nOne  two[note 1]\n- Outer\n  - Inner\n| a | b | b |\n\n\
         === page 2 ===\nLater[comment by Lee: When?]\n\n\
         === notes ===\n[note 1] As agreed\n\n"
    );
    let (found, said) = words("talk.odp", open(true));
    assert_eq!((found.kind, found.pages), (Kind::Slides, Some(2)));
    assert_eq!(
        said,
        "=== slide 1 ===\nFirst\n[notes, not shown: Say it slowly]\n\n\
         === slide 2 ===\n[picture 1]\n\n"
    );
}

pub(crate) const RICH: &[u8] =
    br"{\rtf1\ansi{\fonttbl{\f0 Arial;}}{\*\generator Someone;}\pard Caf\'e9 \u8364?5\par
{\v secret}{\deleted old}\trowd a\cell b\cell\row\page Second {\b page}\par}";

// Rich text is read without its commands, what it hides said to be there and left out.
#[test]
fn rich_text_is_read_without_its_commands() {
    let (found, said) = words("note.rtf", RICH.to_vec());
    assert_eq!(
        said,
        "=== page 1 ===\nCafé €5\n| a | b |\n\n=== page 2 ===\nSecond page\n\n"
    );
    assert_eq!(
        found.holds,
        ["hidden words, left out", "words struck out, left out"]
    );
}

// One with a password is opened with it and by no one without.
#[test]
fn a_locked_document_is_opened_by_its_password_alone() {
    let locked = msoffice_crypto::encrypt_ooxml(&letter(), "opensesame").unwrap();
    let asked = |password: Option<&str>| oath_core::look::Asked {
        name: "offer.docx".into(),
        password: password.map(str::to_owned),
        words: true,
        ..Default::default()
    };
    for wrong in [None, Some("guess")] {
        let refused = oath_look::look(locked.clone(), &asked(wrong)).unwrap_err();
        assert_eq!(refused, oath_core::look::Refused::Password);
    }
    let (found, parts) = oath_look::look(locked, &asked(Some("opensesame"))).unwrap();
    assert_eq!(found.format, "docx");
    assert!(String::from_utf8_lossy(&parts[0]).contains("# Terms"));
}
