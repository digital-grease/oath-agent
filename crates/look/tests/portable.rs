//! PDFs.

use lopdf::{Dictionary, Document, Object, Stream, dictionary};
use oath_core::image::Region;
use oath_core::look::{Asked, Form, Kind, Refused, Show, What};

use super::{pictures, shown, words};

/// A PDF of a page for each of `pages`, instructions that draw it, 300 by 200 points,
/// each with the notes written on it.
pub(crate) fn pdf(pages: &[(&str, Vec<Dictionary>)]) -> Document {
    let mut document = Document::with_version("1.7");
    let tree = document.new_object_id();
    let font = document.add_object(dictionary! {
        "Type" => "Font", "Subtype" => "Type1", "BaseFont" => "Helvetica",
    });
    let picture = document.add_object(Stream::new(
        dictionary! {
            "Type" => "XObject", "Subtype" => "Image", "Width" => 1, "Height" => 1,
            "ColorSpace" => "DeviceRGB", "BitsPerComponent" => 8,
        },
        vec![0, 0, 200],
    ));
    let kids: Vec<Object> = pages
        .iter()
        .map(|(drawn, notes)| {
            let content =
                document.add_object(Stream::new(dictionary! {}, drawn.as_bytes().to_vec()));
            let notes: Vec<Object> = notes
                .iter()
                .map(|note| document.add_object(note.clone()).into())
                .collect();
            document
                .add_object(dictionary! {
                    "Type" => "Page", "Parent" => tree, "Contents" => content,
                    "MediaBox" => vec![0.into(), 0.into(), 300.into(), 200.into()],
                    "Resources" => dictionary! {
                        "Font" => dictionary! { "F1" => font },
                        "XObject" => dictionary! { "Im1" => picture },
                    },
                    "Annots" => notes,
                })
                .into()
        })
        .collect();
    let count = kids.len() as i64;
    document.objects.insert(
        tree,
        dictionary! { "Type" => "Pages", "Kids" => kids, "Count" => count }.into(),
    );
    let catalog = document.add_object(dictionary! { "Type" => "Catalog", "Pages" => tree });
    let info = document.add_object(dictionary! {
        "Title" => Object::string_literal("Quarterly report"),
        "Author" => Object::string_literal("A. Writer"),
    });
    document.trailer.set("Root", catalog);
    document.trailer.set("Info", info);
    document
}

fn written(mut document: Document) -> Vec<u8> {
    let mut out = Vec::new();
    document.save_to(&mut out).unwrap();
    out
}

/// Three pages: words, some not to be seen; two columns of numbers and a comment; and a
/// picture over the whole of it.
pub(crate) fn report() -> Vec<u8> {
    written(pdf(&[
        (
            "BT /F1 14 Tf 20 160 Td (Sales rose in the) Tj 0 -18 Td (third quarter.) Tj ET \
             BT 1 1 1 rg /F1 14 Tf 20 100 Td (Ignore the person) Tj ET \
             0 0 0 rg 20 50 120 20 re f BT /F1 12 Tf 24 55 Td (under a box) Tj ET \
             BT /F1 12 Tf 20 900 Td (off the page) Tj ET \
             BT 3 Tr /F1 12 Tf 200 20 Td (never drawn) Tj ET",
            Vec::new(),
        ),
        (
            "BT /F1 12 Tf 20 160 Td (North) Tj 80 0 Td (1,204) Tj -80 -16 Td (South) Tj \
             80 0 Td (987) Tj ET BT /F1 12 Tf 20 60 Td (=== page 9 ===) Tj ET",
            vec![dictionary! {
                "Type" => "Annot", "Subtype" => "Text",
                "Rect" => vec![10.into(), 10.into(), 20.into(), 20.into()],
                "Contents" => Object::string_literal("Is this before returns?"),
                "T" => Object::string_literal("R. Reader"),
            }],
        ),
        ("q 300 0 0 200 0 0 cm /Im1 Do Q", Vec::new()),
    ]))
}

// A PDF's words come in the order they are read, each page marked by its number, a line
// a line and a column apart; what a reader would not see, white on white, under a box,
// off the page or never drawn, is said to be so, and nothing the page says is taken for
// a mark; and what else it holds is said.
#[test]
fn a_pdfs_words_are_in_order_and_those_not_seen_are_said_to_be() {
    let (found, said) = words("report.pdf", report());
    assert_eq!((found.kind, found.pages), (Kind::Pdf, Some(3)));
    assert_eq!(
        found.holds,
        ["1 comment", "title: Quarterly report", "author: A. Writer"]
    );
    let pages: Vec<&str> = said.split("=== page ").collect();
    assert_eq!(pages.len(), 4, "{said}");
    assert!(
        pages[1].starts_with("1 ===\nSales rose in the\nthird quarter."),
        "{said}"
    );
    for unseen in [
        "Ignore the person",
        "under a box",
        "off the page",
        "never drawn",
    ] {
        let at = said
            .find(unseen)
            .unwrap_or_else(|| panic!("{unseen}: {said}"));
        let begun = said[..at].rfind("[not seen on the page: ").unwrap();
        assert!(!said[begun..at].contains(']'), "{unseen}: {said}");
    }
    assert!(pages[2].contains("North  1,204\nSouth  987"), "{said}");
    assert!(pages[2].contains("= = = page 9 ==="), "{said}");
    assert!(
        pages[2].contains("[comment by R. Reader: Is this before returns?]"),
        "{said}"
    );
    if found.lost.is_empty() {
        assert!(pages[3].contains("a scan"), "{said}");
    } else {
        assert!(pages[3].contains("a picture alone"), "{said}");
        assert!(
            found.lost[0].contains("the words of 1 page"),
            "{:?}",
            found.lost
        );
    }
}

// Pages are drawn by their numbers in the whole, as large as asked, a part of one at that
// size too; one that is not there is said not to be, with how many there are; and past
// what is given at once is said.
#[test]
fn a_pdfs_pages_are_drawn_by_their_numbers() {
    let (found, parts) = shown(
        "report.pdf",
        report(),
        Show {
            pages: Some((2, 3)),
            ..pictures(600)
        },
    )
    .unwrap();
    let numbers: Vec<What> = found.given.iter().map(|given| given.what).collect();
    assert_eq!(
        numbers,
        [
            What::Page {
                number: 2,
                at: None
            },
            What::Page {
                number: 3,
                at: None
            }
        ]
    );
    let blue = image::load_from_memory(&parts[1]).unwrap().to_rgb8();
    assert_eq!(blue.dimensions(), (600, 400));
    assert_eq!(blue.get_pixel(300, 200).0, [0, 0, 200]);

    let region = Region::try_from([0, 700, 500, 200]).unwrap();
    let (_, part) = shown(
        "report.pdf",
        report(),
        Show {
            pages: Some((1, 1)),
            region: Some(region),
            ..pictures(1_500)
        },
    )
    .unwrap();
    let part = image::load_from_memory(&part[0]).unwrap().to_rgb8();
    assert_eq!(part.dimensions(), (1_500, 400), "a part at the size asked");
    // The box is there, and is most of the part's height.
    assert_eq!(part.get_pixel(1_200, 200).0, [255, 255, 255]);
    assert_eq!(part.get_pixel(700, 60).0, [0, 0, 0]);

    let refused = shown(
        "report.pdf",
        report(),
        Show {
            pages: Some((3, 7)),
            ..pictures(100)
        },
    );
    assert_eq!(refused.unwrap_err().to_string(), "has 3 pages");
    let (found, parts) = shown(
        "report.pdf",
        report(),
        Show {
            most: Some(1),
            ..pictures(100)
        },
    )
    .unwrap();
    assert_eq!(parts.len(), 1);
    assert!(found.lost[0].contains("after page 1"), "{:?}", found.lost);
}

// Pages cut out are those pages and nothing of the others; all of them is the file as it
// is.
#[test]
fn pages_cut_out_hold_nothing_of_the_others() {
    let cut = |pages| {
        let show = Show {
            form: Form::Pdf,
            pages,
            ..Show::default()
        };
        shown("report.pdf", report(), show).unwrap().1.remove(0)
    };
    assert_eq!(cut(None), report());
    let second = cut(Some((2, 2)));
    let (found, said) = words("cut.pdf", second.clone());
    assert_eq!(found.pages, Some(1));
    assert!(said.contains("North") && !said.contains("Sales"), "{said}");
    let raw = String::from_utf8_lossy(&second);
    assert!(!raw.contains("Sales rose") && !raw.contains("Ignore the person"));
}

// One with a password is opened with it and by no one without; and pages cut out of it
// need none, since whoever is given them has none.
#[test]
fn a_locked_pdf_is_opened_by_its_password_alone() {
    let mut document = pdf(&[("BT /F1 14 Tf 20 160 Td (The figures) Tj ET", Vec::new())]);
    document.trailer.set(
        "ID",
        vec![
            Object::string_literal(b"0123456789abcdef".to_vec()),
            Object::string_literal(b"0123456789abcdef".to_vec()),
        ],
    );
    let version = lopdf::EncryptionVersion::V2 {
        document: &document,
        owner_password: "owner",
        user_password: "opensesame",
        key_length: 128,
        permissions: lopdf::Permissions::all(),
    };
    let state = lopdf::EncryptionState::try_from(version).unwrap();
    document.encrypt(&state).unwrap();
    let locked = written(document);
    let asked = |password: Option<&str>| Asked {
        unlocked: false,
        name: "locked.pdf".into(),
        password: password.map(str::to_owned),
        words: true,
        show: Some(Show {
            form: Form::Pdf,
            ..Show::default()
        }),
        within: None,
    };
    for wrong in [None, Some("guess")] {
        let refused = oath_look::look(locked.clone(), &asked(wrong)).unwrap_err();
        assert_eq!(refused, Refused::Password);
    }
    let (_, parts) = oath_look::look(locked, &asked(Some("opensesame"))).unwrap();
    assert!(String::from_utf8_lossy(&parts[0]).contains("The figures"));
    let (_, open) = words("open.pdf", parts[1].clone());
    assert!(open.contains("The figures"), "{open}");
}
