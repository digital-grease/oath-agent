//! Files made to break what reads them.

use oath_core::look::{Asked, Form, Refused, Show};

use super::zipped;

fn everything(name: &str) -> Asked {
    Asked {
        name: name.to_owned(),
        words: true,
        show: Some(Show {
            form: Form::Pictures { side: 200 },
            most: Some(2),
            ..Show::default()
        }),
        ..Asked::default()
    }
}

// A file within a document that unpacks to far more than it says is not unpacked whole,
// however small it is packed.
#[test]
fn a_file_that_unpacks_without_end_is_refused() {
    let endless = vec![b' '; 140 * 1024 * 1024];
    let bomb = zipped(&[("word/document.xml", &endless)]);
    assert!(bomb.len() < 1024 * 1024, "{}", bomb.len());
    let refused = oath_look::look(bomb, &everything("a.docx")).unwrap_err();
    assert!(matches!(refused, Refused::TooMuch { .. }), "{refused}");
}

// A document of a thousand million cells that are not there is not set out as rows of
// them; one that repeats a cell without end says it a few times.
#[test]
fn cells_repeated_without_end_are_said_a_few_times() {
    let row = "<table:table-row><table:table-cell table:number-columns-repeated=\"999999999\"><text:p>x</text:p></table:table-cell></table:table-row>";
    let document = zipped(&[
        ("mimetype", &b"application/vnd.oasis.opendocument.text"[..]),
        (
            "content.xml",
            format!("<d><office:body><office:text><table:table>{row}</table:table></office:text></office:body></d>")
                .as_bytes(),
        ),
    ]);
    let (_, parts) = oath_look::look(document, &everything("a.odt")).unwrap();
    assert!(parts[0].len() < 1_000);
}

// Whatever is cut short or changed in a file, reading it ends, with what there is or why
// not: nothing of it is taken on trust.
#[test]
fn a_file_cut_short_or_changed_is_read_or_refused() {
    let files: [(&str, Vec<u8>); 9] = [
        ("a.pdf", super::portable::report()),
        ("a.docx", super::documents::letter()),
        ("a.pptx", super::documents::talk()),
        ("a.odt", super::documents::open(false)),
        ("a.odp", super::documents::open(true)),
        ("a.rtf", super::documents::RICH.to_vec()),
        ("a.xlsx", super::sheets::accounts()),
        ("a.svg", super::pictures::DRAWING.to_vec()),
        ("a.bin", b"nothing in particular".to_vec()),
    ];
    // The same changes at every run.
    let mut seed = 0x2545_F491_4F6C_DD1D_u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        usize::try_from(seed >> 1).unwrap()
    };
    for (name, whole) in files {
        for round in 0..60 {
            let mut bytes = whole.clone();
            if round % 3 == 0 {
                bytes.truncate(next() % whole.len());
            } else {
                for _ in 0..=round / 6 {
                    let at = next() % bytes.len();
                    bytes[at] = u8::try_from(next() % 256).unwrap();
                }
            }
            let asked = everything(name);
            let read = std::panic::catch_unwind(|| oath_look::look(bytes, &asked).is_ok());
            assert!(read.is_ok(), "{name}, round {round}");
        }
    }
}
