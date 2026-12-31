//! What the reader makes of files, each written here as the program it comes from writes
//! one, and what it makes of files made to break it.

mod documents;
mod hostile;
mod pictures;
mod portable;
mod recordings;
mod sheets;

use oath_core::look::{Asked, Form, Found, Refused, Show, What};

/// The words of a file called `name`.
fn words(name: &str, bytes: Vec<u8>) -> (Found, String) {
    let asked = Asked {
        name: name.to_owned(),
        words: true,
        ..Asked::default()
    };
    let (found, mut parts) = oath_look::look(bytes, &asked).unwrap();
    assert_eq!(found.given[0].what, What::Words);
    (found, String::from_utf8(parts.remove(0)).unwrap())
}

/// What is shown of a file called `name`.
fn shown(name: &str, bytes: Vec<u8>, show: Show) -> Result<(Found, Vec<Vec<u8>>), Refused> {
    let asked = Asked {
        name: name.to_owned(),
        show: Some(show),
        ..Asked::default()
    };
    oath_look::look(bytes, &asked)
}

fn pictures(side: u32) -> Show {
    Show {
        form: Form::Pictures { side },
        ..Show::default()
    }
}

/// A zip of `files`, each its name and what it holds.
fn zipped(files: &[(&str, &[u8])]) -> Vec<u8> {
    use std::io::Write as _;
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, bytes) in files {
        zip.start_file(*name, zip::write::SimpleFileOptions::default())
            .unwrap();
        zip.write_all(bytes).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

/// A picture of one colour.
fn square(colour: [u8; 3]) -> Vec<u8> {
    let mut out = Vec::new();
    image::RgbImage::from_pixel(8, 8, image::Rgb(colour))
        .write_to(&mut std::io::Cursor::new(&mut out), image::ImageFormat::Png)
        .unwrap();
    out
}
