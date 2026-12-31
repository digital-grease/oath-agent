//! Pictures of the kinds no model takes.

use image::{Delay, Frame, RgbaImage};
use oath_core::image::{Pixels, Region};
use oath_core::look::{Kind, Show, What};

use super::{pictures, shown};

pub(crate) const DRAWING: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="200" height="100">
<rect width="100" height="100" fill="#ff0000"/><image xlink:href="/etc/passwd" width="50" height="50" x="110"/>
<image xlink:href="https://example.test/track.png" width="50" height="50" x="110"/><script>alert(1)</script></svg>"##;

// An SVG is drawn on white as large as asked, a part of it as sharp; and what it names
// outside itself is not read.
#[test]
fn an_svg_is_drawn_and_reads_nothing_it_names() {
    let (found, parts) = shown("logo.svg", DRAWING.to_vec(), pictures(1_000)).unwrap();
    assert_eq!(found.kind, Kind::Picture);
    assert_eq!(
        found.pixels,
        Some(Pixels {
            width: 200,
            height: 100
        })
    );
    let drawn = image::load_from_memory(&parts[0]).unwrap().to_rgb8();
    assert_eq!(drawn.dimensions(), (1_000, 500));
    assert_eq!(drawn.get_pixel(250, 250).0, [255, 0, 0]);
    assert_eq!(drawn.get_pixel(700, 100).0, [255, 255, 255]);
    let region = Region::try_from([400, 0, 200, 1_000]).unwrap();
    let show = Show {
        region: Some(region),
        ..pictures(1_000)
    };
    let (_, parts) = shown("logo.svg", DRAWING.to_vec(), show).unwrap();
    let part = image::load_from_memory(&parts[0]).unwrap().to_rgb8();
    assert_eq!(part.dimensions(), (400, 1_000));
    assert_eq!(part.get_pixel(100, 500).0, [255, 0, 0]);
    assert_eq!(part.get_pixel(300, 500).0, [255, 255, 255]);
}

fn moving() -> Vec<u8> {
    let mut out = Vec::new();
    let mut encoder = image::codecs::gif::GifEncoder::new(&mut out);
    for at in 0..10_u8 {
        let still = RgbaImage::from_pixel(20, 10, image::Rgba([at * 20, 0, 0, 255]));
        let delay = Delay::from_numer_denom_ms(100, 1);
        encoder
            .encode_frame(Frame::from_parts(still, 0, 0, delay))
            .unwrap();
    }
    drop(encoder);
    out
}

// A picture that moves is shown as its frames, evenly where there are more than are
// given, each with when it is.
#[test]
fn a_picture_that_moves_is_shown_as_its_frames() {
    let show = Show {
        most: Some(4),
        ..pictures(20)
    };
    let (found, parts) = shown("a.gif", moving(), show).unwrap();
    assert_eq!((found.pages, found.millis), (Some(10), Some(900)));
    let when: Vec<_> = found
        .given
        .iter()
        .map(|given| match given.what {
            What::Page { number, at } => (number, at.unwrap()),
            _ => panic!("{given:?}"),
        })
        .collect();
    assert_eq!(when, [(1, 0), (4, 300), (7, 600), (10, 900)]);
    assert_eq!(parts.len(), 4);
    assert_eq!(found.lost, ["all but every 3th of its frames"]);
}

/// A TIFF of a grey page of sixteen bits a shade and one of black and white, as a scanner
/// writes them.
fn scanned() -> Vec<u8> {
    use tiff::encoder::{TiffEncoder, colortype};
    let mut out = std::io::Cursor::new(Vec::new());
    let mut encoder = TiffEncoder::new(&mut out).unwrap();
    encoder
        .write_image::<colortype::RGB16>(300, 150, &[0_u16, 40_000, 0].repeat(300 * 150))
        .unwrap();
    encoder
        .write_image::<colortype::Gray8>(20, 10, &[200; 200])
        .unwrap();
    out.into_inner()
}

/// A BMP of green, 300 by 150, three bytes to a pixel.
fn bitmap() -> Vec<u8> {
    let (width, height) = (300_u32, 150_u32);
    let size = width * height * 3;
    let mut out = b"BM".to_vec();
    out.extend_from_slice(&(54 + size).to_le_bytes());
    out.extend_from_slice(&[0, 0, 0, 0, 54, 0, 0, 0, 40, 0, 0, 0]);
    out.extend_from_slice(&width.to_le_bytes());
    out.extend_from_slice(&height.to_le_bytes());
    out.extend_from_slice(&[1, 0, 24, 0, 0, 0, 0, 0]);
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&[0; 16]);
    out.extend(std::iter::repeat_n([0, 156, 0], 300 * 150).flatten());
    out
}

// Kinds no model takes are shown as one it does, no larger than asked and never larger
// than they are; and each page of a scan of several is one.
#[test]
fn a_kind_no_model_takes_is_shown_as_one_it_does() {
    for (name, bytes) in [("a.tiff", scanned()), ("a.bmp", bitmap())] {
        for (side, width) in [(100, 100), (4_000, 300)] {
            let first = Show {
                pages: Some((1, 1)),
                ..pictures(side)
            };
            let (found, parts) = shown(name, bytes.clone(), first).unwrap();
            assert_eq!(
                found.pixels,
                Some(Pixels {
                    width: 300,
                    height: 150
                })
            );
            let shown = image::load_from_memory(&parts[0]).unwrap().to_rgb8();
            assert_eq!(shown.width(), width, "{name}");
            let [red, green, blue] = shown.get_pixel(5, 5).0;
            assert!(
                (150..=160).contains(&green) && red == 0 && blue == 0,
                "{name}"
            );
        }
    }
    let (found, parts) = shown("a.tiff", scanned(), pictures(100)).unwrap();
    assert_eq!((found.pages, parts.len()), (Some(2), 2));
    let second = image::load_from_memory(&parts[1]).unwrap().to_rgb8();
    assert_eq!((second.width(), second.get_pixel(3, 3).0), (20, [200; 3]));
}
