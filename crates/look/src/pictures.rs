//! Pictures of the kinds no model takes, drawn as one it does: an SVG, a TIFF, a BMP, a
//! WebP kept whole, a frame of a GIF or WebP that moves.

use std::io::Cursor;

use image::{AnimationDecoder as _, DynamicImage, ImageFormat, ImageReader};
use oath_core::image::{Pixels, Region};
use oath_core::look::{Asked, Form, Found, Given, Kind, Refused, What, mark, unmarked};

use crate::{Taken, pages, programs, words};

/// The most frames counted of one that moves.
///
/// **Provisional**: what a model is asked to look through is some twenty of them.
const MOST_FRAMES: usize = 5_000;

/// Which kind of picture `bytes` are, of those this reads.
pub(crate) fn kind(bytes: &[u8], name: &str) -> Option<&'static str> {
    if bytes.starts_with(b"II*\0") || bytes.starts_with(b"MM\0*") {
        return Some("tiff");
    }
    if bytes.starts_with(b"BM") && bytes.len() > 26 {
        return Some("bmp");
    }
    if let Some(kind) = oath_core::image::sniff(bytes) {
        return kind.strip_prefix("image/");
    }
    let begins = String::from_utf8_lossy(&bytes[..bytes.len().min(4_096)]).into_owned();
    let is_svg = name.to_ascii_lowercase().ends_with(".svg")
        || (begins.trim_start().starts_with('<') && begins.contains("<svg"));
    is_svg.then_some("svg")
}

fn damaged(detail: &str) -> Refused {
    Refused::Damaged {
        detail: detail.to_owned(),
    }
}

/// Read a picture, of the `format` [`kind`] says it is.
pub(crate) fn read(bytes: &[u8], format: &str, asked: &Asked) -> Taken {
    let mut found = Found {
        kind: Kind::Picture,
        format: format.to_owned(),
        pages: None,
        sheets: Vec::new(),
        millis: None,
        pixels: None,
        holds: Vec::new(),
        lost: Vec::new(),
        given: Vec::new(),
    };
    let show = asked.show.clone().unwrap_or_default();
    let side = match show.form {
        Form::Pictures { side } => Some(side.clamp(1, 8_000)),
        _ => None,
    };
    let mut drawn: Vec<(u32, Option<u64>, DynamicImage)> = Vec::new();
    match format {
        "svg" => {
            let tree = svg(bytes)?;
            let size = tree.size();
            found.pixels = Some(Pixels {
                width: size.width().ceil() as u32,
                height: size.height().ceil() as u32,
            });
            if let Some(side) = side {
                drawn.push((1, None, draw(&tree, side, show.region)?));
            }
        }
        "gif" | "webp" => {
            let frames = moving(bytes, format)?;
            let first = frames
                .first()
                .ok_or_else(|| damaged("it holds no picture"))?;
            found.pixels = Some(Pixels {
                width: first.1.width(),
                height: first.1.height(),
            });
            let there = u32::try_from(frames.len()).unwrap_or(u32::MAX);
            if there > 1 {
                found.pages = Some(there);
                found.millis = frames.last().map(|(at, _)| *at);
            }
            if side.is_some() || asked.words {
                let (from, to) = pages(show.pages, there, "frame")?;
                let most = show.most.unwrap_or(u32::MAX).max(1);
                // Evenly, where there are more than may be given.
                let step = (to - from + 1).div_ceil(most).max(1);
                if step > 1 {
                    found
                        .lost
                        .push(format!("all but every {step}th of its frames"));
                }
                for (number, (at, frame)) in (1..).zip(frames) {
                    if number >= from && number <= to && (number - from) % step == 0 {
                        drawn.push((number, (there > 1).then_some(at), frame));
                    }
                }
            }
        }
        "tiff" => {
            let all = sheets(bytes)?;
            let there = u32::try_from(all.len()).unwrap_or(u32::MAX);
            let first = all.first().ok_or_else(|| damaged("it holds no picture"))?;
            found.pixels = Some(Pixels {
                width: first.width(),
                height: first.height(),
            });
            if there > 1 {
                found.pages = Some(there);
            }
            let (from, mut to) = pages(show.pages, there, "frame")?;
            if let Some(most) = show.most
                && to - from >= most
            {
                to = from + most.max(1) - 1;
                found.lost.push(format!(
                    "the pictures after the {to}th: ask for them by number"
                ));
            }
            drawn.extend(
                (1..)
                    .zip(all)
                    .filter(|(number, _)| (from..=to).contains(number))
                    .map(|(number, picture)| (number, None, picture)),
            );
        }
        "bmp" => {
            let whole = bitmap(bytes)?;
            found.pixels = Some(Pixels {
                width: whole.width(),
                height: whole.height(),
            });
            drawn.push((1, None, whole));
        }
        _ => {
            let format = if format == "png" {
                ImageFormat::Png
            } else {
                ImageFormat::Jpeg
            };
            let mut reader = ImageReader::with_format(Cursor::new(bytes), format);
            // What it may hold in memory is its sandbox's to bound.
            reader.no_limits();
            let whole = reader
                .decode()
                .map_err(|_| damaged("it does not decode as the picture it says it is"))?;
            found.pixels = Some(Pixels {
                width: whole.width(),
                height: whole.height(),
            });
            drawn.push((1, None, whole));
        }
    }
    let mut parts = Vec::new();
    if asked.words && programs::reads_scans() {
        // Whatever is drawn of an SVG is in it as words; the rest is read as a scan is.
        let picture = match drawn.first() {
            Some((_, _, picture)) => png(picture)?,
            None => png(&draw(&svg(bytes)?, 2_000, None)?)?,
        };
        if let Some(said) = programs::words_in(&picture).filter(|said| !said.is_empty()) {
            let (given, bytes) = words(format!(
                "{}\n{}\n",
                mark("picture", "its words are as a program read them"),
                unmarked(&said)
            ));
            found.given.push(given);
            parts.push(bytes);
        }
    }
    if let Some(side) = side {
        for (number, at, picture) in drawn {
            let picture = if format == "svg" {
                picture
            } else {
                smaller(picture, side, show.region)
            };
            let bytes = png(&picture)?;
            found.given.push(Given {
                what: What::Page { number, at },
                media_type: "image/png".to_owned(),
                bytes: bytes.len() as u64,
            });
            parts.push(bytes);
        }
    }
    Ok((found, parts))
}

/// `region` of `picture`, no more than `side` pixels on its longer side.
pub(crate) fn smaller(picture: DynamicImage, side: u32, region: Option<Region>) -> DynamicImage {
    let picture = match region {
        Some(region) => {
            let of = |whole: u32, thousandths: u16| {
                u32::try_from(u64::from(whole) * u64::from(thousandths) / 1_000).unwrap_or(whole)
            };
            let (width, height) = (picture.width(), picture.height());
            picture.crop_imm(
                of(width, region.left).min(width.saturating_sub(1)),
                of(height, region.top).min(height.saturating_sub(1)),
                of(width, region.width).max(1),
                of(height, region.height).max(1),
            )
        }
        None => picture,
    };
    if picture.width().max(picture.height()) <= side {
        return picture;
    }
    picture.thumbnail(side, side)
}

/// `picture` as a PNG, on white where it is clear.
pub(crate) fn png(picture: &DynamicImage) -> Result<Vec<u8>, Refused> {
    let mut out = Vec::new();
    let written = if picture.color().bytes_per_pixel() / picture.color().channel_count() > 1 {
        DynamicImage::ImageRgba8(picture.to_rgba8())
            .write_to(&mut Cursor::new(&mut out), ImageFormat::Png)
    } else {
        picture.write_to(&mut Cursor::new(&mut out), ImageFormat::Png)
    };
    written.map_err(|_| damaged("its picture could not be written"))?;
    Ok(out)
}

/// Every picture of a TIFF: a scan of several pages is one of each.
fn sheets(bytes: &[u8]) -> Result<Vec<DynamicImage>, Refused> {
    use tiff::ColorType;
    use tiff::decoder::{Decoder, DecodingResult, Limits};
    let refused = |_| damaged("it does not decode as the picture it says it is");
    let mut decoder = Decoder::new(Cursor::new(bytes))
        .map_err(refused)?
        .with_limits(Limits::unlimited());
    let mut out = Vec::new();
    loop {
        let (width, height) = decoder.dimensions().map_err(refused)?;
        let kind = decoder.colortype().map_err(refused)?;
        let picture = match (kind, decoder.read_image().map_err(refused)?) {
            (ColorType::Gray(8), DecodingResult::U8(of)) => {
                image::GrayImage::from_raw(width, height, of).map(DynamicImage::ImageLuma8)
            }
            (ColorType::Gray(bits @ 1..8), DecodingResult::U8(of)) => {
                let of = unpacked(&of, width, height, bits);
                image::GrayImage::from_raw(width, height, of).map(DynamicImage::ImageLuma8)
            }
            (ColorType::Gray(16), DecodingResult::U16(of)) => {
                image::ImageBuffer::from_raw(width, height, of).map(DynamicImage::ImageLuma16)
            }
            (ColorType::GrayA(8), DecodingResult::U8(of)) => {
                image::ImageBuffer::from_raw(width, height, of).map(DynamicImage::ImageLumaA8)
            }
            (ColorType::RGB(8), DecodingResult::U8(of)) => {
                image::RgbImage::from_raw(width, height, of).map(DynamicImage::ImageRgb8)
            }
            (ColorType::RGB(16), DecodingResult::U16(of)) => {
                image::ImageBuffer::from_raw(width, height, of).map(DynamicImage::ImageRgb16)
            }
            (ColorType::RGBA(8), DecodingResult::U8(of)) => {
                image::RgbaImage::from_raw(width, height, of).map(DynamicImage::ImageRgba8)
            }
            (ColorType::RGBA(16), DecodingResult::U16(of)) => {
                image::ImageBuffer::from_raw(width, height, of).map(DynamicImage::ImageRgba16)
            }
            (ColorType::CMYK(8), DecodingResult::U8(of)) => {
                let of = of
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .flat_map(|ink| {
                        let light = |one: u8| {
                            let (one, black) = (255 - u16::from(one), 255 - u16::from(ink[3]));
                            u8::try_from(one * black / 255).unwrap_or(u8::MAX)
                        };
                        [light(ink[0]), light(ink[1]), light(ink[2])]
                    })
                    .collect();
                image::RgbImage::from_raw(width, height, of).map(DynamicImage::ImageRgb8)
            }
            _ => None,
        };
        out.push(picture.ok_or_else(|| damaged("its colours are kept as nothing here reads"))?);
        if !decoder.more_images() || out.len() >= MOST_FRAMES {
            return Ok(out);
        }
        decoder.next_image().map_err(refused)?;
    }
}

/// Shades of `bits` bits each, packed a row at a time, as one byte each.
fn unpacked(of: &[u8], width: u32, height: u32, bits: u8) -> Vec<u8> {
    let (width, bits) = (width as usize, usize::from(bits));
    let row = (width * bits).div_ceil(8);
    let most = (1_u16 << bits) - 1;
    (0..height as usize * width)
        .map(|at| {
            let (down, along) = (at / width, at % width * bits);
            // The shade may lie across two bytes.
            let byte = |more: usize| {
                u16::from(of.get(down * row + along / 8 + more).copied().unwrap_or(0))
            };
            let two = byte(0) << 8 | byte(1);
            let shade = two >> (16 - bits - along % 8) & most;
            u8::try_from(shade * 255 / most).unwrap_or(u8::MAX)
        })
        .collect()
}

/// A BMP.
fn bitmap(bytes: &[u8]) -> Result<DynamicImage, Refused> {
    use zune_bmp::BmpDecoder;
    use zune_bmp::zune_core::bytestream::ZCursor;
    use zune_bmp::zune_core::colorspace::ColorSpace;
    use zune_bmp::zune_core::options::DecoderOptions;
    let refused = || damaged("it does not decode as the picture it says it is");
    let options = DecoderOptions::default()
        .set_max_width(65_535)
        .set_max_height(65_535);
    let mut decoder = BmpDecoder::new_with_options(ZCursor::new(bytes), options);
    let of = decoder.decode().map_err(|_| refused())?;
    let (width, height) = decoder.dimensions().ok_or_else(refused)?;
    let size = |one: usize| u32::try_from(one).map_err(|_| refused());
    let (width, height) = (size(width)?, size(height)?);
    match decoder.colorspace() {
        Some(ColorSpace::RGBA) => {
            image::RgbaImage::from_raw(width, height, of).map(DynamicImage::ImageRgba8)
        }
        Some(ColorSpace::RGB) => {
            image::RgbImage::from_raw(width, height, of).map(DynamicImage::ImageRgb8)
        }
        Some(ColorSpace::Luma) => {
            image::GrayImage::from_raw(width, height, of).map(DynamicImage::ImageLuma8)
        }
        _ => None,
    }
    .ok_or_else(refused)
}

/// The frames of a GIF or a WebP, one where it is still, each with when it is shown, in
/// thousandths of a second.
fn moving(bytes: &[u8], format: &str) -> Result<Vec<(u64, DynamicImage)>, Refused> {
    let refused = |_| damaged("it does not decode as the picture it says it is");
    let frames = if format == "gif" {
        image::codecs::gif::GifDecoder::new(Cursor::new(bytes))
            .map_err(refused)?
            .into_frames()
    } else {
        let decoder = image::codecs::webp::WebPDecoder::new(Cursor::new(bytes)).map_err(refused)?;
        if !decoder.has_animation() {
            return Ok(vec![(
                0,
                DynamicImage::from_decoder(decoder).map_err(refused)?,
            )]);
        }
        decoder.into_frames()
    };
    let mut at = 0;
    let mut out = Vec::new();
    for frame in frames.take(MOST_FRAMES) {
        let Ok(frame) = frame else {
            break;
        };
        let (over, under) = frame.delay().numer_denom_ms();
        out.push((at, DynamicImage::ImageRgba8(frame.into_buffer())));
        at += u64::from(over / under.max(1));
    }
    Ok(out)
}

/// An SVG, read with nothing it names: no file, no address, no other SVG.
fn svg(bytes: &[u8]) -> Result<resvg::usvg::Tree, Refused> {
    use resvg::usvg::{FontdbResolver, ImageHrefResolver, Options, Resolvers, Tree};
    let fonts = FontdbResolver::system();
    let resolvers = Resolvers {
        image_href: ImageHrefResolver {
            resolve_data: ImageHrefResolver::default_data_resolver(),
            resolve_string: Box::new(|_, _, _| None),
        },
        font: &fonts,
    };
    Tree::from_data(bytes, &Options::default(), &resolvers)
        .map_err(|_| damaged("it is no whole SVG"))
}

/// `region` of an SVG on white, `side` pixels on its longer side.
fn draw(
    tree: &resvg::usvg::Tree,
    side: u32,
    region: Option<Region>,
) -> Result<DynamicImage, Refused> {
    use resvg::tiny_skia::{Color, Pixmap, Transform};
    let refused = || damaged("it could not be drawn");
    let (width, height) = (tree.size().width(), tree.size().height());
    let [left, top, across, down] = region.map_or([0, 0, 1_000, 1_000], <[u16; 4]>::from);
    let of = |whole: f32, thousandths: u16| whole * f32::from(thousandths) / 1_000.0;
    let (across, down) = (of(width, across), of(height, down));
    let scale = side as f32 / across.max(down).max(f32::MIN_POSITIVE);
    let sized = |one: f32| ((one * scale).round() as u32).clamp(1, 8_000);
    let mut drawn = Pixmap::new(sized(across), sized(down)).ok_or_else(refused)?;
    drawn.fill(Color::WHITE);
    resvg::render(
        tree,
        Transform::from_translate(-of(width, left), -of(height, top)).post_scale(scale, scale),
        &mut drawn.as_mut(),
    );
    let (width, height) = (drawn.width(), drawn.height());
    let opaque: Vec<u8> = drawn
        .data()
        .as_chunks::<4>()
        .0
        .iter()
        .flat_map(|pixel| [pixel[0], pixel[1], pixel[2]])
        .collect();
    image::RgbImage::from_raw(width, height, opaque)
        .map(DynamicImage::ImageRgb8)
        .ok_or_else(refused)
}
