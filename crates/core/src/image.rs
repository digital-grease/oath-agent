//! An image a model may be shown, and what its bytes say it is.
//!
//! `artifact.view` shows the model one image artifact of its session, once,
//! when its route accepts `IMAGE`. What it may show is decided here, as pure
//! rules over a media type and bytes, so the capability that reads the
//! artifact, the runtime that sends it again after a wait, and each live
//! adapter that puts it on the wire hold it to the same answer:
//!
//! - **The media types** are the raster forms every live adapter's provider
//!   documents for an image input: PNG, JPEG, GIF and WebP
//!   ([`VIEWABLE_MEDIA_TYPES`], a closed list). SVG is not among them: it is a
//!   document that can carry script, and no provider takes it as an image.
//! - **The bytes decide**, not the recorded media type alone. An artifact's
//!   media type is what its producer said, and a producer can be the model's
//!   own code: an SVG recorded as `image/png` is refused, since its bytes
//!   begin as no PNG does. [`inspect`] reads each format's signature and
//!   header, and the image's width and height from it.
//! - **One frame.** An animated GIF or WebP is refused: OpenAI's APIs take
//!   only a still one, and a still frame says what the model would be shown.
//! - **Bounded**, in bytes and in pixels a side ([`MAX_VIEW_BYTES`],
//!   [`MAX_VIEW_SIDE`]), so no image the host sends is one a provider
//!   refuses for its size, which would fail the call that carried it; and
//!   the images of one call together ([`MAX_CALL_IMAGE_BYTES`]), so no
//!   request is one a provider refuses for the size of what it carries.

use std::fmt;

use serde::{Deserialize, Serialize};

/// The media types `artifact.view` shows, a closed list: the still raster
/// images the Anthropic Messages API, OpenAI's Responses API and the Chat
/// Completions wire format each document as an image input.
pub const VIEWABLE_MEDIA_TYPES: [&str; 4] = ["image/png", "image/jpeg", "image/gif", "image/webp"];

/// The most bytes an image shown to a model may hold.
///
/// **Provisional.** The smallest bound the three live adapters' providers
/// document for one image is Anthropic's, 5 MB; 3 MiB is 4 MiB once encoded
/// as base64, so the bound holds however a provider counts it, and stays
/// under the 4 MiB a display's representation may be, so any image an execution
/// displays within its bound can be viewed.
pub const MAX_VIEW_BYTES: u64 = 3 * 1024 * 1024;

/// The most bytes the images one model call carries may hold together.
///
/// **Provisional**. [`MAX_VIEW_BYTES`] bounds each image, and nothing else
/// bounded them together, so several views in one answer could make a request a
/// provider refuses for its size, failing the call that carried them. When it
/// was set, the smallest bound the three live adapters' providers documented on
/// a whole request was Anthropic's, 32 MB for a Messages API request (OpenAI's
/// is 50 MB of image input in one request); Anthropic's vision page, read
/// again, gives 128 MB. 16 MiB is about 22.4 MB once encoded as base64, which
/// left more than 9 MB of the 32 for the text, the tools and the JSON around
/// them, holds five images at [`MAX_VIEW_BYTES`], and is what an execution's
/// displays may hold together. An image past it is not sent with that call: its
/// result is its line, saying why, as an image withheld for want of a route
/// that takes one is.
pub const MAX_CALL_IMAGE_BYTES: u64 = 16 * 1024 * 1024;

/// The most pixels either side of an image shown to a model may measure.
///
/// **Provisional.** Anthropic's documented limit, 8,000 pixels a side, the
/// smallest of the three providers'; a larger image is scaled down by each
/// provider before the model sees it, so nothing is lost below it.
pub const MAX_VIEW_SIDE: u32 = 8_000;

/// The tokens an image is estimated to cost in the context of a model whose
/// provider documents no way to count one, or one whose size is not known.
///
/// **Provisional**: about what a picture of a megapixel costs where a method is
/// documented. An adapter whose provider documents one counts an image by its
/// size instead.
pub const ESTIMATED_IMAGE_TOKENS: u64 = 1_600;

/// An image's size.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct Pixels {
    /// Its width.
    pub width: u32,
    /// Its height.
    pub height: u32,
}

impl Pixels {
    /// How many squares of `side` pixels cover it, a part of one counted
    /// whole: what a provider counts an image's tokens by.
    #[must_use]
    pub fn patches(self, side: u32) -> u64 {
        u64::from(self.width.div_ceil(side)) * u64::from(self.height.div_ceil(side))
    }
}

/// What an image's bytes say it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageFacts {
    /// Its media type, one of [`VIEWABLE_MEDIA_TYPES`].
    pub media_type: &'static str,
    /// Its width in pixels.
    pub width: u32,
    /// Its height in pixels.
    pub height: u32,
}

impl From<Pixels> for (u32, u32) {
    fn from(pixels: Pixels) -> Self {
        (pixels.width, pixels.height)
    }
}

impl From<ImageFacts> for Pixels {
    fn from(facts: ImageFacts) -> Self {
        Self {
            width: facts.width,
            height: facts.height,
        }
    }
}

/// Why an image cannot be shown to a model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImageRefusal {
    /// Its media type is not one a model is shown.
    NotViewable {
        /// The media type recorded.
        media_type: String,
    },
    /// It holds more than [`MAX_VIEW_BYTES`].
    TooLarge {
        /// How many bytes it holds.
        size: u64,
    },
    /// Its bytes are not what its media type says: an SVG recorded as PNG.
    NotWhatItSays {
        /// The media type recorded.
        declared: &'static str,
        /// What its bytes begin as, where they begin as an image at all.
        found: Option<&'static str>,
    },
    /// Its bytes begin as its media type says and its header cannot be read.
    Unreadable {
        /// The media type.
        media_type: &'static str,
    },
    /// It has more than one frame.
    Animated {
        /// The media type.
        media_type: &'static str,
    },
    /// A side measures more than [`MAX_VIEW_SIDE`] pixels.
    TooManyPixels {
        /// Its width.
        width: u32,
        /// Its height.
        height: u32,
    },
}

impl fmt::Display for ImageRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotViewable { media_type } => write!(
                f,
                "is {media_type}, not an image a model is shown: only {}",
                VIEWABLE_MEDIA_TYPES.join(", ")
            ),
            Self::TooLarge { size } => write!(
                f,
                "is {size} bytes, above the {MAX_VIEW_BYTES} bytes an image shown to a model \
                 may be"
            ),
            Self::NotWhatItSays {
                declared,
                found: Some(found),
            } => write!(f, "is recorded as {declared}, but its bytes are {found}"),
            Self::NotWhatItSays {
                declared,
                found: None,
            } => write!(
                f,
                "is recorded as {declared}, but its bytes are not an image of that type"
            ),
            Self::Unreadable { media_type } => {
                write!(f, "begins as {media_type}, but its header cannot be read")
            }
            Self::Animated { media_type } => write!(
                f,
                "is an animated {media_type}, and a model is shown a still image only"
            ),
            Self::TooManyPixels { width, height } => write!(
                f,
                "measures {width}x{height} pixels, above the {MAX_VIEW_SIDE} a side an image \
                 shown to a model may be"
            ),
        }
    }
}

impl std::error::Error for ImageRefusal {}

/// `media_type` as one of [`VIEWABLE_MEDIA_TYPES`], ignoring case and any
/// parameter, or `None` where it is not one.
#[must_use]
pub fn viewable(media_type: &str) -> Option<&'static str> {
    let essence = media_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    VIEWABLE_MEDIA_TYPES
        .iter()
        .find(|known| **known == essence)
        .copied()
}

/// What `bytes` begin as, by each viewable format's signature alone.
#[must_use]
pub fn sniff(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("image/jpeg")
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        None
    }
}

/// Whether an image recorded as `declared` and holding `bytes` may be shown
/// to a model, and what it is.
///
/// # Errors
///
/// Returns the [`ImageRefusal`] that says why not.
pub fn inspect(declared: &str, bytes: &[u8]) -> Result<ImageFacts, ImageRefusal> {
    let Some(media_type) = viewable(declared) else {
        return Err(ImageRefusal::NotViewable {
            media_type: declared.to_owned(),
        });
    };
    let size = bytes.len() as u64;
    if size > MAX_VIEW_BYTES {
        return Err(ImageRefusal::TooLarge { size });
    }
    let found = sniff(bytes);
    if found != Some(media_type) {
        return Err(ImageRefusal::NotWhatItSays {
            declared: media_type,
            found,
        });
    }
    let unreadable = || ImageRefusal::Unreadable { media_type };
    let (width, height) = match media_type {
        "image/png" => png(bytes),
        "image/jpeg" => jpeg(bytes),
        "image/gif" => gif(bytes)?,
        _ => webp(bytes)?,
    }
    .ok_or_else(unreadable)?;
    if width == 0 || height == 0 {
        return Err(unreadable());
    }
    if width > MAX_VIEW_SIDE || height > MAX_VIEW_SIDE {
        return Err(ImageRefusal::TooManyPixels { width, height });
    }
    Ok(ImageFacts {
        media_type,
        width,
        height,
    })
}

fn be16(bytes: &[u8], at: usize) -> Option<u32> {
    let pair = bytes.get(at..at + 2)?;
    Some(u32::from(u16::from_be_bytes([pair[0], pair[1]])))
}

fn le16(bytes: &[u8], at: usize) -> Option<u32> {
    let pair = bytes.get(at..at + 2)?;
    Some(u32::from(u16::from_le_bytes([pair[0], pair[1]])))
}

fn le24(bytes: &[u8], at: usize) -> Option<u32> {
    let three = bytes.get(at..at + 3)?;
    Some(u32::from(three[0]) | (u32::from(three[1]) << 8) | (u32::from(three[2]) << 16))
}

/// A PNG's size, from its first chunk, which must be its header.
fn png(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.get(12..16)? != b"IHDR" {
        return None;
    }
    let word = |at: usize| -> Option<u32> {
        let four = bytes.get(at..at + 4)?;
        Some(u32::from_be_bytes([four[0], four[1], four[2], four[3]]))
    };
    Some((word(16)?, word(20)?))
}

/// A JPEG's size, from the first start-of-frame segment before its scan.
fn jpeg(bytes: &[u8]) -> Option<(u32, u32)> {
    let mut at = 2;
    loop {
        if *bytes.get(at)? != 0xFF {
            return None;
        }
        // Fill bytes before a marker.
        while *bytes.get(at + 1)? == 0xFF {
            at += 1;
        }
        let marker = *bytes.get(at + 1)?;
        match marker {
            // Markers that stand alone, with no length.
            0x01 | 0xD0..=0xD8 => at += 2,
            // The scan or the end before any frame: no size to read.
            0xD9 | 0xDA => return None,
            // A start of frame, but the Huffman and arithmetic tables.
            0xC0..=0xCF if !matches!(marker, 0xC4 | 0xC8 | 0xCC) => {
                return Some((be16(bytes, at + 7)?, be16(bytes, at + 5)?));
            }
            _ => {
                let length = be16(bytes, at + 2)? as usize;
                if length < 2 {
                    return None;
                }
                at += 2 + length;
            }
        }
    }
}

/// A GIF's size, from its logical screen, refused when it holds more than
/// one image.
fn gif(bytes: &[u8]) -> Result<Option<(u32, u32)>, ImageRefusal> {
    let media_type = "image/gif";
    let unreadable = ImageRefusal::Unreadable { media_type };
    let size = match (le16(bytes, 6), le16(bytes, 8)) {
        (Some(width), Some(height)) => (width, height),
        _ => return Ok(None),
    };
    let packed = *bytes.get(10).ok_or(unreadable.clone())?;
    let table = |flags: u8| {
        if flags & 0x80 == 0 {
            0
        } else {
            3 * (1usize << ((flags & 0x07) + 1))
        }
    };
    let mut at = 13 + table(packed);
    // Each block's data, as sub-blocks ending at an empty one.
    let skip_blocks = |mut at: usize| -> Option<usize> {
        loop {
            let length = *bytes.get(at)? as usize;
            at += 1;
            if length == 0 {
                return Some(at);
            }
            at += length;
        }
    };
    let mut images = 0;
    loop {
        match bytes.get(at) {
            // The trailer, or a file cut short after an image: what was read
            // decides.
            Some(0x3B) | None if images > 0 => return Ok(Some(size)),
            Some(0x2C) => {
                images += 1;
                if images > 1 {
                    return Err(ImageRefusal::Animated { media_type });
                }
                let flags = *bytes.get(at + 9).ok_or(unreadable.clone())?;
                // The descriptor, its local table, and the code size.
                at += 10 + table(flags) + 1;
                at = skip_blocks(at).ok_or(unreadable.clone())?;
            }
            Some(0x21) => {
                at = skip_blocks(at + 2).ok_or(unreadable.clone())?;
            }
            _ => return Err(unreadable),
        }
    }
}

/// A WebP's size, from its first chunk, refused when it is animated.
fn webp(bytes: &[u8]) -> Result<Option<(u32, u32)>, ImageRefusal> {
    let media_type = "image/webp";
    let Some(chunk) = bytes.get(12..16) else {
        return Ok(None);
    };
    Ok(match chunk {
        b"VP8X" => {
            let flags = *bytes
                .get(20)
                .ok_or(ImageRefusal::Unreadable { media_type })?;
            if flags & 0x02 != 0 {
                return Err(ImageRefusal::Animated { media_type });
            }
            le24(bytes, 24)
                .zip(le24(bytes, 27))
                .map(|(width, height)| (width + 1, height + 1))
        }
        b"VP8L" => {
            if bytes.get(20) != Some(&0x2F) {
                return Ok(None);
            }
            bytes.get(21..25).map(|four| {
                let bits = u32::from_le_bytes([four[0], four[1], four[2], four[3]]);
                ((bits & 0x3FFF) + 1, ((bits >> 14) & 0x3FFF) + 1)
            })
        }
        b"VP8 " => {
            if bytes.get(23..26) != Some(&[0x9D, 0x01, 0x2A]) {
                return Ok(None);
            }
            le16(bytes, 26)
                .zip(le16(bytes, 28))
                .map(|(width, height)| (width & 0x3FFF, height & 0x3FFF))
        }
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A one-pixel PNG.
    pub(crate) const PNG: &[u8] = &[
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44,
        0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F,
        0x15, 0xC4, 0x89, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x44, 0x41, 0x54, 0x78, 0xDA, 0x63, 0x64,
        0xF8, 0xCF, 0x50, 0x0F, 0x00, 0x03, 0x86, 0x01, 0x80, 0x5A, 0x34, 0x7D, 0x6B, 0x00, 0x00,
        0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
    ];

    fn gif(frames: usize) -> Vec<u8> {
        let mut out = b"GIF89a".to_vec();
        out.extend_from_slice(&[3, 0, 2, 0, 0x80, 0, 0]);
        out.extend_from_slice(&[0, 0, 0, 255, 255, 255]);
        // A graphic control extension, as an animation has before each frame.
        for _ in 0..frames {
            out.extend_from_slice(&[0x21, 0xF9, 4, 0, 10, 0, 0, 0]);
            out.extend_from_slice(&[0x2C, 0, 0, 0, 0, 3, 0, 2, 0, 0]);
            out.extend_from_slice(&[2, 2, 0x44, 0x01, 0]);
        }
        out.push(0x3B);
        out
    }

    fn jpeg(width: u16, height: u16) -> Vec<u8> {
        let mut out = vec![0xFF, 0xD8];
        // An application segment, then a baseline frame.
        out.extend_from_slice(&[0xFF, 0xE0, 0, 4, b'J', b'F']);
        out.extend_from_slice(&[0xFF, 0xC0, 0, 11, 8]);
        out.extend_from_slice(&height.to_be_bytes());
        out.extend_from_slice(&width.to_be_bytes());
        out.extend_from_slice(&[1, 1, 0x11, 0]);
        out.extend_from_slice(&[0xFF, 0xDA, 0, 2, 0xFF, 0xD9]);
        out
    }

    fn webp_vp8x(width: u32, height: u32, animated: bool) -> Vec<u8> {
        let mut out = b"RIFF\0\0\0\0WEBPVP8X".to_vec();
        out.extend_from_slice(&10u32.to_le_bytes());
        out.push(if animated { 0x02 } else { 0 });
        out.extend_from_slice(&[0, 0, 0]);
        out.extend_from_slice(&(width - 1).to_le_bytes()[..3]);
        out.extend_from_slice(&(height - 1).to_le_bytes()[..3]);
        out
    }

    // An image is what its bytes are, read with its size.
    #[test]
    fn each_viewable_format_is_read_from_its_header() {
        assert_eq!(
            inspect("image/png", PNG),
            Ok(ImageFacts {
                media_type: "image/png",
                width: 1,
                height: 1
            })
        );
        assert_eq!(
            inspect("IMAGE/JPEG; q=1", &jpeg(640, 480)).map(|f| (f.width, f.height)),
            Ok((640, 480))
        );
        assert_eq!(
            inspect("image/gif", &gif(1)).map(|f| (f.width, f.height)),
            Ok((3, 2))
        );
        assert_eq!(
            inspect("image/webp", &webp_vp8x(300, 200, false)).map(|f| (f.width, f.height)),
            Ok((300, 200))
        );
    }

    // An SVG renamed as PNG is refused by its bytes, and SVG itself, which can
    // carry script, is never shown.
    #[test]
    fn an_svg_is_never_shown_however_it_is_recorded() {
        let svg = b"<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>";
        assert_eq!(
            inspect("image/png", svg),
            Err(ImageRefusal::NotWhatItSays {
                declared: "image/png",
                found: None
            })
        );
        assert!(matches!(
            inspect("image/svg+xml", svg),
            Err(ImageRefusal::NotViewable { .. })
        ));
        // A PNG recorded as a JPEG is not a JPEG either.
        assert_eq!(
            inspect("image/jpeg", PNG),
            Err(ImageRefusal::NotWhatItSays {
                declared: "image/jpeg",
                found: Some("image/png")
            })
        );
    }

    // Bounded in bytes and in pixels, and one frame.
    #[test]
    fn an_image_too_large_too_wide_or_animated_is_refused() {
        let mut big = PNG.to_vec();
        big.resize(usize::try_from(MAX_VIEW_BYTES).unwrap() + 1, 0);
        assert_eq!(
            inspect("image/png", &big),
            Err(ImageRefusal::TooLarge {
                size: MAX_VIEW_BYTES + 1
            })
        );
        assert_eq!(
            inspect("image/jpeg", &jpeg(9_000, 10)),
            Err(ImageRefusal::TooManyPixels {
                width: 9_000,
                height: 10
            })
        );
        assert_eq!(
            inspect("image/gif", &gif(2)),
            Err(ImageRefusal::Animated {
                media_type: "image/gif"
            })
        );
        assert_eq!(
            inspect("image/webp", &webp_vp8x(10, 10, true)),
            Err(ImageRefusal::Animated {
                media_type: "image/webp"
            })
        );
    }

    // A header cut short, or a frame with no size, is refused and never read
    // past its end.
    #[test]
    fn a_truncated_header_is_unreadable_and_never_panics() {
        for cut in 0..PNG.len() {
            let _ = inspect("image/png", &PNG[..cut]);
        }
        let whole = jpeg(10, 10);
        for cut in 0..whole.len() {
            let _ = inspect("image/jpeg", &whole[..cut]);
        }
        let whole = gif(1);
        for cut in 0..whole.len() {
            let _ = inspect("image/gif", &whole[..cut]);
        }
        let whole = webp_vp8x(5, 5, false);
        for cut in 0..whole.len() {
            let _ = inspect("image/webp", &whole[..cut]);
        }
        assert_eq!(
            inspect("image/png", &PNG[..20]),
            Err(ImageRefusal::Unreadable {
                media_type: "image/png"
            })
        );
    }
}
