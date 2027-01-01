//! Images scaled to what a model reads.
//!
//! Each model reads an image at most at a native size and downscales a
//! larger one itself, so an image past that size costs its excess bytes on
//! the call that carries it and on each attempt that carries it again (a
//! retry, a fallback, the call after a wait). And past twenty images in one
//! request Anthropic refuses any image past a stricter bound a side. So,
//! before an image leaves the host:
//!
//! - **Its target** ([`Target`]) is the smaller of its deployment's model's
//!   native long edge, where the model declares one
//!   (`ModelConstraints::image_long_edge`), and its provider's bound, where
//!   the request is past the provider's threshold. An image at or under its
//!   target is sent as its own bytes, unchanged.
//! - **The core's checks stand first** (`oath_core::image::inspect`: the
//!   media type from the bytes, [`MAX_VIEW_SIDE`](oath_core::image::MAX_VIEW_SIDE), the byte bounds): only an
//!   image they passed is decoded, and the decoder is held to
//!   [`MAX_VIEW_SIDE`](oath_core::image::MAX_VIEW_SIDE) a side before it decodes.
//! - **The memory bound is worked out from the header** before a pixel is
//!   allocated: everything decoding and scaling one image holds at once,
//!   the decoded pixels at their real depth, an 8-bit copy of them, the
//!   decoder's own working memory as the pinned decoder's sources show it
//!   for that header (a JPEG's coefficients, a GIF's index buffer, a WebP's
//!   planes, a PNG's rows), the scaled copy and its encoding, must come
//!   within [`MAX_DECODE_BYTES`], and what the decoder accounts itself is
//!   held to what that leaves (`Need`). An image the host does not decode, a
//!   lossless WebP, whose decoder's working memory its header does not bound,
//!   or one whose decoding and scaling cannot fit within the bound, is sent as
//!   its own bytes where only the native edge asks for a copy, and withheld
//!   where the provider's bound requires one.
//! - **Scaling** keeps the aspect, puts the longer side at the target and
//!   rounds the shorter to the nearest pixel, at least one; never up. A PNG,
//!   GIF or WebP becomes a PNG, a JPEG a JPEG at [`JPEG_QUALITY`]; the
//!   encoders' settings are fixed, so the copy is a function of the source
//!   bytes and the target alone, and a provider's prompt cache still
//!   matches it when its call is tried again and after a restart.
//! - **Once, not every call**: copies are kept in [`ScaledImages`], keyed by
//!   the source's SHA-256 and the target, at most [`CACHE_BYTES`].
//! - **Never on the executor**: an adapter's call prepares its images in
//!   `prepare_off_executor`, on tokio's blocking pool, and one image is
//!   decoded at a time in the process, so [`MAX_DECODE_BYTES`] bounds what
//!   the process's decoding and scaling hold, not each call's; the copies
//!   kept are bounded apart from it, by [`CACHE_BYTES`].
//! - **Fails closed**: an image that does not decode is withheld, a line in
//!   the host's words in its place saying why, and so is one the host does
//!   not decode where the provider's bound requires a copy.

use std::collections::HashMap;
use std::io::Cursor;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use image::{DynamicImage, ImageDecoder as _, ImageFormat, ImageReader, Limits, metadata};
use oath_core::ids::ArtifactId;
use oath_core::image::{MAX_CALL_IMAGE_BYTES, MAX_SOURCE_SIDE, MAX_VIEW_BYTES, Pixels, Region};
use sha2::{Digest as _, Sha256};

use crate::contract::{AttachmentContent, InferenceRequest};
use crate::error::{ErrorClass, ProviderError};

/// The most bytes decoding and scaling one image may hold at once.
///
/// **Provisional**: an 8,000 by 8,000 image at four bytes a pixel, the largest
/// the core admits ([`MAX_VIEW_SIDE`](oath_core::image::MAX_VIEW_SIDE)) in the widest colour the four formats
/// ordinarily decode to.
///
/// It is computed from the header before a pixel is allocated, as the largest
/// of what each step holds: decoding, the decoded pixels at their real depth
/// with the decoder's working memory its header implies; converting, those
/// pixels with their 8-bit copy where they are sixteen bits; scaling, the 8-bit
/// pixels with the scaled copy; and finishing, the scaled copy, a turned copy
/// of it and its encoding. What the decoder accounts itself (a GIF's frame
/// buffer, a PNG's chunks) is held to what decoding leaves, given it as its
/// `Limits`, as `ImageReader::decode` gives it. So an image near the side bound
/// in its widest colour, whose pixels alone are nearly all of it, is scaled
/// only where its decoder's memory and its copy fit beside them, and an image
/// whose pixels need more, a sixteen-bit RGBA PNG past about 4,700 pixels
/// square (eight bytes a pixel and four more for its copy), is not decoded: it
/// is sent as its own bytes where only the native edge asks for a copy and
/// withheld where the provider's bound requires one.
pub const MAX_DECODE_BYTES: u64 = 256 * 1024 * 1024;

/// What a decoder's and an encoder's small state is reserved at, beside
/// the buffers its format's working memory names: tables, palettes, a
/// reader's buffer, a compressor's window. **Provisional**: well past what
/// the pinned `png`, `zune-jpeg`, `gif`, `image-webp` and `flate2` allocate
/// apart from their image-sized buffers, as their sources read.
const SMALL_STATE: u64 = 1024 * 1024;

/// What finishing a copy holds beyond five times its pixels: the copy as
/// written, at most [`MAX_VIEW_BYTES`] (`Capped`), its growth and its move
/// into the kept copy, and the encoders' state. **Provisional**, as
/// [`SMALL_STATE`] is.
const FINISH_STATE: u64 = 16 * 1024 * 1024;

/// What a lossy WebP's decoder allocates for its data partitions before
/// their bytes are read: each partition's buffer at the size its header
/// gives, the first at most nineteen bits of size and the others
/// twenty-four, one of which may be refused only once allocated
/// (`image-webp` 0.2's `vp8.rs`).
const VP8_PARTITION_AHEAD: u64 = (1 << 24) + (1 << 19);

/// The quality a scaled JPEG is encoded at, of 100.
///
/// **Provisional**: a photograph re-encoded as PNG grows several times, so a
/// JPEG stays a JPEG; and the provider warns that heavy compression hurts what
/// a model reads, so the quality is high.
pub const JPEG_QUALITY: u8 = 90;

/// The most bytes of scaled copies [`ScaledImages::shared`] keeps.
///
/// **Provisional**: twenty images at about three megabytes, the most a copy may
/// be ([`MAX_VIEW_BYTES`]), with room; a copy past it is scaled again when next
/// sent, giving the same bytes.
pub const CACHE_BYTES: usize = 64 * 1024 * 1024;

/// What a kept entry costs beyond its bytes, so the refusals kept beside
/// the copies are bounded too. **Provisional**: about what an entry's key,
/// its reason and the map's own slot hold.
const ENTRY_COST: usize = 256;

/// What the images of one call are scaled to.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Target {
    /// The model's native long edge, where its model declares one.
    pub native: Option<u32>,
    /// The provider's bound on a side for this request, where the request
    /// is past its threshold: a side the provider refuses past, where the
    /// native edge is only what the model reads at.
    pub bound: Option<u32>,
    /// The most squares, of so many pixels a side, an image may cover, past
    /// which the provider refuses it.
    pub squares: Option<Squares>,
    /// Whether the provider takes no GIF, each then sent as a PNG of its first
    /// frame, at its own size where nothing makes it smaller.
    pub no_gif: bool,
}

/// A bound a provider sets on an image by the squares it covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Squares {
    /// A square's side, in pixels.
    pub side: u32,
    /// The most of them.
    pub most: u64,
}

impl Target {
    /// The longest side an image of the call is sent at, where any is set.
    #[must_use]
    pub fn side(self) -> Option<u32> {
        match (self.native, self.bound) {
            (Some(native), Some(bound)) => Some(native.min(bound)),
            (one, None) | (None, one) => one,
        }
    }

    /// The longer side an image of `pixels` is sent at, where it is past what
    /// the call may carry: its own side bounds, and the largest at which it
    /// covers no more squares than the provider takes.
    #[must_use]
    pub fn side_for(self, pixels: Pixels) -> Option<u32> {
        let long = pixels.width.max(pixels.height);
        let mut side = self.side().unwrap_or(long).min(long);
        if let Some(squares) = self.squares {
            loop {
                let (width, height) =
                    scaled_size(pixels.width, pixels.height, side).unwrap_or(pixels.into());
                let covered = Pixels { width, height }.patches(squares.side);
                if covered <= squares.most || side <= 1 {
                    break;
                }
                // About where it would fit, and always smaller: its area is what
                // the squares count.
                let fits = u64::from(side).pow(2) * squares.most / covered;
                side = u32::try_from(fits.isqrt())
                    .unwrap_or(side)
                    .clamp(1, side - 1);
            }
        }
        (side < long).then_some(side)
    }

    /// The longer side an image of `media_type` is written again at, where it is
    /// not sent as it is: smaller, or, for one its provider does not take, as it
    /// is but in another form.
    fn rewritten(self, media_type: &str, pixels: Pixels) -> Option<u32> {
        self.side_for(pixels).or_else(|| {
            (self.no_gif && media_type == "image/gif").then(|| pixels.width.max(pixels.height))
        })
    }

    /// Whether the provider refuses an image of `pixels` as it is, rather than
    /// only reading it smaller.
    fn refuses(self, pixels: Pixels) -> bool {
        self.bound
            .is_some_and(|bound| pixels.width.max(pixels.height) > bound)
            || self
                .squares
                .is_some_and(|squares| pixels.patches(squares.side) > squares.most)
    }

    /// An image of `pixels` as the call carries it.
    #[must_use]
    pub fn sent(self, pixels: Pixels) -> Pixels {
        self.side_for(pixels)
            .and_then(|side| scaled_size(pixels.width, pixels.height, side))
            .map_or(pixels, |(width, height)| Pixels { width, height })
    }
}

/// A scaled copy of an image.
///
/// `Debug` is written by hand: it says how many bytes, never what they are.
#[derive(Clone, PartialEq, Eq)]
pub struct Scaled {
    /// Its media type: PNG for a PNG, GIF or WebP source, JPEG for a JPEG.
    pub media_type: &'static str,
    /// Its bytes.
    pub bytes: Arc<[u8]>,
    /// Its width in pixels.
    pub width: u32,
    /// Its height in pixels.
    pub height: u32,
}

impl std::fmt::Debug for Scaled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Scaled")
            .field("media_type", &self.media_type)
            .field("bytes", &self.bytes.len())
            .field("width", &self.width)
            .field("height", &self.height)
            .finish()
    }
}

/// Why an image could not be scaled, in the host's words.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unscalable {
    /// It does not decode, or not within the host's bounds, for the reason
    /// given.
    #[error("{0}")]
    Refused(String),
    /// Its copy at the side asked, of that many pixels, passes
    /// [`MAX_VIEW_BYTES`]: never sent as itself, so it was not written
    /// whole.
    #[error("its copy scaled to {0} pixels passes the {max} bytes an image shown to a model may be", max = MAX_VIEW_BYTES)]
    PastViewBytes(u32),
    /// It is a WebP holding a lossless stream, its image's or its
    /// alpha's, whose decoder's memory its header does not bound: never
    /// decoded, sent as its own bytes where only the native edge asks for
    /// a copy and withheld where the provider's bound requires one.
    #[error("it is a lossless WebP, or its alpha is, which the host never decodes")]
    Lossless,
    /// Decoding and scaling it cannot fit within [`MAX_DECODE_BYTES`], as
    /// its header shows before its decoder is given a pixel, or as its
    /// decoder finds before it allocates past what it was left, for the
    /// reason given: never decoded, sent as its own bytes where only the
    /// native edge asks for a copy and withheld where the provider's bound
    /// requires one.
    #[error("{0}")]
    PastDecodeBound(String),
}

fn refusal(why: impl Into<String>) -> Unscalable {
    Unscalable::Refused(why.into())
}

/// The width and height an image of `width` by `height` is scaled to for a
/// longer side of `side`: the aspect kept, the shorter side rounded to the
/// nearest pixel and at least one. `None` where the image is at or under
/// `side`, which is never scaled up.
#[must_use]
pub fn scaled_size(width: u32, height: u32, side: u32) -> Option<(u32, u32)> {
    let (long, short) = (width.max(height), width.min(height));
    if long <= side || side == 0 {
        return None;
    }
    // Rounded to the nearest: (short * side + long / 2) / long, in u64 so
    // no product of two sides overflows.
    let shorter = (u64::from(short) * u64::from(side) + u64::from(long) / 2) / u64::from(long);
    let shorter = u32::try_from(shorter).unwrap_or(side).clamp(1, side);
    Some(if width >= height {
        (side, shorter)
    } else {
        (shorter, side)
    })
}

/// `bytes`, an image of `media_type` the core's checks passed, scaled to a
/// longer side of `side`.
///
/// # Errors
///
/// Returns [`Unscalable`] where its header cannot be read as its decoder
/// reads it or gives a decoder whose memory it does not bound, decoding and
/// scaling it would hold more than [`MAX_DECODE_BYTES`], the decoder
/// refuses it within its bounds, it does not decode, it is not past `side`,
/// or its copy passes [`MAX_VIEW_BYTES`] or cannot be encoded; never a
/// panic, which is caught and told as a failure.
pub fn scale(media_type: &'static str, bytes: &[u8], side: u32) -> Result<Scaled, Unscalable> {
    contained(|| decode_and_scale(media_type, bytes, side, None))
}

/// The sides a copy is tried at, the longest first, until one holds no more than an
/// image shown to a model may.
///
/// **Provisional**: more than any model reads at, then what the largest and the
/// smallest of them do.
const COPY_SIDES: [u32; 4] = [4_096, 2_576, 2_000, 1_568];

/// A copy of `bytes`, an image of `media_type` that [`oath_core::image::inspect_source`]
/// passed, that a model may be shown: of the whole of it, or of `region`; as large as a
/// copy may be, and never larger than the part is.
///
/// # Errors
///
/// As [`scale`].
pub fn copy(
    media_type: &'static str,
    bytes: &[u8],
    region: Option<Region>,
) -> Result<Scaled, Unscalable> {
    let mut why = refusal("no copy of it can be made");
    for side in COPY_SIDES {
        match contained(|| decode_and_scale(media_type, bytes, side, Some(region))) {
            Err(past @ (Unscalable::PastViewBytes(_) | Unscalable::PastDecodeBound(_))) => {
                why = past;
            }
            other => return other,
        }
    }
    Err(why)
}

/// `region` of an image as it is stored, `turn` being how it is shown: a file may
/// hold its picture on its side, and say so.
fn as_stored(region: Region, turn: metadata::Orientation) -> Region {
    use metadata::Orientation as O;
    let Region {
        left,
        top,
        width,
        height,
    } = region;
    let (right, below) = (1_000 - left - width, 1_000 - top - height);
    let of = |left, top, width, height| Region {
        left,
        top,
        width,
        height,
    };
    match turn {
        O::NoTransforms => region,
        O::Rotate90 => of(top, right, height, width),
        O::Rotate180 => of(right, below, width, height),
        O::Rotate270 => of(below, left, height, width),
        O::FlipHorizontal => of(right, top, width, height),
        O::FlipVertical => of(left, below, width, height),
        O::Rotate90FlipH => of(top, left, height, width),
        O::Rotate270FlipH => of(below, right, height, width),
    }
}

/// `region` in the pixels of an image of `width` by `height`: its left, its top, its
/// width and its height, at least one each.
fn in_pixels(region: Region, (width, height): (u32, u32)) -> (u32, u32, u32, u32) {
    let part = |of: u32, thousandths: u16| {
        u32::try_from(u64::from(of) * u64::from(thousandths) / 1_000).unwrap_or(of)
    };
    let (left, top) = (part(width, region.left), part(height, region.top));
    (
        left.min(width - 1),
        top.min(height - 1),
        part(width, region.width).clamp(1, width - left.min(width - 1)),
        part(height, region.height).clamp(1, height - top.min(height - 1)),
    )
}

/// `work`, a panic in it caught and told as the image's failure, so a fault
/// in a decoder withholds one image rather than ending the host's call.
fn contained<T>(work: impl FnOnce() -> Result<T, Unscalable>) -> Result<T, Unscalable> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(work))
        .unwrap_or_else(|_| Err(refusal("its decoder failed")))
}

/// The decoder's bounds, set before it reads a pixel: the side, and `left`
/// bytes for what it accounts against its `Limits` itself.
fn limits(left: u64) -> Limits {
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_SOURCE_SIDE);
    limits.max_image_height = Some(MAX_SOURCE_SIDE);
    limits.max_alloc = Some(left);
    limits
}

fn slice(bytes: &[u8], at: usize, len: usize) -> Option<&[u8]> {
    bytes.get(at..at.checked_add(len)?)
}

fn be16(bytes: &[u8], at: usize) -> Option<u32> {
    slice(bytes, at, 2).map(|b| u32::from(u16::from_be_bytes([b[0], b[1]])))
}

fn be32(bytes: &[u8], at: usize) -> Option<u32> {
    slice(bytes, at, 4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

fn le16(bytes: &[u8], at: usize) -> Option<u32> {
    slice(bytes, at, 2).map(|b| u32::from(u16::from_le_bytes([b[0], b[1]])))
}

fn le24(bytes: &[u8], at: usize) -> Option<u32> {
    slice(bytes, at, 3).map(|b| u32::from(b[0]) | (u32::from(b[1]) << 8) | (u32::from(b[2]) << 16))
}

fn le32(bytes: &[u8], at: usize) -> Option<u32> {
    slice(bytes, at, 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// What a header says that its decoder's working memory follows from, read
/// before a decoder is made, as the pinned decoder reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Header {
    /// A PNG: its bit depth and colour type, and whether a `tRNS` chunk
    /// before its image data adds an alpha channel.
    Png {
        width: u32,
        height: u32,
        depth: u8,
        colour: u8,
        transparency: bool,
    },
    /// A JPEG's frame: each component's horizontal and vertical sampling
    /// factors, and whether its decoder holds every block's coefficients
    /// at once, as it does for a progressive frame and for a frame whose
    /// first scan lacks a component.
    Jpeg {
        width: u32,
        height: u32,
        sampling: Vec<(u32, u32)>,
        whole: bool,
    },
    /// A GIF's logical screen.
    Gif { width: u32, height: u32 },
    /// A lossy WebP, and whether it carries alpha.
    WebP {
        width: u32,
        height: u32,
        alpha: bool,
    },
}

impl Header {
    /// `bytes`' header, an image of `format`.
    fn read(format: ImageFormat, bytes: &[u8]) -> Result<Self, Unscalable> {
        let unread = || refusal("its header cannot be read as its decoder reads it");
        match format {
            ImageFormat::Png => png_header(bytes).ok_or_else(unread),
            ImageFormat::Jpeg => jpeg_header(bytes).ok_or_else(unread),
            ImageFormat::Gif => gif_header(bytes).ok_or_else(unread),
            _ => webp_header(bytes),
        }
    }

    fn size(&self) -> (u32, u32) {
        match self {
            Self::Png { width, height, .. }
            | Self::Jpeg { width, height, .. }
            | Self::Gif { width, height }
            | Self::WebP { width, height, .. } => (*width, *height),
        }
    }

    fn pixels(&self) -> u64 {
        let (width, height) = self.size();
        u64::from(width) * u64::from(height)
    }

    /// The most bytes its decoded pixels may take, the colour its header
    /// leaves open assumed at its widest.
    fn output_at_most(&self) -> u64 {
        let bytes_a_pixel: u64 = match self {
            Self::Png {
                depth,
                colour,
                transparency,
                ..
            } => {
                // `png`'s `EXPAND`: a palette becomes RGB, a `tRNS` adds
                // alpha, sixteen bits stay sixteen.
                let channels = match (colour, transparency) {
                    (0, false) => 1,
                    (0, true) | (4, _) => 2,
                    (2 | 3, false) => 3,
                    _ => 4,
                };
                if *depth == 16 && *colour != 3 {
                    channels * 2
                } else {
                    channels
                }
            }
            Self::Jpeg { sampling, .. } if sampling.len() == 1 => 1,
            Self::Jpeg { .. } | Self::Gif { .. } => 4,
            Self::WebP { alpha, .. } => {
                if *alpha {
                    4
                } else {
                    3
                }
            }
        };
        self.pixels().saturating_mul(bytes_a_pixel)
    }

    /// What its decoder holds while it decodes an input of `input` bytes,
    /// beside its output and what it accounts against its `Limits`.
    fn working(&self, input: u64) -> u64 {
        let pixels = self.pixels();
        let held = match self {
            // `png` 0.18: the unfiltering buffer, which keeps a few rows and
            // the inflater's window, a previous and a scratch row, and an
            // output line, each at most a row of eight bytes a pixel and its
            // filter byte: thirty-two such rows, **Provisional**, generous to
            // what its source holds. Its chunks are accounted against its own
            // budget, given when it is made.
            Self::Png { width, .. } => 32 * (u64::from(*width) * 8 + 1),
            // `gif` 0.14 decodes a frame's indices, a byte a pixel, into a
            // buffer of its own before it expands them: a frame the size of
            // the screen is counted here, and one of another size has its
            // frame buffer accounted by `image` against what is left, its
            // indices a quarter of that (`decoders_share`). Its metadata is
            // at most the input, twice.
            Self::Gif { .. } => pixels.saturating_add(input.saturating_mul(2)),
            Self::Jpeg {
                width,
                height,
                sampling,
                whole,
            } => jpeg_working(*width, *height, sampling, *whole, input),
            // `image-webp` 0.2: the Y, U and V planes in whole macroblocks,
            // an uncompressed alpha plane, the partitions allocated ahead of
            // their bytes, and the input read whole and copied, and its EXIF.
            Self::WebP {
                width,
                height,
                alpha,
            } => {
                let padded =
                    u64::from(width.div_ceil(16)) * 16 * u64::from(height.div_ceil(16)) * 16;
                let planes = padded + padded / 2;
                let plane = if *alpha { pixels } else { 0 };
                planes + plane + input.saturating_mul(3) + VP8_PARTITION_AHEAD
            }
        };
        held.saturating_add(SMALL_STATE)
    }

    /// What its decoder may account against its `Limits` itself, of `left`
    /// bytes the rest of decoding leaves: all of it, but for a GIF, whose
    /// frame buffer `image` accounts and whose indices, a quarter of that
    /// frame buffer's bytes, it does not: four fifths, so the two together
    /// stay within `left`.
    fn decoders_share(&self, left: u64) -> u64 {
        match self {
            Self::Gif { .. } => left / 5 * 4,
            _ => left,
        }
    }
}

/// What `zune-jpeg` 0.5 holds decoding a frame of `width` by `height` whose
/// components are sampled at `sampling`, where `whole` every block's
/// coefficients at once, as its sources read: the input copied and the
/// header data it copies again, at most four times the input
/// (**Provisional**, generous to what its sources show); for each
/// component a row of blocks with its upsampling rows, at most sixty-four
/// bytes a column of its stride for each of its vertical factor, its
/// upsampling ratio and one more; and, where `whole`, two bytes for each
/// of every block's sixty-four coefficients.
fn jpeg_working(width: u32, height: u32, sampling: &[(u32, u32)], whole: bool, input: u64) -> u64 {
    let h_max = sampling.iter().map(|s| s.0).max().unwrap_or(1);
    let v_max = sampling.iter().map(|s| s.1).max().unwrap_or(1);
    let mcu_x = u64::from(width.div_ceil(8 * h_max));
    let mcu_y = u64::from(height.div_ceil(8 * v_max));
    let mut held = input.saturating_mul(4);
    for &(h, v) in sampling {
        let (h64, v64) = (u64::from(h), u64::from(v));
        let stride = h64 * mcu_x * 8;
        let ratio = u64::from((h_max / h) * (v_max / v));
        held = held.saturating_add(64 * stride * (v64 + ratio + 1));
        if whole {
            held = held.saturating_add(128 * (mcu_x * h64) * (mcu_y * v64));
        }
    }
    held
}

/// A PNG's header, as `png` 0.18 reads it up to its image data.
fn png_header(bytes: &[u8]) -> Option<Header> {
    if slice(bytes, 12, 4)? != b"IHDR" {
        return None;
    }
    let (width, height) = (be32(bytes, 16)?, be32(bytes, 20)?);
    let (depth, colour) = (*bytes.get(24)?, *bytes.get(25)?);
    if !matches!(depth, 1 | 2 | 4 | 8 | 16) || !matches!(colour, 0 | 2 | 3 | 4 | 6) {
        return None;
    }
    // A `tRNS` before the image data adds an alpha channel. Chunks that
    // cannot be walked to the image data are read as holding one, so the
    // output is never understated.
    let mut at: usize = 8;
    let transparency = loop {
        let (Some(length), Some(kind)) = (be32(bytes, at), slice(bytes, at + 4, 4)) else {
            break true;
        };
        match kind {
            b"tRNS" => break true,
            b"IDAT" => break false,
            _ => {}
        }
        match usize::try_from(length)
            .ok()
            .and_then(|length| at.checked_add(12)?.checked_add(length))
        {
            Some(next) => at = next,
            None => break true,
        }
    };
    Some(Header::Png {
        width,
        height,
        depth,
        colour,
        transparency,
    })
}

/// A JPEG's frame and first scan, found as `zune-jpeg` 0.5 finds them: a
/// byte at a time after the start of image, `0xFF` and then any byte but a
/// fill byte or a stuffed zero naming a marker, each marker's segment
/// passed by its length but for the frame's, which it reads, and the
/// scan's, where it stops. A second frame, an end before the scan and the
/// markers it refuses are refused here too.
fn jpeg_header(bytes: &[u8]) -> Option<Header> {
    let mut at: usize = 2;
    let mut last = 0u8;
    // The frame, `whole` where it is progressive, until its first scan.
    let mut frame: Option<Header> = None;
    loop {
        let mut marker = *bytes.get(at)?;
        at += 1;
        if (marker == 0xFF || marker == 0) && last == 0xFF {
            while marker == 0xFF || marker == 0 {
                last = marker;
                marker = *bytes.get(at)?;
                at += 1;
            }
        }
        if last == 0xFF {
            let length = usize::try_from(be16(bytes, at)?).ok()?;
            match marker {
                0xC0..=0xC2 => {
                    if frame.is_some() || *bytes.get(at + 2)? != 8 {
                        return None;
                    }
                    let count = usize::from(*bytes.get(at + 7)?);
                    if count == 0 || count > 4 || length != 8 + 3 * count {
                        return None;
                    }
                    let mut sampling = Vec::with_capacity(count);
                    for component in 0..count {
                        let factors = *bytes.get(at + 8 + 3 * component + 1)?;
                        let (h, v) = (u32::from(factors >> 4), u32::from(factors & 0x0F));
                        if !matches!(h, 1 | 2 | 4) || !(1..=4).contains(&v) {
                            return None;
                        }
                        sampling.push((h, v));
                    }
                    frame = Some(Header::Jpeg {
                        width: be16(bytes, at + 5)?,
                        height: be16(bytes, at + 3)?,
                        sampling,
                        whole: marker == 0xC2,
                    });
                }
                0xDA => {
                    let Some(Header::Jpeg {
                        width,
                        height,
                        sampling,
                        whole: progressive,
                    }) = frame
                    else {
                        return None;
                    };
                    let scanned = usize::from(*bytes.get(at + 2)?);
                    let whole = progressive || scanned < sampling.len();
                    return Some(Header::Jpeg {
                        width,
                        height,
                        sampling,
                        whole,
                    });
                }
                // An end, or what it does not decode, before the scan.
                0xD9 | 0xCC | 0xDC => return None,
                _ => {}
            }
            if length < 2 {
                return None;
            }
            at = at.checked_add(length)?;
        }
        last = marker;
    }
}

/// A GIF's logical screen.
fn gif_header(bytes: &[u8]) -> Option<Header> {
    Some(Header::Gif {
        width: le16(bytes, 6)?,
        height: le16(bytes, 8)?,
    })
}

/// A lossy WebP's canvas and alpha, its chunks walked as `image-webp` 0.2
/// walks them. A lossless stream, an image's or its alpha's, is refused
/// wherever it is, as [`Unscalable::Lossless`]: its decoder builds as many
/// Huffman code groups as its entropy-coded data names, up to 65,536 of
/// five codes each, which no header bounds. A chunk passing the end is refused too, since its decoder
/// allocates what a chunk says it holds before it reads it.
fn webp_header(bytes: &[u8]) -> Result<Header, Unscalable> {
    let unread = || refusal("its header cannot be read as its decoder reads it");
    let lossless = || Unscalable::Lossless;
    let past_end = || refusal("a chunk of it passes its end");
    // The chunk at `at`, its kind and its size, where one begins there.
    let chunk = |at: usize| -> Result<Option<(&[u8], usize)>, Unscalable> {
        let (Some(kind), Some(size)) = (slice(bytes, at, 4), le32(bytes, at + 4)) else {
            return Ok(None);
        };
        let size = usize::try_from(size).map_err(|_| past_end())?;
        match at.checked_add(8).and_then(|start| start.checked_add(size)) {
            Some(end) if end <= bytes.len() => Ok(Some((kind, size))),
            _ => Err(past_end()),
        }
    };
    let next = |at: usize, size: usize| at + 8 + size + (size & 1);
    // An alpha chunk's compression, from its first byte: nought is none.
    let compressed = |at: usize| bytes.get(at + 8).map(|info| info & 0x03 != 0);
    let riff = usize::try_from(le32(bytes, 4).ok_or_else(unread)?).map_err(|_| unread())?;
    let Some((first, size)) = chunk(12)? else {
        return Err(unread());
    };
    match first {
        b"VP8 " => {
            let (width, height) = vp8_size(bytes, 20).ok_or_else(unread)?;
            Ok(Header::WebP {
                width,
                height,
                alpha: false,
            })
        }
        b"VP8X" => {
            let flags = *bytes.get(20).ok_or_else(unread)?;
            if flags & 0x02 != 0 {
                return Err(refusal("it is animated"));
            }
            let width = le24(bytes, 24).ok_or_else(unread)? + 1;
            let height = le24(bytes, 27).ok_or_else(unread)? + 1;
            let alpha = flags & 0x10 != 0;
            let mut image = None;
            let mut at = next(12, size);
            let end = at + riff.saturating_sub(12);
            // Its decoder's walk ends where the bytes do.
            while at < end {
                let Some((kind, size)) = chunk(at)? else {
                    break;
                };
                match kind {
                    b"VP8L" => return Err(lossless()),
                    b"ALPH" if compressed(at).ok_or_else(unread)? => return Err(lossless()),
                    b"VP8 " if image.is_none() => {
                        image = Some(vp8_size(bytes, at + 8).ok_or_else(unread)?);
                    }
                    // A frame's chunks, which its decoder may take as the
                    // image's where the image lacks one.
                    b"ANMF" => {
                        let (mut inner, close) = (at + 8 + 16, at + 8 + size);
                        while inner + 8 <= close {
                            let Some((kind, size)) = chunk(inner)? else {
                                break;
                            };
                            if kind == b"VP8L"
                                || (kind == b"ALPH" && compressed(inner).ok_or_else(unread)?)
                            {
                                return Err(lossless());
                            }
                            inner = next(inner, size);
                        }
                    }
                    _ => {}
                }
                at = next(at, size);
            }
            if image != Some((width, height)) {
                return Err(refusal("its image data is not the size of its canvas"));
            }
            Ok(Header::WebP {
                width,
                height,
                alpha,
            })
        }
        b"VP8L" => Err(lossless()),
        _ => Err(unread()),
    }
}

/// The size a VP8 key frame at `at` gives, as its decoder reads it.
fn vp8_size(bytes: &[u8], at: usize) -> Option<(u32, u32)> {
    let key_frame = bytes.get(at)? & 1 == 0;
    if !key_frame || slice(bytes, at + 3, 3)? != [0x9D, 0x01, 0x2A] {
        return None;
    }
    let (width, height) = (le16(bytes, at + 6)? & 0x3FFF, le16(bytes, at + 8)? & 0x3FFF);
    (width > 0 && height > 0).then_some((width, height))
}

/// What decoding and scaling one image holds: what decoding holds beside what
/// its decoder accounts itself, and the most any step holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Need {
    decoding: u64,
    most: u64,
}

impl Need {
    /// For `header`'s image of `input` bytes, decoded to `output` bytes in
    /// `colour` and scaled to `scaled`.
    fn of(
        header: &Header,
        input: u64,
        output: u64,
        colour: image::ColorType,
        scaled: (u32, u32),
    ) -> Self {
        let channels = u64::from(colour.channel_count());
        // Sixteen bits a channel are copied to eight while they are held;
        // eight bits are moved, not copied.
        let copy = if colour.bytes_per_pixel() == colour.channel_count() {
            0
        } else {
            header.pixels().saturating_mul(channels)
        };
        let copied = u64::from(scaled.0) * u64::from(scaled.1) * channels;
        let decoding = output.saturating_add(header.working(input));
        let converting = output.saturating_add(copy);
        let scaling = (if copy > 0 { copy } else { output }).saturating_add(copied);
        // The scaled copy; a turned copy of it, or a PNG's compressed
        // stream, at most its rows stored with deflate's framing, counted
        // three times for a vector's growth; and `FINISH_STATE`.
        let finishing = copied.saturating_mul(5).saturating_add(FINISH_STATE);
        Self {
            decoding,
            most: decoding.max(converting).max(scaling).max(finishing),
        }
    }
}

/// One image decoded at a time in the process: [`MAX_DECODE_BYTES`] is
/// then the most the decoding and scaling hold at once, however many calls
/// prepare images together.
static DECODING: Mutex<()> = Mutex::new(());

#[cfg(test)]
static DECODES_AT_ONCE: (
    std::sync::atomic::AtomicUsize,
    std::sync::atomic::AtomicUsize,
) = (
    std::sync::atomic::AtomicUsize::new(0),
    std::sync::atomic::AtomicUsize::new(0),
);

#[cfg(test)]
thread_local! {
    /// The threads an image was decoded on, for the test that no worker of
    /// the async executor decodes.
    static DECODED_HERE: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn decode_and_scale(
    media_type: &'static str,
    bytes: &[u8],
    side: u32,
    part: Option<Option<Region>>,
) -> Result<Scaled, Unscalable> {
    let refused = |e: image::ImageError| match e {
        image::ImageError::Limits(limit) => Unscalable::PastDecodeBound(format!(
            "it passes the bounds the host decodes an image within ({MAX_SOURCE_SIDE} pixels a \
             side, {MAX_DECODE_BYTES} bytes at once): {limit}"
        )),
        other => refusal(format!("it does not decode: {other}")),
    };
    let past = |held: u64| {
        Unscalable::PastDecodeBound(format!(
            "its pixels would take {held} bytes to decode and scale, past the \
             {MAX_DECODE_BYTES} the host decodes an image within"
        ))
    };
    let format = match media_type {
        "image/png" => ImageFormat::Png,
        "image/jpeg" => ImageFormat::Jpeg,
        "image/gif" => ImageFormat::Gif,
        "image/webp" => ImageFormat::WebP,
        other => return Err(refusal(format!("{other} is not an image the host scales"))),
    };
    let header = Header::read(format, bytes)?;
    let (width, height) = header.size();
    // A GIF may be asked for at its own size, for the form of its copy, and a part of
    // an image, or a copy to show in its place, at no more than its own.
    let whole = Region {
        left: 0,
        top: 0,
        width: 1_000,
        height: 1_000,
    };
    let sized = |region: Region| {
        let (_, _, width, height) = in_pixels(region, (width, height));
        scaled_size(width, height, side).unwrap_or((width, height))
    };
    let same = (format == ImageFormat::Gif && side == width.max(height)).then_some((width, height));
    // The largest it can come to, however the file says it is turned: bounded by it.
    let asked = part.map(|region| {
        let region = region.unwrap_or(whole);
        let across = Region {
            left: region.top,
            top: region.left,
            width: region.height,
            height: region.width,
        };
        let (one, other) = (sized(region), sized(across));
        (one.0.max(other.0), one.1.max(other.1))
    });
    let Some(scaled) = asked.or_else(|| scaled_size(width, height, side)).or(same) else {
        return Err(refusal(format!(
            "it is not past {side} pixels as its header gives it"
        )));
    };
    let input = bytes.len() as u64;
    let _one_at_a_time = DECODING.lock().unwrap_or_else(PoisonError::into_inner);
    #[cfg(test)]
    let _counted = {
        use std::sync::atomic::Ordering;
        let now = DECODES_AT_ONCE.0.fetch_add(1, Ordering::SeqCst) + 1;
        DECODES_AT_ONCE.1.fetch_max(now, Ordering::SeqCst);
        DECODED_HERE.with(|count| count.set(count.get() + 1));
        Decrement
    };
    // `png` takes its own budget when its decoder is made, so it is given
    // then what its pixels at most and its rows leave; the others are given
    // theirs once their decoder has said what they decode to.
    let before = match header {
        Header::Png { .. } => header
            .output_at_most()
            .saturating_add(header.working(input)),
        _ => 0,
    };
    if before > MAX_DECODE_BYTES {
        return Err(past(before));
    }
    let mut reader = ImageReader::with_format(Cursor::new(bytes), format);
    reader.limits(limits(MAX_DECODE_BYTES - before));
    let mut decoder = reader.into_decoder().map_err(refused)?;
    let output = decoder.total_bytes();
    if decoder.dimensions() != (width, height) || output > header.output_at_most() {
        return Err(refusal(
            "its decoder reads it otherwise than its header gives it",
        ));
    }
    // Every allocation of every step reserved before a pixel is: what
    // decoding holds, and what the decoder accounts itself held to what
    // that leaves, as `ImageReader::decode` holds it.
    let need = Need::of(&header, input, output, decoder.color_type(), scaled);
    if need.most > MAX_DECODE_BYTES {
        return Err(past(need.most));
    }
    decoder
        .set_limits(limits(
            header.decoders_share(MAX_DECODE_BYTES - need.decoding),
        ))
        .map_err(refused)?;
    let orientation = decoder
        .orientation()
        .unwrap_or(metadata::Orientation::NoTransforms);
    let decoded = DynamicImage::from_decoder(decoder).map_err(refused)?;
    if (decoded.width(), decoded.height()) != (width, height) {
        return Err(refusal("it decodes at a size its header does not give"));
    }
    // The part of it to be shown, as it is stored: read where it stands, not copied out
    // of it first.
    let (from, (width, height)) = match part {
        Some(region) => {
            let region = region.map_or(whole, |region| as_stored(region, orientation));
            (in_pixels(region, (width, height)), sized(region))
        }
        None => ((0, 0, width, height), scaled),
    };
    // Area averaging, not Lanczos3: `imageops::resize` holds a buffer of
    // sixteen bytes a pixel, the source's width by the target's height,
    // which for an 8,000 pixel square scaled to 3,000 is past the decode
    // bound itself; `thumbnail` writes straight into the scaled image, and
    // averaging every source pixel into one is a sound filter for scaling
    // down, the only way this scales.
    let color = decoded.color();
    let mut small = match (color.has_color(), color.has_alpha()) {
        (false, false) => {
            DynamicImage::ImageLuma8(averaged(&decoded.into_luma8(), from, width, height))
        }
        (false, true) => {
            DynamicImage::ImageLumaA8(averaged(&decoded.into_luma_alpha8(), from, width, height))
        }
        (true, false) => {
            DynamicImage::ImageRgb8(averaged(&decoded.into_rgb8(), from, width, height))
        }
        (true, true) => {
            DynamicImage::ImageRgba8(averaged(&decoded.into_rgba8(), from, width, height))
        }
    };
    // The copy carries no metadata, so the turn a camera recorded is
    // applied to its pixels, after scaling, where the image is small: the
    // model is shown it as a person's viewer shows it.
    small.apply_orientation(orientation);
    encode(media_type, &small)
}

/// The part of `image` that begins `from` the left and the top and is so wide and so
/// high, averaged to `width` by `height`.
fn averaged<P: image::Pixel<Subpixel = u8> + 'static>(
    image: &image::ImageBuffer<P, Vec<u8>>,
    (left, top, across, down): (u32, u32, u32, u32),
    width: u32,
    height: u32,
) -> image::ImageBuffer<P, Vec<u8>> {
    if (left, top, across, down) == (0, 0, image.width(), image.height()) {
        return image::imageops::thumbnail(image, width, height);
    }
    let part = image::imageops::crop_imm(image, left, top, across, down);
    image::imageops::thumbnail(&*part, width, height)
}

#[cfg(test)]
struct Decrement;

#[cfg(test)]
impl Drop for Decrement {
    fn drop(&mut self) {
        DECODES_AT_ONCE
            .0
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// A copy's bytes as its encoder writes them, refused once they would pass
/// [`MAX_VIEW_BYTES`]: such a copy is never sent as itself (`decide`), so it
/// is not written whole, and what finishing holds is bounded however large
/// its encoding would grow.
#[derive(Default)]
struct Capped {
    out: Vec<u8>,
    passed: bool,
}

impl std::io::Write for Capped {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.out.len() as u64 + buf.len() as u64 > MAX_VIEW_BYTES {
            self.passed = true;
            return Err(std::io::Error::other(
                "the copy passes the bound on one image",
            ));
        }
        self.out.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// `image` encoded as its source's kind is sent: a JPEG's as JPEG, every
/// other's as PNG, lossless.
fn encode(source: &'static str, image: &DynamicImage) -> Result<Scaled, Unscalable> {
    fn jpeg(out: &mut Capped) -> image::codecs::jpeg::JpegEncoder<&mut Capped> {
        image::codecs::jpeg::JpegEncoder::new_with_quality(out, JPEG_QUALITY)
    }
    let mut out = Capped::default();
    let (media_type, written) = if source == "image/jpeg" {
        // A JPEG holds no alpha, and its source had none to keep: an 8-bit
        // RGB or grey copy is written as it is, any other converted first.
        let written = match image {
            DynamicImage::ImageRgb8(_) | DynamicImage::ImageLuma8(_) => {
                image.write_with_encoder(jpeg(&mut out))
            }
            _ if image.color().has_color() => {
                DynamicImage::ImageRgb8(image.to_rgb8()).write_with_encoder(jpeg(&mut out))
            }
            _ => DynamicImage::ImageLuma8(image.to_luma8()).write_with_encoder(jpeg(&mut out)),
        };
        ("image/jpeg", written)
    } else {
        let written = image.write_with_encoder(image::codecs::png::PngEncoder::new_with_quality(
            &mut out,
            image::codecs::png::CompressionType::Default,
            image::codecs::png::FilterType::Adaptive,
        ));
        ("image/png", written)
    };
    match written {
        Err(_) if out.passed => Err(Unscalable::PastViewBytes(image.width().max(image.height()))),
        Err(e) => Err(refusal(format!("its scaled copy cannot be encoded: {e}"))),
        Ok(()) => Ok(Scaled {
            media_type,
            bytes: Arc::from(out.out),
            width: image.width(),
            height: image.height(),
        }),
    }
}

/// Scaled copies kept, so an image is scaled once and not at every call, keyed
/// by the source's SHA-256 and the target side, at most a capacity of bytes,
/// the least recently used evicted. An image that could not be scaled is kept
/// too, so a decoder's refusal is not met again at every call. Held in memory
/// alone: a restart scales again, giving the same bytes.
#[derive(Debug)]
pub struct ScaledImages {
    capacity: usize,
    kept: Mutex<Kept>,
}

#[derive(Debug, Default)]
struct Kept {
    entries: HashMap<([u8; 32], u32), KeptEntry>,
    bytes: usize,
    tick: u64,
}

#[derive(Debug)]
struct KeptEntry {
    scaled: Result<Arc<Scaled>, Unscalable>,
    cost: usize,
    used: u64,
}

impl ScaledImages {
    /// An empty store of at most `capacity` bytes.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            kept: Mutex::new(Kept::default()),
        }
    }

    /// The process's store, of [`CACHE_BYTES`], which every adapter's
    /// calls share.
    #[must_use]
    pub fn shared() -> &'static Self {
        static SHARED: OnceLock<ScaledImages> = OnceLock::new();
        SHARED.get_or_init(|| Self::new(CACHE_BYTES))
    }

    /// `bytes`, an image of `media_type`, scaled to a longer side of
    /// `side`: the kept copy where there is one, scaled and kept where not.
    ///
    /// # Errors
    ///
    /// Returns [`Unscalable`] as [`scale`] does, kept as its copy would be.
    pub fn scaled(
        &self,
        media_type: &'static str,
        bytes: &[u8],
        side: u32,
    ) -> Result<Arc<Scaled>, Unscalable> {
        let key: ([u8; 32], u32) = (Sha256::digest(bytes).into(), side);
        if let Some(found) = self.lock().find(&key) {
            return found;
        }
        // Scaled outside the store's lock, so a call whose images are kept
        // is never held behind another's decoding.
        let scaled = scale(media_type, bytes, side).map(Arc::new);
        let cost = ENTRY_COST + scaled.as_ref().map_or(0, |s| s.bytes.len());
        self.lock().keep(key, scaled.clone(), cost, self.capacity);
        scaled
    }

    /// How many bytes it holds, entries' costs included.
    #[must_use]
    pub fn held(&self) -> usize {
        self.lock().bytes
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Kept> {
        self.kept.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Kept {
    fn find(&mut self, key: &([u8; 32], u32)) -> Option<Result<Arc<Scaled>, Unscalable>> {
        self.tick += 1;
        let tick = self.tick;
        self.entries.get_mut(key).map(|entry| {
            entry.used = tick;
            entry.scaled.clone()
        })
    }

    fn keep(
        &mut self,
        key: ([u8; 32], u32),
        scaled: Result<Arc<Scaled>, Unscalable>,
        cost: usize,
        capacity: usize,
    ) {
        // An entry past the whole store is not kept: it would evict
        // everything and then itself.
        if cost > capacity {
            return;
        }
        self.tick += 1;
        if let Some(old) = self.entries.insert(
            key,
            KeptEntry {
                scaled,
                cost,
                used: self.tick,
            },
        ) {
            self.bytes -= old.cost;
        }
        self.bytes += cost;
        while self.bytes > capacity {
            let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.used)
                .map(|(key, _)| *key)
            else {
                break;
            };
            if let Some(evicted) = self.entries.remove(&oldest) {
                self.bytes -= evicted.cost;
            }
        }
    }
}

/// What an image of a call is sent as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// Its own bytes, unchanged.
    Original,
    /// A scaled copy.
    Scaled(Arc<Scaled>),
    /// Nothing: the host's line in its place, saying why.
    Withheld(String),
}

/// What each image of a call is sent as, by its artifact and its
/// occurrence: an image a call carries twice is decided at each place it
/// is carried, since each carries its bytes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Prepared(HashMap<ArtifactId, Vec<Outcome>>);

impl Prepared {
    /// What the `nth` occurrence, from nought, of `artifact`'s image in the
    /// order the call carries its images (`wire::user_input`) is sent as,
    /// where it was prepared.
    pub(crate) fn of(&self, artifact: ArtifactId, nth: usize) -> Option<&Outcome> {
        self.0.get(&artifact)?.get(nth)
    }
}

/// The target of a call's images to a deployment of `constraints`, where
/// its provider bounds a side at `bound` for the call: none where the
/// deployment declares no `IMAGE`, whose renderer refuses an image before
/// anything of it is decoded.
pub(crate) fn target_for(
    constraints: &oath_core::inference::ModelConstraints,
    bound: Option<u32>,
) -> Target {
    if !constraints
        .supported_modalities
        .contains(&oath_core::inference::Modality::Image)
    {
        return Target::default();
    }
    Target {
        native: constraints.image_long_edge,
        bound,
        squares: None,
        no_gif: false,
    }
}

/// The images of `request`, each where it is rendered, in the order the
/// call carries them (`wire::user_input`), with the bytes the host gave
/// for it; an image given none is left to the renderer, which refuses the
/// call for it.
fn occurrences(request: &InferenceRequest) -> Vec<AttachmentContent> {
    crate::wire::user_input(request)
        .flat_map(|(_, message)| &message.attachments)
        .filter(|attachment| attachment.whole.is_none())
        .filter_map(|attachment| request.content_of(attachment).cloned())
        .collect()
}

/// The line put in place of an image `side` pixels on its longer side that
/// is not sent, saying `why`.
fn withheld(side: u32, why: &str) -> String {
    format!("[an image {side} pixels on its longer side was not sent: {why}]")
}

/// What each of `images`, in the order a call carries them, is sent as for
/// `target`, its copies scaled and kept in `store`.
///
/// An image the core's checks refuse is left as it is: the renderer refuses
/// the call for it, as it always has. A scaled copy is sent where it is
/// smaller than its source, or where the provider's bound refuses the
/// source; a copy not smaller, where only the model's native edge asked
/// for it, gives way to the source, which the provider scales itself at no
/// more cost. A copy past [`MAX_VIEW_BYTES`] where the bound requires it is
/// withheld. And every image the call carries counts toward
/// [`MAX_CALL_IMAGE_BYTES`] at each place it is carried: the images sent as
/// their own bytes first, which fit, the runtime having held the sources within
/// it, and then each copy, in order, sent where it fits beside what is already
/// carried and withheld where it would not. So scaling never makes a call carry
/// more than that bound.
fn prepare(images: &[AttachmentContent], target: Target, store: &ScaledImages) -> Prepared {
    // Each artifact decided once, so the store is met once for it.
    let mut decided: HashMap<ArtifactId, Outcome> = HashMap::new();
    let outcomes: Vec<Outcome> = images
        .iter()
        .map(|content| {
            decided
                .entry(content.artifact_id)
                .or_insert_with(|| decide(content, target, store))
                .clone()
        })
        .collect();
    let mut carried = images
        .iter()
        .zip(&outcomes)
        .filter(|(_, outcome)| matches!(outcome, Outcome::Original))
        .fold(0u64, |carried, (content, _)| {
            carried.saturating_add(content.bytes.len() as u64)
        });
    let mut prepared: HashMap<ArtifactId, Vec<Outcome>> = HashMap::new();
    for (content, outcome) in images.iter().zip(outcomes) {
        let outcome = match outcome {
            Outcome::Scaled(scaled) => {
                let bytes = scaled.bytes.len() as u64;
                if carried.saturating_add(bytes) > MAX_CALL_IMAGE_BYTES {
                    Outcome::Withheld(withheld(
                        scaled.width.max(scaled.height),
                        &format!(
                            "its scaled copy would take the call's images past the \
                             {MAX_CALL_IMAGE_BYTES} bytes one call may carry"
                        ),
                    ))
                } else {
                    carried = carried.saturating_add(bytes);
                    Outcome::Scaled(scaled)
                }
            }
            other => other,
        };
        prepared
            .entry(content.artifact_id)
            .or_default()
            .push(outcome);
    }
    Prepared(prepared)
}

/// What one image is sent as for `target`.
fn decide(content: &AttachmentContent, target: Target, store: &ScaledImages) -> Outcome {
    let Ok(facts) = oath_core::image::inspect(&content.media_type, &content.bytes) else {
        return Outcome::Original;
    };
    let long = facts.width.max(facts.height);
    let Some(side) = target.rewritten(facts.media_type, facts.into()) else {
        return Outcome::Original;
    };
    // The provider refuses the source itself, not only reads it smaller.
    let required = target.refuses(facts.into()) || target.no_gif && facts.media_type == "image/gif";
    // An image whose copy cannot serve: withheld where the provider
    // refuses its source, and the source sent where it does not, which the
    // provider scales itself.
    let give_way = |why: Unscalable| {
        if required {
            Outcome::Withheld(withheld(long, &why.to_string()))
        } else {
            Outcome::Original
        }
    };
    match store.scaled(facts.media_type, &content.bytes, side) {
        Err(Unscalable::PastViewBytes(_)) => give_way(Unscalable::PastViewBytes(side)),
        // An image the host never decodes, a lossless WebP or one the decode
        // bound refuses, gives way as a copy that cannot serve does.
        Err(Unscalable::Lossless) => give_way(Unscalable::Lossless),
        Err(why @ Unscalable::PastDecodeBound(_)) => give_way(why),
        Err(why) => Outcome::Withheld(withheld(long, &why.to_string())),
        Ok(scaled) if scaled.bytes.len() as u64 > MAX_VIEW_BYTES => {
            give_way(Unscalable::PastViewBytes(side))
        }
        Ok(scaled) if !required && scaled.bytes.len() >= content.bytes.len() => Outcome::Original,
        Ok(scaled) => Outcome::Scaled(scaled),
    }
}

/// What each image of `request` is sent as for `target`, prepared on the
/// calling thread with the shared store: for a caller that is not on the
/// async executor, as [`crate::anthropic::AnthropicAdapter::render`]'s is.
pub(crate) fn prepare_here(request: &InferenceRequest, target: Target) -> Prepared {
    prepare(&occurrences(request), target, ScaledImages::shared())
}

/// What each image of `request` is sent as for `target`, prepared on
/// tokio's blocking pool where any image must be scaled, never on a worker
/// of the async executor. A request none of whose images is past its target is
/// prepared where it is, decoding nothing.
///
/// # Errors
///
/// Returns [`ErrorClass::InvalidRequest`] where the blocking step could not
/// be run or did not finish: the call is not sent without its images.
pub(crate) async fn prepare_off_executor(
    request: &InferenceRequest,
    target: Target,
) -> Result<Prepared, ProviderError> {
    let images = occurrences(request);
    let any_past = images.iter().any(|content| {
        oath_core::image::inspect(&content.media_type, &content.bytes)
            .is_ok_and(|facts| target.rewritten(facts.media_type, facts.into()).is_some())
    });
    if !any_past {
        return Ok(prepare(&images, target, ScaledImages::shared()));
    }
    tokio::task::spawn_blocking(move || prepare(&images, target, ScaledImages::shared()))
        .await
        .map_err(|e| {
            ProviderError::new(
                ErrorClass::InvalidRequest,
                format!("the call's images could not be prepared: {e}"),
            )
            .not_sent()
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    // A part of an image is the part a person would point at, whichever way its file
    // holds it: cut out at full size, scaled only past what a copy may be, and the
    // whole likewise for one too large to be shown as it is.
    #[test]
    fn a_part_of_an_image_is_the_part_as_it_is_shown() {
        use metadata::Orientation as O;
        // Its four quarters of four colours.
        let quarters = image::RgbaImage::from_fn(40, 20, |x, y| {
            image::Rgba(match (x < 20, y < 10) {
                (true, true) => [255, 0, 0, 255],
                (false, true) => [0, 255, 0, 255],
                (true, false) => [0, 0, 255, 255],
                (false, false) => [255, 255, 0, 255],
            })
        });
        for turn in [
            O::NoTransforms,
            O::Rotate90,
            O::Rotate180,
            O::Rotate270,
            O::FlipHorizontal,
            O::FlipVertical,
            O::Rotate90FlipH,
            O::Rotate270FlipH,
        ] {
            let stored = DynamicImage::ImageRgba8(quarters.clone());
            let mut shown = stored.clone();
            shown.apply_orientation(turn);
            for (left, top) in [(0, 0), (500, 0), (0, 500), (500, 500)] {
                let region = Region::try_from([left, top, 500, 500]).unwrap();
                let (x, y, w, h) = in_pixels(region, (shown.width(), shown.height()));
                let pointed_at = shown.crop_imm(x, y, w, h);
                let size = (stored.width(), stored.height());
                let (x, y, w, h) = in_pixels(as_stored(region, turn), size);
                let mut cut = stored.crop_imm(x, y, w, h);
                cut.apply_orientation(turn);
                assert_eq!(cut, pointed_at, "{turn:?} {left} {top}");
            }
        }
        let mut png = Vec::new();
        DynamicImage::ImageRgba8(quarters)
            .write_to(&mut Cursor::new(&mut png), ImageFormat::Png)
            .unwrap();
        let region = Region::try_from([500, 0, 500, 500]).unwrap();
        let part = copy("image/png", &png, Some(region)).unwrap();
        assert_eq!((part.width, part.height), (20, 10), "never made larger");
        let read = image::load_from_memory(&part.bytes).unwrap().to_rgba8();
        assert!(read.pixels().all(|pixel| pixel.0 == [0, 255, 0, 255]));
        let whole = copy("image/png", &png, None).unwrap();
        assert_eq!((whole.width, whole.height), (40, 20));
    }

    // A photograph past what a model may be shown whole is shown a copy, as large as
    // a copy may be.
    #[test]
    fn an_image_too_large_to_show_is_shown_a_copy() {
        let wide = image::RgbImage::from_fn(9_000, 900, |x, y| {
            image::Rgb([(x % 251) as u8, (y % 241) as u8, ((x * y) % 239) as u8])
        });
        let mut jpeg = Vec::new();
        DynamicImage::ImageRgb8(wide)
            .write_to(&mut Cursor::new(&mut jpeg), ImageFormat::Jpeg)
            .unwrap();
        assert!(oath_core::image::inspect("image/jpeg", &jpeg).is_err());
        assert!(oath_core::image::inspect_source("image/jpeg", &jpeg).is_ok());
        let shown = copy("image/jpeg", &jpeg, None).unwrap();
        assert!(oath_core::image::inspect(shown.media_type, &shown.bytes).is_ok());
        assert!((1_568..=4_096).contains(&shown.width), "{}", shown.width);
        assert!(shown.bytes.len() as u64 <= MAX_VIEW_BYTES);
    }

    // A provider that takes no GIF is sent its first frame as a PNG, at its own size
    // where nothing makes it smaller; every other image of the call is as it was, and
    // a provider that takes one is sent it as it is.
    #[test]
    fn a_gif_goes_as_a_png_to_a_provider_that_takes_none() {
        let mut gif = Vec::new();
        {
            let mut encoder = image::codecs::gif::GifEncoder::new(&mut gif);
            let frame = image::RgbaImage::from_pixel(12, 7, image::Rgba([200, 10, 10, 255]));
            encoder.encode_frame(image::Frame::new(frame)).unwrap();
        }
        let shown = |media_type: &str, bytes: &[u8]| AttachmentContent {
            artifact_id: ArtifactId::generate(),
            media_type: media_type.into(),
            bytes: std::sync::Arc::from(bytes),
        };
        let images = [
            shown("image/gif", &gif),
            shown("image/png", crate::probe::CHECK_IMAGE),
        ];
        let takes_none = Target {
            no_gif: true,
            ..Target::default()
        };
        let store = ScaledImages::new(CACHE_BYTES);
        let prepared = prepare(&images, takes_none, &store);
        let Some(Outcome::Scaled(copy)) = prepared.of(images[0].artifact_id, 0) else {
            panic!("a copy: {prepared:?}");
        };
        assert_eq!(copy.media_type, "image/png");
        assert_eq!((copy.width, copy.height), (12, 7));
        assert_eq!(
            prepared.of(images[1].artifact_id, 0),
            Some(&Outcome::Original)
        );
        let as_it_is = prepare(&images, Target::default(), &store);
        assert_eq!(
            as_it_is.of(images[0].artifact_id, 0),
            Some(&Outcome::Original)
        );
    }

    // An image is held to what its provider takes of its area as well as of its
    // sides, never smaller than it need be; one within both is left as it is.
    #[test]
    fn an_image_is_scaled_to_the_most_squares_its_provider_takes() {
        let target = Target {
            squares: Some(Squares {
                side: 32,
                most: 30_000,
            }),
            ..Target::default()
        };
        let of = |width, height| target.side_for(Pixels { width, height });
        assert_eq!(of(3_840, 2_160), None);
        assert_eq!(of(8_000, 3_000), None, "250 by 94 squares");
        let side = of(8_000, 8_000).unwrap();
        for (side, fits) in [(side, true), (side + 64, false)] {
            let square = Pixels {
                width: side,
                height: side,
            };
            assert_eq!(square.patches(32) <= 30_000, fits, "{side}");
        }
        assert!(target.refuses(Pixels {
            width: 8_000,
            height: 8_000
        }));
        assert!(!target.refuses(Pixels {
            width: 3_840,
            height: 2_160
        }));
        // A side bound still holds beside it.
        let both = Target {
            native: Some(2_576),
            ..target
        };
        assert_eq!(
            both.side_for(Pixels {
                width: 8_000,
                height: 8_000
            }),
            Some(2_576)
        );
    }

    fn png(width: u32, height: u32) -> Vec<u8> {
        let image = image::RgbImage::from_fn(width, height, |x, y| {
            image::Rgb([(x % 251) as u8, (y % 241) as u8, ((x + y) % 239) as u8])
        });
        let mut out = Vec::new();
        DynamicImage::ImageRgb8(image)
            .write_with_encoder(image::codecs::png::PngEncoder::new(&mut out))
            .unwrap();
        out
    }

    // A fault in a decoder withholds its image, and never ends the call that
    // carried it.
    #[test]
    fn a_panic_while_scaling_is_a_failure_of_the_image_not_of_the_call() {
        let caught: Result<(), Unscalable> = contained(|| panic!("a decoder's fault"));
        assert_eq!(caught, Err(refusal("its decoder failed")));
    }

    // One image is decoded at a time in the process, so the decode bound holds
    // for the process however many calls scale at once.
    #[test]
    fn images_are_decoded_one_at_a_time_however_many_calls_scale_them() {
        let sources: Vec<Vec<u8>> = (0..4).map(|n| png(700 + n, 500)).collect();
        let barrier = Arc::new(std::sync::Barrier::new(sources.len()));
        let threads: Vec<_> = sources
            .into_iter()
            .map(|source| {
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    let store = ScaledImages::new(CACHE_BYTES);
                    barrier.wait();
                    store.scaled("image/png", &source, 300).unwrap();
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        assert_eq!(
            DECODES_AT_ONCE.1.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "never two decodes at once"
        );
    }

    // No worker thread of the async executor decodes; `prepare_off_executor`,
    // which every adapter's call and stream use, scales its images on the
    // blocking pool (an adapter's own, below, in
    // `every_adapters_call_and_stream_decode_off_the_async_executor`).
    #[tokio::test]
    async fn a_call_scales_its_images_off_the_async_executor() {
        let artifact_id = ArtifactId::generate();
        let mut message = oath_core::context::SemanticMessage::text(
            oath_core::context::SemanticRole::ToolObservation,
            oath_core::context::ContextAuthority::ActiveTaskState,
            "OBSERVATION: a view",
        );
        message.attachments.push(oath_core::context::Attachment {
            artifact_id,
            modality: oath_core::inference::Modality::Image,
            mime_type: "image/png".into(),
            sensitivity: oath_core::sensitivity::Sensitivity::Normal,
            shown_by_yes: false,
            pixels: None,
            closely: false,
            whole: None,
        });
        let request = InferenceRequest::new(
            oath_core::ids::InvocationId::generate(),
            oath_core::context::SemanticContext::new(
                oath_core::ids::ContextManifestId::generate(),
                vec![message],
            ),
            oath_core::inference::ReasoningIntensity::Off,
        )
        .with_attachment(AttachmentContent {
            artifact_id,
            media_type: "image/png".into(),
            bytes: Arc::from(png(1_001, 700)),
        });
        let before = DECODED_HERE.with(std::cell::Cell::get);
        let prepared = prepare_off_executor(
            &request,
            Target {
                native: Some(500),
                bound: None,
                squares: None,
                no_gif: false,
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            prepared.of(artifact_id, 0),
            Some(Outcome::Scaled(_))
        ));
        assert_eq!(
            DECODED_HERE.with(std::cell::Cell::get),
            before,
            "the executor's own thread decoded nothing"
        );
    }

    /// A PNG's signature and header alone, of `depth` bits and colour
    /// `colour`, and where `idat`, the start of an image data chunk: what
    /// the core's checks read, and a decoder reads its header from.
    fn header_png(width: u32, height: u32, depth: u8, colour: u8, idat: bool) -> Vec<u8> {
        let mut bytes = b"\x89PNG\r\n\x1a\n".to_vec();
        let mut ihdr = b"IHDR".to_vec();
        ihdr.extend_from_slice(&width.to_be_bytes());
        ihdr.extend_from_slice(&height.to_be_bytes());
        ihdr.extend_from_slice(&[depth, colour, 0, 0, 0]);
        bytes.extend_from_slice(&13u32.to_be_bytes());
        bytes.extend_from_slice(&ihdr);
        bytes.extend_from_slice(&crc(&ihdr).to_be_bytes());
        if idat {
            let chunk = b"IDAT\x78\x9c\x00".to_vec();
            bytes.extend_from_slice(&3u32.to_be_bytes());
            bytes.extend_from_slice(&chunk);
            bytes.extend_from_slice(&crc(&chunk).to_be_bytes());
        } else {
            bytes.extend_from_slice(&0u32.to_be_bytes());
            bytes.extend_from_slice(b"IEND");
            bytes.extend_from_slice(&[0xAE, 0x42, 0x60, 0x82]);
        }
        bytes
    }

    fn crc(data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for byte in data {
            crc ^= u32::from(*byte);
            for _ in 0..8 {
                crc = if crc & 1 == 1 {
                    (crc >> 1) ^ 0xEDB8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }

    fn content(bytes: Vec<u8>) -> AttachmentContent {
        AttachmentContent {
            artifact_id: ArtifactId::generate(),
            media_type: "image/png".into(),
            bytes: Arc::from(bytes),
        }
    }

    /// `store` holding, for `source` at `side`, a copy of `len` bytes, as if
    /// it had been scaled: what `prepare` decides by.
    fn kept(store: &ScaledImages, source: &[u8], side: u32, len: usize) {
        let copy = Scaled {
            media_type: "image/png",
            bytes: Arc::from(vec![0u8; len]),
            width: side,
            height: side,
        };
        store.lock().keep(
            (Sha256::digest(source).into(), side),
            Ok(Arc::new(copy)),
            ENTRY_COST + len,
            usize::MAX,
        );
    }

    fn decodes() -> usize {
        DECODED_HERE.with(std::cell::Cell::get)
    }

    // The longer side to the target, the aspect kept, the shorter rounded to
    // the nearest pixel and at least one; never up.
    #[test]
    fn scaling_keeps_the_aspect_rounds_to_the_nearest_pixel_and_never_scales_up() {
        assert_eq!(scaled_size(3_000, 1_500, 2_576), Some((2_576, 1_288)));
        assert_eq!(scaled_size(1_500, 3_000, 2_576), Some((1_288, 2_576)));
        // 1,000 x 2,576 / 3,000 is 858.67: the nearest, not the floor.
        assert_eq!(scaled_size(3_000, 1_000, 2_576), Some((2_576, 859)));
        assert_eq!(scaled_size(8_000, 1, 100), Some((100, 1)), "at least one");
        assert_eq!(scaled_size(2_576, 2_000, 2_576), None, "at the target");
        assert_eq!(scaled_size(100, 100, 2_576), None, "never up");
    }

    // A target is the smaller of the native edge and the provider's bound, and
    // a deployment declaring no image scales nothing.
    #[test]
    fn a_target_is_the_smaller_of_the_native_edge_and_the_bound() {
        let both = Target {
            native: Some(2_576),
            bound: Some(3_000),
            squares: None,
            no_gif: false,
        };
        assert_eq!(both.side(), Some(2_576));
        let lower = Target {
            native: Some(2_576),
            bound: Some(2_000),
            squares: None,
            no_gif: false,
        };
        assert_eq!(lower.side(), Some(2_000));
        assert_eq!(Target::default().side(), None);
        let mut constraints = oath_core::inference::ModelConstraints {
            context_limit: 1_000,
            output_limit: 100,
            supported_modalities: vec![oath_core::inference::Modality::Text],
            supported_reasoning: Vec::new(),
            supports_tools: false,
            supports_structured_output: false,
            image_long_edge: Some(1_568),
        };
        assert_eq!(target_for(&constraints, Some(3_000)), Target::default());
        constraints
            .supported_modalities
            .push(oath_core::inference::Modality::Image);
        assert_eq!(
            target_for(&constraints, Some(3_000)),
            Target {
                native: Some(1_568),
                bound: Some(3_000),
                squares: None,
                no_gif: false,
            }
        );
    }

    // The decoder is held to the side bound before it reads a pixel, whatever
    // reaches it.
    #[test]
    fn the_decoder_refuses_a_side_past_the_bound_before_it_decodes() {
        for (width, height) in [(MAX_SOURCE_SIDE + 1, 10), (10, MAX_SOURCE_SIDE + 1)] {
            let refused =
                scale("image/png", &header_png(width, height, 8, 2, true), 100).unwrap_err();
            assert!(
                refused.to_string().contains("passes the bounds"),
                "{width} by {height}: {refused}"
            );
        }
    }

    // The pixels' allocation is checked against MAX_DECODE_BYTES before any is
    // made: six thousand pixels square at eight bytes a pixel is past it.
    #[test]
    fn the_decoder_refuses_pixels_past_the_allocation_bound_before_it_decodes() {
        let refused = scale("image/png", &header_png(6_000, 6_000, 16, 6, true), 100).unwrap_err();
        assert!(
            refused.to_string().contains("its pixels would take"),
            "{refused}"
        );
    }

    // A copy is kept, so an image is scaled once; the least recently used goes
    // first past the capacity, and a refusal is kept as a copy is.
    #[test]
    fn a_kept_copy_is_used_again_and_the_least_recently_used_goes_first() {
        let sources: Vec<Vec<u8>> = (0..3).map(|n| png(400 + n, 300)).collect();
        let one = ScaledImages::new(usize::MAX).scaled("image/png", &sources[0], 100);
        let cost = ENTRY_COST + one.unwrap().bytes.len();
        // Room for two of the three.
        let store = ScaledImages::new(cost * 2 + cost / 2);
        store.scaled("image/png", &sources[0], 100).unwrap();
        store.scaled("image/png", &sources[1], 100).unwrap();
        let before = decodes();
        store.scaled("image/png", &sources[0], 100).unwrap();
        assert_eq!(decodes(), before, "kept, not scaled again");
        store.scaled("image/png", &sources[2], 100).unwrap();
        assert!(store.held() <= cost * 2 + cost / 2);
        let before = decodes();
        store.scaled("image/png", &sources[0], 100).unwrap();
        assert_eq!(decodes(), before, "the one used last is kept");
        store.scaled("image/png", &sources[1], 100).unwrap();
        assert_eq!(decodes(), before + 1, "the least recently used went");
        let other = store.scaled("image/png", &sources[1], 50).unwrap();
        assert_eq!(
            other.width.max(other.height),
            50,
            "a copy is kept for its side alone"
        );

        let truncated = header_png(500, 500, 8, 2, true);
        assert!(store.scaled("image/png", &truncated, 100).is_err());
        let before = decodes();
        assert!(store.scaled("image/png", &truncated, 100).is_err());
        assert_eq!(decodes(), before, "a refusal is not met again");
    }

    // The store is bounded, and an entry past it is not kept, nor does it evict
    // what the store holds.
    #[test]
    fn an_entry_past_the_whole_store_is_not_kept() {
        let store = ScaledImages::new(ENTRY_COST);
        store.scaled("image/png", &png(400, 300), 100).unwrap();
        assert_eq!(store.held(), 0);

        let small = png(40, 30);
        let copy = ScaledImages::new(usize::MAX)
            .scaled("image/png", &small, 10)
            .unwrap();
        let store = ScaledImages::new(ENTRY_COST + copy.bytes.len() + ENTRY_COST / 2);
        store.scaled("image/png", &small, 10).unwrap();
        let held = store.held();
        assert!(held > 0);
        store.scaled("image/png", &png(400, 300), 100).unwrap();
        assert_eq!(store.held(), held, "the larger entry evicted nothing");
        let before = decodes();
        store.scaled("image/png", &small, 10).unwrap();
        assert_eq!(decodes(), before, "the small copy is still kept");
    }

    // An image at or under its target is never decoded.
    #[test]
    fn an_image_at_its_target_is_never_decoded() {
        let store = ScaledImages::new(CACHE_BYTES);
        let image = content(png(300, 200));
        let before = decodes();
        let prepared = prepare(
            std::slice::from_ref(&image),
            Target {
                native: Some(300),
                bound: None,
                squares: None,
                no_gif: false,
            },
            &store,
        );
        assert_eq!(prepared.of(image.artifact_id, 0), Some(&Outcome::Original));
        assert_eq!(decodes(), before);
    }

    // Where only the model's native edge asked for a copy, a copy not smaller
    // than its source, or past the bound on one image, gives way to the source,
    // which the provider scales itself.
    #[test]
    fn a_copy_not_smaller_than_its_source_gives_way_to_it_where_only_the_native_edge_asked() {
        let store = ScaledImages::new(CACHE_BYTES);
        let native = Target {
            native: Some(1_000),
            bound: None,
            squares: None,
            no_gif: false,
        };
        let image = content(header_png(4_000, 4_000, 8, 2, false));
        kept(&store, &image.bytes, 1_000, image.bytes.len());
        let prepared = prepare(std::slice::from_ref(&image), native, &store);
        assert_eq!(prepared.of(image.artifact_id, 0), Some(&Outcome::Original));

        let past = content(header_png(4_001, 4_000, 8, 2, false));
        kept(
            &store,
            &past.bytes,
            1_000,
            usize::try_from(MAX_VIEW_BYTES).unwrap() + 1,
        );
        let prepared = prepare(std::slice::from_ref(&past), native, &store);
        assert_eq!(prepared.of(past.artifact_id, 0), Some(&Outcome::Original));

        let smaller = content(header_png(4_002, 4_000, 8, 2, false));
        kept(&store, &smaller.bytes, 1_000, smaller.bytes.len() - 1);
        let prepared = prepare(std::slice::from_ref(&smaller), native, &store);
        assert!(matches!(
            prepared.of(smaller.artifact_id, 0),
            Some(Outcome::Scaled(_))
        ));
    }

    // Where the provider's bound refuses the source, the copy is sent though
    // larger than its source, and withheld where it is past the bound on one
    // image.
    #[test]
    fn a_copy_the_providers_bound_requires_is_sent_or_withheld_never_the_source() {
        let store = ScaledImages::new(CACHE_BYTES);
        let bound = Target {
            native: None,
            bound: Some(3_000),
            squares: None,
            no_gif: false,
        };
        let image = content(header_png(4_000, 4_000, 8, 2, false));
        kept(&store, &image.bytes, 3_000, image.bytes.len() + 100);
        let prepared = prepare(std::slice::from_ref(&image), bound, &store);
        assert!(matches!(
            prepared.of(image.artifact_id, 0),
            Some(Outcome::Scaled(_))
        ));

        let past = content(header_png(4_001, 4_000, 8, 2, false));
        kept(
            &store,
            &past.bytes,
            3_000,
            usize::try_from(MAX_VIEW_BYTES).unwrap() + 1,
        );
        let prepared = prepare(std::slice::from_ref(&past), bound, &store);
        let Some(Outcome::Withheld(note)) = prepared.of(past.artifact_id, 0) else {
            panic!("withheld");
        };
        assert!(
            note.contains("an image 4001 pixels on its longer side was not sent"),
            "{note}"
        );
    }

    // Scaled copies never take a call's images past MAX_CALL_IMAGE_BYTES, the
    // bound the runtime held their sources to.
    #[test]
    fn scaled_copies_never_take_a_call_past_its_bound_on_images() {
        let store = ScaledImages::new(usize::MAX);
        let bound = Target {
            native: None,
            bound: Some(3_000),
            squares: None,
            no_gif: false,
        };
        let each = usize::try_from(MAX_VIEW_BYTES).unwrap() - 1024;
        let images: Vec<AttachmentContent> = (0..6)
            .map(|n| content(header_png(4_000 + n, 4_000, 8, 2, false)))
            .collect();
        for image in &images {
            kept(&store, &image.bytes, 3_000, each);
        }
        let prepared = prepare(&images, bound, &store);
        let fits = usize::try_from(MAX_CALL_IMAGE_BYTES).unwrap() / each;
        for (index, image) in images.iter().enumerate() {
            let outcome = prepared.of(image.artifact_id, 0).unwrap();
            if index < fits {
                assert!(matches!(outcome, Outcome::Scaled(_)), "{index}");
            } else {
                assert!(
                    matches!(outcome, Outcome::Withheld(note) if note.contains("past the")),
                    "{index}: {outcome:?}"
                );
            }
        }
        assert!(fits < images.len(), "the test passes the bound");
    }

    /// A request whose context shows each of `images` once, in that order,
    /// in one observation each, the host having given each one's bytes.
    fn showing(images: &[AttachmentContent]) -> InferenceRequest {
        let messages = images
            .iter()
            .map(|image| {
                let mut message = oath_core::context::SemanticMessage::text(
                    oath_core::context::SemanticRole::ToolObservation,
                    oath_core::context::ContextAuthority::ActiveTaskState,
                    "OBSERVATION: a view",
                );
                message.attachments.push(oath_core::context::Attachment {
                    artifact_id: image.artifact_id,
                    modality: oath_core::inference::Modality::Image,
                    mime_type: image.media_type.clone(),
                    sensitivity: oath_core::sensitivity::Sensitivity::Normal,
                    shown_by_yes: false,
                    pixels: None,
                    closely: false,
                    whole: None,
                });
                message
            })
            .collect();
        let mut request = InferenceRequest::new(
            oath_core::ids::InvocationId::generate(),
            oath_core::context::SemanticContext::new(
                oath_core::ids::ContextManifestId::generate(),
                messages,
            ),
            oath_core::inference::ReasoningIntensity::Off,
        );
        for image in images {
            request = request.with_attachment(image.clone());
        }
        request
    }

    fn seeing(edge: Option<u32>) -> oath_core::inference::ModelConstraints {
        oath_core::inference::ModelConstraints {
            context_limit: 200_000,
            output_limit: 4_096,
            supported_modalities: vec![
                oath_core::inference::Modality::Text,
                oath_core::inference::Modality::Image,
            ],
            supported_reasoning: vec![oath_core::inference::ReasoningIntensity::Off],
            supports_tools: true,
            supports_structured_output: false,
            image_long_edge: edge,
        }
    }

    /// A GIF whose screen is `screen` and whose one frame, `frame` in size,
    /// starts `left` pixels in, its data cut short after a pixel: what the
    /// core's checks pass, and a decoder sizes its buffers from.
    fn gif_with_frame(screen: (u16, u16), left: u16, frame: (u16, u16)) -> Vec<u8> {
        let mut out = b"GIF89a".to_vec();
        out.extend_from_slice(&screen.0.to_le_bytes());
        out.extend_from_slice(&screen.1.to_le_bytes());
        // A global table of two colours.
        out.extend_from_slice(&[0x80, 0, 0, 0, 0, 0, 255, 255, 255]);
        out.push(0x2C);
        out.extend_from_slice(&left.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&frame.0.to_le_bytes());
        out.extend_from_slice(&frame.1.to_le_bytes());
        out.push(0);
        out.extend_from_slice(&[2, 2, 0x44, 0x01, 0, 0x3B]);
        out
    }

    /// A JPEG's start, frame and first scan alone: a frame of marker `sof`,
    /// `width` by `height`, its components sampled at `sampling` (each
    /// factor's byte), its first scan naming `scanned` of them. A fill byte
    /// stands before the frame and a stray byte before the scan, as its
    /// decoder allows.
    fn jpeg_frame(sof: u8, width: u16, height: u16, sampling: &[u8], scanned: u8) -> Vec<u8> {
        let mut out = vec![0xFF, 0xD8, 0xFF, 0xFF, sof];
        out.extend_from_slice(&u16::try_from(8 + 3 * sampling.len()).unwrap().to_be_bytes());
        out.push(8);
        out.extend_from_slice(&height.to_be_bytes());
        out.extend_from_slice(&width.to_be_bytes());
        out.push(u8::try_from(sampling.len()).unwrap());
        for (index, factors) in (1u8..).zip(sampling) {
            out.extend_from_slice(&[index, *factors, 0]);
        }
        out.extend_from_slice(&[0x00, 0xFF, 0xDA]);
        out.extend_from_slice(&(6 + 2 * u16::from(scanned)).to_be_bytes());
        out.push(scanned);
        for index in 1..=scanned {
            out.extend_from_slice(&[index, 0]);
        }
        out.extend_from_slice(&[0, 63, 0, 0, 0, 0xFF, 0xD9]);
        out
    }

    /// A lossy WebP of 48 by 24 pixels, a gradient, as a lossy encoder
    /// writes one: a RIFF header and a VP8 chunk.
    const LOSSY_WEBP: &[u8] = &[
        0x52, 0x49, 0x46, 0x46, 0x6E, 0x00, 0x00, 0x00, 0x57, 0x45, 0x42, 0x50, 0x56, 0x50, 0x38,
        0x20, 0x62, 0x00, 0x00, 0x00, 0x70, 0x04, 0x00, 0x9D, 0x01, 0x2A, 0x30, 0x00, 0x18, 0x00,
        0x3E, 0xD1, 0x64, 0xAC, 0x51, 0x3A, 0xA5, 0x24, 0x23, 0xA5, 0x68, 0x03, 0x50, 0x1A, 0x09,
        0x6A, 0x00, 0xC1, 0x0B, 0xD6, 0xF9, 0x06, 0xF0, 0x11, 0x7F, 0xFB, 0x60, 0x00, 0x53, 0xB0,
        0xF1, 0x54, 0x9C, 0x80, 0x00, 0xFE, 0xED, 0xD8, 0xFE, 0x92, 0x07, 0x0F, 0x2C, 0xEC, 0xE6,
        0x3D, 0xAC, 0xCF, 0xFF, 0xF3, 0x3C, 0xC7, 0x50, 0xB9, 0x2C, 0xC6, 0xC0, 0xD6, 0xCE, 0x8D,
        0x41, 0xCB, 0xCE, 0xDA, 0x3D, 0xBA, 0x70, 0x3F, 0x43, 0x33, 0x0C, 0x98, 0x93, 0xF0, 0xDE,
        0x51, 0x64, 0xD4, 0x42, 0x56, 0x04, 0xEA, 0xE1, 0xBC, 0x06, 0xD0, 0x00, 0x00,
    ];

    /// [`LOSSY_WEBP`], its key frame's header saying `width` by `height`.
    fn lossy_saying(width: u16, height: u16) -> Vec<u8> {
        let mut out = LOSSY_WEBP.to_vec();
        out[26..28].copy_from_slice(&width.to_le_bytes());
        out[28..30].copy_from_slice(&height.to_le_bytes());
        out
    }

    /// [`LOSSY_WEBP`]'s image in an extended WebP of `canvas`, with an
    /// alpha chunk compressed by `alpha`'s method where given, and `extra`
    /// chunks after it.
    fn extended_webp(canvas: (u32, u32), alpha: Option<u8>, extra: &[u8]) -> Vec<u8> {
        extended_webp_of(LOSSY_WEBP, canvas, alpha, extra)
    }

    /// `lossy`'s key frame in an extended WebP, as [`extended_webp`].
    fn extended_webp_of(
        lossy: &[u8],
        canvas: (u32, u32),
        alpha: Option<u8>,
        extra: &[u8],
    ) -> Vec<u8> {
        let mut chunks = b"VP8X".to_vec();
        chunks.extend_from_slice(&10u32.to_le_bytes());
        chunks.push(if alpha.is_some() { 0x10 } else { 0 });
        chunks.extend_from_slice(&[0, 0, 0]);
        chunks.extend_from_slice(&(canvas.0 - 1).to_le_bytes()[..3]);
        chunks.extend_from_slice(&(canvas.1 - 1).to_le_bytes()[..3]);
        if let Some(method) = alpha {
            let plane = vec![0x80u8; 48 * 24];
            chunks.extend_from_slice(b"ALPH");
            chunks.extend_from_slice(&u32::try_from(plane.len() + 1).unwrap().to_le_bytes());
            chunks.push(method);
            chunks.extend_from_slice(&plane);
            chunks.push(0);
        }
        chunks.extend_from_slice(&lossy[12..]);
        chunks.extend_from_slice(extra);
        let mut out = b"RIFF".to_vec();
        out.extend_from_slice(&u32::try_from(chunks.len() + 4).unwrap().to_le_bytes());
        out.extend_from_slice(b"WEBP");
        out.extend_from_slice(&chunks);
        out
    }

    fn lossless_webp(width: u32, height: u32) -> Vec<u8> {
        let mut out = Vec::new();
        DynamicImage::ImageRgb8(image::RgbImage::from_fn(width, height, |x, y| {
            image::Rgb([(x % 251) as u8, (y % 241) as u8, 7])
        }))
        .write_with_encoder(image::codecs::webp::WebPEncoder::new_lossless(&mut out))
        .unwrap();
        out
    }

    // A sixteen-bit image's 8-bit copy, made while its pixels are held, counts
    // against the decode bound, worked out before a pixel is allocated.
    #[test]
    fn a_sixteen_bit_image_counts_its_eight_bit_copy_against_the_decode_bound() {
        let refused = scale("image/png", &header_png(5_792, 5_792, 16, 6, true), 100).unwrap_err();
        assert!(
            refused.to_string().contains("its pixels would take"),
            "{refused}"
        );
        // Its pixels and its decoder's rows fit; its copy beside them does
        // not: eight bytes a pixel and four more, for 5,000 square.
        let refused = scale("image/png", &header_png(5_000, 5_000, 16, 6, true), 100).unwrap_err();
        assert!(
            refused
                .to_string()
                .contains("its pixels would take 300000000 bytes"),
            "{refused}"
        );
    }

    // A GIF's frame off its screen has its frame buffer held to what the
    // screen's pixels and indices leave, and a screen whose pixels and indices
    // pass the bound is refused before either is allocated.
    #[test]
    fn a_gif_frame_off_its_screen_is_held_to_what_the_output_leaves() {
        let refused = scale(
            "image/gif",
            &gif_with_frame((8_000, 8_000), 1, (8_000, 8_000)),
            100,
        )
        .unwrap_err();
        assert!(
            refused.to_string().contains("its pixels would take"),
            "{refused}"
        );
        // A frame buffer that fits in what decoding leaves, but not with
        // its indices beside it.
        let refused = scale(
            "image/gif",
            &gif_with_frame((4_000, 4_000), 1, (6_500, 6_500)),
            100,
        )
        .unwrap_err();
        assert!(
            refused
                .to_string()
                .contains("passes the bounds the host decodes an image within"),
            "{refused}"
        );
    }

    // A progressive JPEG's decoder holds every block's coefficients at once,
    // two bytes for each of sixty-four, and a baseline one whose first scan
    // lacks a component does too; those are counted before decoding, and a
    // baseline one scanning every component at once holds a row of blocks
    // alone.
    #[test]
    fn a_jpegs_coefficients_count_against_the_decode_bound_where_its_decoder_holds_them() {
        let three = [0x11, 0x11, 0x11];
        let refused = scale(
            "image/jpeg",
            &jpeg_frame(0xC2, 8_000, 8_000, &three, 1),
            100,
        )
        .unwrap_err();
        assert!(
            refused.to_string().contains("its pixels would take"),
            "{refused}"
        );
        let whole = |bytes: &[u8]| match Header::read(ImageFormat::Jpeg, bytes).unwrap() {
            Header::Jpeg { whole, .. } => whole,
            other => panic!("{other:?}"),
        };
        assert!(whole(&jpeg_frame(0xC2, 800, 600, &three, 1)), "progressive");
        assert!(
            whole(&jpeg_frame(0xC0, 800, 600, &three, 1)),
            "a partial first scan"
        );
        assert!(
            !whole(&jpeg_frame(0xC0, 800, 600, &three, 3)),
            "every component at once"
        );
        let coefficients = 3 * 128 * 1_000 * 1_000;
        assert!(jpeg_working(8_000, 8_000, &[(1, 1); 3], true, 0) > coefficients);
        assert!(jpeg_working(8_000, 8_000, &[(1, 1); 3], false, 0) < coefficients / 32);
        // Sampled at 4:2:0, the chroma's blocks a quarter of the luma's.
        let sampled = jpeg_working(8_000, 8_000, &[(2, 2), (1, 1), (1, 1)], true, 0);
        assert!(sampled > 128 * 1_000 * 1_000 * 3 / 2, "{sampled}");
        assert!(sampled < coefficients, "{sampled}");
        // A second frame, as its decoder refuses it.
        let mut twice = jpeg_frame(0xC0, 800, 600, &three, 3);
        let frame = twice[2..22].to_vec();
        twice.splice(2..2, frame);
        assert!(Header::read(ImageFormat::Jpeg, &twice).is_err());
    }

    // A lossless WebP's decoder builds as many Huffman code groups as its
    // entropy-coded data names, which its header does not bound, so it is
    // refused before anything of it is decoded; so is a lossy one whose alpha
    // is lossless, wherever its chunk is.
    #[test]
    fn a_webp_whose_decoders_memory_its_header_does_not_bound_is_never_decoded() {
        let before = decodes();
        for (what, bytes) in [
            ("lossless", lossless_webp(64, 32)),
            ("lossless alpha", extended_webp((48, 24), Some(1), &[])),
        ] {
            let refused = scale("image/webp", &bytes, 16).unwrap_err();
            assert!(
                refused.to_string().contains("lossless WebP"),
                "{what}: {refused}"
            );
        }
        let mut frame = b"ANMF".to_vec();
        frame.extend_from_slice(&28u32.to_le_bytes());
        frame.extend_from_slice(&[0; 16]);
        frame.extend_from_slice(b"VP8L");
        frame.extend_from_slice(&4u32.to_le_bytes());
        frame.extend_from_slice(&[0x2F, 0, 0, 0]);
        let refused = scale("image/webp", &extended_webp((48, 24), None, &frame), 16).unwrap_err();
        assert!(
            refused.to_string().contains("lossless WebP"),
            "a frame's: {refused}"
        );
        let refused = scale(
            "image/webp",
            &extended_webp((48, 24), None, &frame[24..]),
            16,
        )
        .unwrap_err();
        assert!(
            refused.to_string().contains("lossless WebP"),
            "beside the image: {refused}"
        );
        assert_eq!(decodes(), before, "nothing was decoded");
    }

    fn webp_content(bytes: Vec<u8>) -> AttachmentContent {
        AttachmentContent {
            artifact_id: ArtifactId::generate(),
            media_type: "image/webp".into(),
            bytes: Arc::from(bytes),
        }
    }

    // A lossless WebP, or a lossy one whose alpha is lossless, is never
    // decoded; where only the native edge asks for a copy it is sent as its own
    // bytes, which count toward the call's bound as any source's do.
    #[test]
    fn a_lossless_webp_is_sent_as_itself_where_only_the_native_edge_asks() {
        let store = ScaledImages::new(CACHE_BYTES);
        let native = Target {
            native: Some(16),
            bound: None,
            squares: None,
            no_gif: false,
        };
        let before = decodes();
        let images: Vec<AttachmentContent> =
            [lossless_webp(64, 32), extended_webp((48, 24), Some(1), &[])]
                .into_iter()
                .map(webp_content)
                .collect();
        let prepared = prepare(&images, native, &store);
        for image in &images {
            assert_eq!(prepared.of(image.artifact_id, 0), Some(&Outcome::Original));
        }
        assert_eq!(decodes(), before, "never decoded");

        // Its bytes count: beside a lossless WebP of 3,145,000 bytes, four
        // copies of 3,100,000 fit in the call and a fifth does not.
        let mut padded = lossless_webp(64, 32);
        padded.resize(3_145_000, 0);
        let mut images = vec![webp_content(padded)];
        for n in 0..5 {
            let mut source = header_png(4_000 + n, 4_000, 8, 2, false);
            source.resize(3_145_000, 0);
            let image = content(source);
            kept(&store, &image.bytes, 16, 3_100_000);
            images.push(image);
        }
        let prepared = prepare(&images, native, &store);
        assert_eq!(
            prepared.of(images[0].artifact_id, 0),
            Some(&Outcome::Original)
        );
        assert!(matches!(
            prepared.of(images[4].artifact_id, 0),
            Some(Outcome::Scaled(_))
        ));
        assert!(matches!(
            prepared.of(images[5].artifact_id, 0),
            Some(Outcome::Withheld(_))
        ));
    }

    // Where the provider's bound requires a copy of a lossless WebP, which the
    // host never decodes, it is withheld with its line, a lossy one whose alpha
    // is lossless as well.
    #[test]
    fn a_lossless_webp_the_providers_bound_requires_a_copy_of_is_withheld() {
        let store = ScaledImages::new(CACHE_BYTES);
        let bound = Target {
            native: None,
            bound: Some(16),
            squares: None,
            no_gif: false,
        };
        let before = decodes();
        let images: Vec<AttachmentContent> =
            [lossless_webp(64, 32), extended_webp((48, 24), Some(1), &[])]
                .into_iter()
                .map(webp_content)
                .collect();
        let prepared = prepare(&images, bound, &store);
        for image in &images {
            let Some(Outcome::Withheld(note)) = prepared.of(image.artifact_id, 0) else {
                panic!("withheld");
            };
            assert!(
                note.contains("was not sent: it is a lossless WebP"),
                "{note}"
            );
        }
        assert_eq!(decodes(), before, "never decoded");
    }

    // An image whose decoding and scaling cannot fit within the decode bound is
    // never decoded, and is sent as its own bytes where only the native edge
    // asks for a copy, whether its header shows it or its decoder finds it
    // before allocating past what it was left; one that does not decode is
    // still withheld.
    #[test]
    fn an_image_the_decode_bound_refuses_is_sent_as_itself_where_only_the_native_edge_asks() {
        let store = ScaledImages::new(CACHE_BYTES);
        let rgba = content(header_png(8_000, 8_000, 8, 6, true));
        let native = Target {
            native: Some(2_576),
            bound: None,
            squares: None,
            no_gif: false,
        };
        let prepared = prepare(std::slice::from_ref(&rgba), native, &store);
        assert_eq!(prepared.of(rgba.artifact_id, 0), Some(&Outcome::Original));
        assert!(matches!(
            store.scaled("image/png", &rgba.bytes, 2_576),
            Err(Unscalable::PastDecodeBound(why)) if why.contains("its pixels would take")
        ));
        let gif = AttachmentContent {
            artifact_id: ArtifactId::generate(),
            media_type: "image/gif".into(),
            bytes: Arc::from(gif_with_frame((4_000, 4_000), 1, (6_500, 6_500))),
        };
        let small = Target {
            native: Some(100),
            bound: None,
            squares: None,
            no_gif: false,
        };
        let prepared = prepare(std::slice::from_ref(&gif), small, &store);
        assert_eq!(
            prepared.of(gif.artifact_id, 0),
            Some(&Outcome::Original),
            "refused by its decoder's own limits"
        );
        let broken = content(header_png(500, 500, 8, 2, true));
        let prepared = prepare(std::slice::from_ref(&broken), small, &store);
        assert!(
            matches!(
                prepared.of(broken.artifact_id, 0),
                Some(Outcome::Withheld(note)) if note.contains("it does not decode")
            ),
            "an image that does not decode is not sent"
        );
    }

    // Where the provider's bound requires a copy of an image the decode bound
    // refuses, it is withheld with its line.
    #[test]
    fn an_image_the_decode_bound_refuses_is_withheld_where_the_providers_bound_requires_a_copy() {
        let store = ScaledImages::new(CACHE_BYTES);
        let rgba = content(header_png(8_000, 8_000, 8, 6, true));
        let bound = Target {
            native: Some(2_576),
            bound: Some(3_000),
            squares: None,
            no_gif: false,
        };
        let prepared = prepare(std::slice::from_ref(&rgba), bound, &store);
        let Some(Outcome::Withheld(note)) = prepared.of(rgba.artifact_id, 0) else {
            panic!("withheld");
        };
        assert!(
            note.contains(
                "an image 8000 pixels on its longer side was not sent: its pixels would take"
            ),
            "{note}"
        );
    }

    // A lossy WebP is decoded within the bound and becomes a PNG, its alpha
    // kept where its alpha is uncompressed; one whose image is not its canvas's
    // size, or whose chunk passes its end, is refused before it is decoded.
    #[test]
    fn a_lossy_webp_is_scaled_within_the_bound_and_a_malformed_one_refused() {
        let scaled = scale("image/webp", LOSSY_WEBP, 24).unwrap();
        assert_eq!(
            (scaled.media_type, scaled.width, scaled.height),
            ("image/png", 24, 12)
        );
        let scaled = scale("image/webp", &extended_webp((48, 24), Some(0), &[]), 24).unwrap();
        let decoded = image::load_from_memory(&scaled.bytes).unwrap();
        assert!(decoded.color().has_alpha(), "its alpha kept");
        assert_eq!((decoded.width(), decoded.height()), (24, 12));
        let refused = scale("image/webp", &extended_webp((96, 48), None, &[]), 24).unwrap_err();
        assert!(
            refused.to_string().contains("not the size of its canvas"),
            "{refused}"
        );
        let mut past = LOSSY_WEBP.to_vec();
        past[16] = 0xFF;
        let refused = scale("image/webp", &past, 24).unwrap_err();
        assert!(refused.to_string().contains("passes its end"), "{refused}");
        // Its planes, in whole macroblocks, beside its pixels.
        let refused = scale("image/webp", &lossy_saying(8_000, 8_000), 24).unwrap_err();
        assert!(
            refused.to_string().contains("its pixels would take"),
            "{refused}"
        );
        // Its alpha plane too: without it, these fit.
        let lossy = lossy_saying(6_500, 6_500);
        let refused = scale(
            "image/webp",
            &extended_webp_of(&lossy, (6_500, 6_500), Some(0), &[]),
            24,
        )
        .unwrap_err();
        assert!(
            refused.to_string().contains("its pixels would take"),
            "{refused}"
        );
    }

    // An image near the side bound in its widest colour, whose pixels are
    // nearly all of the bound, is decoded only where its scaled copy, and what
    // finishing that copy holds, fit too.
    #[test]
    fn an_image_near_the_bound_is_decoded_only_where_its_copy_fits_beside_it() {
        let rgba = header_png(8_000, 8_000, 8, 6, true);
        let refused = scale("image/png", &rgba, 2_576).unwrap_err();
        assert!(
            refused.to_string().contains("its pixels would take"),
            "{refused}"
        );
        let admitted = scale("image/png", &rgba, 1_568).unwrap_err();
        assert!(
            admitted.to_string().contains("it does not decode"),
            "{admitted}"
        );
        let grey = header_png(8_000, 8_000, 8, 0, true);
        let refused = scale("image/png", &grey, 7_999).unwrap_err();
        assert!(
            refused.to_string().contains("its pixels would take"),
            "{refused}"
        );
    }

    // A PNG's `tRNS`, which adds an alpha channel, is read before its decoder
    // is made and given its budget, so its pixels are not understated.
    #[test]
    fn a_pngs_transparency_is_read_before_its_decoder_is_made() {
        let mut bytes = header_png(400, 300, 8, 2, true);
        let mut chunk = b"tRNS".to_vec();
        chunk.extend_from_slice(&[0, 1, 0, 2, 0, 3]);
        let mut trns = 6u32.to_be_bytes().to_vec();
        trns.extend_from_slice(&chunk);
        trns.extend_from_slice(&crc(&chunk).to_be_bytes());
        bytes.splice(33..33, trns);
        assert!(matches!(
            Header::read(ImageFormat::Png, &bytes),
            Ok(Header::Png {
                transparency: true,
                ..
            })
        ));
        let refused = scale("image/png", &bytes, 100).unwrap_err();
        assert!(
            refused.to_string().contains("it does not decode"),
            "{refused}"
        );
    }

    // Each decoder's working memory is counted from its header as its sources
    // show it.
    #[test]
    fn each_decoders_working_memory_is_counted_from_its_header() {
        let png = Header::Png {
            width: 8_000,
            height: 10,
            depth: 16,
            colour: 6,
            transparency: false,
        };
        assert!(png.working(0) >= 32 * 64_001, "a PNG's rows");
        let gif = Header::Gif {
            width: 4_000,
            height: 1_000,
        };
        assert!(
            gif.working(100) >= 4_000_000 + 200,
            "a GIF's indices and metadata"
        );
        let webp = |alpha| Header::WebP {
            width: 1_000,
            height: 1_000,
            alpha,
        };
        let planes = 1_008 * 1_008 * 3 / 2;
        assert!(webp(false).working(100) >= planes + 300 + VP8_PARTITION_AHEAD);
        assert!(webp(true).working(100) >= webp(false).working(100) + 1_000_000);
        assert!(
            jpeg_working(8, 8, &[(1, 1)], false, 1_000_000) >= 4_000_000,
            "its input's copies"
        );
        assert!(
            jpeg_working(8_000, 8, &[(1, 1)], false, 0) >= 64 * 8_000 * 3,
            "a row of blocks"
        );
    }

    // `png` takes its own budget, for its chunks, when its decoder is made, so
    // it is given then what its pixels at most and its rows leave: a chunk past
    // that is refused there, though it would fit in the whole bound.
    // Sixteen-bit RGBA, 8,000 by 4,130, leaves it about a megabyte.
    #[test]
    fn a_pngs_own_budget_is_what_its_pixels_and_rows_leave() {
        let mut chunk = b"tEXtComment\0".to_vec();
        chunk.resize(chunk.len() + 2 * 1024 * 1024, b'a');
        let mut text = u32::try_from(chunk.len() - 4)
            .unwrap()
            .to_be_bytes()
            .to_vec();
        text.extend_from_slice(&chunk);
        text.extend_from_slice(&crc(&chunk).to_be_bytes());
        let mut bytes = header_png(8_000, 4_130, 16, 6, true);
        bytes.splice(33..33, text);
        let refused = scale("image/png", &bytes, 100).unwrap_err();
        assert!(
            refused.to_string().contains("passes the bounds"),
            "{refused}"
        );
    }

    // A copy is written only up to the bound on one image, never whole past it,
    // so finishing holds what is counted.
    #[test]
    fn a_copy_past_the_bound_on_one_image_is_not_written_whole() {
        let mut state = 0x2545_F491u32;
        let noise = image::RgbImage::from_fn(1_200, 1_200, |_, _| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let [a, b, c, _] = state.to_le_bytes();
            image::Rgb([a, b, c])
        });
        let mut source = Vec::new();
        DynamicImage::ImageRgb8(noise)
            .write_with_encoder(image::codecs::png::PngEncoder::new(&mut source))
            .unwrap();
        assert_eq!(
            scale("image/png", &source, 1_150),
            Err(Unscalable::PastViewBytes(1_150))
        );
        // What `decide` makes of it, the refusal kept for a source the
        // core's checks pass.
        let store = ScaledImages::new(CACHE_BYTES);
        let image = content(header_png(1_200, 1_200, 8, 2, false));
        store.lock().keep(
            (Sha256::digest(&image.bytes).into(), 1_150),
            Err(Unscalable::PastViewBytes(1_150)),
            ENTRY_COST,
            usize::MAX,
        );
        let bound = Target {
            native: None,
            bound: Some(1_150),
            squares: None,
            no_gif: false,
        };
        let Some(Outcome::Withheld(note)) = prepare(std::slice::from_ref(&image), bound, &store)
            .of(image.artifact_id, 0)
            .cloned()
        else {
            panic!("withheld where the bound requires the copy");
        };
        assert!(note.contains("passes the 3145728 bytes"), "{note}");
        let native = Target {
            native: Some(1_150),
            bound: None,
            squares: None,
            no_gif: false,
        };
        assert_eq!(
            prepare(std::slice::from_ref(&image), native, &store).of(image.artifact_id, 0),
            Some(&Outcome::Original),
            "the source, where only the native edge asked"
        );
    }

    // Every image's bytes count toward the call's bound, those sent as their
    // own bytes first, so copies larger than their sources, met before them,
    // never take the call past it.
    #[test]
    fn scaled_copies_never_take_a_call_past_its_bound_on_images_whatever_their_order() {
        let store = ScaledImages::new(usize::MAX);
        let bound = Target {
            native: None,
            bound: Some(3_000),
            squares: None,
            no_gif: false,
        };
        let each = usize::try_from(MAX_VIEW_BYTES).unwrap() - 1024;
        let mut images: Vec<AttachmentContent> = (0..5)
            .map(|n| content(header_png(4_000 + n, 4_000, 8, 2, false)))
            .collect();
        for image in &images {
            kept(&store, &image.bytes, 3_000, each);
        }
        for n in 0..6 {
            let mut original = header_png(2_000 + n, 2_000, 8, 2, false);
            original.resize(2 * 1024 * 1024, 0);
            images.push(content(original));
        }
        let prepared = prepare(&images, bound, &store);
        let mut sent = 0u64;
        for (index, image) in images.iter().enumerate() {
            match prepared.of(image.artifact_id, 0).unwrap() {
                Outcome::Original => sent += image.bytes.len() as u64,
                Outcome::Scaled(scaled) => sent += scaled.bytes.len() as u64,
                Outcome::Withheld(_) => assert!(index < 5, "an original is never withheld"),
            }
            if index >= 5 {
                assert_eq!(prepared.of(image.artifact_id, 0), Some(&Outcome::Original));
            }
        }
        assert!(sent <= MAX_CALL_IMAGE_BYTES, "{sent}");
        assert!(matches!(
            prepared.of(images[0].artifact_id, 0),
            Some(Outcome::Scaled(_))
        ));
    }

    // An image a call carries twice is decided at each place: the first, which
    // fits, is sent, and only the second is withheld, and the call's bound
    // counts only what is sent.
    #[test]
    fn a_repeated_image_past_the_call_bound_is_withheld_only_where_it_passes_it() {
        let store = ScaledImages::new(usize::MAX);
        let bound = Target {
            native: None,
            bound: Some(3_000),
            squares: None,
            no_gif: false,
        };
        let each = usize::try_from(MAX_VIEW_BYTES).unwrap() - 1024;
        let mut images: Vec<AttachmentContent> = (0..4)
            .map(|n| content(header_png(4_000 + n, 4_000, 8, 2, false)))
            .collect();
        for image in &images {
            kept(&store, &image.bytes, 3_000, each);
        }
        let twice = content(header_png(5_000, 4_000, 8, 2, false));
        kept(&store, &twice.bytes, 3_000, each);
        let small = content(header_png(5_001, 4_000, 8, 2, false));
        kept(&store, &small.bytes, 3_000, 512 * 1024);
        images.extend([twice.clone(), twice.clone(), small.clone()]);
        let prepared = prepare(&images, bound, &store);
        assert!(matches!(
            prepared.of(twice.artifact_id, 0),
            Some(Outcome::Scaled(_))
        ));
        assert!(matches!(
            prepared.of(twice.artifact_id, 1),
            Some(Outcome::Withheld(_))
        ));
        assert!(
            matches!(prepared.of(small.artifact_id, 0), Some(Outcome::Scaled(_))),
            "a later copy that fits beside what is sent is sent"
        );
        let request = showing(&images);
        let rendered = crate::wire::split(
            &request,
            &seeing(None),
            crate::wire::Images::Sent(&prepared),
            crate::wire::Pairing::Native,
        )
        .unwrap();
        let parts = rendered
            .user
            .iter()
            .filter(|part| matches!(part, crate::wire::Part::Image { .. }))
            .count();
        let notes: usize = rendered
            .user
            .iter()
            .filter_map(|part| match part {
                crate::wire::Part::Text(text) => Some(text.matches("was not sent").count()),
                crate::wire::Part::Image { .. } | crate::wire::Part::File { .. } => None,
            })
            .sum();
        assert_eq!(
            (parts, notes),
            (6, 1),
            "the first of the two sent, the second a line"
        );
    }

    #[derive(Debug)]
    struct Fixed;

    impl crate::credential::CredentialResolver for Fixed {
        fn resolve(
            &self,
            _: &str,
            _: &[crate::credential::CredentialSource],
        ) -> Result<crate::credential::Secret, crate::credential::CredentialError> {
            Ok(crate::credential::Secret::new(
                "sk-test-key-0123456789".to_owned(),
            ))
        }
    }

    // No adapter's call or stream decodes on the async executor's thread. Under
    // the current-thread runtime the test's thread is the executor's only
    // worker; each path is given an image of its own size, so none finds
    // another's copy kept, and the endpoint, a refused port, is reached only
    // after the images are prepared.
    #[tokio::test]
    async fn every_adapters_call_and_stream_decode_off_the_async_executor() {
        use crate::contract::ProviderAdapter;
        let transport = || Arc::new(crate::http::HyperTransport::new().unwrap());
        let binding = |provider: &str| {
            crate::credential::CredentialBinding::for_provider(
                oath_core::ids::CredentialBindingId::generate(),
                provider,
                provider,
                None,
            )
        };
        let timeout = std::time::Duration::from_secs(10);
        let paths = [
            ("messages", false),
            ("messages", true),
            ("responses", false),
            ("responses", true),
            ("chat", false),
            ("chat", true),
        ];
        for (index, (path, streamed)) in (0u32..).zip(paths) {
            let adapter: Box<dyn ProviderAdapter> = match path {
                "messages" => Box::new(crate::anthropic::AnthropicAdapter::new(
                    crate::anthropic::AnthropicDeployment {
                        model: "claude-test-model".into(),
                        endpoint: "http://127.0.0.1:1/v1/messages".into(),
                        constraints: seeing(Some(500)),
                        binding: binding("anthropic"),
                        timeout,
                    },
                    Arc::new(Fixed),
                    transport(),
                )),
                "responses" => Box::new(crate::openai::OpenaiAdapter::new(
                    crate::openai::OpenaiDeployment {
                        model: "gpt-test-model".into(),
                        endpoint: "http://127.0.0.1:1/v1/responses".into(),
                        constraints: seeing(Some(500)),
                        binding: binding("openai"),
                        timeout,
                    },
                    Arc::new(Fixed),
                    transport(),
                )),
                _ => Box::new(crate::compatible::CompatibleAdapter::new(
                    crate::compatible::CompatibleDeployment {
                        model: "qwen3-vl:8b".into(),
                        endpoint: "http://127.0.0.1:1/v1/chat/completions".into(),
                        constraints: seeing(Some(500)),
                        binding: None,
                        timeout,
                        reach: crate::http::Reach::Anywhere,
                        request: serde_json::Map::new(),
                    },
                    Arc::new(Fixed),
                    transport(),
                )),
            };
            let source = png(1_101 + 2 * index, 700);
            let request = showing(&[content(source.clone())]);
            let before = decodes();
            if streamed {
                let _ = adapter.stream(request).await;
            } else {
                let _ = adapter.invoke(request).await;
            }
            assert_eq!(
                decodes(),
                before,
                "{path}, streamed {streamed}: the executor's thread decoded"
            );
            assert!(
                ScaledImages::shared()
                    .lock()
                    .find(&(Sha256::digest(&source).into(), 500))
                    .is_some(),
                "{path}, streamed {streamed}: its image was scaled"
            );
        }
    }
}
