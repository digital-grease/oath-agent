//! Images scaled to what a model reads.
//!
//! Each model reads an image at most at a native size and downscales a
//! larger one itself; every call resends the history, so an image past that
//! size costs its excess bytes on every call of a session. And past
//! twenty images in one request Anthropic refuses any image past a stricter
//! bound a side. So, before an image leaves the host:
//!
//! - **Its target** ([`Target`]) is the smaller of its deployment's model's
//!   native long edge, where the model declares one
//!   (`ModelConstraints::image_long_edge`), and its provider's bound, where
//!   the request is past the provider's threshold. An image at or under its
//!   target is sent as its own bytes, unchanged.
//! - **The core's checks stand first** (`oath_core::image::inspect`: the
//!   media type from the bytes, [`MAX_VIEW_SIDE`], the byte bounds): only an
//!   image they passed is decoded, and the decoder is held to
//!   [`MAX_VIEW_SIDE`] a side and [`MAX_DECODE_BYTES`] before it decodes.
//! - **Scaling** keeps the aspect, puts the longer side at the target and
//!   rounds the shorter to the nearest pixel, at least one; never up. A PNG,
//!   GIF or WebP becomes a PNG, a JPEG a JPEG at [`JPEG_QUALITY`]; the
//!   encoders' settings are fixed, so the copy is a function of the source
//!   bytes and the target alone, and a provider's prompt cache still
//!   matches it at the next call and after a restart.
//! - **Once, not every call**: copies are kept in [`ScaledImages`], keyed by
//!   the source's SHA-256 and the target, at most [`CACHE_BYTES`].
//! - **Never on the executor**: an adapter's call prepares its images in
//!   `prepare_off_executor`, on tokio's blocking pool, and one image is
//!   decoded at a time in the process, so [`MAX_DECODE_BYTES`] bounds the
//!   process, not each call.
//! - **Fails closed**: an image that does not decode within the bounds is
//!   withheld, a line in the host's words in its place saying why, as the
//!   many-image rule's withheld image was.

use std::collections::HashMap;
use std::io::Cursor;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use image::{DynamicImage, ImageDecoder as _, ImageFormat, ImageReader, Limits, metadata};
use oath_core::ids::ArtifactId;
use oath_core::image::{MAX_CALL_IMAGE_BYTES, MAX_VIEW_BYTES, MAX_VIEW_SIDE};
use sha2::{Digest as _, Sha256};

use crate::contract::{AttachmentContent, InferenceRequest};
use crate::error::{ErrorClass, ProviderError};

/// The most bytes the decoder may allocate for one image's pixels.
///
/// **Provisional**: an 8,000 by 8,000 image at four bytes a pixel, the largest
/// the core admits ([`MAX_VIEW_SIDE`]) in the widest colour the four formats
/// ordinarily decode to. An image whose pixels would need more, a sixteen-bit
/// RGBA PNG near the side bound, is withheld.
pub const MAX_DECODE_BYTES: u64 = 256 * 1024 * 1024;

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
#[error("{0}")]
pub struct Unscalable(String);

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
/// Returns [`Unscalable`] where the decoder refuses it within its bounds, it
/// does not decode, it is not past `side` as decoded, or it cannot be
/// encoded again; never a panic, which is caught and told as a failure.
pub fn scale(media_type: &'static str, bytes: &[u8], side: u32) -> Result<Scaled, Unscalable> {
    contained(|| decode_and_scale(media_type, bytes, side))
}

/// `work`, a panic in it caught and told as the image's failure, so a fault
/// in a decoder withholds one image rather than ending the host's call.
fn contained<T>(work: impl FnOnce() -> Result<T, Unscalable>) -> Result<T, Unscalable> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(work))
        .unwrap_or_else(|_| Err(Unscalable("its decoder failed".to_owned())))
}

/// The decoder's bounds, set before it reads a pixel.
fn limits() -> Limits {
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_VIEW_SIDE);
    limits.max_image_height = Some(MAX_VIEW_SIDE);
    limits.max_alloc = Some(MAX_DECODE_BYTES);
    limits
}

/// One image decoded at a time in the process: [`MAX_DECODE_BYTES`] is
/// then the most the decoders hold at once, however many calls prepare
/// images together.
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
) -> Result<Scaled, Unscalable> {
    let refused = |e: image::ImageError| match e {
        image::ImageError::Limits(limit) => Unscalable(format!(
            "it passes the bounds the host decodes an image within ({MAX_VIEW_SIDE} pixels a \
             side): {limit}"
        )),
        other => Unscalable(format!("it does not decode: {other}")),
    };
    let format = match media_type {
        "image/png" => ImageFormat::Png,
        "image/jpeg" => ImageFormat::Jpeg,
        "image/gif" => ImageFormat::Gif,
        "image/webp" => ImageFormat::WebP,
        other => {
            return Err(Unscalable(format!(
                "{other} is not an image the host scales"
            )));
        }
    };
    let _one_at_a_time = DECODING.lock().unwrap_or_else(PoisonError::into_inner);
    #[cfg(test)]
    let _counted = {
        use std::sync::atomic::Ordering;
        let now = DECODES_AT_ONCE.0.fetch_add(1, Ordering::SeqCst) + 1;
        DECODES_AT_ONCE.1.fetch_max(now, Ordering::SeqCst);
        DECODED_HERE.with(|count| count.set(count.get() + 1));
        Decrement
    };
    let mut reader = ImageReader::with_format(Cursor::new(bytes), format);
    reader.limits(limits());
    let mut decoder = reader.into_decoder().map_err(refused)?;
    let orientation = decoder
        .orientation()
        .unwrap_or(metadata::Orientation::NoTransforms);
    // The pixels' allocation is checked against the bound before any is
    // made, as `ImageReader::decode` checks it.
    let pixels = decoder.total_bytes();
    limits().reserve(pixels).map_err(|_| {
        Unscalable(format!(
            "its pixels would take {pixels} bytes, past the {MAX_DECODE_BYTES} the host \
             decodes an image within"
        ))
    })?;
    let decoded = DynamicImage::from_decoder(decoder).map_err(refused)?;
    let Some((width, height)) = scaled_size(decoded.width(), decoded.height(), side) else {
        return Err(Unscalable(
            "it decodes at a size its header does not give".to_owned(),
        ));
    };
    // Area averaging, not Lanczos3: `imageops::resize` holds a buffer of
    // sixteen bytes a pixel, the source's width by the target's height,
    // which for an 8,000 pixel square scaled to 3,000 is past the decode
    // bound itself; `thumbnail` writes straight into the scaled image, and
    // averaging every source pixel into one is a sound filter for scaling
    // down, the only way this scales.
    let color = decoded.color();
    let mut small = match (color.has_color(), color.has_alpha()) {
        (false, false) => DynamicImage::ImageLuma8(image::imageops::thumbnail(
            &decoded.into_luma8(),
            width,
            height,
        )),
        (false, true) => DynamicImage::ImageLumaA8(image::imageops::thumbnail(
            &decoded.into_luma_alpha8(),
            width,
            height,
        )),
        (true, false) => DynamicImage::ImageRgb8(image::imageops::thumbnail(
            &decoded.into_rgb8(),
            width,
            height,
        )),
        (true, true) => DynamicImage::ImageRgba8(image::imageops::thumbnail(
            &decoded.into_rgba8(),
            width,
            height,
        )),
    };
    // The copy carries no metadata, so the turn a camera recorded is
    // applied to its pixels, after scaling, where the image is small: the
    // model is shown it as a person's viewer shows it.
    small.apply_orientation(orientation);
    encode(media_type, &small)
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

/// `image` encoded as its source's kind is sent: a JPEG's as JPEG, every
/// other's as PNG, lossless.
fn encode(source: &'static str, image: &DynamicImage) -> Result<Scaled, Unscalable> {
    let failed =
        |e: image::ImageError| Unscalable(format!("its scaled copy cannot be encoded: {e}"));
    let mut out = Vec::new();
    let media_type = if source == "image/jpeg" {
        // A JPEG holds no alpha, and its source had none to keep.
        let rgb_or_grey = if image.color().has_color() {
            DynamicImage::ImageRgb8(image.to_rgb8())
        } else {
            DynamicImage::ImageLuma8(image.to_luma8())
        };
        rgb_or_grey
            .write_with_encoder(image::codecs::jpeg::JpegEncoder::new_with_quality(
                &mut out,
                JPEG_QUALITY,
            ))
            .map_err(failed)?;
        "image/jpeg"
    } else {
        image
            .write_with_encoder(image::codecs::png::PngEncoder::new_with_quality(
                &mut out,
                image::codecs::png::CompressionType::Default,
                image::codecs::png::FilterType::Adaptive,
            ))
            .map_err(failed)?;
        "image/png"
    };
    Ok(Scaled {
        media_type,
        bytes: Arc::from(out),
        width: image.width(),
        height: image.height(),
    })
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

/// What each image of a call is sent as, by its artifact.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Prepared(HashMap<ArtifactId, Outcome>);

impl Prepared {
    /// What `artifact`'s image is sent as, where it was prepared.
    pub(crate) fn of(&self, artifact: ArtifactId) -> Option<&Outcome> {
        self.0.get(&artifact)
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
    }
}

/// The images of `request`, each where it occurs in its context, with the
/// bytes the host gave for it; an image given none is left to the renderer,
/// which refuses the call for it.
fn occurrences(request: &InferenceRequest) -> Vec<AttachmentContent> {
    request
        .context
        .messages
        .iter()
        .flat_map(|message| &message.attachments)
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
/// more cost. A copy past [`MAX_VIEW_BYTES`] where the bound requires it,
/// or one that would take the call's images past [`MAX_CALL_IMAGE_BYTES`],
/// is withheld: the runtime held the sources within both, and scaling never
/// makes a call carry more than they did unless the provider requires it.
fn prepare(images: &[AttachmentContent], target: Target, store: &ScaledImages) -> Prepared {
    let mut prepared: HashMap<ArtifactId, Outcome> = HashMap::new();
    let mut carried: u64 = 0;
    for content in images {
        let outcome = match prepared.get(&content.artifact_id) {
            Some(outcome) => outcome.clone(),
            None => decide(content, target, store),
        };
        let bytes = match &outcome {
            Outcome::Original => content.bytes.len() as u64,
            Outcome::Scaled(scaled) => scaled.bytes.len() as u64,
            Outcome::Withheld(_) => 0,
        };
        let outcome = match outcome {
            Outcome::Scaled(scaled) if carried.saturating_add(bytes) > MAX_CALL_IMAGE_BYTES => {
                Outcome::Withheld(withheld(
                    scaled.width.max(scaled.height),
                    &format!(
                        "its scaled copy would take the call's images past the \
                         {MAX_CALL_IMAGE_BYTES} bytes one call may carry"
                    ),
                ))
            }
            other => {
                carried = carried.saturating_add(bytes);
                other
            }
        };
        prepared.insert(content.artifact_id, outcome);
    }
    Prepared(prepared)
}

/// What one image is sent as for `target`.
fn decide(content: &AttachmentContent, target: Target, store: &ScaledImages) -> Outcome {
    let Ok(facts) = oath_core::image::inspect(&content.media_type, &content.bytes) else {
        return Outcome::Original;
    };
    let long = facts.width.max(facts.height);
    let Some(side) = target.side().filter(|side| long > *side) else {
        return Outcome::Original;
    };
    // The provider refuses the source itself, not only reads it smaller.
    let required = target.bound.is_some_and(|bound| long > bound);
    match store.scaled(facts.media_type, &content.bytes, side) {
        Err(why) => Outcome::Withheld(withheld(long, &why.to_string())),
        Ok(scaled) if scaled.bytes.len() as u64 > MAX_VIEW_BYTES => {
            if required {
                Outcome::Withheld(withheld(
                    long,
                    &format!(
                        "its copy scaled to {side} pixels is {} bytes, above the \
                         {MAX_VIEW_BYTES} an image shown to a model may be",
                        scaled.bytes.len()
                    ),
                ))
            } else {
                Outcome::Original
            }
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
    let any_past = target.side().is_some_and(|side| {
        images.iter().any(|content| {
            oath_core::image::inspect(&content.media_type, &content.bytes)
                .is_ok_and(|facts| facts.width.max(facts.height) > side)
        })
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
        })
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(caught, Err(Unscalable("its decoder failed".to_owned())));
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

    // No worker thread of the async executor decodes; an adapter's call scales
    // its images on the blocking pool.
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
            },
        )
        .await
        .unwrap();
        assert!(matches!(prepared.of(artifact_id), Some(Outcome::Scaled(_))));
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
        };
        assert_eq!(both.side(), Some(2_576));
        let lower = Target {
            native: Some(2_576),
            bound: Some(2_000),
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
            }
        );
    }

    // The decoder is held to the side bound before it reads a pixel, whatever
    // reaches it.
    #[test]
    fn the_decoder_refuses_a_side_past_the_bound_before_it_decodes() {
        for (width, height) in [(8_001, 10), (10, 8_001)] {
            let refused =
                scale("image/png", &header_png(width, height, 8, 2, true), 100).unwrap_err();
            assert!(
                refused.0.contains("passes the bounds"),
                "{width} by {height}: {refused}"
            );
        }
    }

    // The pixels' allocation is checked against MAX_DECODE_BYTES before any is
    // made: six thousand pixels square at eight bytes a pixel is past it.
    #[test]
    fn the_decoder_refuses_pixels_past_the_allocation_bound_before_it_decodes() {
        let refused = scale("image/png", &header_png(6_000, 6_000, 16, 6, true), 100).unwrap_err();
        assert!(refused.0.contains("its pixels would take"), "{refused}");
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
            },
            &store,
        );
        assert_eq!(prepared.of(image.artifact_id), Some(&Outcome::Original));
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
        };
        let image = content(header_png(4_000, 4_000, 8, 2, false));
        kept(&store, &image.bytes, 1_000, image.bytes.len());
        let prepared = prepare(std::slice::from_ref(&image), native, &store);
        assert_eq!(prepared.of(image.artifact_id), Some(&Outcome::Original));

        let past = content(header_png(4_001, 4_000, 8, 2, false));
        kept(
            &store,
            &past.bytes,
            1_000,
            usize::try_from(MAX_VIEW_BYTES).unwrap() + 1,
        );
        let prepared = prepare(std::slice::from_ref(&past), native, &store);
        assert_eq!(prepared.of(past.artifact_id), Some(&Outcome::Original));

        let smaller = content(header_png(4_002, 4_000, 8, 2, false));
        kept(&store, &smaller.bytes, 1_000, smaller.bytes.len() - 1);
        let prepared = prepare(std::slice::from_ref(&smaller), native, &store);
        assert!(matches!(
            prepared.of(smaller.artifact_id),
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
        };
        let image = content(header_png(4_000, 4_000, 8, 2, false));
        kept(&store, &image.bytes, 3_000, image.bytes.len() + 100);
        let prepared = prepare(std::slice::from_ref(&image), bound, &store);
        assert!(matches!(
            prepared.of(image.artifact_id),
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
        let Some(Outcome::Withheld(note)) = prepared.of(past.artifact_id) else {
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
            let outcome = prepared.of(image.artifact_id).unwrap();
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
}
