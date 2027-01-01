//! Images scaled to what a model reads, through each adapter: an image past its
//! model's native long edge sent at that edge, an image at or under it sent as
//! its own bytes, the Messages API's many-image bound met by scaling rather
//! than withholding, the same copy at every call, and an image that cannot be
//! decoded within the host's bounds withheld with a line saying why.

use crate::support;

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use oath_core::context::{
    Attachment, ContextAuthority, SemanticContext, SemanticMessage, SemanticRole,
};
use oath_core::ids::{ArtifactId, ContextManifestId, CredentialBindingId, InvocationId};
use oath_core::inference::{Modality, ModelConstraints, ReasoningIntensity};
use oath_inference::anthropic::{
    AnthropicAdapter, AnthropicDeployment, MANY_IMAGES, MANY_IMAGES_SIDE,
};
use oath_inference::compatible::{CompatibleAdapter, CompatibleDeployment};
use oath_inference::contract::{AttachmentContent, InferenceRequest, ProviderAdapter};
use oath_inference::credential::{
    CredentialBinding, CredentialError, CredentialResolver, CredentialSource, Secret,
};
use oath_inference::http::{HyperTransport, Reach};
use oath_inference::openai::{OpenaiAdapter, OpenaiDeployment};
use oath_inference::scale::{CACHE_BYTES, ScaledImages};
use serde_json::{Value, json};

#[derive(Debug)]
struct Fixed;

impl CredentialResolver for Fixed {
    fn resolve(&self, _: &str, _: &[CredentialSource]) -> Result<Secret, CredentialError> {
        Ok(Secret::new("sk-test-key-0123456789".to_owned()))
    }
}

fn seeing(edge: Option<u32>) -> ModelConstraints {
    ModelConstraints {
        context_limit: 200_000,
        output_limit: 4_096,
        supported_modalities: vec![Modality::Text, Modality::Image],
        supported_reasoning: vec![ReasoningIntensity::Off],
        supports_tools: true,
        supports_structured_output: false,
        image_long_edge: edge,
    }
}

fn binding(provider: &str) -> CredentialBinding {
    CredentialBinding::for_provider(CredentialBindingId::generate(), provider, provider, None)
}

fn anthropic_at(url: &str, edge: Option<u32>) -> AnthropicAdapter {
    AnthropicAdapter::new(
        AnthropicDeployment {
            model: "claude-test-model".into(),
            endpoint: url.into(),
            constraints: seeing(edge),
            binding: binding("anthropic"),
            timeout: Duration::from_secs(10),
        },
        Arc::new(Fixed),
        Arc::new(HyperTransport::new().unwrap()),
    )
}

fn anthropic(edge: Option<u32>) -> AnthropicAdapter {
    anthropic_at("http://127.0.0.1:1/v1/messages", edge)
}

fn openai(edge: Option<u32>) -> OpenaiAdapter {
    openai_at("http://127.0.0.1:1/v1/responses", edge)
}

fn openai_at(url: &str, edge: Option<u32>) -> OpenaiAdapter {
    OpenaiAdapter::new(
        OpenaiDeployment {
            model: "gpt-test-model".into(),
            endpoint: url.into(),
            constraints: seeing(edge),
            binding: binding("openai"),
            timeout: Duration::from_secs(10),
        },
        Arc::new(Fixed),
        Arc::new(HyperTransport::new().unwrap()),
    )
}

fn compatible(edge: Option<u32>) -> CompatibleAdapter {
    compatible_at("http://127.0.0.1:1/v1/chat/completions", edge)
}

fn compatible_at(url: &str, edge: Option<u32>) -> CompatibleAdapter {
    CompatibleAdapter::new(
        CompatibleDeployment {
            model: "qwen3-vl:8b".into(),
            endpoint: url.into(),
            constraints: seeing(edge),
            binding: None,
            timeout: Duration::from_secs(10),
            reach: Reach::Anywhere,
            request: serde_json::Map::new(),
        },
        Arc::new(Fixed),
        Arc::new(HyperTransport::new().unwrap()),
    )
}

/// A deterministic picture, `width` by `height`, that compresses as a
/// picture does, not as a flat colour.
fn picture(width: u32, height: u32) -> image::RgbImage {
    image::RgbImage::from_fn(width, height, |x, y| {
        image::Rgb([
            (x * 7 % 256) as u8,
            (y * 5 % 256) as u8,
            ((x / 9 + y / 13) % 256) as u8,
        ])
    })
}

fn png(width: u32, height: u32) -> Vec<u8> {
    let mut out = Vec::new();
    image::DynamicImage::ImageRgb8(picture(width, height))
        .write_with_encoder(image::codecs::png::PngEncoder::new(&mut out))
        .unwrap();
    out
}

fn jpeg(width: u32, height: u32) -> Vec<u8> {
    let mut out = Vec::new();
    image::DynamicImage::ImageRgb8(picture(width, height))
        .write_with_encoder(image::codecs::jpeg::JpegEncoder::new_with_quality(
            &mut out, 80,
        ))
        .unwrap();
    out
}

fn gif(width: u32, height: u32) -> Vec<u8> {
    let mut out = Vec::new();
    image::DynamicImage::ImageRgba8(
        image::DynamicImage::ImageRgb8(picture(width, height)).to_rgba8(),
    )
    .write_with_encoder(image::codecs::gif::GifEncoder::new(&mut out))
    .unwrap();
    out
}

/// A lossless WebP of noise, as the `image` crate writes every WebP: its
/// decoder's memory is not bounded by its header, so it is never decoded
/// (a lossy one is scaled in `scale`'s tests).
fn webp(width: u32, height: u32) -> Vec<u8> {
    let mut state = 0x2545_F491u32;
    let noise = image::RgbImage::from_fn(width, height, |_, _| {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let [a, b, c, _] = state.to_le_bytes();
        image::Rgb([a, b, c])
    });
    let mut out = Vec::new();
    image::DynamicImage::ImageRgb8(noise)
        .write_with_encoder(image::codecs::webp::WebPEncoder::new_lossless(&mut out))
        .unwrap();
    out
}

/// A PNG's signature and header alone, which the core's checks read: of
/// `depth` bits and colour type `colour`, with the start of an image data
/// chunk after it where `idat`, so a decoder reads its header and no more.
fn header_png(width: u32, height: u32, depth: u8, colour: u8, idat: bool) -> Vec<u8> {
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

/// A request whose observation shows each of `images`, a media type and
/// its bytes, in order; an artifact named twice is shown twice.
fn showing(images: &[(&str, Arc<[u8]>, ArtifactId)]) -> InferenceRequest {
    let mut observation = SemanticMessage::text(
        SemanticRole::ToolObservation,
        ContextAuthority::ActiveTaskState,
        "OBSERVATION: the views",
    );
    let mut given: Vec<AttachmentContent> = Vec::new();
    for (media_type, bytes, artifact_id) in images {
        observation.attachments.push(Attachment {
            artifact_id: *artifact_id,
            modality: Modality::Image,
            mime_type: (*media_type).into(),
            sensitivity: oath_core::sensitivity::Sensitivity::Normal,
            shown_by_yes: false,
            pixels: None,
            closely: false,
            whole: None,
        });
        if !given.iter().any(|g| g.artifact_id == *artifact_id) {
            given.push(AttachmentContent {
                artifact_id: *artifact_id,
                media_type: (*media_type).into(),
                bytes: Arc::clone(bytes),
            });
        }
    }
    let mut request = InferenceRequest::new(
        InvocationId::generate(),
        SemanticContext::new(
            ContextManifestId::generate(),
            vec![
                observation,
                SemanticMessage::text(
                    SemanticRole::CurrentUser,
                    ContextAuthority::ActiveTaskState,
                    "USER: what do they show?",
                ),
            ],
        ),
        ReasoningIntensity::Off,
    );
    for content in given {
        request = request.with_attachment(content);
    }
    request
}

fn one(media_type: &str, bytes: Vec<u8>) -> (&str, Arc<[u8]>, ArtifactId) {
    (media_type, Arc::from(bytes), ArtifactId::generate())
}

/// Each image a rendered Messages request sends: its media type and bytes.
fn anthropic_images(body: &Value) -> Vec<(String, Vec<u8>)> {
    body["messages"][0]["content"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|block| block["type"] == "image")
        .map(|block| {
            let source = &block["source"];
            (
                source["media_type"].as_str().unwrap().to_owned(),
                base64::engine::general_purpose::STANDARD
                    .decode(source["data"].as_str().unwrap())
                    .unwrap(),
            )
        })
        .collect()
}

/// Each image a data URL carries in `urls`: its media type and bytes.
fn data_urls<'v>(urls: impl Iterator<Item = &'v str>) -> Vec<(String, Vec<u8>)> {
    urls.map(|url| {
        let (head, data) = url.strip_prefix("data:").unwrap().split_once(',').unwrap();
        (
            head.trim_end_matches(";base64").to_owned(),
            base64::engine::general_purpose::STANDARD
                .decode(data)
                .unwrap(),
        )
    })
    .collect()
}

fn openai_images(body: &Value) -> Vec<(String, Vec<u8>)> {
    data_urls(
        body["input"][0]["content"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|part| part["type"] == "input_image")
            .map(|part| part["image_url"].as_str().unwrap()),
    )
}

fn compatible_images(body: &Value) -> Vec<(String, Vec<u8>)> {
    let user = body["messages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["role"] == "user")
        .unwrap();
    data_urls(
        user["content"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|part| part["type"] == "image_url")
            .map(|part| part["image_url"]["url"].as_str().unwrap()),
    )
}

fn size_of(bytes: &[u8]) -> (u32, u32) {
    let image = image::load_from_memory(bytes).unwrap();
    (image.width(), image.height())
}

// An image past its model's native long edge reaches the provider at that edge,
// its aspect kept.
#[test]
fn an_image_past_the_models_native_edge_is_sent_at_that_edge_its_aspect_kept() {
    let request = showing(&[one("image/png", png(3_000, 1_500))]);
    let (body, _) = anthropic(Some(2_576)).render(&request).unwrap();
    let images = anthropic_images(&body);
    assert_eq!(images.len(), 1);
    assert_eq!(images[0].0, "image/png");
    assert_eq!(size_of(&images[0].1), (2_576, 1_288));
}

// An image at or under the native edge is sent as its own bytes, unchanged,
// never scaled up.
#[test]
fn an_image_at_or_under_the_native_edge_is_sent_as_its_own_bytes() {
    for (width, height) in [(2_576, 1_000), (640, 480)] {
        let source = png(width, height);
        let request = showing(&[one("image/png", source.clone())]);
        let (body, _) = anthropic(Some(2_576)).render(&request).unwrap();
        assert_eq!(
            anthropic_images(&body),
            vec![("image/png".to_owned(), source)],
            "{width}x{height}"
        );
    }
}

// A JPEG stays a JPEG, and a GIF becomes a PNG, lossless; the part's media type
// is the scaled image's. A lossless WebP, which the host never decodes, is sent
// as its own bytes where only the native edge asks for a copy, and withheld
// with its line where the provider's bound requires one. A lossy WebP becoming
// a PNG is held by `scale`'s own tests, there being no lossy encoder in the
// build to write one here.
#[test]
fn a_jpeg_is_scaled_as_a_jpeg_a_gif_as_a_png_and_a_lossless_webp_sent_as_itself_or_withheld() {
    let source = webp(800, 400);
    let request = showing(&[one("image/webp", source.clone())]);
    let (body, _) = anthropic(Some(400)).render(&request).unwrap();
    assert_eq!(
        anthropic_images(&body),
        vec![("image/webp".to_owned(), source)],
        "its own bytes"
    );
    let mut images: Vec<_> = (0..MANY_IMAGES)
        .map(|n| one("image/png", png(100 + n as u32, 80)))
        .collect();
    images.push(one("image/webp", webp(MANY_IMAGES_SIDE + 100, 60)));
    let (body, _) = anthropic(None).render(&showing(&images)).unwrap();
    assert_eq!(
        anthropic_images(&body).len(),
        MANY_IMAGES,
        "withheld past the bound"
    );
    assert!(body.to_string().contains("it is a lossless WebP"), "{body}");
    for (media_type, source, sent_as) in [
        ("image/jpeg", jpeg(2_000, 1_000), "image/jpeg"),
        ("image/gif", gif(2_000, 1_000), "image/png"),
    ] {
        let request = showing(&[one(media_type, source)]);
        let (body, _) = anthropic(Some(400)).render(&request).unwrap();
        let images = anthropic_images(&body);
        assert_eq!(images.len(), 1, "{media_type}");
        assert_eq!(images[0].0, sent_as, "{media_type}");
        assert_eq!(
            oath_core::image::sniff(&images[0].1),
            Some(sent_as),
            "{media_type}: its bytes are what its part says"
        );
        assert_eq!(size_of(&images[0].1), (400, 200), "{media_type}");
    }
}

// A copy carries no metadata, so the turn a camera recorded is applied to its
// pixels: the model is shown it as a viewer shows it.
#[test]
fn a_scaled_jpeg_is_turned_as_its_camera_recorded() {
    // A little-endian TIFF block of one entry: orientation (0x0112) 6, a
    // turn of ninety degrees clockwise.
    let mut exif = b"II\x2a\x00\x08\x00\x00\x00\x01\x00".to_vec();
    exif.extend_from_slice(&[
        0x12, 0x01, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00,
    ]);
    exif.extend_from_slice(&[0, 0, 0, 0]);
    let mut source = Vec::new();
    let mut encoder = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut source, 80);
    image::ImageEncoder::set_exif_metadata(&mut encoder, exif).unwrap();
    image::DynamicImage::ImageRgb8(picture(2_000, 1_000))
        .write_with_encoder(encoder)
        .unwrap();
    let request = showing(&[one("image/jpeg", source)]);
    let (body, _) = anthropic(Some(1_000)).render(&request).unwrap();
    let images = anthropic_images(&body);
    assert_eq!(size_of(&images[0].1), (500, 1_000), "turned upright");
}

// A request of 21 images, one of 4,000 pixels a side, sends every image, none
// past 3,000 pixels; no line replaces one.
#[test]
fn a_request_of_more_than_twenty_images_sends_every_one_none_past_three_thousand_pixels() {
    let mut images: Vec<_> = (0..MANY_IMAGES)
        .map(|n| one("image/png", png(100 + n as u32, 80)))
        .collect();
    images.push(one("image/png", png(4_000, 4_000)));
    let (body, _) = anthropic(None).render(&showing(&images)).unwrap();
    let sent = anthropic_images(&body);
    assert_eq!(sent.len(), MANY_IMAGES + 1, "every image is sent");
    for (_, bytes) in &sent {
        let (width, height) = size_of(bytes);
        assert!(width.max(height) <= MANY_IMAGES_SIDE, "{width}x{height}");
    }
    assert_eq!(size_of(&sent[MANY_IMAGES].1), (3_000, 3_000));
    assert!(!body.to_string().contains("was not sent"));

    // Twenty is the threshold, not past it: with no native edge declared,
    // the large image is sent as its own bytes.
    let twenty: Vec<_> = images[MANY_IMAGES - 19..].to_vec();
    let (body, _) = anthropic(None).render(&showing(&twenty)).unwrap();
    let sent = anthropic_images(&body);
    assert_eq!(sent.len(), 20);
    assert_eq!(sent[19].1, images[MANY_IMAGES].1.to_vec());
}

// The provider counts every image block of a request, an image resent from an
// earlier turn as well, so the threshold does.
#[test]
fn the_many_image_threshold_counts_an_image_sent_twice_in_one_request() {
    let big = one("image/png", png(3_500, 1_000));
    let mut images: Vec<_> = (0..10)
        .map(|n| one("image/png", png(100 + n, 80)))
        .collect();
    let repeated = images.clone();
    images.extend(repeated);
    images.push(big);
    assert_eq!(images.len(), MANY_IMAGES + 1);
    let (body, _) = anthropic(None).render(&showing(&images)).unwrap();
    let sent = anthropic_images(&body);
    assert_eq!(sent.len(), MANY_IMAGES + 1);
    assert_eq!(size_of(&sent[MANY_IMAGES].1), (3_000, 857));
}

// The same image scaled in two calls, and by a fresh store as a restarted
// host's is, gives the same bytes, so a prompt cache's prefix holding it still
// matches.
#[test]
fn the_same_image_scaled_twice_or_after_a_restart_gives_the_same_bytes() {
    for (media_type, source) in [
        ("image/png", png(3_000, 2_000)),
        ("image/jpeg", jpeg(3_000, 2_000)),
    ] {
        let adapter = anthropic(Some(1_200));
        let image = one(media_type, source.clone());
        let (first, _) = adapter
            .render(&showing(std::slice::from_ref(&image)))
            .unwrap();
        let (second, _) = adapter
            .render(&showing(&[one(media_type, source.clone())]))
            .unwrap();
        let first = anthropic_images(&first);
        assert_eq!(size_of(&first[0].1), (1_200, 800), "{media_type}: scaled");
        assert_eq!(first, anthropic_images(&second), "{media_type}");
        let fresh = ScaledImages::new(CACHE_BYTES)
            .scaled(oath_core::image::sniff(&source).unwrap(), &source, 1_200)
            .unwrap();
        assert_eq!(first[0].1, fresh.bytes.to_vec(), "{media_type}");
    }
}

// Reads it: an image whose header passes the core's checks but that does not
// decode is withheld with a line saying why, and so is one whose pixels would
// pass the decode bound where the provider's bound requires a copy; nothing
// panics.
#[test]
fn an_image_that_cannot_be_decoded_within_the_bounds_is_withheld_saying_why() {
    for (source, why) in [
        (header_png(3_000, 2_000, 8, 2, true), "it does not decode"),
        (png(3_000, 2_000)[..4_000].to_vec(), "it does not decode"),
    ] {
        assert!(oath_core::image::inspect("image/png", &source).is_ok());
        let request = showing(&[one("image/png", source)]);
        let (body, _) = anthropic(Some(2_576)).render(&request).unwrap();
        assert!(anthropic_images(&body).is_empty(), "{why}");
        let text = body["messages"][0]["content"].to_string();
        assert!(
            text.contains("pixels on its longer side was not sent") && text.contains(why),
            "{why}: {text}"
        );
    }
    // Six thousand pixels square at eight bytes a pixel, in a request of
    // more than twenty images, past whose bound a copy is required.
    let mut images: Vec<_> = (0..MANY_IMAGES)
        .map(|n| one("image/png", png(100 + n as u32, 80)))
        .collect();
    images.push(one("image/png", header_png(6_000, 6_000, 16, 6, true)));
    let (body, _) = anthropic(None).render(&showing(&images)).unwrap();
    assert_eq!(anthropic_images(&body).len(), MANY_IMAGES);
    let text = body.to_string();
    assert!(
        text.contains(
            "an image 6000 pixels on its longer side was not sent: its pixels would take"
        ),
        "{text}"
    );
}

// An image the decode bound refuses, where only the native edge asks for a
// copy, is sent as its own bytes for the provider to scale, sent it: an 8,000
// pixel square RGBA PNG to a model reading at 2,576.
#[test]
fn an_image_the_decode_bound_refuses_is_sent_as_itself_where_only_the_native_edge_asks() {
    let source = header_png(8_000, 8_000, 8, 6, true);
    let request = showing(&[one("image/png", source.clone())]);
    let (body, _) = anthropic(Some(2_576)).render(&request).unwrap();
    assert_eq!(
        anthropic_images(&body),
        vec![("image/png".to_owned(), source)],
        "its own bytes"
    );
    assert!(!body.to_string().contains("was not sent"));
}

// An image withheld in a many-image request is withheld alone; the rest are
// scaled and sent.
#[test]
fn a_withheld_image_leaves_the_rest_of_a_many_image_request_sent() {
    let mut images: Vec<_> = (0..MANY_IMAGES)
        .map(|n| one("image/png", png(100 + n as u32, 80)))
        .collect();
    images.push(one("image/png", header_png(4_000, 4_000, 8, 2, true)));
    let (body, _) = anthropic(None).render(&showing(&images)).unwrap();
    assert_eq!(anthropic_images(&body).len(), MANY_IMAGES);
    assert!(
        body.to_string()
            .contains("an image 4000 pixels on its longer side was not sent")
    );
}

// The OpenAI and the compatible adapters scale to the edge their deployment
// declares, none where none is declared, and apply no many-image bound, which
// only the Messages API documents.
#[test]
fn the_openai_and_compatible_adapters_scale_only_to_a_declared_edge() {
    let source = png(4_000, 2_000);
    let mut many: Vec<_> = (0..MANY_IMAGES)
        .map(|n| one("image/png", png(100 + n as u32, 80)))
        .collect();
    many.push(one("image/png", source.clone()));
    let request = showing(&many);

    let (body, _) = openai(Some(2_048)).render(&request).unwrap();
    let sent = openai_images(&body);
    assert_eq!(sent.len(), MANY_IMAGES + 1);
    assert_eq!(size_of(&sent[MANY_IMAGES].1), (2_048, 1_024));
    let (body, _) = openai(None).render(&request).unwrap();
    assert_eq!(
        openai_images(&body)[MANY_IMAGES].1,
        source,
        "no edge, no bound"
    );

    let (body, _) = compatible(Some(1_024)).render(&request).unwrap();
    let sent = compatible_images(&body);
    assert_eq!(sent.len(), MANY_IMAGES + 1);
    assert_eq!(size_of(&sent[MANY_IMAGES].1), (1_024, 512));
    let (body, _) = compatible(None).render(&request).unwrap();
    assert_eq!(
        compatible_images(&body)[MANY_IMAGES].1,
        source,
        "no edge, no bound"
    );
}

// An image is withheld from the compatible wire format's single string as well,
// the line in the text it sends.
#[test]
fn a_withheld_image_is_a_line_in_the_compatible_adapters_text() {
    let request = showing(&[one("image/png", header_png(3_000, 2_000, 8, 2, true))]);
    let (body, _) = compatible(Some(1_024)).render(&request).unwrap();
    let user = &body["messages"].as_array().unwrap().last().unwrap()["content"];
    assert!(
        user.as_str().is_some_and(
            |text| text.contains("an image 3000 pixels on its longer side was not sent")
        ),
        "{user}"
    );
}

// The adapter's own call sends the scaled copy, prepared before the request
// leaves, and the request names its scaled side.
#[tokio::test]
async fn an_adapters_call_sends_the_scaled_copy() {
    let server = support::Server::start(
        support::Reply::new(
            200,
            json!({
                "id": "msg_1", "type": "message", "role": "assistant",
                "content": [{ "type": "text", "text": "a picture" }],
                "stop_reason": "end_turn",
                "usage": { "input_tokens": 10, "output_tokens": 2 }
            }),
            "request-id",
            "req_0001",
        ),
        "/v1/messages",
    )
    .await;
    let adapter = anthropic_at(&server.url, Some(1_568));
    adapter
        .invoke(showing(&[one("image/png", png(3_136, 1_000))]))
        .await
        .unwrap();
    let sent = anthropic_images(&server.requests()[0].body);
    assert_eq!(sent.len(), 1);
    assert_eq!(size_of(&sent[0].1), (1_568, 500));
}

// Every adapter's own call and its stream send the scaled copy, prepared before
// the request leaves; the reply, refused, does not matter, since what was sent
// is what is held.
#[tokio::test]
async fn every_adapters_call_and_stream_send_the_scaled_copy() {
    for path in ["/v1/messages", "/v1/responses", "/v1/chat/completions"] {
        for streamed in [false, true] {
            let server = support::Server::start(
                support::Reply::new(
                    400,
                    json!({ "error": { "type": "invalid_request_error", "message": "no" } }),
                    "request-id",
                    "req_0002",
                ),
                path,
            )
            .await;
            let adapter: Box<dyn ProviderAdapter> = match path {
                "/v1/messages" => Box::new(anthropic_at(&server.url, Some(1_568))),
                "/v1/responses" => Box::new(openai_at(&server.url, Some(1_568))),
                _ => Box::new(compatible_at(&server.url, Some(1_568))),
            };
            let request = showing(&[one("image/png", png(3_136, 1_000))]);
            if streamed {
                let _ = adapter.stream(request).await;
            } else {
                let _ = adapter.invoke(request).await;
            }
            let received = server.requests();
            let body = &received.first().expect("the request was sent").body;
            let sent = match path {
                "/v1/messages" => anthropic_images(body),
                "/v1/responses" => openai_images(body),
                _ => compatible_images(body),
            };
            assert_eq!(sent.len(), 1, "{path}, streamed {streamed}");
            assert_eq!(
                size_of(&sent[0].1),
                (1_568, 500),
                "{path}, streamed {streamed}"
            );
        }
    }
}
