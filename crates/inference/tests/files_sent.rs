//! A file a provider reads itself, on each provider's wire: where it stands, what is said
//! of the part meant, what it is counted at, and what becomes of a call whose server
//! takes no such file.

use std::sync::Arc;
use std::time::Duration;

use oath_core::context::{
    AnsweredCall, Attachment, ContextAuthority, SemanticContext, SemanticMessage, SemanticRole,
};
use oath_core::ids::{ArtifactId, ContextManifestId, CredentialBindingId, InvocationId};
use oath_core::inference::{Modality, ModelConstraints, ReasoningIntensity};
use oath_core::look::{Part, Whole};
use oath_inference::anthropic::{AnthropicAdapter, AnthropicDeployment};
use oath_inference::compatible::{CompatibleAdapter, CompatibleDeployment};
use oath_inference::contract::{AttachmentContent, InferenceRequest, ProviderAdapter};
use oath_inference::credential::{
    CredentialBinding, CredentialError, CredentialResolver, CredentialSource, Secret,
};
use oath_inference::error::ErrorClass;
use oath_inference::google::{GoogleAdapter, GoogleDeployment};
use oath_inference::http::{HyperTransport, Reach};
use oath_inference::openai::{OpenaiAdapter, OpenaiDeployment};
use serde_json::{Value, json};

use crate::support::{Reply, Server};

#[derive(Debug)]
struct Key;

impl CredentialResolver for Key {
    fn resolve(&self, _: &str, _: &[CredentialSource]) -> Result<Secret, CredentialError> {
        Ok(Secret::new("a-test-key-0123456789".to_owned()))
    }
}

pub(crate) const PROVIDERS: [&str; 4] = ["anthropic", "openai", "google", "compatible"];

pub(crate) fn path(provider: &str) -> &'static str {
    match provider {
        "anthropic" => "/v1/messages",
        "openai" => "/v1/responses",
        "google" => "/v1beta/interactions",
        _ => "/v1/chat/completions",
    }
}

pub(crate) fn adapter(provider: &str, url: &str) -> Box<dyn ProviderAdapter> {
    let constraints = ModelConstraints {
        context_limit: 200_000,
        output_limit: 4_096,
        supported_modalities: vec![
            Modality::Text,
            Modality::Image,
            Modality::Document,
            Modality::Audio,
            Modality::Video,
        ],
        supported_reasoning: vec![ReasoningIntensity::Off],
        supports_tools: true,
        supports_structured_output: true,
        image_long_edge: None,
    };
    let binding = || {
        CredentialBinding::for_provider(CredentialBindingId::generate(), provider, provider, None)
    };
    let (model, endpoint) = ("a-test-model".to_owned(), url.to_owned());
    let (key, http) = (Arc::new(Key), Arc::new(HyperTransport::new().unwrap()));
    let timeout = Duration::from_secs(10);
    match provider {
        "anthropic" => Box::new(AnthropicAdapter::new(
            AnthropicDeployment {
                model,
                endpoint,
                constraints,
                binding: binding(),
                timeout,
            },
            key,
            http,
        )),
        "openai" => Box::new(OpenaiAdapter::new(
            OpenaiDeployment {
                model,
                endpoint,
                constraints,
                binding: binding(),
                timeout,
            },
            key,
            http,
        )),
        "google" => Box::new(GoogleAdapter::new(
            GoogleDeployment {
                model,
                endpoint,
                constraints,
                binding: binding(),
                timeout,
            },
            key,
            http,
        )),
        _ => Box::new(CompatibleAdapter::new(
            CompatibleDeployment {
                model,
                endpoint,
                constraints,
                binding: None,
                timeout,
                reach: Reach::Anywhere,
                request: serde_json::Map::new(),
            },
            key,
            http,
        )),
    }
}

/// What `provider` answers a call it takes.
pub(crate) fn done(provider: &str) -> Reply {
    let body = match provider {
        "anthropic" => json!({
            "id": "m", "type": "message", "role": "assistant", "model": "a-test-model",
            "content": [{ "type": "text", "text": "done" }], "stop_reason": "end_turn",
            "usage": { "input_tokens": 9, "output_tokens": 1 }
        }),
        "openai" => json!({
            "id": "r", "object": "response", "status": "completed", "model": "a-test-model",
            "output": [{ "type": "message", "id": "msg_1", "role": "assistant",
                "status": "completed",
                "content": [{ "type": "output_text", "text": "done", "annotations": [] }] }],
            "incomplete_details": null, "usage": { "input_tokens": 9, "output_tokens": 1 }
        }),
        "google" => {
            return Reply::events(&[
                json!({ "event_type": "step.start", "index": 0,
                        "step": { "type": "model_output" } }),
                json!({ "event_type": "step.delta", "index": 0,
                        "delta": { "type": "text", "text": "done" } }),
                json!({ "event_type": "step.stop", "index": 0 }),
                json!({ "event_type": "interaction.completed", "interaction": {
                    "id": "v1", "status": "completed", "service_tier": "standard",
                    "usage": { "total_input_tokens": 9, "total_output_tokens": 1 } } }),
            ]);
        }
        _ => json!({
            "id": "c", "object": "chat.completion",
            "choices": [{ "index": 0, "finish_reason": "stop",
                          "message": { "role": "assistant", "content": "done" } }]
        }),
    };
    Reply::new(200, body, "x-request-id", "req_1")
}

fn refused(said: &str) -> Reply {
    Reply::new(
        400,
        json!({ "type": "error", "error": {
            "type": "invalid_request_error", "code": "invalid_request", "message": said } }),
        "x-request-id",
        "req_1",
    )
}

fn whole(essence: &str, name: &str) -> Whole {
    Whole {
        essence: essence.to_owned(),
        name: name.to_owned(),
        pages: Some(2),
        words: Some(3_000),
        millis: None,
        part: Part::default(),
        begins: None,
        begins_at: None,
    }
}

/// A turn whose one call's result shows `whole`.
fn showing(whole: Whole, closely: bool) -> InferenceRequest {
    let artifact_id = ArtifactId::generate();
    let essence = whole.essence.clone();
    let mut result = SemanticMessage::text(
        SemanticRole::ToolObservation,
        ContextAuthority::ActiveTaskState,
        "RESULT: what it is",
    )
    .answering(AnsweredCall {
        call_id: "operation_a".to_owned(),
        tool: "artifact.view".to_owned(),
        arguments: json!({ "path": whole.name }).to_string(),
        response: 0,
        failed: false,
        place: None,
    });
    result.attachments.push(Attachment {
        artifact_id,
        modality: Whole::modality_of(&essence).unwrap(),
        mime_type: essence.clone(),
        sensitivity: oath_core::sensitivity::Sensitivity::Normal,
        shown_by_yes: false,
        pixels: None,
        closely,
        whole: Some(whole),
    });
    InferenceRequest::new(
        InvocationId::generate(),
        SemanticContext::new(
            ContextManifestId::generate(),
            vec![
                SemanticMessage::text(
                    SemanticRole::CurrentUser,
                    ContextAuthority::ActiveTaskState,
                    "USER: read it",
                ),
                result,
            ],
        ),
        ReasoningIntensity::Off,
    )
    .with_tools(vec![oath_inference::contract::ToolDescriptor {
        name: "artifact.view".into(),
        description: "look at a file".into(),
        input_schema: json!({ "type": "object",
                              "properties": { "path": { "type": "string" } } }),
    }])
    .with_attachment(AttachmentContent {
        artifact_id,
        media_type: essence,
        bytes: b"%PDF".to_vec().into(),
    })
}

/// Every object in `body` whose `type` is one of `kinds`, wherever it stands.
fn parts(body: &Value, kinds: &[&str]) -> Vec<Value> {
    let mut found = Vec::new();
    let mut left = vec![body];
    while let Some(value) = left.pop() {
        match value {
            Value::Array(all) => left.extend(all),
            Value::Object(all) => {
                if all
                    .get("type")
                    .and_then(Value::as_str)
                    .is_some_and(|kind| kinds.contains(&kind))
                {
                    found.push(value.clone());
                }
                left.extend(all.values());
            }
            _ => {}
        }
    }
    found
}

const FILE_PARTS: [&str; 6] = [
    "document",
    "input_file",
    "input_audio",
    "file",
    "audio",
    "video",
];

async fn sent_of(provider: &'static str, whole: Whole, closely: bool) -> (Vec<Value>, Value) {
    let server = Server::answering(move |_| done(provider), path(provider)).await;
    let answer = adapter(provider, &server.url)
        .invoke(showing(whole, closely))
        .await
        .unwrap();
    assert_eq!(answer.text(), "done", "{provider}");
    let body = server.requests()[0].body.clone();
    (parts(&body, &FILE_PARTS), body)
}

// A PDF is sent as each provider takes one, by its name, inside the result that shows it
// where the provider has a place for it there.
#[tokio::test]
async fn a_pdf_is_sent_as_itself_on_every_wire() {
    let of = |provider| sent_of(provider, whole("application/pdf", "report.pdf"), false);
    let (sent, body) = of("anthropic").await;
    let document = json!({ "type": "document", "title": "report.pdf", "source": {
        "type": "base64", "media_type": "application/pdf", "data": "JVBERg==" },
        "citations": { "enabled": true } });
    // The end of the turn may be marked for the provider's cache.
    let mut inside = body["messages"].as_array().unwrap().last().unwrap()["content"][0].clone();
    assert_eq!(inside["type"], "tool_result");
    assert_eq!(sent.len(), 1);
    inside["content"][1]
        .as_object_mut()
        .unwrap()
        .remove("cache_control");
    assert_eq!(inside["content"][1], document);

    let (sent, body) = of("openai").await;
    let file = json!({ "type": "input_file", "filename": "report.pdf", "detail": "auto",
                       "file_data": "data:application/pdf;base64,JVBERg==" });
    assert_eq!(sent, std::slice::from_ref(&file));
    let last = body["input"].as_array().unwrap().last().unwrap();
    assert_eq!(last["type"], "function_call_output");
    assert_eq!(last["output"][1], file);

    let (sent, body) = of("google").await;
    let document = json!({ "type": "document", "mime_type": "application/pdf",
                           "data": "JVBERg==" });
    assert_eq!(sent, std::slice::from_ref(&document));
    // Beside the words of its result, a call Google did not sign being told as words.
    let last = body["input"].as_array().unwrap().last().unwrap();
    let said = last["content"].as_array().unwrap();
    let at = said.iter().position(|part| *part == document).unwrap();
    assert!(said[at - 1]["text"].as_str().unwrap().contains("RESULT"));

    let (sent, body) = of("compatible").await;
    let file = json!({ "type": "file", "file": { "filename": "report.pdf",
                       "file_data": "data:application/pdf;base64,JVBERg==" } });
    assert_eq!(sent, [file]);
    let last = body["messages"].as_array().unwrap().last().unwrap();
    assert_eq!(last["role"], "user", "a tool's message is words alone");
}

// Google is told which part of a file is meant, the file sent whole, by its own names for
// what a file is; and OpenAI, whose results hold no sound, is sent it after them.
#[tokio::test]
async fn what_of_a_file_is_meant_is_said_and_sound_stands_where_it_may() {
    let mut slides = whole(
        "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "talk.pptx",
    );
    slides.part.pages = Some((3, 7));
    let (sent, _) = sent_of("google", slides, true).await;
    assert_eq!(sent[0]["type"], "document");
    assert_eq!(sent[0]["resolution"], "high");
    assert_eq!(
        sent[0]["processing"],
        json!({ "type": "static", "page_options": { "start_page": 3, "end_page": 7 } })
    );
    let mut clip = whole("video/quicktime", "clip.mov");
    clip.part = Part {
        pages: None,
        from: Some(61_500),
        until: Some(90_000),
        frames: Some(500),
    };
    let (sent, _) = sent_of("google", clip, false).await;
    assert_eq!(sent[0]["type"], "video");
    assert_eq!(sent[0]["mime_type"], "video/mov");
    assert_eq!(
        sent[0]["processing"],
        json!({ "type": "static", "start_offset": "61.500s", "end_offset": "90.000s",
                "fps": 0.5 })
    );
    let sound = || whole("audio/wav", "call.wav");
    let (sent, _) = sent_of("google", sound(), true).await;
    assert_eq!(
        sent,
        [json!({ "type": "audio", "mime_type": "audio/wav", "data": "JVBERg==" })],
        "all of it, and no finer than it is"
    );
    let (sent, body) = sent_of("openai", sound(), false).await;
    assert_eq!(
        sent,
        [json!({ "type": "input_audio", "audio_url": "data:audio/wav;base64,JVBERg==" })]
    );
    let input = body["input"].as_array().unwrap();
    let (output, after) = (&input[input.len() - 2], &input[input.len() - 1]);
    assert_eq!(output["type"], "function_call_output");
    assert!(output["output"].is_string(), "{output}");
    assert_eq!(after["role"], "user");
    assert!(
        after["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("operation_a"),
        "{after}"
    );
}

// A server that knows no such file is sent the call again with a line in its place, and
// from then on offered none; one that cannot read this file is offered the next. What is
// refused for another reason is refused.
#[tokio::test]
async fn a_server_that_takes_no_file_is_asked_again_without_it() {
    for provider in PROVIDERS {
        for (said, knows) in [
            ("unknown type 'document', 'file' or 'input_file'", false),
            ("Could not process PDF: the document is damaged", true),
        ] {
            let server = Server::answering(
                move |body| {
                    if parts(body, &FILE_PARTS).is_empty() {
                        done(provider)
                    } else {
                        refused(said)
                    }
                },
                path(provider),
            )
            .await;
            let adapter = adapter(provider, &server.url);
            assert!(adapter.files_taken().pdf.is_some(), "{provider}");
            for _ in 0..2 {
                let asked = showing(whole("application/pdf", "report.pdf"), false);
                let answer = adapter.invoke(asked).await.unwrap();
                assert_eq!(answer.text(), "done", "{provider}: {said}");
            }
            let carried: Vec<usize> = server
                .requests()
                .iter()
                .map(|sent| parts(&sent.body, &FILE_PARTS).len())
                .collect();
            let expected: &[usize] = match (knows, provider) {
                (true, _) => &[1, 0, 1, 0],
                // Tried after the results too, where its result may not hold it.
                (false, "openai") => &[1, 1, 0, 0],
                (false, _) => &[1, 0, 0],
            };
            assert_eq!(carried, expected, "{provider}: {said}");
            assert_eq!(
                adapter.files_taken().pdf.is_some(),
                knows,
                "{provider}: {said}"
            );
            let last = server.requests().last().unwrap().body.to_string();
            assert!(
                last.contains("[report.pdf itself was not sent: the model's server does not"),
                "{provider}: {last}"
            );
        }
        let server =
            Server::answering(|_| refused("your credit has run out"), path(provider)).await;
        let asked = showing(whole("application/pdf", "report.pdf"), false);
        let error = adapter(provider, &server.url)
            .invoke(asked)
            .await
            .unwrap_err();
        assert_eq!(error.class, ErrorClass::InvalidRequest, "{provider}");
    }
}

// What a file takes of the model's input is counted by its pages and its words, whatever
// its size in bytes; and what a deployment is not declared to take, its adapter does not
// say it takes.
#[tokio::test]
async fn a_file_is_counted_by_what_is_in_it_and_taken_only_where_declared() {
    for provider in PROVIDERS {
        let adapter = adapter(provider, "http://127.0.0.1:9/nowhere");
        let estimate = |pages| {
            let mut whole = whole("application/pdf", "report.pdf");
            whole.pages = Some(pages);
            adapter
                .estimate_input_tokens(&showing(whole, false))
                .unwrap()
        };
        let page = adapter.files_taken().pdf.unwrap().tokens;
        assert!((500..4_000).contains(&page), "{provider}: {page}");
        assert_eq!(estimate(12) - estimate(2), 10 * page, "{provider}");
        let undeclared = adapter.files_taken().of(&[Modality::Text, Modality::Image]);
        assert!(
            undeclared.pdf.is_none()
                && undeclared.office.is_none()
                && undeclared.sound.is_none()
                && undeclared.video.is_none(),
            "{provider}"
        );
        assert!(
            adapter.files_taken().pdf.unwrap().bytes <= adapter.attached_bytes(),
            "{provider}"
        );
    }
}

/// `seconds` of sound of one voice.
fn recording(seconds: u32) -> Vec<u8> {
    let rate = 16_000_u32;
    let samples: Vec<u8> = (0..seconds * rate)
        .flat_map(|at| (if at % 80 < 40 { 6_000_i16 } else { -6_000 }).to_le_bytes())
        .collect();
    let size = u32::try_from(samples.len()).unwrap();
    let mut out = b"RIFF".to_vec();
    out.extend((36 + size).to_le_bytes());
    out.extend(b"WAVEfmt ");
    out.extend(16_u32.to_le_bytes());
    out.extend([1, 0, 1, 0]);
    out.extend(rate.to_le_bytes());
    out.extend((rate * 2).to_le_bytes());
    out.extend([2, 0, 16, 0]);
    out.extend(b"data");
    out.extend(size.to_le_bytes());
    out.extend(samples);
    out
}

fn hearing(provider: oath_core::inference::ProviderKind, url: &str) -> impl ProviderAdapter {
    use oath_inference::transcription::{TranscriptionAdapter, TranscriptionDeployment};
    TranscriptionAdapter::new(
        TranscriptionDeployment {
            provider,
            model: "a-transcriber".to_owned(),
            endpoint: url.to_owned(),
            constraints: ModelConstraints {
                context_limit: 1_000_000,
                output_limit: 100_000,
                supported_modalities: vec![Modality::Audio],
                supported_reasoning: vec![ReasoningIntensity::Off],
                supports_tools: false,
                supports_structured_output: false,
                image_long_edge: None,
            },
            binding: Some(CredentialBinding::for_provider(
                CredentialBindingId::generate(),
                "a",
                "a",
                None,
            )),
            timeout: Duration::from_secs(10),
            reach: Reach::Anywhere,
        },
        Arc::new(Key),
        Arc::new(HyperTransport::new().unwrap()),
    )
}

fn of_a_recording(seconds: u32) -> InferenceRequest {
    let mut heard = whole("audio/wav", "call.wav");
    heard.pages = None;
    heard.words = None;
    heard.millis = Some(u64::from(seconds) * 1_000);
    let mut request = showing(heard, false);
    request.attachments[0].bytes = recording(seconds).into();
    request
}

// A server that gives words and no times is sent the sound a piece at a time, each in the
// form it takes, and each piece's words are given the time it begins at; what it is charged
// for is how long the sound is. One that fails part way is billed what it had answered.
#[tokio::test]
async fn words_without_times_are_asked_for_a_piece_at_a_time() {
    let server = Server::answering(
        |body| {
            assert!(body.is_null(), "a form is no JSON");
            Reply::new(
                200,
                json!({ "text": " and so \n on ", "usage": { "type": "tokens",
                        "input_tokens": 14, "output_tokens": 3, "total_tokens": 17 } }),
                "x-request-id",
                "req_1",
            )
        },
        "/v1/audio/transcriptions",
    )
    .await;
    // Beside where a conversation would be asked for.
    let beside = server.url.replace("/audio/transcriptions", "/responses");
    let adapter = hearing(oath_core::inference::ProviderKind::Openai, &beside);
    let answer = adapter.invoke(of_a_recording(70)).await.unwrap();
    let text = answer.text();
    let lines: Vec<&str> = text.lines().collect();
    assert!((3..=5).contains(&lines.len()), "{lines:?}");
    assert_eq!(lines[0], "[0:00] and so on");
    assert!(
        lines[1].starts_with("[0:1") || lines[1].starts_with("[0:2"),
        "{lines:?}"
    );
    assert_eq!(answer.usage.sound_millis, Some(70_000));
    assert_eq!(answer.usage.input_tokens, 14 * lines.len() as u64);
    for sent in server.requests() {
        let kind = sent.headers.get("content-type").unwrap();
        assert!(
            kind.starts_with("multipart/form-data; boundary=oath-"),
            "{kind}"
        );
        assert_eq!(
            sent.headers.get("authorization").map(String::as_str),
            Some("Bearer a-test-key-0123456789")
        );
    }

    let count = std::sync::atomic::AtomicUsize::new(0);
    let failing = Server::answering(
        move |_| {
            if count.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                Reply::new(200, json!({ "text": "one" }), "x-request-id", "req_1")
            } else {
                refused("no more")
            }
        },
        "/v1/audio/transcriptions",
    )
    .await;
    let adapter = hearing(
        oath_core::inference::ProviderKind::OpenaiCompatible,
        &failing.url,
    );
    let error = adapter.invoke(of_a_recording(300)).await.unwrap_err();
    assert!(error.message.contains("no more"), "{error}");
}

// Google's is sent the sound whole, asked for each word's time and who says it; and where
// it gives neither, for the words alone from then on.
#[tokio::test]
async fn googles_transcriber_is_asked_for_times_and_speakers() {
    let word = |said: &str, who: u32, from: &str, to: &str| {
        json!({ "type": "word_info", "text": said, "speaker": format!("spk:{who}"),
                "start_offset": from, "end_offset": to })
    };
    let words = json!([
        word("Shall", 0, "0.100s", "0.400s"),
        word("we?", 0, "0.500s", "0.800s"),
        word("Yes.", 1, "61.000s", "61.300s")
    ]);
    let server = Server::answering(
        move |body| {
            let mode = &body["generation_config"]["transcription_config"]["mode"];
            assert_eq!(mode["type"], "verbatim");
            // A recording longer than a minute, here, is one it tells no speakers of.
            let long = body["input"][0]["data"].as_str().unwrap().len() > 3_000_000;
            let content = match (mode.get("diarization_mode").is_some(), long) {
                (true, true) => return refused("diarization_mode is not supported"),
                (true, false) => {
                    json!([{ "type": "text", "text": "Shall we? Yes.", "annotations": words }])
                }
                (false, _) => json!([{ "type": "text", "text": "Shall we? Yes." }]),
            };
            Reply::new(
                200,
                json!({ "id": "v1", "status": "completed", "service_tier": "standard",
                        "steps": [{ "type": "model_output", "content": content }],
                        "usage": { "total_input_tokens": 1_500, "total_output_tokens": 9 } }),
                "date",
                "Mon, 28 Dec 2026 07:30:00 GMT",
            )
        },
        "/v1beta/interactions",
    )
    .await;
    let adapter = hearing(oath_core::inference::ProviderKind::Google, &server.url);
    let answer = adapter.invoke(of_a_recording(62)).await.unwrap();
    assert_eq!(
        answer.text(),
        "[0:00] Speaker 1: Shall we?\n[1:01] Speaker 2: Yes."
    );
    assert_eq!(answer.usage.input_tokens, 1_500);
    let sent = server.requests()[0].clone();
    assert_eq!(sent.body["store"], false);
    assert_eq!(sent.body["input"][0]["type"], "audio");
    assert!(
        sent.body.get("system_instruction").is_none(),
        "it is told nothing"
    );
    assert_eq!(
        sent.headers.get("x-goog-api-key").map(String::as_str),
        Some("a-test-key-0123456789")
    );

    for _ in 0..2 {
        let answer = adapter.invoke(of_a_recording(90)).await.unwrap();
        assert_eq!(answer.text(), "[0:00] Shall we? Yes.");
    }
    assert_eq!(server.requests().len(), 4, "refused once");

    // Asked for words of anything else, it is asked nothing.
    let nothing = adapter
        .invoke(showing(whole("application/pdf", "report.pdf"), false))
        .await
        .unwrap_err();
    assert_eq!(nothing.class, ErrorClass::UnsupportedParameter);
    assert_eq!(server.requests().len(), 4);
}

// Anthropic is asked where in each document what its model says stands, and what it finds is
// written after what it is of, streamed or whole, by the page of the file; never beside an
// answer held to a schema, which its API refuses; and a server that knows no such thing is
// sent the documents without it from then on.
#[tokio::test]
async fn anthropic_says_where_in_a_document_each_thing_stands() {
    use futures_util::StreamExt as _;
    use oath_inference::contract::StreamEvent;
    let citation = json!({ "type": "page_location", "cited_text": "The \u{201c}lamp\u{201d}\n is lit.",
        "document_index": 0, "document_title": "report.pdf, from page 9",
        "start_page_number": 2, "end_page_number": 3 });
    let said = "It is lit[[report.pdf p. 10: \"The 'lamp' is lit.\"]], then.";
    let usage = json!({ "input_tokens": 9, "output_tokens": 1 });
    let streaming = {
        let citation = citation.clone();
        Server::answering(
            move |_| {
                Reply::events(&[
                    json!({ "type": "message_start", "message": { "id": "m", "usage": usage } }),
                    json!({ "type": "content_block_start", "index": 0,
                            "content_block": { "type": "text", "text": "", "citations": [] } }),
                    json!({ "type": "content_block_delta", "index": 0,
                            "delta": { "type": "citations_delta", "citation": citation } }),
                    json!({ "type": "content_block_delta", "index": 0,
                            "delta": { "type": "text_delta", "text": "It is lit" } }),
                    json!({ "type": "content_block_stop", "index": 0 }),
                    json!({ "type": "content_block_start", "index": 1,
                            "content_block": { "type": "text", "text": "" } }),
                    json!({ "type": "content_block_delta", "index": 1,
                            "delta": { "type": "text_delta", "text": ", then." } }),
                    json!({ "type": "content_block_stop", "index": 1 }),
                    json!({ "type": "message_delta", "delta": { "stop_reason": "end_turn" },
                            "usage": usage }),
                    json!({ "type": "message_stop" }),
                ])
            },
            path("anthropic"),
        )
        .await
    };
    let mut report = whole("application/pdf", "report.pdf");
    report.begins = Some(9);
    let asked = || showing(report.clone(), false);
    let reading = adapter("anthropic", &streaming.url);
    assert!(reading.files_taken().cites);
    let mut stream = reading.stream(asked()).await.unwrap();
    let (mut arrived, mut answer) = (String::new(), None);
    while let Some(event) = stream.next().await {
        match event.unwrap() {
            StreamEvent::TextDelta { text } => arrived.push_str(&text),
            StreamEvent::Completed(result) => answer = Some(result.text()),
            _ => {}
        }
    }
    assert_eq!(arrived, said);
    assert_eq!(answer.as_deref(), Some(said));
    let document = parts(&streaming.requests()[0].body, &["document"]).remove(0);
    assert_eq!(document["title"], "report.pdf, from page 9");
    assert_eq!(document["citations"], json!({ "enabled": true }));

    let schema = json!({ "type": "object", "additionalProperties": false, "required": ["word"],
        "properties": { "word": { "type": "string" } } });
    let _ = reading.invoke(asked().with_output_schema(schema)).await;
    let held = parts(&streaming.requests()[1].body, &["document"]).remove(0);
    assert!(held.get("citations").is_none(), "{held}");

    let refusing = Server::answering(
        |body| {
            if body.to_string().contains("\"citations\"") {
                refused("messages.1.content.0.document.citations: Extra inputs are not permitted")
            } else {
                done("anthropic")
            }
        },
        path("anthropic"),
    )
    .await;
    let reading = adapter("anthropic", &refusing.url);
    for _ in 0..2 {
        assert_eq!(reading.invoke(asked()).await.unwrap().text(), "done");
    }
    let carried: Vec<usize> = refusing
        .requests()
        .iter()
        .map(|sent| parts(&sent.body, &["document"]).len())
        .collect();
    assert_eq!(
        carried,
        [1, 1, 1],
        "refused once, and the document still sent"
    );
    assert!(!reading.files_taken().cites);
}
