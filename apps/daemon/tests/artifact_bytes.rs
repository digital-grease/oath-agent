//! `artifact.get`'s byte slices, and a display reaching a client over the
//! socket.
//!
//! A slice is answered as base64, at most `ArtifactBytes::MAX_LENGTH` bytes
//! a call whatever was asked, none past the artifact's end; and an
//! execution's display reaches an attached client as
//! `kernel.display.produced`, naming its artifacts and never its kernel, its
//! image fetched whole in slices.

use crate::common;

use base64::Engine as _;
use common::Harness;
use oath_core::ids::{ArtifactId, SessionId};
use oath_protocol::client::ClientError;
use oath_protocol::command::{
    ArtifactBytes, ArtifactGetParams, ArtifactGetResult, ByteRange, Request, Response,
    SessionAttachParams, SessionCreateParams, SessionPromptParams,
};
use oath_protocol::error::ProtocolErrorCode;

/// A one-pixel PNG, base64.
const PNG: &str = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";

async fn slice(
    client: &oath_protocol::Client,
    artifact_id: ArtifactId,
    offset: u64,
    length: u64,
) -> Result<ArtifactGetResult, ClientError> {
    client
        .call(Request::ArtifactGet(ArtifactGetParams {
            artifact_id,
            line_range: None,
            byte_range: Some(ByteRange { offset, length }),
        }))
        .await
        .map(|response| match response {
            Response::ArtifactGet(got) => got,
            other => panic!("{other:?}"),
        })
}

fn decoded(bytes: &ArtifactBytes) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD
        .decode(&bytes.data)
        .expect("standard base64")
}

fn refusal<T: std::fmt::Debug>(result: Result<T, ClientError>) -> ProtocolErrorCode {
    match result {
        Err(ClientError::Server(error)) => error.code,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

// A byte range is answered as base64, cut at the host's bound whatever was
// asked and at the artifact's end, an offset at or past the end answering no
// bytes; a request naming lines and bytes both is refused; and an artifact the
// host does not hold is `NOT_FOUND`. Read by a connection attached to the
// session whose display names it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_byte_range_is_bounded_by_the_host_and_by_the_artifact_s_end() {
    let harness = Harness::start().await;
    let (client, _events) = harness.client().await;
    let bytes: Vec<u8> = (0..1_200_000_u32).map(|n| (n % 251) as u8).collect();
    let artifact_id = common::put_artifact(&harness, &bytes, "image/png");
    let session_id: SessionId = match client
        .call(Request::SessionCreate(SessionCreateParams {
            principal_id: None,
            objective: "slice".into(),
            workspace: None,
        }))
        .await
        .unwrap()
    {
        Response::SessionCreate(created) => created.session.session_id,
        other => panic!("{other:?}"),
    };
    common::display_in_session(
        &harness,
        session_id,
        artifact_id,
        oath_core::kernel::DisplayMediaType::ImagePng,
        bytes.len() as u64,
    );
    client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id,
            cursor: None,
        }))
        .await
        .unwrap();

    let first = slice(&client, artifact_id, 0, 10).await.unwrap();
    let got = first.bytes.expect("bytes asked for");
    assert_eq!((got.offset, got.length), (0, 10));
    assert_eq!(decoded(&got), bytes[..10]);
    assert!(first.lines.is_empty());
    assert_eq!(first.artifact.size, bytes.len() as u64);

    let everything = slice(&client, artifact_id, 0, u64::MAX).await.unwrap();
    let got = everything.bytes.unwrap();
    assert_eq!(got.length, ArtifactBytes::MAX_LENGTH, "the host's bound");
    assert_eq!(decoded(&got), bytes[..ArtifactBytes::MAX_LENGTH as usize]);

    let tail = slice(&client, artifact_id, 1_199_990, 100).await.unwrap();
    assert_eq!(decoded(&tail.bytes.unwrap()), bytes[1_199_990..]);
    for past in [1_200_000, 1_200_001, u64::MAX] {
        let got = slice(&client, artifact_id, past, 100)
            .await
            .unwrap()
            .bytes
            .unwrap();
        assert_eq!((got.offset, got.length), (past, 0));
        assert!(got.data.is_empty());
    }

    // The whole read back in slices, as a client reads a large one.
    let mut whole = Vec::new();
    while (whole.len() as u64) < bytes.len() as u64 {
        let got = slice(&client, artifact_id, whole.len() as u64, u64::MAX)
            .await
            .unwrap()
            .bytes
            .unwrap();
        whole.extend(decoded(&got));
    }
    assert_eq!(whole, bytes);

    let both = client
        .call(Request::ArtifactGet(ArtifactGetParams {
            artifact_id,
            line_range: Some((1, 2)),
            byte_range: Some(ByteRange {
                offset: 0,
                length: 1,
            }),
        }))
        .await;
    assert_eq!(refusal(both), ProtocolErrorCode::InvalidRequest);
    assert_eq!(
        refusal(slice(&client, ArtifactId::generate(), 0, 1).await),
        ProtocolErrorCode::NotFound
    );
    harness.stop().await;
}

// An execution's display reaches an attached client as
// `kernel.display.produced`, naming the execution, the display's index and each
// representation's media type, size and artifact, never the kernel; and its
// image is fetched through `artifact.get`'s byte range, exactly as displayed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_display_reaches_a_client_without_its_kernel_and_its_image_is_fetched() {
    let code = format!(
        "import base64\n\
         from IPython.display import Image, display\n\
         display(Image(data=base64.b64decode('{PNG}')))"
    );
    let script = serde_json::json!({ "turns": [
        { "kind": "RESPOND", "finish_reason": "TOOL_CALL",
          "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "python.execute",
                      "arguments": serde_json::json!({ "code": code }).to_string() }] },
        { "kind": "RESPOND", "finish_reason": "STOP",
          "items": [{ "kind": "ASSISTANT_TEXT", "text": "drawn" }] }
    ] })
    .to_string();
    let harness = Harness::start_with_python(&script).await;
    let (client, mut events) = harness.client().await;
    let session_id: SessionId = match client
        .call(Request::SessionCreate(SessionCreateParams {
            principal_id: None,
            objective: "draw".into(),
            workspace: None,
        }))
        .await
        .unwrap()
    {
        Response::SessionCreate(created) => created.session.session_id,
        other => panic!("{other:?}"),
    };
    client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id,
            cursor: None,
        }))
        .await
        .unwrap();
    client
        .call(Request::SessionPrompt(SessionPromptParams {
            session_id,
            text: "draw".into(),
            attachments: Vec::new(),
            integration_prompt: None,
            intent: None,
        }))
        .await
        .unwrap();
    let frame = common::wait_for(&mut events, |frame| {
        frame.event.as_str() == "kernel.display.produced"
    })
    .await;
    assert!(frame.data.get("kernel_id").is_none(), "{}", frame.data);
    assert!(frame.data["operation_id"].is_string());
    assert_eq!(frame.data["index"], 0);
    let image = frame.data["representations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["media_type"] == "image/png")
        .expect("the image");
    let artifact_id: ArtifactId = image["artifact_id"].as_str().unwrap().parse().unwrap();
    let got = slice(&client, artifact_id, 0, u64::MAX)
        .await
        .unwrap()
        .bytes
        .unwrap();
    assert_eq!(got.length, image["size"].as_u64().unwrap());
    assert_eq!(
        decoded(&got),
        base64::engine::general_purpose::STANDARD
            .decode(PNG)
            .unwrap()
    );
    common::wait_for(&mut events, |frame| {
        frame.event.as_str() == "turn.completed"
    })
    .await;
    harness.stop().await;
}
