//! A request signed for Amazon, version 4 of its signature, and the stream one of its
//! endpoints answers in.
//!
//! Nothing of a session leaves this machine but the name of its key and, where it has one,
//! its token: what proves the caller is a signature of the request itself, good for that
//! request alone and for minutes. So a call sent again is signed again.
//!
//! The stream is Amazon's own framing around the events a provider's own endpoint sends as
//! server-sent events. [`as_sse`] turns the one into the other, so an adapter reads both with
//! the same code: a frame's lengths and checksums are checked, an exception inside a stream is
//! an error event, and a frame that is not whole ends the stream as a connection lost does.

use std::sync::Arc;

use base64::Engine as _;
use http::header::{HeaderName, HeaderValue};
use oath_core::secret::Secret;
use oath_core::time::Timestamp;
use ring::hmac;
use sha2::{Digest as _, Sha256};

use crate::credential::TokenError;
use crate::http::{BodyChunks, StreamingResponse, TransportError};

/// What signs a request: a key's name, the key, and the token of a session where it is one's.
#[derive(Debug)]
pub struct Session {
    /// The key's name, which every request says.
    pub access_key_id: String,
    /// The key, which none does.
    pub secret_access_key: Secret,
    /// The session's token, where it is one's.
    pub session_token: Option<Secret>,
}

/// A session, had again as it runs out, by the host and never the agent loop.
#[async_trait::async_trait]
pub trait SessionSource: Send + Sync + std::fmt::Debug {
    /// A session good now.
    ///
    /// # Errors
    ///
    /// Returns [`TokenError`].
    async fn session(&self) -> Result<Arc<Session>, TokenError>;

    /// Amazon said `session` is good no more: the next one is had first.
    async fn refused(&self, session: &Session);

    /// The time, which every signature says.
    fn now(&self) -> Timestamp;
}

/// The service and region a request is signed for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scope {
    /// Its service, `bedrock` for one.
    pub service: &'static str,
    /// Its region, `us-east-1`.
    pub region: String,
}

/// `text`, percent-encoded as Amazon has it: all but letters, digits and `-._~`.
#[must_use]
pub fn encoded(text: &str) -> String {
    text.bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                char::from(byte).to_string()
            }
            byte => format!("%{byte:02X}"),
        })
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn mac(key: &[u8], text: &str) -> hmac::Tag {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), text.as_bytes())
}

/// The headers that sign `method` of `url` with `headers` and `body`, for `scope`, at `now`.
///
/// `headers` are those sent besides, of which a content type and each of Amazon's own are
/// signed. The path is signed encoded again over how it is sent, as every service but its
/// storage has it.
///
/// # Errors
///
/// Says why, for an address that is not one or a key that is no header's.
pub fn signed(
    session: &Session,
    scope: &Scope,
    method: &str,
    url: &str,
    headers: &[(HeaderName, HeaderValue)],
    body: &[u8],
    now: Timestamp,
) -> Result<Vec<(HeaderName, HeaderValue)>, String> {
    let uri: http::Uri = url.parse().map_err(|e| format!("not a URL: {e}"))?;
    // As it is sent: the default port is not said, so it is not signed.
    let authority = uri.authority().ok_or("the URL names no host")?;
    let host = match authority.port_u16() {
        Some(443) => authority.host(),
        _ => authority.as_str(),
    };
    let stamp: String = now
        .to_rfc3339()
        .chars()
        .take(19)
        .filter(|c| !matches!(c, '-' | ':'))
        .chain(['Z'])
        .collect();
    let day = &stamp[..8];

    let mut signs: Vec<(String, String)> = vec![
        ("host".to_owned(), host.to_owned()),
        ("x-amz-date".to_owned(), stamp.clone()),
    ];
    if let Some(token) = &session.session_token {
        signs.push((
            "x-amz-security-token".to_owned(),
            token.expose_to_send().to_owned(),
        ));
    }
    for (name, value) in headers {
        if name == http::header::CONTENT_TYPE || name.as_str().starts_with("x-amz") {
            let value = value.to_str().map_err(|e| e.to_string())?;
            let value = value.split_whitespace().collect::<Vec<_>>().join(" ");
            signs.push((name.as_str().to_owned(), value));
        }
    }
    signs.sort();
    let names = signs
        .iter()
        .map(|(name, _)| name.as_str())
        .collect::<Vec<_>>()
        .join(";");
    let lines: String = signs
        .iter()
        .map(|(name, value)| format!("{name}:{value}\n"))
        .collect();

    let path: String = uri
        .path()
        .split('/')
        .map(encoded)
        .collect::<Vec<_>>()
        .join("/");
    let mut query: Vec<(&str, &str)> = uri
        .query()
        .into_iter()
        .flat_map(|query| query.split('&'))
        .filter(|pair| !pair.is_empty())
        .map(|pair| pair.split_once('=').unwrap_or((pair, "")))
        .collect();
    query.sort_unstable();
    let query = query
        .iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect::<Vec<_>>()
        .join("&");

    let canonical = format!(
        "{method}\n{path}\n{query}\n{lines}\n{names}\n{}",
        hex(&Sha256::digest(body))
    );
    let within = format!("{day}/{}/{}/aws4_request", scope.region, scope.service);
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{stamp}\n{within}\n{}",
        hex(&Sha256::digest(canonical.as_bytes()))
    );
    let mut key = mac(
        format!("AWS4{}", session.secret_access_key.expose_to_send()).as_bytes(),
        day,
    );
    for part in [scope.region.as_str(), scope.service, "aws4_request"] {
        key = mac(key.as_ref(), part);
    }
    let signature = hex(mac(key.as_ref(), &to_sign).as_ref());

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{within}, SignedHeaders={names}, Signature={signature}",
        session.access_key_id
    );
    let header = |value: &str| {
        HeaderValue::from_str(value).map_err(|_| "a credential that is no header value".to_owned())
    };
    let mut proof = vec![
        (http::header::AUTHORIZATION, header(&authorization)?),
        (HeaderName::from_static("x-amz-date"), header(&stamp)?),
    ];
    if let Some(token) = &session.session_token {
        let mut token = header(token.expose_to_send())?;
        token.set_sensitive(true);
        proof.push((HeaderName::from_static("x-amz-security-token"), token));
    }
    proof[0].1.set_sensitive(true);
    Ok(proof)
}

/// `bytes` as Amazon takes them within JSON.
pub(crate) fn base64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// What Amazon calls a failure, from its header or its body.
#[must_use]
pub fn code(named: Option<&str>, body: &serde_json::Value) -> Option<String> {
    named
        .or_else(|| body["__type"].as_str())
        .or_else(|| body["code"].as_str())
        .map(|name| {
            // `com.amazon.coral.service#ExpiredTokenException:http://...`
            let name = name.rsplit_once('#').map_or(name, |(_, name)| name);
            name.split(':').next().unwrap_or(name).to_owned()
        })
        .filter(|name| !name.is_empty())
}

/// Whether `code` says the session a request was signed with is good no more, whatever
/// status it came with.
#[must_use]
pub fn session_ended(code: &str) -> bool {
    matches!(
        code,
        "ExpiredToken"
            | "ExpiredTokenException"
            | "UnrecognizedClientException"
            | "InvalidClientTokenId"
    )
}

/// Whether what Amazon said is that this machine's clock is off.
#[must_use]
pub fn clock_is_off(code: &str, message: &str) -> bool {
    code == "RequestExpired"
        || code == "RequestTimeTooSkewed"
        || message.contains("Signature expired")
        || message.contains("Signature not yet current")
}

/// The most a frame may hold: above what Amazon sends in one.
///
/// **Provisional**: its own page's 24 MiB and 128 KiB of headers.
const MOST_FRAME: usize = 25 * 1024 * 1024;

/// The bytes a frame spends on its lengths and checksums.
const AROUND: usize = 16;

/// `response`, its body read as server-sent events where Amazon framed it.
#[must_use]
pub fn unframed(mut response: StreamingResponse) -> StreamingResponse {
    let framed = response
        .header("content-type")
        .is_some_and(|kind| kind.starts_with("application/vnd.amazon.eventstream"));
    if framed {
        response
            .headers
            .retain(|(name, _)| !name.eq_ignore_ascii_case("content-type"));
        response
            .headers
            .push(("content-type".to_owned(), "text/event-stream".to_owned()));
        response.body = as_sse(response.body);
    }
    response
}

/// `body`, Amazon's event stream, as the server-sent events its payloads are.
#[must_use]
pub fn as_sse(body: BodyChunks) -> BodyChunks {
    struct Reading {
        body: BodyChunks,
        held: Vec<u8>,
        over: bool,
    }
    let reading = Reading {
        body,
        held: Vec::new(),
        over: false,
    };
    Box::pin(futures_util::stream::unfold(
        reading,
        |mut reading| async move {
            use futures_util::StreamExt as _;
            if reading.over {
                return None;
            }
            loop {
                match frame(&reading.held) {
                    Ok(Some((length, event))) => {
                        reading.held.drain(..length);
                        if event.is_empty() {
                            continue;
                        }
                        return Some((Ok(event.into_bytes()), reading));
                    }
                    Ok(None) => {}
                    Err(why) => {
                        reading.over = true;
                        return Some((Err(TransportError::Read(why)), reading));
                    }
                }
                match reading.body.next().await {
                    Some(Ok(chunk)) => reading.held.extend(chunk),
                    Some(Err(error)) => {
                        reading.over = true;
                        return Some((Err(error), reading));
                    }
                    None if reading.held.is_empty() => return None,
                    None => {
                        reading.over = true;
                        return Some((
                            Err(TransportError::Read(
                                "the stream ended part way through a frame".to_owned(),
                            )),
                            reading,
                        ));
                    }
                }
            }
        },
    ))
}

/// The frame `held` begins with, how long it is and the event it is; `None` where it has not
/// all come.
fn frame(held: &[u8]) -> Result<Option<(usize, String)>, String> {
    let number = |at: usize| -> Option<u32> {
        Some(u32::from_be_bytes(held.get(at..at + 4)?.try_into().ok()?))
    };
    let (Some(length), Some(headers), Some(prelude)) = (number(0), number(4), number(8)) else {
        return Ok(None);
    };
    let (length, headers) = (length as usize, headers as usize);
    let broken = || "a frame whose checksum does not hold".to_owned();
    if crc32(&held[..8]) != prelude {
        return Err(broken());
    }
    if length > MOST_FRAME || length < AROUND + headers {
        return Err("a frame of an impossible length".to_owned());
    }
    let Some(whole) = held.get(..length) else {
        return Ok(None);
    };
    if number(length - 4) != Some(crc32(&whole[..length - 4])) {
        return Err(broken());
    }
    let named = headers_of(&whole[12..12 + headers])?;
    let get = |name: &str| {
        named
            .iter()
            .find(|(known, _)| known == name)
            .map(|(_, value)| value.as_str())
    };
    let payload: serde_json::Value =
        serde_json::from_slice(&whole[12 + headers..length - 4]).unwrap_or_default();
    let event = match get(":message-type") {
        Some("event") if get(":event-type") == Some("chunk") => {
            let bytes = payload["bytes"].as_str().unwrap_or_default();
            let event = base64::engine::general_purpose::STANDARD
                .decode(bytes)
                .ok()
                .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
                .ok_or("a chunk that holds no event")?;
            said(event["type"].as_str().unwrap_or("message"), &event)
        }
        Some("exception" | "error") => {
            let name = get(":exception-type").or(get(":error-code")).unwrap_or("");
            let message = payload["message"]
                .as_str()
                .or(get(":error-message"))
                .unwrap_or_default();
            said(
                "error",
                &serde_json::json!({
                    "type": "error",
                    "error": { "type": name, "message": message },
                }),
            )
        }
        // An event of a kind to come says nothing an answer needs.
        _ => String::new(),
    };
    Ok(Some((length, event)))
}

fn said(name: &str, data: &serde_json::Value) -> String {
    format!("event: {name}\ndata: {data}\n\n")
}

/// The headers of a frame that are text, by name.
fn headers_of(mut left: &[u8]) -> Result<Vec<(String, String)>, String> {
    fn take<'a>(left: &mut &'a [u8], length: usize) -> Result<&'a [u8], String> {
        if left.len() < length {
            return Err("a frame's header cut short".to_owned());
        }
        let (taken, rest) = left.split_at(length);
        *left = rest;
        Ok(taken)
    }
    let mut out = Vec::new();
    while !left.is_empty() {
        let length = usize::from(take(&mut left, 1)?[0]);
        let name = String::from_utf8_lossy(take(&mut left, length)?).into_owned();
        let kind = take(&mut left, 1)?[0];
        let length = match kind {
            0 | 1 => 0,
            2 => 1,
            3 => 2,
            4 => 4,
            5 | 8 => 8,
            6 | 7 => {
                let two = take(&mut left, 2)?;
                usize::from(u16::from_be_bytes([two[0], two[1]]))
            }
            9 => 16,
            _ => return Err("a frame's header of no known kind".to_owned()),
        };
        let value = take(&mut left, length)?;
        if kind == 7 {
            out.push((name, String::from_utf8_lossy(value).into_owned()));
        }
    }
    Ok(out)
}

/// The checksum a frame carries, twice.
fn crc32(bytes: &[u8]) -> u32 {
    !bytes.iter().fold(!0_u32, |crc, byte| {
        (0..8).fold(crc ^ u32::from(*byte), |crc, _| {
            (crc >> 1) ^ (0xEDB8_8320 & (0_u32.wrapping_sub(crc & 1)))
        })
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A frame of `headers`, each text, around `payload`.
    pub(crate) fn framed(headers: &[(&str, &str)], payload: &[u8]) -> Vec<u8> {
        let mut named = Vec::new();
        for (name, value) in headers {
            named.push(u8::try_from(name.len()).unwrap());
            named.extend(name.as_bytes());
            named.push(7);
            named.extend(u16::try_from(value.len()).unwrap().to_be_bytes());
            named.extend(value.as_bytes());
        }
        let length = u32::try_from(AROUND + named.len() + payload.len()).unwrap();
        let mut out = length.to_be_bytes().to_vec();
        out.extend(u32::try_from(named.len()).unwrap().to_be_bytes());
        out.extend(crc32(&out).to_be_bytes());
        out.extend(named);
        out.extend(payload);
        out.extend(crc32(&out).to_be_bytes());
        out
    }

    /// `event` as Amazon frames it.
    pub(crate) fn chunk(event: &serde_json::Value) -> Vec<u8> {
        let bytes = base64::engine::general_purpose::STANDARD.encode(event.to_string());
        framed(
            &[
                (":event-type", "chunk"),
                (":content-type", "application/json"),
                (":message-type", "event"),
            ],
            serde_json::json!({ "bytes": bytes }).to_string().as_bytes(),
        )
    }

    async fn read(chunks: Vec<Vec<u8>>) -> (String, Option<TransportError>) {
        use futures_util::StreamExt as _;
        let mut stream = as_sse(Box::pin(futures_util::stream::iter(
            chunks.into_iter().map(Ok),
        )));
        let (mut text, mut failed) = (String::new(), None);
        while let Some(next) = stream.next().await {
            match next {
                Ok(bytes) => text.push_str(&String::from_utf8(bytes).unwrap()),
                Err(error) => failed = Some(error),
            }
        }
        (text, failed)
    }

    fn at() -> Timestamp {
        Timestamp::parse_rfc3339("2026-12-29T11:18:55Z").unwrap()
    }

    fn session(token: Option<&str>) -> Session {
        Session {
            access_key_id: "AKIDEXAMPLE".to_owned(),
            secret_access_key: Secret::new("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".to_owned()),
            session_token: token.map(|token| Secret::new(token.to_owned())),
        }
    }

    // What curl 8.23 signed of the same two requests, by its own code: one whose model's name
    // holds a colon, with a session's token, and one without.
    #[test]
    fn a_request_is_signed_as_another_program_signs_it() {
        let json = [(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )];
        let body = br#"{"anthropic_version":"2026-10-21","max_tokens":16}"#;
        let model = encoded("us.anthropic.claude-haiku-4-5-20251001-v1:0");
        assert_eq!(model, "us.anthropic.claude-haiku-4-5-20251001-v1%3A0");
        let of = |token, service, region: &str, path: &str| {
            let scope = Scope {
                service,
                region: region.to_owned(),
            };
            let url = format!("http://127.0.0.1:18777{path}");
            let proof = signed(&session(token), &scope, "POST", &url, &json, body, at()).unwrap();
            assert_eq!(proof.len(), if token.is_some() { 3 } else { 2 });
            assert_eq!(proof[1].1, "20261229T111855Z");
            assert!(proof[0].1.is_sensitive());
            proof[0].1.to_str().unwrap().to_owned()
        };
        // The default port is sent in no `Host`, so said in the address it is not signed.
        let scope = || Scope {
            service: "bedrock",
            region: "us-west-2".to_owned(),
        };
        let at_host = |host: &str| {
            let url = format!("https://{host}/model");
            signed(&session(None), &scope(), "POST", &url, &json, body, at()).unwrap()
        };
        let host = "bedrock-runtime.us-west-2.amazonaws.com";
        assert_eq!(at_host(host), at_host(&format!("{host}:443")));
        assert_ne!(at_host(host), at_host(&format!("{host}:444")));
        assert_eq!(
            of(
                Some("SESSION"),
                "bedrock",
                "us-west-2",
                &format!("/model/{model}/invoke-with-response-stream")
            ),
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261229/us-west-2/bedrock/aws4_request, \
             SignedHeaders=content-type;host;x-amz-date;x-amz-security-token, \
             Signature=28e49084ec97cb3b9e18870253372f81664ae237f8fd5e46ab26efc989f047d3"
        );
        assert_eq!(
            of(
                None,
                "bedrock-mantle",
                "us-east-1",
                "/anthropic/v1/messages"
            ),
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261229/us-east-1/bedrock-mantle/\
             aws4_request, SignedHeaders=content-type;host;x-amz-date, \
             Signature=8d94b57a97df840b7e517a213ecf1afa18be70b67ced9412731a1ffa28eb7967"
        );
    }

    #[test]
    fn the_checksum_is_the_one_everyone_uses() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
    }

    // Frames come out as the events they hold however they are split, and an exception in the
    // stream is an error said in Amazon's words.
    #[tokio::test]
    async fn frames_are_the_events_they_hold_however_they_come() {
        let mut bytes = chunk(&serde_json::json!({ "type": "message_start", "n": 1 }));
        bytes.extend(framed(
            &[(":message-type", "event"), (":event-type", "later")],
            b"{}",
        ));
        bytes.extend(framed(
            &[
                (":exception-type", "throttlingException"),
                (":message-type", "exception"),
            ],
            br#"{"message":"Too many tokens"}"#,
        ));
        for size in [1, 7, 4096] {
            let split = bytes.chunks(size).map(<[u8]>::to_vec).collect();
            let (text, failed) = read(split).await;
            assert!(failed.is_none(), "{failed:?}");
            let events: Vec<&str> = text.split("\n\n").filter(|e| !e.is_empty()).collect();
            assert_eq!(events.len(), 2, "{text}");
            assert!(events[0].starts_with("event: message_start\ndata: "));
            assert!(events[1].contains("throttlingException"), "{text}");
            assert!(events[1].contains("Too many tokens"), "{text}");
        }
    }

    // A frame changed on the way, cut short, or of a length no frame has ends the stream as a
    // lost connection does, and never as an answer.
    #[tokio::test]
    async fn a_frame_that_does_not_hold_ends_the_stream() {
        let whole = chunk(&serde_json::json!({ "type": "message_stop" }));
        let mut changed = whole.clone();
        let middle = changed.len() / 2;
        changed[middle] ^= 1;
        let mut long = whole.clone();
        long[0] = 0x7F;
        for bytes in [
            changed,
            whole[..whole.len() - 1].to_vec(),
            long,
            vec![0; 12],
        ] {
            let (text, failed) = read(vec![bytes]).await;
            assert_eq!(text, "");
            assert!(
                matches!(failed, Some(TransportError::Read(_))),
                "{failed:?}"
            );
        }
    }

    #[test]
    fn amazons_name_for_a_failure_is_read_from_either_place() {
        let none = serde_json::Value::Null;
        let body =
            serde_json::json!({ "__type": "com.amazon.coral.service#ExpiredTokenException" });
        assert_eq!(code(None, &body).as_deref(), Some("ExpiredTokenException"));
        assert_eq!(
            code(Some("ThrottlingException:http://internal"), &none).as_deref(),
            Some("ThrottlingException")
        );
        assert_eq!(code(None, &none), None);
        assert!(session_ended("ExpiredTokenException"));
        assert!(!session_ended("AccessDeniedException"));
        assert!(clock_is_off(
            "InvalidSignatureException",
            "Signature expired: 2026 is now earlier"
        ));
    }
}
