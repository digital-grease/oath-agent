//! A connection both sides speak over: a WebSocket.
//!
//! It is opened as a request is, by the same client under the same checks of where it may go
//! ([`crate::http::HttpTransport::connect`]), and once its server agrees each side sends the
//! other whole messages, of text here. What keeps it, what is said over it and what a loss of
//! it means are its caller's.

use std::fmt;

use base64::Engine as _;
use futures_util::{SinkExt as _, StreamExt as _};
use http::header::{HeaderName, HeaderValue};
use hyper_util::rt::TokioIo;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};
use tokio_tungstenite::tungstenite::{Error, Message};

use crate::http::{HttpResponse, MAX_RESPONSE_BYTES, TransportError};

/// A connection its server agreed to.
#[async_trait::async_trait]
pub trait Socket: Send + fmt::Debug {
    /// Send `text`, whole.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] where the connection is lost: `text` may have been read or
    /// not.
    async fn send(&mut self, text: String) -> Result<(), TransportError>;

    /// The next message its server sends; none once it has closed the connection. Given up
    /// while it waits, it loses nothing.
    async fn next(&mut self) -> Option<Result<String, TransportError>>;
}

/// What a server answered one who asked for a connection.
#[derive(Debug)]
pub enum Answered {
    /// It agreed.
    Connected {
        /// The connection.
        socket: Box<dyn Socket>,
        /// The address it reached, where that is known.
        peer: Option<std::net::SocketAddr>,
    },
    /// It did not, as it would answer any request.
    Refused(HttpResponse),
}

/// What is hashed with a request's key to make its server's answer, by the protocol.
const AGREED: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// What one request to open a connection says, that its answer must be made of.
#[derive(Debug)]
pub(crate) struct Key(String);

impl Key {
    pub(crate) fn new() -> Self {
        let mut bytes = [0; 16];
        // One that is not random is refused by no server; it only keeps an answer that was
        // kept somewhere on the way from passing for this one's.
        let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes);
        Self(base64::engine::general_purpose::STANDARD.encode(bytes))
    }

    /// The headers that ask.
    pub(crate) fn asks(&self) -> Vec<(HeaderName, HeaderValue)> {
        let key = HeaderValue::from_str(&self.0).expect("base64 is a header's value");
        vec![
            (
                http::header::CONNECTION,
                HeaderValue::from_static("Upgrade"),
            ),
            (http::header::UPGRADE, HeaderValue::from_static("websocket")),
            (
                http::header::SEC_WEBSOCKET_VERSION,
                HeaderValue::from_static("13"),
            ),
            (http::header::SEC_WEBSOCKET_KEY, key),
        ]
    }

    /// What a server that read the key answers.
    fn answer(&self) -> String {
        let hashed = ring::digest::digest(
            &ring::digest::SHA1_FOR_LEGACY_USE_ONLY,
            format!("{}{AGREED}", self.0).as_bytes(),
        );
        base64::engine::general_purpose::STANDARD.encode(hashed)
    }
}

/// The connection `response` agrees to, made of `key`.
pub(crate) async fn opened(
    response: hyper::Response<hyper::body::Incoming>,
    key: &Key,
) -> Result<Answered, TransportError> {
    let said = |name| {
        response
            .headers()
            .get(name)
            .and_then(|value: &HeaderValue| value.to_str().ok())
            .unwrap_or("")
    };
    if !said(http::header::UPGRADE).eq_ignore_ascii_case("websocket")
        || said(http::header::SEC_WEBSOCKET_ACCEPT) != key.answer()
    {
        return Err(TransportError::Read(
            "the server agreed to another connection than the one asked for".to_owned(),
        ));
    }
    let peer = response
        .extensions()
        .get::<hyper_util::client::legacy::connect::HttpInfo>()
        .map(hyper_util::client::legacy::connect::HttpInfo::remote_addr);
    let upgraded = hyper::upgrade::on(response)
        .await
        .map_err(|e| TransportError::Read(e.to_string()))?;
    let config = WebSocketConfig::default()
        .max_message_size(Some(MAX_RESPONSE_BYTES))
        .max_frame_size(Some(MAX_RESPONSE_BYTES));
    let stream =
        WebSocketStream::from_raw_socket(TokioIo::new(upgraded), Role::Client, Some(config)).await;
    Ok(Answered::Connected {
        socket: Box::new(Frames(stream)),
        peer,
    })
}

/// A connection's frames, read and written.
struct Frames(WebSocketStream<TokioIo<hyper::upgrade::Upgraded>>);

impl fmt::Debug for Frames {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a connection")
    }
}

/// A connection's failure.
fn lost(error: &Error) -> TransportError {
    TransportError::Read(format!("the connection was lost: {error}"))
}

#[async_trait::async_trait]
impl Socket for Frames {
    async fn send(&mut self, text: String) -> Result<(), TransportError> {
        self.0.send(Message::text(text)).await.map_err(|e| lost(&e))
    }

    async fn next(&mut self) -> Option<Result<String, TransportError>> {
        loop {
            match self.0.next().await? {
                Ok(Message::Text(text)) => return Some(Ok(text.as_str().to_owned())),
                Ok(Message::Binary(bytes)) => {
                    return Some(String::from_utf8(bytes.to_vec()).map_err(|_| {
                        TransportError::Read("the server sent what is not text".to_owned())
                    }));
                }
                // Answered as it is read.
                Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_)) => {}
                Ok(Message::Close(_)) | Err(Error::ConnectionClosed | Error::AlreadyClosed) => {
                    return None;
                }
                Err(error) => return Some(Err(lost(&error))),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;
    use crate::http::{HttpTransport as _, HyperTransport, Reach};

    /// The key and the headers a client asked with, read from `socket`.
    async fn asked(socket: &mut tokio::net::TcpStream) -> (Key, String) {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(socket.read_u8().await.unwrap());
        }
        let head = String::from_utf8(head).unwrap();
        let key = head
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(": ")?;
                name.eq_ignore_ascii_case("sec-websocket-key")
                    .then(|| value.to_owned())
            })
            .unwrap();
        (Key(key), head)
    }

    /// A server that agrees with `accept`, or the right answer, and then says back whatever it
    /// is sent until it is told to end.
    async fn echoing(accept: Option<&'static str>) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/v1/responses", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let (key, head) = asked(&mut socket).await;
            let accept = accept.map_or_else(|| key.answer(), str::to_owned);
            let agreed = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            socket.write_all(agreed.as_bytes()).await.unwrap();
            let mut frames = WebSocketStream::from_raw_socket(socket, Role::Server, None).await;
            let _ = frames.send(Message::Ping(Vec::new().into())).await;
            let _ = frames.send(Message::text(head)).await;
            while let Some(Ok(message)) = frames.next().await {
                if message.is_text() {
                    if message.to_text().unwrap() == "end" {
                        let _ = frames.close(None).await;
                        return;
                    }
                    let _ = frames.send(message).await;
                }
            }
        });
        url
    }

    async fn connect(url: &str) -> Result<Answered, TransportError> {
        HyperTransport::new()
            .unwrap()
            .connect(
                url,
                vec![(
                    http::header::AUTHORIZATION,
                    HeaderValue::from_static("Bearer key"),
                )],
                Duration::from_secs(10),
                Reach::Anywhere,
            )
            .await
    }

    // The example of the protocol's own document.
    #[test]
    fn an_answer_is_made_of_the_key_as_the_protocol_says() {
        assert_eq!(
            Key("dGhlIHNhbXBsZSBub25jZQ==".to_owned()).answer(),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
        assert_ne!(Key::new().0, Key::new().0);
    }

    #[tokio::test]
    async fn each_side_says_whole_messages_until_one_ends_it() {
        let Answered::Connected { mut socket, peer } = connect(&echoing(None).await).await.unwrap()
        else {
            panic!("it was refused");
        };
        assert!(peer.is_some_and(|peer| peer.ip().is_loopback()));
        let head = socket.next().await.unwrap().unwrap();
        assert!(head.contains("authorization: Bearer key"), "{head}");
        let long = "é".repeat(200_000);
        for said in ["one", &long] {
            socket.send(said.to_owned()).await.unwrap();
            // Given up before anything came, it loses nothing.
            let waited = tokio::time::timeout(Duration::from_nanos(1), socket.next()).await;
            let answer = match waited {
                Ok(answer) => answer,
                Err(_) => socket.next().await,
            };
            assert!(answer.unwrap().unwrap() == said);
        }
        socket.send("end".to_owned()).await.unwrap();
        assert!(socket.next().await.is_none());
    }

    // A server that answers with a refusal is read as any that refuses a request is; and one
    // whose answer is not made of the key asked with is answering somebody else.
    #[tokio::test]
    async fn a_refusal_is_read_and_anothers_answer_is_not_believed() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/v1/responses", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            asked(&mut socket).await;
            let body = r#"{"error":{"code":"invalid_api_key"}}"#;
            let answer = format!(
                "HTTP/1.1 401 Unauthorized\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            socket.write_all(answer.as_bytes()).await.unwrap();
            socket.flush().await.unwrap();
        });
        let Ok(Answered::Refused(response)) = connect(&url).await else {
            panic!("it was not refused");
        };
        assert_eq!(response.status, 401);
        assert!(
            String::from_utf8(response.body)
                .unwrap()
                .contains("invalid_api_key")
        );

        let another = connect(&echoing(Some("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")).await).await;
        assert!(
            matches!(another, Err(TransportError::Read(_))),
            "{another:?}"
        );
        // Where it may go is judged before it is asked.
        let outside = connect("http://192.0.2.1/v1/responses").await;
        assert!(
            matches!(outside, Err(TransportError::Refused(_))),
            "{outside:?}"
        );
    }
}
