//! The kernel protocol's messages and framing.
//!
//! Newline-delimited JSON, one typed envelope per line, under the client
//! protocol's bound on a frame. Implemented here rather than shared with the
//! client protocol because this layer does not depend on it; the rules are the same. A
//! frame this build does not know is a protocol error, not something ignored: the host
//! and the kernel ship together.

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _};

/// The protocol version this host speaks. A kernel announcing another major
/// version is refused.
///
/// 1.1, which adds `display_chunk` and `display_data`: a minor version, since a
/// 1.0 kernel, which sends neither, still speaks it.
pub const PROTOCOL_VERSION: &str = "1.1";

/// The largest frame either side sends, as the client protocol's.
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

/// What the host sends a kernel.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ToKernel {
    /// Run code.
    Execute {
        /// The execution, by the operation it is.
        execution_id: String,
        /// What to run.
        code: String,
    },
    /// Raise `KeyboardInterrupt` in an execution.
    Interrupt {
        /// Which.
        execution_id: String,
    },
    /// The result of a host call.
    HostCallResult {
        /// Which call.
        call_id: String,
        /// Whether it succeeded.
        ok: bool,
        /// Its result, when it did.
        #[serde(skip_serializing_if = "Option::is_none")]
        result: Option<serde_json::Value>,
        /// Why not, when it did not.
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<HostCallError>,
    },
    /// Save the durable namespace.
    Snapshot {
        /// Matches the result.
        request_id: String,
        /// The most the document may hold.
        max_bytes: u64,
    },
    /// Part of a document to restore, in order.
    RestoreChunk {
        /// Matches the restore.
        request_id: String,
        /// The next piece.
        data: String,
    },
    /// Restore the document sent in chunks, dropping every variable that
    /// holds a handle the host did not validate.
    Restore {
        /// Matches the chunks and the result.
        request_id: String,
        /// The handles the host validated, as `[kind, id]`: an allowlist, so
        /// a handle the host could not read, or did not find, is dropped
        /// rather than restored unexamined.
        valid_handles: Vec<(String, String)>,
    },
    /// End.
    Shutdown,
    /// Call an executable skill's export, once: to a skill's runner only.
    Invoke {
        /// The invocation, by the operation it is.
        invocation_id: String,
        /// The export's module, dotted, within the skill's package.
        module: String,
        /// The function it calls.
        function: String,
        /// Its arguments, which the export's input schema accepted.
        arguments: serde_json::Value,
    },
}

/// A host call's failure, typed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostCallError {
    /// `denied`, `approval_required`, `not_found`, `invalid_arguments`,
    /// `unsupported` or `failed`.
    pub kind: String,
    /// What happened, bounded.
    pub message: String,
}

/// What a kernel sends the host.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FromKernel {
    /// It started, and says what it is.
    Hello {
        /// Its protocol version.
        protocol: String,
        /// Its CPython version.
        runtime_version: String,
        /// Its package fingerprint.
        package_fingerprint: String,
    },
    /// An execution began.
    ExecutionStarted {
        /// Which.
        execution_id: String,
    },
    /// Standard output.
    Stdout {
        /// Which execution, if any was running.
        execution_id: Option<String>,
        /// The text.
        text: String,
    },
    /// Standard error.
    Stderr {
        /// Which execution, if any was running.
        execution_id: Option<String>,
        /// The text.
        text: String,
    },
    /// The value of the final expression.
    ExecutionResult {
        /// Which execution.
        execution_id: String,
        /// Its repr, bounded.
        repr: String,
    },
    /// The execution raised.
    ExecutionError {
        /// Which execution.
        execution_id: String,
        /// The exception's type.
        name: String,
        /// Its message, bounded.
        message: String,
        /// Its traceback, bounded.
        traceback: String,
    },
    /// The execution ended.
    ExecutionCompleted {
        /// Which execution.
        execution_id: String,
        /// `ok`, `error` or `interrupted`.
        status: String,
        /// The namespace's bounded catalog.
        catalog: Catalog,
        /// How many displays the kernel sent nothing of, past its bound on an
        /// execution's displays (protocol 1.1); absent from a kernel that
        /// displays nothing, and from a 1.0 kernel.
        #[serde(default)]
        displays_dropped: u32,
    },
    /// A call to the host.
    HostCall {
        /// Matches the result.
        call_id: String,
        /// The execution it was made in.
        execution_id: Option<String>,
        /// `fs`, `proc` or `artifacts`.
        service: String,
        /// The method.
        method: String,
        /// Its arguments.
        arguments: serde_json::Value,
    },
    /// Part of a saved document, in order.
    SnapshotChunk {
        /// Matches the request.
        request_id: String,
        /// The next piece.
        data: String,
    },
    /// A save finished.
    SnapshotResult {
        /// Matches the request.
        request_id: String,
        /// The names saved.
        variables: Vec<String>,
        /// The names skipped, with why.
        skipped: Vec<WireSkipped>,
        /// How many more names were skipped than are listed.
        #[serde(default)]
        unlisted: u64,
    },
    /// A restore finished.
    RestoreResult {
        /// Matches the request.
        request_id: String,
        /// The names restored.
        restored: Vec<String>,
        /// The names dropped, with why.
        dropped: Vec<WireSkipped>,
        /// Why the document could not be restored at all, if it could not.
        #[serde(default)]
        error: Option<String>,
    },
    /// A skill's export returned: from a skill's runner only.
    InvocationResult {
        /// Which invocation.
        invocation_id: String,
        /// What it returned.
        value: serde_json::Value,
    },
    /// A skill's export failed: from a skill's runner only.
    InvocationError {
        /// Which invocation.
        invocation_id: String,
        /// `DEPENDENCY`, `RUNTIME` or `INVALID_OUTPUT`.
        kind: String,
        /// The exception's type.
        name: String,
        /// Its message, bounded.
        message: String,
        /// Its traceback, bounded: the host stores it, and shows the model
        /// none of it.
        traceback: String,
    },
    /// Part of one representation of something an execution displayed, in
    /// order (protocol 1.1). A representation larger than a frame travels in
    /// pieces, as a save does.
    DisplayChunk {
        /// The execution that displayed it.
        execution_id: String,
        /// Which display of the execution, from zero.
        index: u32,
        /// Which of its representations this piece is part of.
        media_type: String,
        /// The next piece of the representation's bytes, base64.
        data: String,
    },
    /// A display is whole: its representations' pieces have all been sent
    /// (protocol 1.1).
    DisplayData {
        /// The execution that displayed it.
        execution_id: String,
        /// Which display of the execution, from zero.
        index: u32,
        /// Each representation sent, in the order the kernel gave them.
        representations: Vec<WireRepresentation>,
        /// Each representation the kernel left out of the display, and why:
        /// a media type a display does not keep, one past a bound, or one it
        /// could not read. Absent when it left none out.
        #[serde(default)]
        dropped: Vec<WireDropped>,
    },
    /// The kernel did not understand a message.
    ProtocolError {
        /// What it said.
        detail: String,
    },
}

/// One representation of a display, as the kernel names it in
/// `display_data`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WireRepresentation {
    /// Its media type, as IPython gave it. One the host does not keep is
    /// dropped and named in the result.
    pub media_type: String,
    /// The metadata IPython gave it, such as an image's width and height.
    #[serde(default)]
    pub metadata: serde_json::Map<String, serde_json::Value>,
}

/// A representation the kernel left out of a display, as `display_data`
/// names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireDropped {
    /// Its media type, as IPython gave it, cut by the kernel to a hundred
    /// characters.
    pub media_type: String,
    /// Why.
    pub reason: DropReason,
}

/// Why a representation of a display was not kept: the kernel's reasons,
/// which the host's own bounds reuse. Closed: a reason this build does not
/// know is a protocol error, as an unknown frame is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DropReason {
    /// A media type a display does not keep, a script's or a widget's among
    /// them.
    MediaType,
    /// Larger than one representation may be.
    TooLarge,
    /// Past what an execution's displays may hold in all.
    Total,
    /// A representation the kernel could not send: a value it could not
    /// turn into bytes, such as an image given as something other than
    /// bytes or base64, or whose bytes the channel cannot carry, such as
    /// JSON nested past the interpreter's depth; or one whose media type it
    /// cannot name, holding a lone surrogate, no string, or given twice.
    Unreadable,
}

impl DropReason {
    /// Why, in words, for an execution's result.
    #[must_use]
    pub const fn said(self) -> &'static str {
        match self {
            Self::MediaType => "a media type a display does not keep",
            Self::TooLarge => "larger than a representation may be",
            Self::Total => "past what an execution's displays may hold",
            Self::Unreadable => "one the kernel could not read",
        }
    }
}

/// A skipped or dropped variable, as the kernel reports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireSkipped {
    /// Its name.
    pub name: String,
    /// Its type's name.
    pub type_name: String,
    /// `NOT_DURABLE`, `TOO_LARGE`, `UNSERIALIZABLE` or `HANDLE_INVALID`.
    pub reason: oath_core::kernel::SkipReason,
}

impl From<WireSkipped> for oath_core::kernel::SkippedVariable {
    fn from(wire: WireSkipped) -> Self {
        Self {
            name: wire.name,
            type_name: wire.type_name,
            reason: wire.reason,
        }
    }
}

/// The namespace's bounded catalog.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Catalog {
    /// At most fifty entries.
    pub entries: Vec<CatalogEntry>,
    /// How many names there are in all.
    pub total: u64,
}

/// One name in the catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogEntry {
    /// Its name.
    pub name: String,
    /// Its type's name.
    #[serde(rename = "type")]
    pub type_name: String,
    /// A short repr.
    pub repr: String,
    /// Whether a snapshot keeps it.
    pub durable: bool,
}

/// Why the channel failed.
#[derive(Debug, thiserror::Error)]
pub enum ChannelError {
    /// The kernel closed its end.
    #[error("the kernel closed the channel")]
    Closed,
    /// A frame was larger than [`MAX_FRAME_BYTES`].
    #[error("a frame exceeded {MAX_FRAME_BYTES} bytes")]
    TooLarge,
    /// A frame was not a message this host knows.
    #[error("a frame could not be read: {0}")]
    Malformed(String),
    /// Reading or writing failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// Reads frames from a kernel.
#[derive(Debug)]
pub struct FrameReader {
    inner: tokio::io::BufReader<tokio::process::ChildStdout>,
    line: Vec<u8>,
}

impl FrameReader {
    /// Over a kernel's standard output.
    #[must_use]
    pub fn new(stdout: tokio::process::ChildStdout) -> Self {
        Self {
            inner: tokio::io::BufReader::new(stdout),
            line: Vec::new(),
        }
    }

    /// The next frame.
    ///
    /// # Errors
    ///
    /// Returns [`ChannelError::Closed`] at the end of the stream,
    /// [`ChannelError::TooLarge`] for a frame past the bound, and
    /// [`ChannelError::Malformed`] for one that is not a known message.
    ///
    /// Cancel-safe: a frame part read when the caller stops waiting (a
    /// timeout racing it in a `select!`) is kept, and the next call finishes
    /// it rather than starting mid-frame.
    pub async fn read(&mut self) -> Result<FromKernel, ChannelError> {
        loop {
            let room = (MAX_FRAME_BYTES + 1).saturating_sub(self.line.len()) as u64;
            let read = (&mut self.inner)
                .take(room)
                .read_until(b'\n', &mut self.line)
                .await?;
            if self.line.last() == Some(&b'\n') {
                let frame = std::mem::take(&mut self.line);
                if frame.iter().all(u8::is_ascii_whitespace) {
                    continue;
                }
                return serde_json::from_slice(&frame)
                    .map_err(|e| ChannelError::Malformed(e.to_string()));
            }
            if self.line.len() > MAX_FRAME_BYTES {
                self.line.clear();
                return Err(ChannelError::TooLarge);
            }
            if read == 0 {
                self.line.clear();
                return Err(ChannelError::Closed);
            }
        }
    }
}

/// Writes frames to a kernel.
#[derive(Debug)]
pub struct FrameWriter {
    inner: tokio::process::ChildStdin,
}

impl FrameWriter {
    /// Over a kernel's standard input.
    #[must_use]
    pub const fn new(stdin: tokio::process::ChildStdin) -> Self {
        Self { inner: stdin }
    }

    /// Send one frame.
    ///
    /// # Errors
    ///
    /// Returns [`ChannelError::TooLarge`] for a frame past the bound and
    /// [`ChannelError::Io`] when the kernel cannot be written to.
    pub async fn write(&mut self, frame: &ToKernel) -> Result<(), ChannelError> {
        let mut bytes =
            serde_json::to_vec(frame).map_err(|e| ChannelError::Malformed(e.to_string()))?;
        if bytes.len() >= MAX_FRAME_BYTES {
            return Err(ChannelError::TooLarge);
        }
        bytes.push(b'\n');
        self.inner.write_all(&bytes).await?;
        self.inner.flush().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_have_the_wire_names_the_kernel_uses() {
        let execute = serde_json::to_value(ToKernel::Execute {
            execution_id: "operation_1".into(),
            code: "1+1".into(),
        })
        .unwrap();
        assert_eq!(execute["type"], "execute");
        let restore = serde_json::to_value(ToKernel::Restore {
            request_id: "r".into(),
            valid_handles: vec![("process".into(), "process_1".into())],
        })
        .unwrap();
        assert_eq!(restore["valid_handles"][0][0], "process");
        let hello: FromKernel = serde_json::from_str(
            r#"{"type":"hello","protocol":"1.1","runtime_version":"3.13.15","package_fingerprint":"x"}"#,
        )
        .unwrap();
        assert!(matches!(hello, FromKernel::Hello { .. }));
        let completed: FromKernel = serde_json::from_str(
            r#"{"type":"execution_completed","execution_id":"e","status":"ok",
                "catalog":{"entries":[{"name":"x","type":"int","repr":"1","durable":true}],"total":1}}"#,
        )
        .unwrap();
        let FromKernel::ExecutionCompleted { catalog, .. } = completed else {
            panic!()
        };
        assert_eq!(catalog.entries[0].type_name, "int");
        assert!(
            serde_json::from_str::<FromKernel>(r#"{"type":"something_else"}"#).is_err(),
            "an unknown message is an error, not ignored"
        );
    }

    #[test]
    fn a_display_travels_as_pieces_then_the_whole_it_completes() {
        // Protocol 1.1: a representation's bytes in pieces, then the display
        // naming each representation and the metadata IPython gave.
        let chunk: FromKernel = serde_json::from_str(
            r#"{"type":"display_chunk","execution_id":"e","index":0,
                "media_type":"image/png","data":"iVBORw0KGgo="}"#,
        )
        .unwrap();
        assert!(matches!(chunk, FromKernel::DisplayChunk { index: 0, .. }));
        let whole: FromKernel = serde_json::from_str(
            r#"{"type":"display_data","execution_id":"e","index":0,
                "representations":[{"media_type":"image/png","metadata":{"width":640}},
                                   {"media_type":"text/plain"}]}"#,
        )
        .unwrap();
        let FromKernel::DisplayData {
            representations,
            dropped,
            ..
        } = whole
        else {
            panic!()
        };
        assert_eq!(representations[0].metadata["width"], 640);
        assert!(representations[1].metadata.is_empty());
        assert!(dropped.is_empty(), "absent means none left out");
        let named: FromKernel = serde_json::from_str(
            r#"{"type":"display_data","execution_id":"e","index":1,"representations":[],
                "dropped":[{"media_type":"application/javascript","reason":"MEDIA_TYPE"}]}"#,
        )
        .unwrap();
        assert!(matches!(
            named,
            FromKernel::DisplayData { ref dropped, .. } if dropped[0].reason == DropReason::MediaType
        ));
        assert!(
            serde_json::from_str::<FromKernel>(
                r#"{"type":"display_data","execution_id":"e","index":1,"representations":[],
                    "dropped":[{"media_type":"x","reason":"BECAUSE"}]}"#,
            )
            .is_err(),
            "a reason this build does not know is an error"
        );
        assert_eq!(super::PROTOCOL_VERSION, "1.1");
    }

    #[test]
    fn a_frame_part_read_when_a_wait_is_abandoned_is_finished_by_the_next_read() {
        // Sweep finding C2: an execution races its read against a deadline;
        // a frame half read when the deadline wins must not be lost, or the
        // next read starts mid-frame and the kernel is taken for broken.
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let mut child = tokio::process::Command::new("/bin/sh")
                    .args([
                        "-c",
                        r#"printf '{"type":"protocol_error",'; sleep 0.5; printf '"detail":"whole"}\n'"#,
                    ])
                    .stdout(std::process::Stdio::piped())
                    .spawn()
                    .unwrap();
                let mut reader = FrameReader::new(child.stdout.take().unwrap());
                let abandoned =
                    tokio::time::timeout(std::time::Duration::from_millis(150), reader.read()).await;
                assert!(abandoned.is_err(), "the deadline won");
                let frame = reader.read().await.unwrap();
                assert_eq!(
                    frame,
                    FromKernel::ProtocolError {
                        detail: "whole".into()
                    }
                );
                let _ = child.wait().await;
            });
    }
}
