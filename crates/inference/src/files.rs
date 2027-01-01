//! Files a model's provider reads itself: a PDF, an Office file, a recording, a video.
//!
//! An adapter says which its provider takes, and the most of each a call may carry
//! ([`FilesTaken`]); the runtime then shows such a file as itself, and as pictures and words
//! where none does. A server that takes less than its adapter says refuses the call that
//! carries one: the call is sent again with a line in the file's place, and where the
//! server knows no such file at all, none is offered it again.

use std::borrow::Cow;
use std::sync::atomic::{AtomicBool, Ordering};

use oath_core::context::Attachment;
use oath_core::look::Whole;

use crate::contract::InferenceRequest;
use crate::error::ProviderError;

/// The most of one kind of file a call may carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Most {
    /// Which of the kind, by their media types.
    pub kinds: &'static [&'static str],
    /// In bytes, before they are written as text.
    pub bytes: u64,
    /// In pages.
    pub pages: u32,
    /// In thousandths of a second.
    pub millis: u64,
    /// What a page of one, or a second, is taken to cost of the model's input, beside its
    /// words.
    pub tokens: u64,
}

/// A PDF alone.
pub const PDF: &[&str] = &["application/pdf"];

impl Most {
    /// Whether a call may carry `bytes` of a file of the kind `essence`, of so many
    /// `pages` or so long.
    #[must_use]
    pub fn takes(self, essence: &str, bytes: u64, pages: u32, millis: u64) -> bool {
        self.kinds.contains(&essence)
            && bytes <= self.bytes
            && pages <= self.pages
            && (self.millis == 0 || millis <= self.millis)
    }
}

/// What files an adapter's provider reads itself.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FilesTaken {
    /// A PDF.
    pub pdf: Option<Most>,
    /// What an office program writes, as it is.
    pub office: Option<Most>,
    /// A recording.
    pub sound: Option<Most>,
    /// A video.
    pub video: Option<Most>,
    /// The most sound one call may hold in all, in thousandths of a second, where its
    /// provider counts it: an earlier turn's with this one's.
    pub heard_in_all: Option<u64>,
    /// Whether what of a file is meant may be said, the file sent whole.
    pub parts: bool,
    /// Whether it says itself where in a PDF what its model says is, once asked: its adapter
    /// then writes each place after what it is of, `[[name p. 5: "words"]]`.
    pub cites: bool,
}

impl FilesTaken {
    /// Those of them that `modalities`, what a deployment's model is declared to take,
    /// allow.
    #[must_use]
    pub fn of(self, modalities: &[oath_core::inference::Modality]) -> Self {
        use oath_core::inference::Modality;
        let takes = |modality| modalities.contains(&modality);
        Self {
            pdf: self.pdf.filter(|_| takes(Modality::Document)),
            office: self.office.filter(|_| takes(Modality::Document)),
            sound: self.sound.filter(|_| takes(Modality::Audio)),
            video: self.video.filter(|_| takes(Modality::Video)),
            heard_in_all: self.heard_in_all,
            parts: self.parts,
            cites: self.cites,
        }
    }
}

/// What a server was found to take of files, for one adapter's life.
#[derive(Debug, Default)]
pub(crate) struct Refusals {
    none: AtomicBool,
}

/// The files `request` carries, each with the message it is of.
fn files(request: &InferenceRequest) -> impl Iterator<Item = &Whole> {
    request
        .context
        .messages
        .iter()
        .flat_map(|message| &message.attachments)
        .filter_map(|attachment| attachment.whole.as_ref())
}

/// Whether `request` carries a file.
pub(crate) fn any(request: &InferenceRequest) -> bool {
    files(request).next().is_some()
}

impl Refusals {
    /// `taken`, or nothing where the server was found to know no such file.
    pub(crate) fn within(&self, taken: FilesTaken) -> FilesTaken {
        if self.none.load(Ordering::Relaxed) {
            FilesTaken::default()
        } else {
            taken
        }
    }

    /// `request` as the server takes it: without its files where it knows none.
    pub(crate) fn carried<'r>(&self, request: &'r InferenceRequest) -> Cow<'r, InferenceRequest> {
        if self.none.load(Ordering::Relaxed) && any(request) {
            Cow::Owned(without(request))
        } else {
            Cow::Borrowed(request)
        }
    }

    /// `request` without its files, where `error` refuses one of them: remembered where it
    /// says that the server knows no such thing, and not where it is about this file.
    pub(crate) fn less(
        &self,
        request: &InferenceRequest,
        error: &ProviderError,
    ) -> Option<InferenceRequest> {
        if refuses_one(request, error)? == Refuses::AnySuch {
            self.none.store(true, Ordering::Relaxed);
        }
        Some(without(request))
    }
}

/// What a server that refuses a file refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refuses {
    /// Every such file, or any where it stands.
    AnySuch,
    /// The one it was sent, for what is in it.
    ThisOne,
}

/// Whether `error` refuses `request` for a file it carries, by a word of its own for one:
/// what is looked at before anything else its server may not take.
pub(crate) fn refuses_one(request: &InferenceRequest, error: &ProviderError) -> Option<Refuses> {
    // What a server refuses of where an answer comes from is no refusal of the file.
    if !any(request) || !crate::wire::refused_as_asked(error) || error.message.contains("citation")
    {
        return None;
    }
    let said = format!("{} {}", error.param().unwrap_or_default(), error.message).to_lowercase();
    // Whole words: a tool's name may hold one.
    let named = said
        .split(|letter: char| !letter.is_ascii_alphanumeric() && letter != '_')
        .any(|word| {
            matches!(
                word,
                "document"
                    | "documents"
                    | "pdf"
                    | "pdfs"
                    | "file"
                    | "files"
                    | "filename"
                    | "file_data"
                    | "input_file"
                    | "audio"
                    | "audio_url"
                    | "input_audio"
                    | "video"
                    | "media_type"
                    | "mime_type"
                    | "page_options"
                    | "processing"
            )
        });
    let of_this_one = [
        "corrupt",
        "password",
        "encrypt",
        "could not",
        "damaged",
        "too large",
        "too many",
        "pages",
        "exceed",
        "limit",
        "empty",
        "not valid",
        "unable to",
    ]
    .iter()
    .any(|word| said.contains(word));
    named.then_some(if of_this_one {
        Refuses::ThisOne
    } else {
        Refuses::AnySuch
    })
}

/// `request` with nothing of its files, and they.
pub(crate) fn apart(request: &InferenceRequest) -> (InferenceRequest, Vec<Attachment>) {
    let mut rest = request.clone();
    let files = rest
        .context
        .messages
        .iter_mut()
        .flat_map(|message| {
            message
                .attachments
                .extract_if(.., |attachment| attachment.whole.is_some())
        })
        .collect();
    (rest, files)
}

/// `request` with a line where each of its files was.
fn without(request: &InferenceRequest) -> InferenceRequest {
    let mut less = request.clone();
    for message in &mut less.context.messages {
        let gone: Vec<Attachment> = message
            .attachments
            .extract_if(.., |attachment| attachment.whole.is_some())
            .collect();
        for file in gone
            .iter()
            .filter_map(|attachment| attachment.whole.as_ref())
        {
            message.content.push_str(&format!(
                "\n[{} itself was not sent: the model's server does not take it. Look at it \
                 again for its words and its pages as pictures.]",
                file.name
            ));
        }
    }
    less
}

/// What a file written as text costs, the page of a document `per_page` beside its words,
/// one token for every three bytes of them; and a second of what is heard or seen
/// `per_second`. One whose pages were not counted is counted by its words, a page of them
/// some two thousand five hundred letters.
pub(crate) fn estimated(whole: &Whole, per_page: u64, per_second: u64) -> u64 {
    let words = whole.words.unwrap_or(0);
    if let Some(millis) = whole.millis {
        return millis.div_ceil(1_000).saturating_mul(per_second);
    }
    let pages = whole
        .pages
        .map_or_else(|| words.div_ceil(2_500).max(1), u64::from);
    pages
        .saturating_mul(per_page)
        .saturating_add(words.div_ceil(3))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorClass;
    use oath_core::context::{ContextAuthority, SemanticContext, SemanticMessage, SemanticRole};
    use oath_core::inference::{Modality, ReasoningIntensity};

    fn request() -> InferenceRequest {
        let mut message = SemanticMessage::text(
            SemanticRole::ToolObservation,
            ContextAuthority::ExternalEvidence,
            "report.pdf: a PDF of 2 pages.",
        );
        message.attachments.push(Attachment {
            artifact_id: oath_core::ids::ArtifactId::generate(),
            modality: Modality::Document,
            mime_type: "application/pdf".into(),
            sensitivity: oath_core::sensitivity::Sensitivity::Normal,
            shown_by_yes: false,
            pixels: None,
            closely: false,
            whole: Some(Whole {
                essence: "application/pdf".into(),
                name: "report.pdf".into(),
                pages: Some(2),
                words: Some(3_000),
                millis: None,
                part: oath_core::look::Part::default(),
                begins: None,
                begins_at: None,
            }),
        });
        InferenceRequest::new(
            oath_core::ids::InvocationId::generate(),
            SemanticContext::new(oath_core::ids::ContextManifestId::generate(), vec![message]),
            ReasoningIntensity::Off,
        )
    }

    // A server that knows no such file is sent none from then on, and one that could not
    // read this file is sent the next; a refusal of anything else is not the file's.
    #[test]
    fn a_file_refused_is_left_out_and_only_a_server_that_knows_none_is_sent_none_again() {
        let refused = |said: &str| ProviderError::new(ErrorClass::InvalidRequest, said);
        let taken = FilesTaken {
            pdf: Some(Most {
                kinds: PDF,
                bytes: 1,
                pages: 1,
                millis: 0,
                tokens: 1,
            }),
            ..FilesTaken::default()
        };
        for (said, knows) in [
            ("messages.0.content.1: Could not process PDF", true),
            ("A maximum of 100 PDF pages may be provided", true),
            (
                "Input tag 'document' found using 'type' does not match",
                false,
            ),
            ("Unknown value: 'input_file'", false),
        ] {
            let refusals = Refusals::default();
            let less = refusals.less(&request(), &refused(said)).unwrap();
            let message = &less.context.messages[0];
            assert!(message.attachments.is_empty(), "{said}");
            assert!(message.content.contains("[report.pdf itself was not sent"));
            assert_eq!(refusals.within(taken).pdf.is_some(), knows, "{said}");
            let next = refusals.carried(&request()).context.messages[0]
                .attachments
                .len();
            assert_eq!(next, usize::from(knows), "{said}");
        }
        let refusals = Refusals::default();
        for other in [
            "temperature is not supported",
            "tools.0.inspect_file: bad schema",
        ] {
            assert!(
                refusals.less(&request(), &refused(other)).is_none(),
                "{other}"
            );
        }
        let busy = ProviderError::new(ErrorClass::Overloaded, "no document today");
        assert!(refusals.less(&request(), &busy).is_none());
    }

    #[test]
    fn a_file_costs_its_pages_and_its_words_or_its_seconds() {
        let request = request();
        let mut whole = files(&request).next().unwrap().clone();
        assert_eq!(estimated(&whole, 1_568, 0), 2 * 1_568 + 1_000);
        whole.pages = None;
        assert_eq!(estimated(&whole, 560, 0), 2 * 560 + 1_000);
        whole.millis = Some(61_500);
        assert_eq!(estimated(&whole, 0, 32), 62 * 32);
    }
}
