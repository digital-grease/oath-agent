//! Writing down what is said in a recording, for a model that hears none.
//!
//! A deployment its person names for `TRANSCRIPTION` is sent the sound and answers with
//! its words, each line with when it is said ([`Line`]): one whose model only does that
//! (`oath_inference::transcription`), or any that hears, asked to in words. Naming it is
//! the consent to send it recordings, so none is sent one otherwise.
//!
//! Each call is the host's own ([`HostModel`]), recorded as every model call is and
//! charged to the turn whose look it serves. It ends by itself where the look is given up,
//! so that what it cost is recorded.

use std::sync::Arc;
use std::time::Duration;

use oath_cognition::context::{FragmentSource, Rendering};
use oath_core::context::{
    Attachment, ContextAuthority, ContextPriority, Fidelity, FragmentKind, SemanticRole,
};
use oath_core::ids::{ArtifactId, EventId};
use oath_core::inference::{Modality, Usage, WorkloadClass};
use oath_core::look::{Part, Whole};
use oath_core::sensitivity::Sensitivity;
use oath_inference::contract::AttachmentContent;
use oath_inference::files::Most;
use oath_inference::transcription::{ASKED, Line, Sound};

use crate::asking::{Ask, HostModel};
use crate::memory::Origin;

/// How long one call may take.
///
/// **Provisional**: a quarter of an hour of sound, on a server of the person's own.
const WITHIN: Duration = Duration::from_secs(600);

/// What a recording is called where its words are asked for.
const NAME: &str = "recording.wav";

/// The host's way to the words of a recording.
#[derive(Debug, Clone)]
pub(crate) struct Transcriber {
    model: HostModel,
}

/// A part of a recording to write down.
pub(crate) struct Recording {
    /// What the recording is: an artifact of the session, or a file of its folder.
    pub(crate) of: String,
    /// How it is classed: one that stays on this computer goes to no server beyond it.
    pub(crate) sensitivity: Sensitivity,
    /// Whether its person's yes lets a model be given it wherever that model is.
    pub(crate) shown_by_yes: bool,
    /// The part, as sound.
    pub(crate) sound: Sound,
}

impl Transcriber {
    /// One that asks through `model`.
    pub(crate) const fn new(model: HostModel) -> Self {
        Self { model }
    }

    /// Whether there is a deployment to ask.
    pub(crate) fn is_there(&self) -> bool {
        self.model.models.now().transcribes
    }

    /// The most sound one call may be sent: the least any deployment named for it takes.
    pub(crate) fn most(&self) -> Most {
        let routed = self.model.models.now();
        let each = routed
            .router
            .registry()
            .deployments()
            .iter()
            .filter(|entry| entry.deployment.serves(WorkloadClass::Transcription))
            .filter_map(|entry| entry.adapter.files_taken().sound);
        each.reduce(|a, b| Most {
            bytes: a.bytes.min(b.bytes),
            millis: a.millis.min(b.millis),
            ..a
        })
        .unwrap_or(Most {
            kinds: &[],
            bytes: 0,
            pages: 0,
            millis: 0,
            tokens: 0,
        })
    }

    /// What is said in `recording`, by its times: at most `most_cost_micros` spent, what was
    /// spent added to `spent`, recorded as caused by what asked for the look, and ended where
    /// that is told to `stop`.
    ///
    /// # Errors
    ///
    /// Why it was not written down.
    pub(crate) async fn lines(
        &self,
        origin: Origin,
        recording: Recording,
        most_cost_micros: Option<u64>,
        caused_by: Option<EventId>,
        stop: Option<tokio::sync::watch::Receiver<bool>>,
        spent: &mut Vec<Usage>,
    ) -> Result<Vec<Line>, String> {
        let mut ask = asked(recording, most_cost_micros);
        ask.stop = stop;
        let model = self.model.clone();
        // On its own, so that a look given up part way still records what it spent.
        let asking = tokio::spawn(async move {
            let mut spent = Vec::new();
            let answer = model.ask(&origin, ask, caused_by, &mut spent).await;
            (answer, spent)
        });
        let (answer, used) = asking
            .await
            .map_err(|_| "writing down what is said failed".to_owned())?;
        spent.extend(used);
        answer.map(|answer| Line::read(&answer.text))
    }

    /// End what `origin`'s session holds of a route to it, a look over.
    pub(crate) fn done(&self, origin: &Origin) {
        self.model.end_pass(origin, WorkloadClass::Transcription);
    }
}

fn asked(recording: Recording, most_cost_micros: Option<u64>) -> Ask {
    let wav = recording.sound.wav();
    // The part is kept nowhere, its words being: this names it in this call alone.
    let artifact_id = ArtifactId::generate();
    let whole = Whole {
        essence: "audio/wav".to_owned(),
        name: NAME.to_owned(),
        pages: None,
        words: None,
        millis: Some(recording.sound.millis()),
        part: Part::default(),
        begins: None,
        begins_at: None,
    };
    let shown = Rendering::new(Fidelity::Full, NAME).with_attachment(Attachment {
        artifact_id,
        modality: Modality::Audio,
        mime_type: whole.essence.clone(),
        sensitivity: recording.sensitivity,
        shown_by_yes: recording.shown_by_yes,
        pixels: None,
        closely: false,
        whole: Some(whole),
    });
    let mut heard = FragmentSource::full(
        FragmentKind::ToolObservation,
        SemanticRole::ToolObservation,
        ContextAuthority::ExternalEvidence,
        ContextPriority::CurrentIntent,
        recording.of,
        NAME,
    );
    heard.renderings = vec![shown];
    let fragments = vec![
        FragmentSource::full(
            FragmentKind::Policy,
            SemanticRole::SystemPolicy,
            ContextAuthority::AdminSystemPolicy,
            ContextPriority::Policy,
            "policy:transcription",
            ASKED,
        ),
        heard,
    ];
    Ask {
        who: "the transcription",
        workload: WorkloadClass::Transcription,
        fragments,
        contents: vec![AttachmentContent {
            artifact_id,
            media_type: "audio/wav".to_owned(),
            bytes: Arc::from(wav),
        }],
        within: WITHIN,
        can_wait: None,
        most_cost_micros,
        to: None,
        stop: None,
    }
}
