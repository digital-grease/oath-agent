//! What a tool's result becomes in a model's context.
//!
//! A tool's result is recorded once, as its operation's bounded observation.
//! This module turns a recorded result into a fragment, in the turn that
//! produced it and in the later turns that still see it:
//!
//! - **four renderings**, `FULL`, `RELEVANT`, `GIST` and `POINTER`, all derived
//!   deterministically from the recorded observation by the one generic
//!   extractor, so budget pressure reduces a result rather than dropping it;
//! - **its class**: the current turn's results are P3 working set, an earlier
//!   turn's still in the transcript tail P4 recent tail;
//! - **memory by identity**: outside its own turn, a memory tool's result is
//!   shown by the memories it named and never their words, so a memory
//!   forgotten since is not paged back;
//! - **freshness**: a result sourced from files carries their hash, and one
//!   whose file has changed since is kept at `POINTER` only, saying which file
//!   changed, so the agent reads it again under its own authority;
//! - **an image, once**: an `artifact.view`'s result carries its image into
//!   the turn's next model call, its `FULL` rendering the result with the
//!   image beside it and its `COMPACT` the result alone, which is what every
//!   later call is given.

use oath_cognition::context::gist;
use oath_cognition::context::{FragmentSource, Rendering};
use oath_core::authority::EvidenceAuthority;
use oath_core::context::{
    ContextAuthority, ContextPriority, Fidelity, FragmentKind, SemanticRole, SourceFile,
};
use oath_core::ids::{ArtifactId, OperationId};

/// One recorded tool result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
    /// The tool that produced it.
    pub tool: String,
    /// The operation it was recorded by.
    pub operation_id: OperationId,
    /// Its recorded observation, or the error when the operation failed.
    pub text: String,
    /// The artifacts holding its full output.
    pub artifacts: Vec<ArtifactId>,
    /// The files it was sourced from, with the hashes its read observed.
    pub sources: Vec<SourceFile>,
    /// Whether the operation failed.
    pub failed: bool,
    /// The evidence authority its operation recorded, when weaker than its
    /// tool's: a Python execution's whose calls returned a third party's
    /// words. A fragment carries the weaker of the two, never the stronger.
    pub evidence: Option<EvidenceAuthority>,
    /// The image an `artifact.view` read, until the model call it goes to
    /// has been answered: then it is dropped, and the result is its line alone.
    pub image: Option<PendingImage>,
}

/// An image waiting to go with its `artifact.view`'s result into the next
/// model call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingImage {
    /// The image, read and checked.
    pub viewed: std::sync::Arc<oath_execution::capability::artifact::ViewedImage>,
    /// How its artifact's record classes it, read before each compilation
    /// and never lowered: above `NORMAL`, it goes only to a model this host
    /// reaches at a loopback or a private address. None until read, and an
    /// image whose class is not known is never attached.
    pub sensitivity: Option<oath_core::sensitivity::Sensitivity>,
    /// Why it is not sent after all, when it is not: no route that takes an
    /// image could be had for the call.
    pub withheld: Option<String>,
}

/// Where a result stands relative to the compilation it is shown in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// Produced by the turn being compiled for: P3 working set.
    CurrentTurn,
    /// Produced by an earlier turn still in the transcript tail: P4.
    EarlierTurn,
}

impl Observation {
    /// How a manifest names it.
    #[must_use]
    pub fn source_ref(&self) -> String {
        format!("operation:{} ({})", self.operation_id, self.tool)
    }

    /// The hash a fragment built from it carries: the file's own for one
    /// file, one digest over every file's for several, and none for a result
    /// not sourced from files.
    #[must_use]
    pub fn freshness_hash(&self) -> Option<String> {
        match self.sources.as_slice() {
            [] => None,
            [one] => Some(one.content_hash.clone()),
            many => {
                let mut sorted: Vec<&SourceFile> = many.iter().collect();
                sorted.sort();
                let mut hasher = blake3::Hasher::new();
                for source in sorted {
                    hasher.update(source.path.as_bytes());
                    hasher.update(&[0]);
                    hasher.update(source.content_hash.as_bytes());
                    hasher.update(b"\n");
                }
                Some(format!("blake3:{}", hasher.finalize().to_hex()))
            }
        }
    }

    /// The first file it was sourced from whose current hash differs, or which
    /// can no longer be hashed: what makes it stale.
    pub fn stale_source(&self, current: impl Fn(&str) -> Option<String>) -> Option<&SourceFile> {
        self.sources
            .iter()
            .find(|source| current(&source.path).as_deref() != Some(&source.content_hash))
    }

    /// The fragments it becomes, standing as `standing`, stale when `stale`
    /// names the file that changed: one, except for a join an earlier turn
    /// made, which becomes one `AGENT_RESULT` per child it showed, each
    /// rendered `GIST` or `POINTER` under pressure, and one for what else it
    /// said, so a parent's later turns never carry every result whole.
    #[must_use]
    pub fn fragments(&self, standing: Standing, stale: Option<&SourceFile>) -> Vec<FragmentSource> {
        if standing == Standing::EarlierTurn
            && self.tool == "agents.join"
            && !self.failed
            && stale.is_none()
        {
            let (rest, children) = split_join(&self.text);
            if !children.is_empty() {
                let mut fragments: Vec<FragmentSource> = children
                    .iter()
                    .map(|block| self.child_fragment(block))
                    .collect();
                if !rest.trim().is_empty() {
                    let mut said = self.clone();
                    said.text = rest;
                    fragments.push(said.fragment(standing, None));
                }
                return fragments;
            }
        }
        vec![self.fragment(standing, stale)]
    }

    /// One child's result, from a join an earlier turn made: in full as the
    /// join showed it, as its first line, or as where its whole result is.
    fn child_fragment(&self, block: &str) -> FragmentSource {
        let first = block.lines().next().unwrap_or_default();
        let agent = first
            .strip_prefix(crate::agents::CHILD_RESULT_PREFIX)
            .and_then(|rest| rest.split_whitespace().next())
            .unwrap_or_default();
        let status = first
            .split_whitespace()
            .nth(4)
            .map(|word| word.trim_end_matches(':'))
            .unwrap_or_default();
        let artifact = block
            .split(crate::agents::WHOLE_RESULT)
            .nth(1)
            .and_then(|rest| rest.split(|c: char| c == ';' || c.is_whitespace()).next())
            .unwrap_or_default();
        let pointer = format!(
            "{}{agent} ended {status}; {}{artifact}, read it with artifact.read",
            crate::agents::CHILD_RESULT_PREFIX,
            crate::agents::WHOLE_RESULT
        );
        // Its first line as a compact join shows one: who, how it ended,
        // and the start of what it found.
        let gist: String = match first.split_once(": ") {
            Some((head, summary)) => format!(
                "{head}: {}",
                summary
                    .chars()
                    .take(crate::agents::COMPACT_SUMMARY_CHARS)
                    .collect::<String>()
            ),
            None => first.to_owned(),
        };
        let gist = if first.contains(crate::agents::WHOLE_RESULT) {
            gist
        } else {
            format!("{gist}\n({pointer})")
        };
        let mut fragment = self.base(
            ContextPriority::RecentTail,
            Fidelity::Full,
            block.to_owned(),
        );
        fragment.source_ref = format!("{} child {agent}", self.source_ref());
        if gist.len() < block.len() {
            fragment = fragment.with_rendering(Fidelity::Gist, gist);
        }
        if pointer.len() < block.len() {
            fragment = fragment.with_rendering(Fidelity::Pointer, pointer);
        }
        fragment
    }

    /// The fragment it becomes, standing as `standing`, stale when `stale`
    /// names the file that changed.
    #[must_use]
    pub fn fragment(&self, standing: Standing, stale: Option<&SourceFile>) -> FragmentSource {
        let priority = match standing {
            Standing::CurrentTurn => ContextPriority::WorkingSet,
            Standing::EarlierTurn => ContextPriority::RecentTail,
        };
        if let (Standing::CurrentTurn, Some(pending)) = (standing, &self.image) {
            return self.with_image(priority, pending);
        }
        let mut fragment = if let Some(changed) = stale {
            self.base(
                priority,
                Fidelity::Pointer,
                format!(
                    "{} read {}, which has changed since; read it again with inspect.file if it \
                     still matters",
                    self.subject(),
                    changed.path
                ),
            )
            .with_note(format!(
                "stale: {} changed since operation {} read it",
                changed.path, self.operation_id
            ))
        } else if standing == Standing::EarlierTurn && self.tool.starts_with("memory.") {
            self.base(priority, Fidelity::Full, self.by_identity())
        } else {
            self.renderings(priority)
        };
        if let Some(hash) = self.freshness_hash() {
            fragment = fragment.with_source_hash(hash);
        }
        fragment
    }

    /// An `artifact.view`'s result with its image waiting: `FULL`, the result
    /// with the image beside it, the line before the image naming the call it
    /// goes with; and `COMPACT`, the result alone, saying the image was not
    /// sent, to which the compiler falls on a route without `IMAGE` or under
    /// pressure. Withheld, for want of a route that takes an image, it is the
    /// result alone, saying why.
    fn with_image(&self, priority: ContextPriority, pending: &PendingImage) -> FragmentSource {
        let line = self.text.trim_end();
        let without = match &pending.withheld {
            Some(why) => format!("{line}\n(the image was not sent with this context: {why})"),
            None => format!(
                "{line}\n(the image was not sent with this context; view it again to see it)"
            ),
        };
        let mut fragment = self.base(priority, Fidelity::Compact, without);
        if let Some(why) = &pending.withheld {
            return fragment.with_note(format!("its image withheld: {why}"));
        }
        // Fail closed: an image whose class was not read goes as its line
        // alone.
        let Some(sensitivity) = pending.sensitivity else {
            return fragment.with_note("its image withheld: its class is not known");
        };
        let facts = pending.viewed.facts;
        let attachment = oath_core::context::Attachment {
            artifact_id: pending.viewed.artifact_id,
            modality: oath_core::inference::Modality::Image,
            mime_type: facts.media_type.to_owned(),
            // What the demand and the transport hold it.
            sensitivity,
        };
        fragment = fragment.with_full_rendering(
            Rendering::new(
                Fidelity::Full,
                format!(
                    "{line}\nthe image of operation {} (artifact.view) follows this result",
                    self.operation_id
                ),
            )
            .with_attachment(attachment),
        );
        fragment
    }

    /// The four renderings, cheapest first, each offered only where it says
    /// less than the one above it.
    fn renderings(&self, priority: ContextPriority) -> FragmentSource {
        let extract = gist::extract(&self.text);
        let pointer = self.pointer(&extract);
        let first_line = self.text.lines().next().unwrap_or_default();

        let mut gist_text = first_line.to_owned();
        if let Some(failure) = extract.first_failure()
            && failure != first_line
        {
            gist_text.push('\n');
            gist_text.push_str(failure);
        }
        gist_text.push_str(&format!("\n({pointer})"));

        let mut fragment = self.base(priority, Fidelity::Full, self.text.clone());
        if extract.failure_count > 0 {
            let relevant = format!("{first_line}\n{}({pointer})", extract.relevant_lines());
            if relevant.len() < self.text.len() {
                fragment = fragment.with_rendering(Fidelity::Relevant, relevant);
            }
        }
        if gist_text.len() < self.text.len() {
            fragment = fragment.with_rendering(Fidelity::Gist, gist_text);
        }
        if pointer.len() < self.text.len() {
            fragment = fragment.with_rendering(Fidelity::Pointer, pointer);
        }
        fragment
    }

    /// What it is and where the rest is: a `POINTER` rendering.
    fn pointer(&self, extract: &gist::Extract) -> String {
        let mut pointer = format!(
            "{}: {} line(s), {} byte(s)",
            self.subject(),
            extract.line_count,
            extract.byte_count
        );
        if extract.failure_count > 0 {
            pointer.push_str(&format!(
                ", {} failure-looking line(s)",
                extract.failure_count
            ));
        }
        if self.artifacts.is_empty() {
            // An operation is found by history.search; history.event takes an
            // event, which this pointer does not name.
            pointer.push_str(&format!(
                "; find it again with history.search {}",
                self.operation_id
            ));
        } else {
            let names: Vec<String> = self.artifacts.iter().map(ToString::to_string).collect();
            pointer.push_str(&format!(
                "; full output in {}, read it with artifact.read",
                names.join(", ")
            ));
        }
        pointer
    }

    /// A memory tool's result by the memories it named, never their words.
    pub(crate) fn by_identity(&self) -> String {
        let mut named: Vec<&str> = Vec::new();
        for word in self
            .text
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
        {
            // An identity parses as one: a word that only begins like one,
            // `memory_limit` in a memory's own words, is not shown.
            let is_identity = word.parse::<oath_core::ids::MemoryId>().is_ok()
                || word.parse::<oath_core::ids::MemoryProposalId>().is_ok();
            if is_identity && !named.contains(&word) {
                named.push(word);
            }
        }
        if named.is_empty() {
            format!("{} named no memory", self.subject())
        } else {
            format!(
                "{} named {}; read them with memory.get",
                self.subject(),
                named.join(", ")
            )
        }
    }

    fn subject(&self) -> String {
        format!(
            "operation {} ({}){}",
            self.operation_id,
            self.tool,
            if self.failed { ", failed" } else { "" }
        )
    }

    fn base(&self, priority: ContextPriority, fidelity: Fidelity, text: String) -> FragmentSource {
        // A join's result is its children's: an `AGENT_RESULT`, with the
        // standing of other model-produced evidence, and a child's inference
        // as its evidence. It reaches the parent this once, carried into later
        // turns as any earlier result is. A join that failed carries no child's
        // result, and is an ordinary tool's failure.
        let (kind, role, evidence) = if self.tool == "agents.join" && !self.failed {
            (
                FragmentKind::AgentResult,
                SemanticRole::AgentResult,
                EvidenceAuthority::SubagentInference,
            )
        } else if crate::resources::answers_from_a_server(&self.tool) {
            // A third party's answer, not something the host observed: an
            // MCP tool's result is external evidence from an external source.
            (
                FragmentKind::ToolObservation,
                SemanticRole::ToolObservation,
                EvidenceAuthority::ExternalSource,
            )
        } else {
            (
                FragmentKind::ToolObservation,
                SemanticRole::ToolObservation,
                EvidenceAuthority::ToolDirectObservation,
            )
        };
        // What the operation recorded only ever lowers it: an execution that
        // read an MCP tool's answer is not a direct observation.
        let evidence = self
            .evidence
            .map_or(evidence, |recorded| recorded.min(evidence));
        let mut fragment = FragmentSource::full(
            kind,
            role,
            ContextAuthority::ExternalEvidence,
            priority,
            self.source_ref(),
            String::new(),
        )
        .with_evidence(evidence);
        fragment.renderings = vec![Rendering::new(fidelity, text)];
        fragment
    }
}

/// A join's observation split into what else it said and each child's
/// result, by the lines that begin one. The line naming the children it showed,
/// which a client reads, is in neither.
fn split_join(text: &str) -> (String, Vec<String>) {
    let mut rest = String::new();
    let mut children: Vec<String> = Vec::new();
    let mut in_child = false;
    for line in text.lines() {
        if line.starts_with(crate::agents::CHILD_RESULT_PREFIX) {
            children.push(format!("{line}\n"));
            in_child = true;
        } else if line.starts_with(crate::agents::JOINED_HEADER) {
            in_child = false;
        } else if in_child && line.starts_with("  ") {
            if let Some(block) = children.last_mut() {
                block.push_str(line);
                block.push('\n');
            }
        } else {
            in_child = false;
            rest.push_str(line);
            rest.push('\n');
        }
    }
    (rest, children)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observation(tool: &str, text: &str) -> Observation {
        Observation {
            tool: tool.to_owned(),
            operation_id: OperationId::generate(),
            text: text.to_owned(),
            artifacts: Vec::new(),
            sources: Vec::new(),
            failed: false,
            evidence: None,
            image: None,
        }
    }

    fn fidelities(fragment: &FragmentSource) -> Vec<Fidelity> {
        fragment.renderings.iter().map(|r| r.fidelity).collect()
    }

    // A long result offers every rendering, the cheaper ones naming where the
    // rest is; the failure survives into the gist.
    #[test]
    fn a_long_result_offers_four_renderings_and_names_its_artifacts() {
        let artifact = ArtifactId::generate();
        let mut text = String::from("cargo exited 101; 90000 bytes stdout, 0 bytes stderr\n");
        for i in 0..60 {
            text.push_str(&format!("test case_{i} ... ok\n"));
        }
        text.push_str("test case_60 ... FAILED\n");
        let mut result = observation("exec", &text);
        result.artifacts = vec![artifact];
        let fragment = result.fragment(Standing::CurrentTurn, None);

        assert_eq!(
            fidelities(&fragment),
            vec![
                Fidelity::Pointer,
                Fidelity::Gist,
                Fidelity::Relevant,
                Fidelity::Full
            ]
        );
        let text_of = |fidelity| {
            fragment
                .renderings
                .iter()
                .find(|r| r.fidelity == fidelity)
                .unwrap()
                .text
                .clone()
        };
        assert!(text_of(Fidelity::Gist).contains("case_60 ... FAILED"));
        assert!(text_of(Fidelity::Pointer).contains(&artifact.to_string()));
        assert!(!text_of(Fidelity::Relevant).contains("case_3 ... ok\n"));
        assert_eq!(fragment.priority, ContextPriority::WorkingSet);
    }

    // An earlier turn's results are recent tail; a memory tool's, outside its
    // own turn, names memories and quotes none of their words.
    #[test]
    fn an_earlier_memory_result_is_shown_by_identity_only() {
        let result = observation(
            "memory.search",
            "1 memory found\nmemory_0192f4a0-0000-7000-8000-000000000001 DECISION: \
             deploys go out on Tuesdays",
        );
        let earlier = result.fragment(Standing::EarlierTurn, None);
        assert_eq!(earlier.priority, ContextPriority::RecentTail);
        assert_eq!(earlier.renderings.len(), 1);
        let text = &earlier.renderings[0].text;
        assert!(
            text.contains("memory_0192f4a0-0000-7000-8000-000000000001"),
            "{text}"
        );
        assert!(!text.contains("Tuesdays"), "{text}");
        let current = result.fragment(Standing::CurrentTurn, None);
        assert!(
            current
                .renderings
                .iter()
                .any(|r| r.text.contains("Tuesdays"))
        );
    }

    // A word in a memory that only begins like an identity is a word, and is
    // not shown outside the memory's own turn.
    #[test]
    fn a_word_that_only_looks_like_an_identity_is_not_shown() {
        let result = observation(
            "memory.get",
            "memory_0192f4a0-0000-7000-8000-000000000001 FACT: set memory_limit=8g and \
             mproposal_cache-size to 4",
        );
        let shown = &result.fragment(Standing::EarlierTurn, None).renderings[0].text;
        assert!(
            shown.contains("memory_0192f4a0-0000-7000-8000-000000000001"),
            "{shown}"
        );
        assert!(!shown.contains("memory_limit"), "{shown}");
        assert!(!shown.contains("mproposal_cache"), "{shown}");
    }

    // A stale result is kept at `POINTER` only, says which file changed, and
    // keeps the hash it was built with.
    #[test]
    fn a_stale_result_is_a_pointer_that_names_the_changed_file() {
        let mut result = observation("inspect.file", "src/lib.rs (3 lines, hash blake3:aa)\n");
        result.sources = vec![SourceFile {
            path: "src/lib.rs".into(),
            content_hash: "blake3:aa".into(),
        }];
        assert!(result.stale_source(|_| Some("blake3:aa".into())).is_none());
        let changed = result.stale_source(|_| Some("blake3:bb".into())).cloned();
        assert_eq!(
            changed.as_ref().map(|s| s.path.as_str()),
            Some("src/lib.rs")
        );
        assert!(
            result.stale_source(|_| None).is_some(),
            "a missing file is stale"
        );

        let fragment = result.fragment(Standing::CurrentTurn, changed.as_ref());
        assert_eq!(fidelities(&fragment), vec![Fidelity::Pointer]);
        assert!(fragment.renderings[0].text.contains("src/lib.rs"));
        assert!(
            fragment
                .note()
                .is_some_and(|n| n.starts_with("stale: src/lib.rs"))
        );
        assert_eq!(
            fragment.freshness,
            oath_core::context::Freshness::SourceHash {
                hash: "blake3:aa".into()
            }
        );
    }

    // A result sourced from several files carries one digest over their hashes,
    // independent of the order they were found in.
    #[test]
    fn several_sources_digest_to_one_hash_in_any_order() {
        let a = SourceFile {
            path: "a.rs".into(),
            content_hash: "blake3:1".into(),
        };
        let b = SourceFile {
            path: "b.rs".into(),
            content_hash: "blake3:2".into(),
        };
        let mut one = observation("inspect.search", "2 hits");
        one.sources = vec![a.clone(), b.clone()];
        let mut other = observation("inspect.search", "2 hits");
        other.sources = vec![b, a];
        assert_eq!(one.freshness_hash(), other.freshness_hash());
        assert!(one.freshness_hash().unwrap().starts_with("blake3:"));
    }

    fn viewed(withheld: Option<&str>) -> Observation {
        let mut result = observation(
            "artifact.view",
            "artifact a: image/png, 1x1 pixels, 70 bytes, viewed.",
        );
        result.image = Some(PendingImage {
            viewed: std::sync::Arc::new(oath_execution::capability::artifact::ViewedImage {
                artifact_id: ArtifactId::generate(),
                facts: oath_core::image::ImageFacts {
                    media_type: "image/png",
                    width: 1,
                    height: 1,
                },
                bytes: std::sync::Arc::from(&b"\x89PNG"[..]),
            }),
            sensitivity: Some(oath_core::sensitivity::Sensitivity::Normal),
            withheld: withheld.map(str::to_owned),
        });
        result
    }

    // A view's result carries its image only in the turn that viewed it, at
    // `FULL`, the line before it naming the call; at `COMPACT` it is the line
    // alone, saying the image was not sent; and an earlier turn's, or a
    // withheld one, is the line alone.
    #[test]
    fn a_views_image_goes_with_its_result_at_full_only_while_it_waits() {
        let result = viewed(None);
        let fragment = result.fragment(Standing::CurrentTurn, None);
        assert_eq!(
            fidelities(&fragment),
            vec![Fidelity::Compact, Fidelity::Full]
        );
        let full = fragment.renderings.last().unwrap();
        assert_eq!(full.attachments.len(), 1);
        assert_eq!(full.attachments[0].mime_type, "image/png");
        assert!(full.text.contains(&format!(
            "operation {} (artifact.view) follows",
            result.operation_id
        )));
        assert!(fragment.renderings[0].attachments.is_empty());
        assert!(fragment.renderings[0].text.contains("was not sent"));

        let earlier = result.fragment(Standing::EarlierTurn, None);
        assert!(earlier.renderings.iter().all(|r| r.attachments.is_empty()));

        let withheld = viewed(Some("no route that accepts IMAGE could be had"));
        let fragment = withheld.fragment(Standing::CurrentTurn, None);
        assert_eq!(fidelities(&fragment), vec![Fidelity::Compact]);
        assert!(
            fragment.renderings[0]
                .text
                .contains("no route that accepts IMAGE")
        );
        assert!(fragment.note().unwrap().contains("its image withheld"));
    }

    // The image's attachment carries the class its pending image holds, so that
    // the demand asks for a local route and the call is confined to this host's
    // network; a `NORMAL` one carries none; and one whose class was not read is
    // never attached.
    #[test]
    fn a_views_image_carries_the_class_its_record_gave_it_and_none_unread() {
        use oath_core::sensitivity::Sensitivity;
        for sensitivity in [
            Sensitivity::Normal,
            Sensitivity::Sensitive,
            Sensitivity::SecretAdjacent,
        ] {
            let mut result = viewed(None);
            result.image.as_mut().unwrap().sensitivity = Some(sensitivity);
            let fragment = result.fragment(Standing::CurrentTurn, None);
            let full = fragment.renderings.last().unwrap();
            assert_eq!(full.attachments[0].sensitivity, sensitivity);
            assert_eq!(
                fragment.attaches_what_stays_on_host(),
                sensitivity > Sensitivity::Normal
            );
        }
        let mut unread = viewed(None);
        unread.image.as_mut().unwrap().sensitivity = None;
        let fragment = unread.fragment(Standing::CurrentTurn, None);
        assert!(fragment.renderings.iter().all(|r| r.attachments.is_empty()));
        assert!(fragment.note().unwrap().contains("its class is not known"));
    }

    fn join_of(text: &str) -> Observation {
        observation("agents.join", text)
    }

    // An execution that read an MCP tool's answer carries that answer's
    // authority in every fragment it becomes, now and in later turns; and a
    // recorded authority only ever lowers its tool's, never raises it.
    #[test]
    fn a_recorded_authority_lowers_a_fragments_and_never_raises_it() {
        let mut execution = observation("python.execute", "kernel k: ok; 1 host call(s)");
        assert_eq!(
            execution
                .fragment(Standing::CurrentTurn, None)
                .evidence_authority,
            Some(EvidenceAuthority::ToolDirectObservation)
        );
        execution.evidence = Some(EvidenceAuthority::ExternalSource);
        for standing in [Standing::CurrentTurn, Standing::EarlierTurn] {
            for fragment in execution.fragments(standing, None) {
                assert_eq!(
                    fragment.evidence_authority,
                    Some(EvidenceAuthority::ExternalSource),
                    "{standing:?}"
                );
            }
        }
        let mut mcp = observation("mcp.github.list_issues", "3 issues");
        mcp.evidence = Some(EvidenceAuthority::UserExplicit);
        assert_eq!(
            mcp.fragment(Standing::CurrentTurn, None).evidence_authority,
            Some(EvidenceAuthority::ExternalSource)
        );
    }

    // A join an earlier turn made is carried as one `AGENT_RESULT` per child,
    // each with a gist and a pointer to its whole result, and what else it said
    // apart; the line naming the children, which a client reads, is in none of
    // them.
    #[test]
    fn an_earlier_join_is_carried_as_one_result_per_child() {
        let a = "agent_00000000-0000-7000-8000-00000000000a";
        let b = "agent_00000000-0000-7000-8000-00000000000b";
        let summary = "x".repeat(300);
        let text = format!(
            "the join returned early: a child asked you something.\n\
             - message m from child agent {b} [QUESTION]: which file?\n\
             results of: {a}\n\
             child agent {a} ended COMPLETED: {summary}\n\
             \x20 - FACT: add is in src/lib.rs (1 cited)\n\
             \x20 whole result: artifact artifact_1; read it with artifact.read\n\
             still running, paused until you join again: {b}\n"
        );
        let fragments = join_of(&text).fragments(Standing::EarlierTurn, None);
        assert_eq!(fragments.len(), 2, "one child, and what else it said");
        let child = &fragments[0];
        assert_eq!(child.kind, FragmentKind::AgentResult);
        assert_eq!(child.semantic_role, SemanticRole::AgentResult);
        assert_eq!(child.priority, ContextPriority::RecentTail);
        assert!(
            child.source_ref.ends_with(&format!("child {a}")),
            "{}",
            child.source_ref
        );
        assert_eq!(
            fidelities(child),
            vec![Fidelity::Pointer, Fidelity::Gist, Fidelity::Full]
        );
        let text_of = |fragment: &FragmentSource, fidelity| {
            fragment
                .renderings
                .iter()
                .find(|r| r.fidelity == fidelity)
                .unwrap()
                .text
                .clone()
        };
        let full = text_of(child, Fidelity::Full);
        assert!(full.contains("add is in src/lib.rs") && !full.contains("results of:"));
        let gist = text_of(child, Fidelity::Gist);
        assert!(gist.starts_with(&format!("child agent {a} ended COMPLETED: ")));
        assert!(
            gist.contains(&"x".repeat(120)) && !gist.contains(&"x".repeat(121)),
            "{gist}"
        );
        assert!(gist.contains("artifact_1"), "{gist}");
        let pointer = text_of(child, Fidelity::Pointer);
        assert_eq!(
            pointer,
            format!(
                "child agent {a} ended COMPLETED; whole result: artifact artifact_1, read it with artifact.read"
            )
        );
        let said = text_of(&fragments[1], Fidelity::Full);
        assert!(
            said.contains("which file?") && said.contains("still running"),
            "{said}"
        );
        assert!(
            !said.contains("results of:") && !said.contains("add is in"),
            "{said}"
        );
    }

    // A compact join is split the same way, a line per child.
    #[test]
    fn a_compact_join_is_carried_as_one_result_per_child() {
        let text = "results of: a, b, c\n\
                    child agent a ended COMPLETED: found it; whole result: artifact x\n\
                    child agent b ended FAILED: ran out; change sets: cs; whole result: artifact y\n\
                    child agent c ended CANCELLED: ; whole result: artifact z\n";
        let fragments = join_of(text).fragments(Standing::EarlierTurn, None);
        assert_eq!(fragments.len(), 3);
        for (fragment, agent) in fragments.iter().zip(["a", "b", "c"]) {
            assert!(fragment.source_ref.ends_with(&format!("child {agent}")));
        }
    }

    // In its own turn a join is one fragment, as it was shown, and a failed
    // join is an ordinary tool's failure.
    #[test]
    fn a_join_in_its_own_turn_or_failed_is_one_fragment() {
        let text = "results of: a\nchild agent a ended COMPLETED: found it\n";
        assert_eq!(
            join_of(text).fragments(Standing::CurrentTurn, None).len(),
            1
        );
        let mut failed = join_of(text);
        failed.failed = true;
        assert_eq!(failed.fragments(Standing::EarlierTurn, None).len(), 1);
    }
}
