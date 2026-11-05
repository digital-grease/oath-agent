//! The person's earlier words, kept whole within a budget once a checkpoint
//! covers them.
//!
//! Pure, as the rest of the compiler is: the runtime reads each message a
//! checkpoint covers from the ledger by its identity and hands over its words,
//! and this module says which are shown whole and what the fragment says.
//!
//! # Why
//!
//! A person's instruction given only in conversation, "never touch
//! `migrations/`" said past the two-hundredth character of a message, used to
//! reach the model once its message left the transcript tail as a cut
//! excerpt or a count, unless the model had recorded it. Such words are kept
//! word for word within a fixed budget, newest first.
//!
//! # What it becomes
//!
//! One fragment per compilation that has a checkpoint,
//! `checkpoint:<id>/requests`, kind and role `TRANSCRIPT`, at the
//! transcript's standing, `EXTERNAL_EVIDENCE`: the person's earlier messages
//! are transcript, and this changes their fidelity, never their standing. It
//! sits at P2 among the anchors strongly protects.
//!
//! Its `FULL` rendering holds the messages, newest first, each whole, under
//! the host's [`HEADING`], until the next whole message would pass
//! [`BUDGET_CHARS`]; the newest [`EARLIER_REQUESTS`] of that one and the
//! older ones are listed under [`EARLIER_HEADING`], each cut to
//! [`EXCERPT_CHARS`] with its identity for `history.read`, and the rest
//! counted, with how to find them. A message is never cut inside the
//! budget, and the rendering is bounded by the budget and a constant
//! whatever the number of messages a checkpoint covers, as a mandatory P2
//! fragment must be. Its `COMPACT` rendering is the excerpts a checkpoint
//! showed before, the latest [`COMPACT_REQUESTS`] and a count, offered for a
//! route whose input budget cannot hold the `FULL`, so compilation degrades
//! rather than fails.
//!
//! # Whose words
//!
//! Only the person's: the runtime gives a message's own content, never an MCP
//! prompt's answer, which is the server's, nor an editor's attachment, which
//! is evidence, and leaves out a message still in the verbatim tail, which is
//! shown there and not repeated.

use oath_core::context::{ContextAuthority, ContextPriority, Fidelity, FragmentKind, SemanticRole};
use oath_core::ids::EventId;

use super::fragment::FragmentSource;

/// How many characters of the person's words the `FULL` rendering holds
/// whole, counted over the words themselves.
///
/// **Provisional**: about 4,000 tokens, a few long messages or a dozen ordinary
/// ones. A fixed figure, small beside a cloud route's window, while a local
/// route with an 8,000-token window is offered the `COMPACT` rendering instead.
pub const BUDGET_CHARS: usize = 16_000;

/// How much of a message an excerpt shows. **Provisional**: enough to recognize
/// it and find it with `history.read`.
pub const EXCERPT_CHARS: usize = 200;

/// How many of the latest messages the `COMPACT` rendering lists, as a
/// checkpoint's `COMPACT` rendering listed them before this fragment.
pub const COMPACT_REQUESTS: usize = 5;

/// How many of the messages the budget could not hold whole the `FULL`
/// rendering lists as excerpts, newest first, before it counts the rest.
///
/// **Provisional**: as many as the `COMPACT` rendering lists, enough to
/// recognize what was said just before the whole run; the rest are counted, and
/// found with `history.search`. Without a bound the list grew with every
/// message a session's person sent, since a checkpoint's requests only grow,
/// and a mandatory P2 fragment that grows without bound takes the room of the
/// transcript tail on a route that holds it, or falls to `COMPACT` on one that
/// could have held the whole messages.
pub const EARLIER_REQUESTS: usize = COMPACT_REQUESTS;

/// The host's heading over the person's words (exactly).
pub const HEADING: &str =
    "What the person asked earlier in this session, in their words, newest first";

/// The host's heading over what the budget could not hold whole.
pub const EARLIER_HEADING: &str = "Earlier, each cut to 200 characters; history.read reads any \
     of them whole from its identity:";

/// What the ledger holds of one message's words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Words {
    /// The words as the person sent them, whole.
    Recorded(String),
    /// Only a bounded description of them: the stored words could not be
    /// read, or are longer than the budget could ever hold, so the message is
    /// listed as an excerpt of this and never shown as whole.
    Opening(String),
    /// Nothing: the message is not in the history read, or was purged. It is
    /// shown by its identity alone.
    Gone,
}

/// One of the person's messages a checkpoint covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// The `session.user_message.received` event that holds it.
    pub event_id: EventId,
    /// What the ledger holds of its words.
    pub words: Words,
}

/// The fragment's source reference for checkpoint `checkpoint`.
#[must_use]
pub fn source_ref(checkpoint: impl std::fmt::Display) -> String {
    format!("checkpoint:{checkpoint}/requests")
}

/// The fragment of the person's earlier words for checkpoint `checkpoint`,
/// `requests` its messages oldest first, those in the transcript tail already
/// left out. `None` when there are none.
#[must_use]
pub fn fragment(
    checkpoint: impl std::fmt::Display,
    requests: &[Request],
) -> Option<FragmentSource> {
    if requests.is_empty() {
        return None;
    }
    let newest_first: Vec<&Request> = requests.iter().rev().collect();

    // Newest first, each whole while the next fits; from the first that does
    // not, it and everything older are excerpts. Words the ledger could not
    // give whole, or no longer holds, never stop the run and spend nothing.
    let mut whole: Vec<String> = Vec::new();
    let mut earlier: Vec<String> = Vec::new();
    let mut spent = 0usize;
    let mut within = true;
    for request in &newest_first {
        let id = request.event_id;
        match &request.words {
            Words::Recorded(text) => {
                let cost = text.chars().count();
                if within && spent + cost <= BUDGET_CHARS {
                    spent += cost;
                    whole.push(format!("  - {id}: {}", quoted(text)));
                } else {
                    within = false;
                    earlier.push(format!("  - {id}: {}", excerpt(text)));
                }
            }
            Words::Opening(text) => earlier.push(format!("  - {id}: {}", excerpt(text))),
            Words::Gone => earlier.push(format!("  - {id}")),
        }
    }

    let mut full = format!("{HEADING}:\n");
    for line in &whole {
        full.push_str(line);
        full.push('\n');
    }
    if !earlier.is_empty() {
        full.push_str(EARLIER_HEADING);
        full.push('\n');
        for line in earlier.iter().take(EARLIER_REQUESTS) {
            full.push_str(line);
            full.push('\n');
        }
        // The rest counted, never listed: the rendering stays within the
        // budget and a constant.
        if earlier.len() > EARLIER_REQUESTS {
            full.push_str(&format!(
                "and {} earlier message(s) of the person's; history.search finds them, and \
                 history.read reads any whole from its identity\n",
                earlier.len() - EARLIER_REQUESTS
            ));
        }
    }

    let mut compact = format!(
        "{HEADING}, each cut to {EXCERPT_CHARS} characters; history.read reads any of them \
         whole from its identity:\n"
    );
    for request in newest_first.iter().take(COMPACT_REQUESTS) {
        let id = request.event_id;
        match &request.words {
            Words::Recorded(text) | Words::Opening(text) => {
                compact.push_str(&format!("  - {id}: {}\n", excerpt(text)));
            }
            Words::Gone => compact.push_str(&format!("  - {id}\n")),
        }
    }
    if requests.len() > COMPACT_REQUESTS {
        compact.push_str(&format!(
            "and {} earlier message(s) of the person's; history.search finds them\n",
            requests.len() - COMPACT_REQUESTS
        ));
    }

    let digest = blake3::hash(full.as_bytes());
    Some(
        FragmentSource::full(
            FragmentKind::Transcript,
            SemanticRole::Transcript,
            ContextAuthority::ExternalEvidence,
            ContextPriority::Anchors,
            source_ref(checkpoint),
            full,
        )
        .with_rendering(Fidelity::Compact, compact)
        .with_source_hash(format!("blake3:{}", digest.to_hex())),
    )
}

/// The opening of `text`, its whitespace folded, cut to [`EXCERPT_CHARS`]
/// with an ellipsis where it was cut: what a checkpoint has always shown of a
/// request.
#[must_use]
pub fn excerpt(text: &str) -> String {
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() <= EXCERPT_CHARS {
        flat
    } else {
        format!("{}…", flat.chars().take(EXCERPT_CHARS).collect::<String>())
    }
}

/// `words` as one quoted line: a JSON string, every character kept and none
/// able to end the line or the quotation, so a line break inside a message
/// cannot make what follows read as the host's heading or another message
/// (as the person's constraints are quoted).
fn quoted(words: &str) -> String {
    serde_json::to_string(words).unwrap_or_else(|_| format!("{words:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_core::context::Freshness;

    fn said(text: &str) -> Request {
        Request {
            event_id: EventId::generate(),
            words: Words::Recorded(text.to_owned()),
        }
    }

    fn full_of(fragment: &FragmentSource) -> &str {
        &fragment
            .renderings
            .iter()
            .find(|r| r.fidelity == Fidelity::Full)
            .expect("a full rendering")
            .text
    }

    fn compact_of(fragment: &FragmentSource) -> &str {
        &fragment
            .renderings
            .iter()
            .find(|r| r.fidelity == Fidelity::Compact)
            .expect("a compact rendering")
            .text
    }

    // One fragment, `checkpoint:<id>/requests`, kind and role `TRANSCRIPT`, at
    // the transcript's standing and P2, offering `FULL` and `COMPACT` and
    // nothing cheaper, its freshness a digest; nothing when there is nothing.
    #[test]
    fn the_requests_fragment_is_a_p2_transcript_at_the_transcripts_standing() {
        assert!(fragment("ccheckpoint_1", &[]).is_none());
        let fragment = fragment("ccheckpoint_1", &[said("hello")]).unwrap();
        assert_eq!(fragment.source_ref, "checkpoint:ccheckpoint_1/requests");
        assert_eq!(fragment.kind, FragmentKind::Transcript);
        assert_eq!(fragment.semantic_role, SemanticRole::Transcript);
        assert_eq!(
            fragment.context_authority,
            ContextAuthority::ExternalEvidence
        );
        assert_eq!(fragment.priority, ContextPriority::Anchors);
        assert_eq!(fragment.evidence_authority, None);
        let fidelities: Vec<Fidelity> = fragment.renderings.iter().map(|r| r.fidelity).collect();
        assert_eq!(fidelities, vec![Fidelity::Compact, Fidelity::Full]);
        let Freshness::SourceHash { hash } = &fragment.freshness else {
            panic!("its freshness is a digest");
        };
        assert!(hash.starts_with("blake3:"), "{hash}");
        assert!(full_of(&fragment).starts_with(&format!("{HEADING}:\n")));
    }

    // Word for word and newest first, each message one quoted line, a line
    // break kept inside its quotation.
    #[test]
    fn each_message_is_whole_word_for_word_and_the_newest_first() {
        let long = format!("{} never touch migrations/ at all", "context ".repeat(40));
        let first = said(&long);
        let second = said("and a second\nline");
        let third = said("third");
        let text =
            full_of(&fragment("c", &[first.clone(), second.clone(), third.clone()]).unwrap())
                .to_owned();
        let at = |r: &Request| text.find(&r.event_id.to_string()).unwrap();
        assert!(
            at(&third) < at(&second) && at(&second) < at(&first),
            "{text}"
        );
        assert!(
            text.contains(&format!("  - {}: {}", first.event_id, quoted(&long))),
            "{text}"
        );
        assert!(text.contains(r#""and a second\nline""#), "{text}");
        assert!(!text.contains(EARLIER_HEADING), "{text}");
        assert!(!text.contains('…'), "nothing is cut: {text}");
    }

    // Whole until the next whole message would pass the budget; that one and
    // every older one, a short one too, are excerpts with their identities, and
    // a message is never cut inside the budget.
    #[test]
    fn a_message_that_would_pass_the_budget_is_an_excerpt_and_none_is_cut_inside_it() {
        let oldest = said("short and old");
        let big = said(&"b".repeat(BUDGET_CHARS - 999));
        let newest = said(&"n".repeat(1_000));
        let text = full_of(&fragment("c", &[oldest.clone(), big.clone(), newest.clone()]).unwrap())
            .to_owned();
        let (whole, earlier) = text.split_once(EARLIER_HEADING).expect("an earlier list");
        assert!(whole.contains(&quoted(&"n".repeat(1_000))), "{text}");
        assert!(!whole.contains(&big.event_id.to_string()), "{text}");
        assert!(
            earlier.contains(&format!(
                "  - {}: {}…",
                big.event_id,
                "b".repeat(EXCERPT_CHARS)
            )),
            "{text}"
        );
        assert!(
            earlier.contains(&format!("  - {}: short and old", oldest.event_id)),
            "the run stops at the first that does not fit: {text}"
        );

        // Exactly the budget is whole.
        let exact = said(&"e".repeat(BUDGET_CHARS));
        let text = full_of(&fragment("c", std::slice::from_ref(&exact)).unwrap()).to_owned();
        assert!(!text.contains(EARLIER_HEADING), "{}", text.len());
        assert!(text.contains(&quoted(&"e".repeat(BUDGET_CHARS))));
        let over = said(&"o".repeat(BUDGET_CHARS + 1));
        let text = full_of(&fragment("c", std::slice::from_ref(&over)).unwrap()).to_owned();
        assert!(text.contains(EARLIER_HEADING), "{}", text.len());
        assert!(!text.contains(&"o".repeat(EXCERPT_CHARS + 1)));
    }

    // However many messages a checkpoint covers, the `FULL` rendering is
    // bounded by the budget and a constant: the newest past the whole run
    // listed as excerpts, at most `EARLIER_REQUESTS`, and the rest counted with
    // how to find them.
    #[test]
    fn the_full_rendering_is_bounded_however_many_messages_it_covers() {
        let requests: Vec<Request> = (0..1_000)
            .map(|i| said(&format!("message {i} {}", "w".repeat(290))))
            .collect();
        let text = full_of(&fragment("c", &requests).unwrap()).to_owned();
        let (whole, earlier) = text.split_once(EARLIER_HEADING).expect("an earlier list");
        // Each whole line is its words and an identity's few dozen
        // characters; each excerpt line the same past its 200.
        let line_overhead = 64;
        let whole_lines = whole.lines().count();
        assert!(
            whole.chars().count() <= HEADING.len() + BUDGET_CHARS + whole_lines * line_overhead,
            "{}",
            whole.chars().count()
        );
        let listed = earlier.lines().filter(|l| l.starts_with("  - ")).count();
        assert_eq!(listed, EARLIER_REQUESTS, "{earlier}");
        assert!(
            earlier.chars().count() <= (EARLIER_REQUESTS + 2) * (EXCERPT_CHARS + line_overhead),
            "{}",
            earlier.chars().count()
        );
        let counted = 1_000 - (whole_lines - 1) - EARLIER_REQUESTS;
        assert!(
            text.trim_end().ends_with(&format!(
                "and {counted} earlier message(s) of the person's; history.search finds them, \
                 and history.read reads any whole from its identity"
            )),
            "{text}"
        );
        // The newest past the run are the ones listed, newest first.
        let newest_listed = requests[1_000 - whole_lines].event_id.to_string();
        assert!(earlier.contains(&newest_listed), "{earlier}");
        assert!(!earlier.contains(&requests[0].event_id.to_string()));
        // Within the bound nothing is counted.
        let few = full_of(&fragment("c", &requests[..55]).unwrap()).to_owned();
        assert!(!few.contains("earlier message(s)"), "{few}");
    }

    // The budget counts characters, not bytes, so a message in another script
    // is held whole as one in ASCII of the same length is.
    #[test]
    fn the_budget_counts_characters() {
        let wide = said(&"é".repeat(BUDGET_CHARS));
        let text = full_of(&fragment("c", std::slice::from_ref(&wide)).unwrap()).to_owned();
        assert!(!text.contains(EARLIER_HEADING));
    }

    // A judgment: words the ledger gives only as a description, and a message
    // it no longer holds, are listed, never shown as whole, and never stop the
    // newer ones before them from being whole.
    #[test]
    fn words_only_described_or_gone_are_listed_and_never_shown_whole() {
        let gone = Request {
            event_id: EventId::generate(),
            words: Words::Gone,
        };
        let described = Request {
            event_id: EventId::generate(),
            words: Words::Opening("90000 characters, beginning: paste".into()),
        };
        let older = said("older and whole");
        let text =
            full_of(&fragment("c", &[older.clone(), described.clone(), gone.clone()]).unwrap())
                .to_owned();
        let (whole, earlier) = text.split_once(EARLIER_HEADING).unwrap();
        assert!(whole.contains(r#""older and whole""#), "{text}");
        assert!(
            earlier.contains(&format!("  - {}\n", gone.event_id)),
            "{text}"
        );
        assert!(
            earlier.contains(&format!(
                "  - {}: 90000 characters, beginning: paste",
                described.event_id
            )),
            "{text}"
        );
    }

    // The `COMPACT` rendering is today's excerpts, the latest five newest
    // first, and a count of the rest; it is cheaper than a `FULL` that holds
    // long messages.
    #[test]
    fn the_compact_rendering_is_the_latest_excerpts_and_a_count() {
        let requests: Vec<Request> = (0..8)
            .map(|i| said(&format!("message {i} {}", "x".repeat(3_000))))
            .collect();
        let fragment = fragment("c", &requests).unwrap();
        let compact = compact_of(&fragment);
        for request in &requests[3..] {
            assert!(compact.contains(&request.event_id.to_string()), "{compact}");
        }
        for request in &requests[..3] {
            assert!(
                !compact.contains(&request.event_id.to_string()),
                "{compact}"
            );
        }
        assert!(compact.contains("and 3 earlier message(s)"), "{compact}");
        assert!(compact.find("message 7").unwrap() < compact.find("message 3").unwrap());
        assert!(!compact.contains(&"x".repeat(EXCERPT_CHARS)), "{compact}");
        assert!(compact.len() * 4 < full_of(&fragment).len());
    }

    // An excerpt folds whitespace and is cut at 200 characters with an
    // ellipsis, as a checkpoint's always was.
    #[test]
    fn an_excerpt_is_the_folded_opening_cut_at_two_hundred_characters() {
        assert_eq!(excerpt("a\n  b\tc"), "a b c");
        let cut = excerpt(&"y".repeat(EXCERPT_CHARS + 5));
        assert_eq!(cut.chars().count(), EXCERPT_CHARS + 1);
        assert!(cut.ends_with('…'));
        assert_eq!(
            excerpt(&"z".repeat(EXCERPT_CHARS)),
            "z".repeat(EXCERPT_CHARS)
        );
        assert!(EARLIER_HEADING.contains(&format!("cut to {EXCERPT_CHARS} characters")));
    }
}
