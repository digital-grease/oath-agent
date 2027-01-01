//! What a turn has looked at, and how long it goes on seeing it.
//!
//! An `artifact.view`'s image stands in its result for the rest of its turn, so the
//! model still sees it and what comes after it keeps its place in the provider's
//! cache; and the last few of the turns before stand in theirs, so that what is said
//! next may be said of them. What bounds that, and what is said of an image that is
//! not sent, is decided here:
//!
//! - **Room.** Images may take a share of the model's input ([`SHARE`]), the bytes and
//!   the number one request may carry. Past any of them the oldest go, down to half,
//!   so that room is made seldom: each time changes what the prompt holds from there
//!   on. One no call has carried yet never goes for room.
//! - **The route.** An image not yet seen asks for a model that takes one, and is
//!   withheld, saying why, where none can be had. One seen before asks for none while
//!   the turn is on a model that takes none, and is shown again when it is back on one
//!   that does; an earlier turn's never asks.
//! - **What is classed to stay on this host** goes to no model beyond it, whatever else
//!   is so.
//! - **A file that has changed** since it was looked at ends nothing: the image is what
//!   was seen then, and a line after the newest result says that the file is not so any
//!   more.

use std::sync::Arc;

use oath_core::ids::ArtifactId;
use oath_core::look::Whole;
use oath_core::sensitivity::Sensitivity;

use crate::observation::{Observation, PendingImage};

/// The share of the model's input a turn's images may take, as its divisor.
///
/// **Provisional**: a quarter, which on the smallest window that serves well is one or
/// two, and on the largest more than a person would look through.
pub(crate) const SHARE: u64 = 4;

/// How many of the images earlier turns looked at a turn begins with.
///
/// **Provisional**: a design before and after, and what they were held against. Each is
/// paid for again in a turn that may have nothing to do with it, and any can be looked
/// at again.
pub(crate) const OF_EARLIER_TURNS: usize = 5;

/// How much what a turn looks at may take of one call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Room {
    /// Of the model's input, where that is known.
    pub(crate) tokens: Option<u64>,
    /// In bytes.
    pub(crate) bytes: u64,
    /// In bytes of all but documents.
    pub(crate) beside: u64,
    /// In thousandths of a second of what is heard, where its provider counts that.
    pub(crate) heard: Option<u64>,
}

impl Default for Room {
    fn default() -> Self {
        Self {
            tokens: None,
            bytes: oath_core::image::MAX_CALL_IMAGE_BYTES,
            beside: oath_core::image::MAX_CALL_IMAGE_BYTES,
            heard: None,
        }
    }
}

/// What images take of what bounds them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Taken {
    bytes: u64,
    beside: u64,
    heard: u64,
    images: u64,
    tokens: u64,
}

impl Taken {
    fn with(self, one: Self) -> Self {
        Self {
            bytes: self.bytes.saturating_add(one.bytes),
            beside: self.beside.saturating_add(one.beside),
            heard: self.heard.saturating_add(one.heard),
            images: self.images.saturating_add(one.images),
            tokens: self.tokens.saturating_add(one.tokens),
        }
    }

    fn without(self, one: Self) -> Self {
        Self {
            bytes: self.bytes.saturating_sub(one.bytes),
            beside: self.beside.saturating_sub(one.beside),
            heard: self.heard.saturating_sub(one.heard),
            images: self.images.saturating_sub(one.images),
            tokens: self.tokens.saturating_sub(one.tokens),
        }
    }

    /// The most they may take of `room`.
    fn most(room: Room) -> Self {
        Self {
            bytes: room.bytes,
            beside: room.beside,
            heard: room.heard.unwrap_or(u64::MAX),
            images: oath_core::image::MAX_CALL_IMAGES,
            tokens: room.tokens.unwrap_or(u64::MAX),
        }
    }

    fn half(self) -> Self {
        Self {
            bytes: self.bytes / 2,
            beside: self.beside / 2,
            heard: self.heard / 2,
            images: self.images / 2,
            tokens: self.tokens / 2,
        }
    }

    fn is_within(self, most: Self) -> bool {
        self.fits_a_call(most) && self.images <= most.images && self.tokens <= most.tokens
    }

    /// Whether its provider takes as much in one call.
    fn fits_a_call(self, most: Self) -> bool {
        self.bytes <= most.bytes && self.beside <= most.beside && self.heard <= most.heard
    }
}

/// What `pending` takes, at what `cost` says it does of the model's input.
fn takes(pending: &PendingImage, cost: &impl Fn(&oath_core::context::Attachment) -> u64) -> Taken {
    use oath_core::inference::Modality;
    use oath_execution::capability::artifact::Sight;
    let of_kind = |one: &oath_execution::capability::artifact::Viewed, kind| match &one.what {
        Sight::Image(_) => false,
        Sight::File(whole) => Whole::modality_of(&whole.essence) == Some(kind),
    };
    let viewed = || pending.viewed.iter();
    Taken {
        bytes: bytes_of(pending),
        beside: viewed()
            .filter(|one| !of_kind(one, Modality::Document))
            .fold(0, |all, one| all.saturating_add(one.bytes.len() as u64)),
        heard: viewed()
            .filter(|one| of_kind(one, Modality::Audio))
            .filter_map(|one| match &one.what {
                Sight::File(whole) => whole.millis,
                Sight::Image(_) => None,
            })
            .fold(0, u64::saturating_add),
        images: pending.viewed.len() as u64,
        tokens: pending
            .attachments(Sensitivity::Normal)
            .fold(0, |all, one| all.saturating_add(cost(&one))),
    }
}

fn bytes_of(pending: &PendingImage) -> u64 {
    pending
        .viewed
        .iter()
        .fold(0, |all, one| all.saturating_add(one.bytes.len() as u64))
}

/// Make room among the images of `earlier` turns and of this one's `results`, oldest
/// first, where they take more than they may of `room`. Then withhold what still passes
/// the bytes one call may carry, or twice what they may take of the model's input: what
/// no call has carried is let past the room it has, and not past what is left for all
/// else.
pub(crate) fn make_room(
    earlier: &mut [Observation],
    results: &mut [Observation],
    room: Room,
    cost: impl Fn(&oath_core::context::Attachment) -> u64,
) {
    let shown = |result: &Observation| {
        result
            .image
            .as_ref()
            .filter(|pending| pending.withheld.is_none())
            .map(|pending| takes(pending, &cost))
    };
    let mut taken = earlier
        .iter()
        .chain(results.iter())
        .filter_map(shown)
        .fold(Taken::default(), Taken::with);
    let most = Taken::most(room);
    if !taken.is_within(most) {
        for result in earlier.iter_mut().chain(results.iter_mut()) {
            if taken.is_within(most.half()) {
                break;
            }
            if result.carried
                && let Some(one) = shown(result)
            {
                taken = taken.without(one);
                result.image = None;
            }
        }
    }
    let mut carried = Taken::default();
    for result in earlier.iter_mut().chain(results.iter_mut()) {
        let Some(pending) = result.image.as_mut() else {
            continue;
        };
        if pending.withheld.is_some() {
            continue;
        }
        let with_it = carried.with(takes(pending, &cost));
        let too_much = carried.images > 0 && with_it.tokens > most.tokens.saturating_mul(2);
        if with_it.fits_a_call(most) && !too_much {
            carried = with_it;
            continue;
        }
        pending.withheld = Some(if too_much {
            "with it, what this call shows would take more than half of what the model can be \
             given; view it again in a later answer to see it"
                .to_owned()
        } else if with_it.heard > most.heard {
            format!(
                "with it, this call would hold more than {} minutes of sound, more than a \
                 provider takes in one request; listen to it again in a later answer",
                most.heard / 60_000
            )
        } else {
            let most = if with_it.beside > most.beside {
                most.beside
            } else {
                most.bytes
            };
            format!(
                "with it, the images of this call would hold more than {} MiB together, more \
                 than a provider takes in one request; view it again in a later answer to see it",
                most / (1024 * 1024)
            )
        });
    }
}

/// The last images looked at in `results`, those of the turns before, read again by
/// `read`, in the order they were: at most [`OF_EARLIER_TURNS`], and half of what
/// images may take, so that what this turn looks at has room beside them.
pub(crate) fn last_of(
    results: Vec<Observation>,
    room: Room,
    cost: impl Fn(&oath_core::context::Attachment) -> u64,
    read: impl Fn(ArtifactId) -> Option<oath_execution::capability::artifact::Viewed>,
) -> Vec<Observation> {
    let most = Taken::most(room).half();
    let mut taken = Taken::default();
    let mut last = Vec::new();
    for mut result in results.into_iter().rev() {
        if last.len() == OF_EARLIER_TURNS {
            break;
        }
        if !result.is_a_look() {
            continue;
        }
        let Some(viewed) = all_of(&result.shown, false, &read) else {
            continue;
        };
        let pending = PendingImage {
            asks: false,
            ..PendingImage::new(viewed)
        };
        let with_it = taken.with(takes(&pending, &cost));
        if !with_it.is_within(most) {
            break;
        }
        taken = with_it;
        result.image = Some(pending);
        last.push(result);
    }
    last.reverse();
    last
}

/// Every image of `shown`, read again by `read`, as `closely` as it was; nothing where
/// any cannot be, since what is said of them is said of all.
fn all_of(
    shown: &[ArtifactId],
    closely: bool,
    read: impl Fn(ArtifactId) -> Option<oath_execution::capability::artifact::Viewed>,
) -> Option<Vec<Arc<oath_execution::capability::artifact::Viewed>>> {
    let viewed: Option<Vec<_>> = shown
        .iter()
        .map(|id| {
            let mut viewed = read(*id)?;
            viewed.closely = closely;
            Some(Arc::new(viewed))
        })
        .collect();
    viewed.filter(|viewed| !viewed.is_empty())
}

/// What a turn looked at before it waited, among its `results`, shown again as it was,
/// by what each look `asked` for: the newest where not all can be.
pub(crate) fn restore(
    results: &mut [Observation],
    asked: &std::collections::HashMap<oath_core::ids::OperationId, crate::files::ViewRequest>,
    read: impl Fn(ArtifactId) -> Option<oath_execution::capability::artifact::Viewed>,
) {
    // The most any provider takes; what this one does is settled at the next call.
    let most = Taken::most(Room {
        bytes: 2 * oath_core::image::MAX_SOURCE_BYTES,
        beside: 2 * oath_core::image::MAX_SOURCE_BYTES,
        ..Room::default()
    });
    let mut taken = Taken::default();
    for result in results.iter_mut().rev() {
        if !result.is_a_look() {
            continue;
        }
        let asked = asked.get(&result.operation_id);
        // One recorded before a look's images were named among its artifacts showed the
        // one it names.
        let shown = match result.shown.as_slice() {
            [] => asked
                .and_then(crate::files::ViewRequest::artifact_id)
                .into_iter()
                .collect(),
            shown => shown.to_vec(),
        };
        let Some(viewed) = all_of(
            &shown,
            asked.is_some_and(crate::files::ViewRequest::closely),
            &read,
        ) else {
            continue;
        };
        let pending = PendingImage::new(viewed);
        taken = taken.with(takes(&pending, &|_| 0));
        if !taken.is_within(most) {
            break;
        }
        result.image = Some(pending);
    }
}

/// An image shown before, read again to be shown as it was: it was authorized and
/// recorded when it was looked at, so this asks no authority. Checked again as it was
/// then; nothing where it can no longer be read, its result then its line alone.
pub(crate) fn again(
    db: &Arc<oath_store::Database>,
    artifacts: &dyn oath_store::artifact::ArtifactStore,
    artifact_id: ArtifactId,
) -> Option<oath_execution::capability::artifact::Viewed> {
    use oath_store::artifact::ArtifactCatalog as _;
    let record = oath_store::artifact::SqliteArtifactCatalog::new(Arc::clone(db))
        .get(artifact_id)
        .ok()
        .flatten()?;
    // A file given as itself says so by its media type, and what of it was shown.
    if let Some(whole) = Whole::read(&record.mime_type) {
        return Some(oath_execution::capability::artifact::Viewed {
            artifact_id,
            what: oath_execution::capability::artifact::Sight::File(whole),
            bytes: Arc::from(artifacts.get(artifact_id).ok()?),
            closely: false,
        });
    }
    // Whatever else a result names, a document's words for one, is no image.
    oath_core::image::viewable(&record.mime_type)?;
    let bytes = artifacts.get(artifact_id).ok()?;
    match oath_core::image::inspect(&record.mime_type, &bytes) {
        Ok(facts) => Some(oath_execution::capability::artifact::Viewed::image(
            artifact_id,
            facts,
            bytes,
        )),
        Err(refusal) => {
            tracing::warn!(%artifact_id, %refusal, "an image looked at is not shown again");
            None
        }
    }
}

/// Say of each image shown whose file `now` gives another hash of than it was read with
/// that the file has changed, once: after the newest of `results` where no answered call
/// has carried that one, so that nothing the provider holds changes, and otherwise after
/// its own.
pub(crate) fn tell_of_changes(
    earlier: &mut [Observation],
    results: &mut [Observation],
    now: impl Fn(&str) -> Option<String>,
) {
    let after_newest = results.last().is_some_and(|newest| !newest.carried);
    let mut said = Vec::new();
    for result in earlier.iter_mut().chain(results.iter_mut()) {
        if !result.image.as_ref().is_some_and(|image| !image.outdated) {
            continue;
        }
        let Some(changed) = result.stale_source(&now).map(|file| file.path.clone()) else {
            continue;
        };
        if let Some(image) = result.image.as_mut() {
            image.outdated = true;
        }
        let note = format!(
            "({changed} has changed since operation {} looked at it; that image is how it was \
             then)",
            result.operation_id
        );
        if after_newest {
            said.push(note);
        } else {
            result.notes.push(note);
        }
    }
    if let Some(newest) = results.last_mut() {
        newest.notes.extend(said);
    }
}

/// What an answered call leaves: every result it carried has been seen, and the images
/// among them ask for a model that takes one while the turn is on one, `takes_images`.
pub(crate) fn seen(results: &mut [Observation], takes_images: bool) {
    for result in results {
        result.carried = true;
        if let Some(image) = result.image.as_mut() {
            image.asks = takes_images;
        }
    }
}

/// Withhold what asks for a model that takes an image when a call that would carry
/// one cannot be routed: true where one did, so the call is planned again without it.
/// One not yet seen is withheld saying why; one seen before asks no more, and is
/// carried again when the turn is on a model that takes it. Where one is classed to
/// stay on the host and nothing local could be had, those alone go first, so the call
/// is planned again with any other image still in it; otherwise every one.
pub(crate) fn withhold(
    results: &mut [Observation],
    routing: &oath_inference::RoutingError,
) -> bool {
    let mut gives_way = |only_kept_here: bool| {
        let mut gave = false;
        for result in results.iter_mut() {
            let carried = result.carried;
            let Some(pending) = result.image.as_mut() else {
                continue;
            };
            let class = pending
                .sensitivity
                .filter(|class| *class > Sensitivity::Normal && !pending.shown_by_yes);
            if pending.withheld.is_some() || !pending.asks || only_kept_here && class.is_none() {
                continue;
            }
            gave = true;
            if carried {
                pending.asks = false;
                continue;
            }
            pending.withheld = Some(match class.filter(|_| only_kept_here) {
                Some(class) => format!(
                    "classed {}; shown only to a model this host reaches at a loopback or a \
                     private address, and no route there that accepts IMAGE could be had for \
                     the call ({routing})",
                    class.name()
                ),
                None => {
                    format!("no route that accepts IMAGE could be had for the call ({routing})")
                }
            });
        }
        gave
    };
    not_local_excluded(routing) && gives_way(true) || gives_way(false)
}

/// Class each image to be sent as `class_of` reads its artifact's record now, and whether its
/// person's yes lets it be shown: never lower than an earlier read, and shown only where that is
/// said of each of them that is classed to stay. One whose class cannot be read is withheld,
/// saying why, and stays unclassed, which no compilation attaches.
pub(crate) fn reclass<'r>(
    results: impl Iterator<Item = &'r mut Observation>,
    class_of: impl Fn(ArtifactId) -> Option<(Sensitivity, bool)>,
) {
    for result in results {
        let Some(pending) = result.image.as_mut() else {
            continue;
        };
        if pending.withheld.is_some() {
            continue;
        }
        let class = pending
            .viewed
            .iter()
            .map(|one| class_of(one.artifact_id))
            .reduce(|all, one| {
                let ((all, shown), (one, one_shown)) = (all?, one?);
                let may = |class, shown| shown || class <= Sensitivity::Normal;
                Some((all.inherit(one), may(all, shown) && may(one, one_shown)))
            })
            .flatten();
        match class {
            Some((class, shown)) => {
                pending.shown_by_yes = shown;
                pending.sensitivity =
                    Some(pending.sensitivity.map_or(class, |was| was.inherit(class)));
            }
            None => {
                pending.withheld = Some(
                    "its artifact's record could not be read, so how it is classed is not known"
                        .to_owned(),
                );
            }
        }
    }
}

/// Whether routing excluded a deployment for not keeping a sensitive
/// image on this host's network.
fn not_local_excluded(routing: &oath_inference::RoutingError) -> bool {
    match routing {
        oath_inference::RoutingError::NoCandidate { exclusions }
        | oath_inference::RoutingError::PolicyBlocked { exclusions } => exclusions
            .iter()
            .any(|e| e.reason == oath_inference::routing::LOCAL_REQUIRED),
        _ => false,
    }
}

/// The bytes of each image `context` carries, from the `results` that show
/// them. One with none is left for the adapter to refuse, never sent without
/// its image.
pub(crate) fn contents<'r>(
    context: &oath_core::context::SemanticContext,
    results: impl Iterator<Item = &'r Observation> + Clone,
) -> Vec<oath_inference::contract::AttachmentContent> {
    context
        .messages
        .iter()
        .flat_map(|message| &message.attachments)
        .filter_map(|attachment| {
            results
                .clone()
                .filter_map(|result| result.image.as_ref())
                .flat_map(|pending| &pending.viewed)
                .find(|viewed| viewed.artifact_id == attachment.artifact_id)
                .map(|viewed| oath_inference::contract::AttachmentContent {
                    artifact_id: attachment.artifact_id,
                    media_type: viewed.essence().to_owned(),
                    bytes: Arc::clone(&viewed.bytes),
                })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::observation::Standing;
    use oath_core::inference::Modality;

    fn tokens(tokens: u64) -> Room {
        Room {
            tokens: Some(tokens),
            ..Room::default()
        }
    }

    /// A look at `path` that showed an image of `bytes` bytes.
    fn look(path: &str, bytes: usize, carried: bool) -> Observation {
        let artifact_id = ArtifactId::generate();
        Observation {
            tool: "artifact.view".into(),
            operation_id: oath_core::ids::OperationId::generate(),
            text: format!("{path}: image/png, 1x1 pixels, viewed."),
            artifacts: vec![artifact_id],
            shown: vec![artifact_id],
            sources: vec![oath_core::context::SourceFile {
                path: path.into(),
                content_hash: "blake3:then".into(),
            }],
            failed: false,
            evidence: None,
            image: Some(PendingImage {
                sensitivity: Some(Sensitivity::Normal),
                ..PendingImage::new(vec![Arc::new(image(artifact_id, bytes))])
            }),
            carried,
            notes: Vec::new(),
            asked: None,
            after: None,
        }
    }

    fn image(
        artifact_id: ArtifactId,
        bytes: usize,
    ) -> oath_execution::capability::artifact::Viewed {
        oath_execution::capability::artifact::Viewed::image(
            artifact_id,
            oath_core::image::ImageFacts {
                media_type: "image/png",
                width: 1,
                height: 1,
            },
            vec![0; bytes],
        )
    }

    fn shown(results: &[Observation]) -> Vec<bool> {
        results
            .iter()
            .map(|result| {
                result
                    .fragment(Standing::CurrentTurn, None)
                    .renderings
                    .iter()
                    .any(|rendering| !rendering.attachments.is_empty())
            })
            .collect()
    }

    // Room is made for what is looked at now by letting the oldest go, down to half, so
    // that a turn that looks at one thing after another makes it seldom; what no call
    // has carried yet never goes for it; and an earlier turn's go first.
    #[test]
    fn the_oldest_looks_give_way_seldom_and_the_newest_never() {
        let mut earlier = vec![look("before.png", 10, true)];
        let mut results: Vec<Observation> = Vec::new();
        let mut made = 0;
        for at in 0..40 {
            results.push(look(&format!("{at}.png"), 10, false));
            let before = shown(&results).iter().filter(|shown| **shown).count();
            make_room(&mut earlier, &mut results, tokens(1_000), |_| 100);
            let held = shown(&results);
            let after = held.iter().filter(|shown| **shown).count();
            assert!(
                held.is_sorted(),
                "an older one is held where a newer is not"
            );
            assert!((1..=10).contains(&after), "{after}");
            made += usize::from(after < before);
            seen(&mut results, true);
        }
        assert!(earlier[0].image.is_none(), "an earlier turn's went first");
        assert!((2..=8).contains(&made), "made room {made} times in 40");

        // One larger than all the room there is, is shown all the same.
        let mut results = vec![look("poster.png", 10, false)];
        make_room(&mut [], &mut results, tokens(10), |_| 5_000);
        assert_eq!(shown(&results), [true]);
        // Several at once, none of them seen, are shown while there is room for all else.
        let mut results: Vec<_> = (0..4).map(|_| look("page.png", 10, false)).collect();
        make_room(&mut [], &mut results, tokens(100), |_| 90);
        let withheld = |result: &Observation| result.image.as_ref().unwrap().withheld.clone();
        assert!(withheld(&results[0]).is_none() && withheld(&results[1]).is_none());
        assert!(withheld(&results[2]).unwrap().contains("more than half"));
        // And by the bytes, and the number, one request may carry.
        let third = usize::try_from(oath_core::image::MAX_CALL_IMAGE_BYTES).unwrap() / 3;
        let mut results: Vec<_> = (0..4).map(|at| look("big.png", third, at < 3)).collect();
        make_room(&mut [], &mut results, Room::default(), |_| 1);
        assert_eq!(shown(&results), [false, false, false, true]);
        let most = usize::try_from(oath_core::image::MAX_CALL_IMAGES).unwrap();
        let mut results: Vec<_> = (0..=most).map(|_| look("icon.png", 1, true)).collect();
        make_room(&mut [], &mut results, Room::default(), |_| 1);
        assert_eq!(
            shown(&results).iter().filter(|held| **held).count(),
            most / 2
        );
    }

    /// A look at a file given as itself, of `bytes` bytes and `millis` long.
    fn given(essence: &str, bytes: usize, millis: Option<u64>, carried: bool) -> Observation {
        let mut look = look("given", 1, carried);
        let viewed = oath_execution::capability::artifact::Viewed {
            artifact_id: look.shown[0],
            what: oath_execution::capability::artifact::Sight::File(Whole {
                essence: essence.into(),
                name: "given".into(),
                pages: None,
                words: None,
                millis,
                part: oath_core::look::Part::default(),
                begins: None,
                begins_at: None,
            }),
            bytes: vec![0; bytes].into(),
            closely: false,
        };
        look.image.as_mut().unwrap().viewed = vec![Arc::new(viewed)];
        look
    }

    // What a provider holds apart is bounded apart: all but documents by its own bytes, and
    // sound by how long it is, however little it weighs; an earlier one goes for a new one,
    // and of those new together what is past it waits, saying why.
    #[test]
    fn documents_and_sound_are_each_held_to_their_own_bound() {
        const PDF: &str = "application/pdf";
        let room = Room {
            bytes: 100,
            beside: 40,
            heard: Some(1_380_000),
            ..Room::default()
        };
        let after = |mut results: Vec<Observation>| {
            make_room(&mut [], &mut results, room, |_| 1);
            let held = shown(&results);
            let why = results
                .iter()
                .find_map(|one| one.image.as_ref()?.withheld.clone());
            (held, why.unwrap_or_default())
        };
        let (held, _) = after(vec![
            given(PDF, 60, None, false),
            given("video/mp4", 30, Some(600_000), false),
        ]);
        assert_eq!(held, [true, true]);
        let (held, why) = after(vec![
            given("video/mp4", 30, Some(600_000), false),
            given("image/png", 30, None, false),
            given(PDF, 60, None, false),
        ]);
        assert_eq!(held, [true, false, true]);
        assert!(why.contains("more than 0 MiB together"), "{why}");

        let minutes =
            |minutes: u64, carried| given("audio/mp4", 1, Some(minutes * 60_000), carried);
        let (held, _) = after(vec![
            minutes(10, true),
            minutes(10, true),
            minutes(10, false),
        ]);
        assert_eq!(held, [false, false, true], "down to half");
        let (held, why) = after(vec![minutes(20, false), minutes(10, false)]);
        assert_eq!(held, [true, false]);
        assert!(why.contains("more than 23 minutes of sound"), "{why}");
    }

    // A turn begins with the last few images the turns before it looked at, in the order
    // they were, and none it can no longer read.
    #[test]
    fn a_turn_begins_with_the_last_looks_of_those_before_it() {
        let results: Vec<_> = (0..8)
            .map(|at| look(&format!("{at}.png"), 1, true))
            .collect();
        let gone = results[6].artifacts[0];
        let last = last_of(
            results,
            Room::default(),
            |_| 1,
            |id| (id != gone).then(|| image(id, 1)),
        );
        let paths: Vec<&str> = last.iter().map(|r| r.sources[0].path.as_str()).collect();
        assert_eq!(paths, ["2.png", "3.png", "4.png", "5.png", "7.png"]);
        for look in &last {
            let fragment = look.fragment(Standing::EarlierTurn, None);
            assert!(!fragment.attaches(Modality::Image), "it asks for no route");
        }
        let results: Vec<_> = (0..8)
            .map(|at| look(&format!("{at}.png"), 1, true))
            .collect();
        let last = last_of(results, tokens(400), |_| 100, |id| Some(image(id, 1)));
        assert_eq!(last.len(), 2, "half of the room");
    }

    // An image seen on a model that takes one asks for no other while the turn is on one
    // that takes none, and is carried again once it is back: only one no call has
    // carried is withheld for good, saying why.
    #[test]
    fn an_image_seen_before_is_carried_again_when_a_model_that_takes_it_is_back() {
        let busy = oath_inference::RoutingError::NoCandidate {
            exclusions: Vec::new(),
        };
        let mut results = vec![look("seen.png", 1, true), look("new.png", 1, false)];
        let asks = |result: &Observation| {
            result
                .fragment(Standing::CurrentTurn, None)
                .attaches(Modality::Image)
        };
        assert!(results.iter().all(asks));
        assert!(withhold(&mut results, &busy));
        assert!(!results.iter().any(asks));
        assert!(!withhold(&mut results, &busy), "nothing left asks");
        seen(&mut results, false);
        assert!(
            !results.iter().any(asks),
            "still on a model that takes none"
        );
        assert_eq!(shown(&results), [true, false]);
        seen(&mut results, true);
        assert!(asks(&results[0]));
        assert!(!asks(&results[1]));
        let why = &results[1].fragment(Standing::CurrentTurn, None).renderings[0];
        assert!(
            why.text.contains("no route that accepts IMAGE"),
            "{}",
            why.text
        );
    }

    // That a file has changed is said once, after the newest result while the provider
    // holds none of it, and else after the look itself.
    #[test]
    fn a_changed_file_is_said_once_and_after_the_newest_result() {
        let now = |_: &str| Some("blake3:now".to_owned());
        let mut results = vec![look("a.png", 1, true), look("b.png", 1, false)];
        results[1].sources[0].content_hash = "blake3:now".into();
        tell_of_changes(&mut [], &mut results, now);
        tell_of_changes(&mut [], &mut results, now);
        assert!(results[0].notes.is_empty());
        assert_eq!(results[1].notes.len(), 1, "{:?}", results[1].notes);
        assert!(results[1].notes[0].contains("a.png has changed since"));

        let mut earlier = vec![look("c.png", 1, true)];
        tell_of_changes(&mut earlier, &mut [], now);
        assert_eq!(earlier[0].notes.len(), 1);
    }
}
