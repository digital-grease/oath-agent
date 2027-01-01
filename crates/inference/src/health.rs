//! What one host has observed of each deployment's health.
//!
//! Kept in memory, per host, over a window of its own calls; never a
//! descriptor field and never a table. Only a change of state is worth a
//! record, and [`Health::record`] returns it for the caller to commit as
//! `inference.deployment.health.changed`. A host starts every deployment
//! `UNKNOWN`, which routes as `HEALTHY` does, since a route must be tried
//! once for anything to be learned of it.
//!
//! ```text
//! UNKNOWN ─success─▶ HEALTHY ◀──────────── success, the window recovered
//!    │                  │
//!    │      a quarter of the window failed ─▶ DEGRADED
//!    │      a rate limit ────────────────────▶ COOLDOWN, until its hint
//!    └──── three availability failures ──────▶ OPEN_CIRCUIT, held, then
//!          a model or endpoint not found ─────▶ one trial call decides
//!          an account that cannot pay ────────▶
//! ```
//!
//! Only an availability failure counts against a deployment: a refusal, a
//! cancellation or a request that was wrong anywhere says nothing about it.
//! A rejected credential is not a state but a mark the deployment keeps until
//! another is in its place, or for the host's life. A model or endpoint the provider says does not exist opens
//! the circuit at once, for [`NOT_FOUND_HOLD`], and is recorded as every change
//! is: the deployment's own fault, unlike a credential's, and often a passing
//! one. An account that cannot pay opens it the same way, for [`BILLING_HOLD`]:
//! its owner puts it right at the provider, and nothing tells the host.
//!
//! A deployment refused only for a limit that passes, its rate or its
//! provider's load, says when it is worth trying again ([`Health::returns`]),
//! which is what a turn with nowhere else to go waits for. A rate limit that
//! named no wait cools it for longer each time it comes again.
//!
//! What a provider says is left of its limits is kept as it says it, and a call
//! takes its place among those about to go ([`Health::pace`]): several agents
//! calling at once are spread over the limit rather than refused at it.
//!
//! The window also holds how long each answered call took, and
//! [`Health::latency`] is their median: what a latency weight weighs
//! (`p50_latency`). A failure's duration is not an answer's and is not counted.
//!
//! Every answer corrects the host's estimate of what its deployment counts, by
//! the ratio of its count to the host's estimate over its latest calls, up or
//! down; an overflow the provider counted corrects it for the host's life, and
//! no answer lowers it below that. An observation, as health is, never a claim
//! recorded of the deployment.
//!
//! A Chat Completions deployment that reports far fewer input tokens than
//! the host estimated it sent has cut the prompt short without saying so
//! ([`silent_overflow`]): the window it was seen to serve is kept beside the
//! estimate's correction, and [`Health::context_limit`] routes and compiles for
//! it until the host restarts or its operator declares another.
//!
//! Where each deployment's last connection went, `LOCAL`, `LAN` or `CLOUD`,
//! is kept beside its health, since the router reads it as it reads health.
//! Unlike health it is the deployment's record: a change is recorded again, and
//! [`Health::reached`] has the caller record it before the router reads it,
//! under a lock of its own, so that two calls seeing it change at once record
//! it once and in the order they saw it.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Mutex;
use std::time::Duration;

use oath_core::ids::{DeploymentId, RouteLeaseId};
use oath_core::inference::{HealthState, PolicyTag};
use oath_core::time::Timestamp;

use crate::allowance::{Allowance, Left, Needs};
use crate::error::ErrorClass;

/// How many of its latest calls a deployment is judged on.
///
/// **Provisional**: twenty is enough that one failure among a busy deployment's
/// calls does not degrade it, and few enough that a run of failures shows
/// within a task.
pub const WINDOW: usize = 20;

/// How many of the window's calls must have failed for `DEGRADED`: a
/// quarter of it. **Provisional**, as [`WINDOW`].
pub const DEGRADED_FAILURES: usize = WINDOW / 4;

/// How many availability failures in a row open the circuit.
/// **Provisional**: fewer than the attempt chain's same-route retries plus one
/// would open it on an ordinary retry's way.
pub const OPEN_AFTER: u32 = 3;

/// How long an open circuit refuses calls before one trial is admitted.
/// **Provisional**.
pub const OPEN_HOLD: Duration = Duration::from_secs(60);

/// How long the first rate limit that gave no hint cools its deployment. Each
/// one after it, with no answer between, doubles it, to [`COOLDOWN_LONGEST`].
///
/// **Provisional**: a provider that names no wait commonly refills by the
/// second, so a first wait is short, and one still limited is asked less and
/// less often.
pub const COOLDOWN_FIRST: Duration = Duration::from_secs(2);

/// The longest a rate limit that gave no hint cools a deployment for.
/// **Provisional**: the providers count their limits by the minute.
pub const COOLDOWN_LONGEST: Duration = Duration::from_secs(60);

/// How long an open circuit's claimed trial keeps others out before it is
/// claimable again, should the call that claimed it end without saying
/// anything of the deployment: a decision whose context then did not fit, a
/// budget that stopped the turn. **Provisional**: longer than most calls take,
/// so that a trial in flight is seldom doubled, and short enough that a
/// deployment is not lost for the host's life.
pub const TRIAL_HOLD: Duration = Duration::from_secs(600);

/// The longest a hint may cool a deployment for, so that a provider's
/// mistaken or hostile hint cannot remove a route for the host's life.
///
/// **Provisional**: an hour, since a limit counted by the day may ask for one,
/// and a call made sooner than its provider asked is refused and counts
/// against the limit too.
pub const COOLDOWN_MAX: Duration = Duration::from_secs(3_600);

/// How long a deployment whose account cannot pay is held out, its circuit
/// open, before one trial call; less where its provider said access returns
/// sooner.
///
/// **Provisional**: a person who adds credit or raises a limit is served
/// within it with nothing said to the host, and a trial that finds nothing
/// changed is refused unbilled.
pub const BILLING_HOLD: Duration = Duration::from_secs(600);

/// How many of its latest calls an estimate is corrected by. **Provisional**:
/// enough that one turn of prose does not undo what code showed before it, and
/// few enough that a changed session is followed.
const MEASURED: usize = 8;

/// The least estimate a ratio is read from. **Provisional**: under it what a
/// provider adds to every call, its own framing of tools, weighs more than the
/// text does.
const MEASURED_FROM: u64 = 2_000;

/// `estimate` scaled by `scale`, a count over an estimate, a part of a token
/// counted whole.
#[must_use]
pub fn scaled(estimate: u64, scale: Option<(u64, u64)>) -> u64 {
    match scale {
        Some((count, of)) if of > 0 => {
            u64::try_from((u128::from(estimate) * u128::from(count)).div_ceil(u128::from(of)))
                .unwrap_or(u64::MAX)
        }
        _ => estimate,
    }
}

/// The longest a call waits for its place in a deployment's limits before it
/// goes. **Provisional**: the providers count their limits by the minute, so
/// what one has spent is back within it.
pub const LONGEST_PACE: Duration = Duration::from_secs(60);

/// How long a call waits on another's trial of a circuit before it looks again.
/// **Provisional**.
const TRIAL_LOOK: Duration = Duration::from_secs(2);

/// How long a ChatGPT plan that reached its usage limit is paused, every
/// deployment on its account with it. **Provisional**: OpenAI gives no reset
/// time and asks that none be inferred, so the longest wait the host already
/// uses.
pub const PLAN_PAUSE: Duration = Duration::from_secs(600);

/// How long a deployment on a plan whose credential was refused is held
/// before one trial. **Provisional**, and the same: a person who signs in
/// again is served within it, with no restart.
pub const PLAN_CREDENTIAL_HOLD: Duration = Duration::from_secs(600);

/// How long a deployment whose credential is got again as it runs out, a
/// cloud identity's, is held once it is refused or cannot be had, before one
/// trial.
///
/// **Provisional**: what is wrong is commonly put right with nothing said to
/// the host, an identity token's file rotated, a rule corrected in a console,
/// and finding it so costs one exchange, so this is only long enough that a
/// turn's children and its next prompts do not each make one.
pub const RENEWED_CREDENTIAL_HOLD: Duration = Duration::from_secs(30);

/// How long a deployment whose provider said its model or endpoint does not
/// exist is held out, its circuit open, before one trial call.
///
/// **Provisional**: long enough that a session does not ask a retired model
/// every turn, and short enough that a model a person pulls onto a local
/// server is used within ten minutes.
pub const NOT_FOUND_HOLD: Duration = Duration::from_secs(600);

/// The least estimate a silent overflow is judged at.
///
/// **Provisional**: a small prompt is left alone, since a server's own chat
/// template can dominate it and make any count look far from the estimate.
pub const SILENT_OVERFLOW_MIN_ESTIMATE: u64 = 2_000;

/// The window a Chat Completions deployment served, where a completed call
/// shows it cut the prompt short without saying so: the input it reported,
/// where that is under half the host's `estimated` input and the estimate is
/// above [`SILENT_OVERFLOW_MIN_ESTIMATE`]. Nothing for any other provider,
/// which refuses an overlong prompt rather than cutting it, nor for a server
/// that reports no usage.
///
/// **Provisional**, the half: the estimator counts characters, which errs
/// high by well under a factor of two on code and prose.
#[must_use]
pub fn silent_overflow(
    provider: oath_core::inference::ProviderKind,
    estimated: u64,
    usage: &oath_core::inference::Usage,
) -> Option<u64> {
    if provider != oath_core::inference::ProviderKind::OpenaiCompatible
        || !usage.provider_reported
        || estimated <= SILENT_OVERFLOW_MIN_ESTIMATE
    {
        return None;
    }
    let reported = usage
        .input_tokens
        .saturating_add(usage.cached_input_tokens.unwrap_or(0))
        .saturating_add(usage.cache_write_tokens.unwrap_or(0));
    (reported.saturating_mul(2) < estimated).then_some(reported)
}

/// What one call told the host about its deployment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Observed {
    /// It answered, taking this long from the request to the answer, a
    /// model slot's wait not included.
    Answered {
        /// How long.
        latency: Duration,
    },
    /// It failed with this class, and the provider's retry hint if it gave
    /// one. Only an availability failure changes anything.
    Failed {
        /// The class.
        class: ErrorClass,
        /// The provider's hint, in milliseconds.
        retry_after_ms: Option<u64>,
        /// When the provider said the account's access returns, for one that
        /// cannot pay.
        resumes_at: Option<Timestamp>,
    },
}

impl Observed {
    /// What `error` told the host about its deployment.
    #[must_use]
    pub fn failed(error: &crate::error::ProviderError) -> Self {
        Self::Failed {
            class: error.class,
            retry_after_ms: error.retry_after_ms,
            resumes_at: error.resumes_at(),
        }
    }
}

/// A change of a deployment's state, to be recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Transition {
    /// The deployment.
    pub deployment_id: DeploymentId,
    /// The state it left.
    pub from: HealthState,
    /// The state it entered.
    pub to: HealthState,
    /// The class of the failure that moved it, if one did.
    pub error_class: Option<ErrorClass>,
}

/// How long the `limited`th rate limit in a row cools a deployment where it
/// named no wait: [`COOLDOWN_FIRST`] for the first, twice that for the next,
/// to [`COOLDOWN_LONGEST`].
fn unhinted(limited: u32) -> Duration {
    COOLDOWN_FIRST
        .saturating_mul(
            1_u32
                .checked_shl(limited.saturating_sub(1))
                .unwrap_or(u32::MAX),
        )
        .min(COOLDOWN_LONGEST)
}

/// `at` as a person is told it, to the minute: `2026-09-01 00:00 UTC`.
fn minute(at: Timestamp) -> String {
    let written = at.to_rfc3339();
    format!("{} {} UTC", &written[..10], &written[11..16])
}

/// Whether a deployment may be routed to now, and why not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Admission {
    /// It may, in this state.
    Admitted(HealthState),
    /// It may not, for this reason.
    Refused(String),
}

/// A limit that passes by itself, holding a deployment out until it does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Passing {
    /// The limit: [`ErrorClass::RateLimit`], or [`ErrorClass::Overloaded`].
    pub class: ErrorClass,
    /// When the deployment is worth trying again.
    pub at: Timestamp,
    /// Whether its provider said how long, rather than the host guessing.
    pub said: bool,
}

/// The availability classes: what a deployment's own trouble looks like, as
/// against a request's or a model's.
#[must_use]
pub const fn is_availability_failure(class: ErrorClass) -> bool {
    matches!(
        class,
        ErrorClass::RateLimit
            | ErrorClass::Overloaded
            | ErrorClass::ProviderInternal
            | ErrorClass::Network
            | ErrorClass::Timeout
    )
}

/// How bad a state is, for comparing a lease's deployment with how it began:
/// `UNKNOWN` counts as `HEALTHY`.
#[must_use]
pub const fn severity(state: HealthState) -> u8 {
    match state {
        HealthState::Unknown | HealthState::Healthy => 0,
        HealthState::Degraded => 1,
        HealthState::Cooldown => 2,
        HealthState::OpenCircuit => 3,
    }
}

/// One call in a deployment's window.
#[derive(Debug, Clone, Copy)]
struct Call {
    answered: bool,
    /// How long it took to answer; nothing for a failure.
    latency: Option<Duration>,
}

#[derive(Debug, Clone)]
struct Track {
    state: HealthState,
    /// The latest calls.
    window: VecDeque<Call>,
    consecutive_failures: u32,
    /// How many rate limits came with no answer between, for how long the
    /// next that names no wait cools it.
    limited: u32,
    /// The limit that holds it out, where one that passes does, and whether
    /// its provider said for how long.
    passing: Option<(ErrorClass, bool)>,
    /// When a `COOLDOWN` passes, or an `OPEN_CIRCUIT`'s hold ends.
    until: Option<Timestamp>,
    /// When an open circuit's one trial call was admitted, while it is
    /// claimed.
    trial: Option<Timestamp>,
    /// What one failure opened the circuit, where one alone does, so its
    /// refusal says so.
    opened_by: Option<OpenedBy>,
}

/// A failure that opens a circuit by itself, however well calls went before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpenedBy {
    /// The provider said the model or endpoint does not exist.
    NotFound,
    /// Its credential, one that is renewed, was refused or could not be had.
    Credential,
    /// Its account cannot pay, until when where the provider said.
    Billing(Option<Timestamp>),
}

impl Default for Track {
    fn default() -> Self {
        Self {
            state: HealthState::Unknown,
            window: VecDeque::with_capacity(WINDOW),
            consecutive_failures: 0,
            limited: 0,
            passing: None,
            until: None,
            trial: None,
            opened_by: None,
        }
    }
}

impl Track {
    fn push(&mut self, call: Call) {
        if self.window.len() == WINDOW {
            self.window.pop_front();
        }
        self.window.push_back(call);
    }

    /// The state the router admits it in at `now`: a cooldown past its time
    /// is what its window says.
    fn effective(&self, now: Timestamp) -> HealthState {
        match self.state {
            HealthState::Cooldown if self.until.is_none_or(|until| now >= until) => {
                self.by_window()
            }
            state => state,
        }
    }

    /// `HEALTHY` or `DEGRADED`, by the window alone.
    fn by_window(&self) -> HealthState {
        if self.window.iter().filter(|call| !call.answered).count() >= DEGRADED_FAILURES {
            HealthState::Degraded
        } else {
            HealthState::Healthy
        }
    }
}

/// How soon it is looked at again whether a credential that was refused is another by now, where nobody says so.
/// **Provisional**: each look may ask a keyring, and every routing decision would otherwise.
const LOOKED_AT_AGAIN: Duration = Duration::from_secs(5);

/// The credential a deployment has now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialRead {
    /// It is there: a number that tells it from another on this host and says nothing of either.
    There(u64),
    /// There is none.
    Absent,
    /// It cannot be told, as where a keyring could not be reached.
    Unread,
}

/// How a deployment's credential is read.
#[derive(Clone)]
pub struct CredentialNow(std::sync::Arc<dyn Fn() -> CredentialRead + Send + Sync>);

impl CredentialNow {
    /// As `read` finds it.
    pub fn new(read: impl Fn() -> CredentialRead + Send + Sync + 'static) -> Self {
        Self(std::sync::Arc::new(read))
    }

    /// Read it.
    #[must_use]
    pub fn read(&self) -> CredentialRead {
        (self.0)()
    }
}

/// A credential that was refused.
#[derive(Debug, Clone, Copy)]
struct RefusedCredential {
    /// Which it was; none where none was there by then, as where what was refused ended its sign-in.
    was: Option<u64>,
    /// When it was last looked at whether another is there.
    looked: Timestamp,
}

impl std::fmt::Debug for CredentialNow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CredentialNow")
    }
}

#[derive(Debug, Default)]
struct Book {
    tracks: BTreeMap<DeploymentId, Track>,
    /// Deployments whose credential its provider rejected.
    credential_failed: BTreeSet<DeploymentId>,
    /// What was refused of each, held or marked for it.
    refused: BTreeMap<DeploymentId, RefusedCredential>,
    /// How each deployment's credential is read, where it is one a person gives or signs in to.
    credentials: BTreeMap<DeploymentId, CredentialNow>,
    /// The state each lease's deployment was in as the lease began.
    lease_began: BTreeMap<RouteLeaseId, HealthState>,
    /// The largest ratio of a provider's count to the host's estimate an
    /// overflow showed, per deployment, as the count over the estimate.
    estimate_scale: BTreeMap<DeploymentId, (u64, u64)>,
    /// What each deployment counted of its latest calls' text, beside what the
    /// host estimated of each.
    measured: BTreeMap<DeploymentId, VecDeque<(u64, u64)>>,
    /// What each deployment last charged of its price, in hundredths, where it
    /// served a call another way than the price is for.
    charged: BTreeMap<DeploymentId, u32>,
    /// The window each deployment was seen to serve where it cut a prompt
    /// short without saying so, beside the limit declared when it did.
    served: BTreeMap<DeploymentId, (u64, u64)>,
    /// The account each deployment served on a ChatGPT plan is on.
    plans: BTreeMap<DeploymentId, String>,
    /// Deployments whose credential is got again as it runs out.
    renewed: BTreeSet<DeploymentId>,
    /// Accounts whose plan reached its usage limit, until when.
    paused: BTreeMap<String, Timestamp>,
}

/// What is left of one deployment's limits, and who is about to take of it.
#[derive(Debug, Default)]
struct Limits {
    left: Vec<Left>,
    /// The calls paced and not yet taken by the provider, by a number of
    /// their own: what it said was left does not count them.
    going: BTreeMap<u64, Needs>,
    next: u64,
}

/// A call's place among those about to go to its deployment, given up as it is
/// dropped: once the provider has taken the call, whose own count then holds
/// it, or once it will not be made.
#[derive(Debug)]
#[must_use = "a place is held only as long as it is kept"]
pub struct Place<'a> {
    health: &'a Health,
    deployment: DeploymentId,
    number: u64,
    /// How long the call waits before it goes.
    pub wait: Duration,
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        if let Some(limits) = self.health.limits().get_mut(&self.deployment) {
            limits.going.remove(&self.number);
        }
    }
}

/// One host's observations of its deployments. Shared by every router the
/// host runs.
#[derive(Debug, Default)]
pub struct Health {
    book: Mutex<Book>,
    /// Where each deployment's last connection went, for those this host
    /// saw one of.
    places: Mutex<BTreeMap<DeploymentId, PolicyTag>>,
    /// What each deployment's provider last said was left of its limits.
    limits: Mutex<BTreeMap<DeploymentId, Limits>>,
}

impl Health {
    /// Nothing observed: every deployment `UNKNOWN`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn book(&self) -> std::sync::MutexGuard<'_, Book> {
        // A panic while the book was held left it as it was; what it says is
        // still the best this host knows.
        self.book
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn limits(&self) -> std::sync::MutexGuard<'_, BTreeMap<DeploymentId, Limits>> {
        self.limits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Keep what `deployment`'s provider said at `now` was left of its limits.
    /// Nothing said leaves what was known.
    pub fn allowed(&self, deployment: DeploymentId, said: &[Allowance], now: Timestamp) {
        if said.is_empty() {
            return;
        }
        self.limits().entry(deployment).or_default().left = said
            .iter()
            .map(|allowance| Left {
                allowance: *allowance,
                read_at: now,
            })
            .collect();
    }

    /// A place for a call needing `needs` of `deployment`'s limits at `now`,
    /// after those already about to go, and how long it is to wait for it:
    /// none where nothing is known of the limits, or where the wait would pass
    /// [`LONGEST_PACE`], since a limit that long in coming is one its provider
    /// refuses a call for, saying when to come back.
    pub fn pace(&self, deployment: DeploymentId, needs: Needs, now: Timestamp) -> Place<'_> {
        let mut limits = self.limits();
        let limits = limits.entry(deployment).or_default();
        let wait = limits
            .left
            .iter()
            .map(|left| {
                let counted = left.allowance.counted;
                let reserved = limits
                    .going
                    .values()
                    .fold(0_u64, |sum, going| sum.saturating_add(going.of(counted)));
                left.free_in(needs.of(counted), reserved, now)
            })
            .max()
            .filter(|wait| *wait <= LONGEST_PACE)
            .unwrap_or_default();
        let number = limits.next;
        limits.next += 1;
        limits.going.insert(number, needs);
        Place {
            health: self,
            deployment,
            number,
            wait,
        }
    }

    /// A deployment's recorded state.
    #[must_use]
    pub fn state(&self, deployment: DeploymentId) -> HealthState {
        self.book()
            .tracks
            .get(&deployment)
            .map_or(HealthState::Unknown, |t| t.state)
    }

    /// The median of how long `deployment`'s answered calls in its window
    /// took, the lower of the middle two for an even count; nothing for one
    /// not seen to answer.
    #[must_use]
    pub fn latency(&self, deployment: DeploymentId) -> Option<Duration> {
        let book = self.book();
        let mut latencies: Vec<Duration> = book
            .tracks
            .get(&deployment)?
            .window
            .iter()
            .filter_map(|call| call.latency)
            .collect();
        if latencies.is_empty() {
            return None;
        }
        latencies.sort_unstable();
        Some(latencies[(latencies.len() - 1) / 2])
    }

    /// Whether `deployment` may be routed to at `now` (hard filter): not while
    /// it cools or its circuit is held open, and not once its credential was
    /// rejected. An open circuit past its hold admits one trial call, claimed
    /// here; [`Health::release_trial`] gives it back if the decision chose
    /// elsewhere or the call said nothing of the deployment, and a claim older
    /// than [`TRIAL_HOLD`] lapses.
    pub fn admit(&self, deployment: DeploymentId, now: Timestamp) -> Admission {
        self.lift_replaced(deployment, now);
        let mut book = self.book();
        if let Some(account) = book.plans.get(&deployment)
            && book.paused.get(account).is_some_and(|until| now < *until)
        {
            return Admission::Refused(format!(
                "PLAN_LIMIT: the ChatGPT plan of account {account} reached its usage limit; \
                 manage usage at https://chatgpt.com/settings/usage"
            ));
        }
        if book.credential_failed.contains(&deployment) {
            return Admission::Refused(
                "CREDENTIAL_FAILED: its provider rejected its credential, and it is not routed \
                 to again until another is given or the host restarts"
                    .to_owned(),
            );
        }
        let Some(track) = book.tracks.get_mut(&deployment) else {
            return Admission::Admitted(HealthState::Unknown);
        };
        let passed = track.until.is_none_or(|until| now >= until);
        match track.state {
            HealthState::Cooldown if !passed => Admission::Refused(
                match track.passing {
                    Some((ErrorClass::Overloaded, _)) => {
                        "COOLDOWN: its provider had no room and said when to come back, which has \
                         not come"
                    }
                    _ => "COOLDOWN: its provider limited its rate, and the limit has not passed",
                }
                .to_owned(),
            ),
            HealthState::OpenCircuit if !passed && track.opened_by == Some(OpenedBy::NotFound) => Admission::Refused(
                "OPEN_CIRCUIT: its provider said its model or endpoint does not exist, and it is \
                 held out for a while"
                    .to_owned(),
            ),
            HealthState::OpenCircuit if !passed && track.opened_by == Some(OpenedBy::Credential) => Admission::Refused(
                "OPEN_CIRCUIT: its credential was refused or could not be had, and it is tried again \
                 once there is another, or within minutes; `oath model key status` says what is held"
                    .to_owned(),
            ),
            HealthState::OpenCircuit
                if !passed && matches!(track.opened_by, Some(OpenedBy::Billing(_))) =>
            {
                let until = match track.opened_by {
                    Some(OpenedBy::Billing(Some(until))) => {
                        format!(", which its provider says lasts until {}", minute(until))
                    }
                    _ => String::new(),
                };
                Admission::Refused(format!(
                    "OPEN_CIRCUIT: its account is out of credit or at a limit on its spending\
                     {until}; it is tried again within minutes"
                ))
            }
            HealthState::OpenCircuit if !passed && track.passing.is_some() => {
                Admission::Refused(
                    "OPEN_CIRCUIT: its provider has had no room for it several times running, and \
                     it is tried again within the minute"
                        .to_owned(),
                )
            }
            HealthState::OpenCircuit if !passed => Admission::Refused(
                "OPEN_CIRCUIT: it failed repeatedly, and its circuit is held open".to_owned(),
            ),
            HealthState::OpenCircuit
                if track
                    .trial
                    .is_some_and(|claimed| now < claimed.saturating_add(TRIAL_HOLD)) =>
            {
                Admission::Refused(
                    "OPEN_CIRCUIT: its one trial call is already in flight".to_owned(),
                )
            }
            HealthState::OpenCircuit => {
                track.trial = Some(now);
                Admission::Admitted(HealthState::OpenCircuit)
            }
            // A cooldown past its time routes as its window says.
            HealthState::Cooldown => Admission::Admitted(track.by_window()),
            state => Admission::Admitted(state),
        }
    }

    /// The limit that passes by itself, its rate or its provider's load, that
    /// `deployment` is refused for at `now`; nothing for one that is admitted,
    /// or refused for anything a wait does not put right: a credential, an
    /// account that cannot pay, a plan's limit, a model that does not exist, or
    /// a server that does not answer.
    #[must_use]
    pub fn returns(&self, deployment: DeploymentId, now: Timestamp) -> Option<Passing> {
        let book = self.book();
        if book.credential_failed.contains(&deployment)
            || book
                .plans
                .get(&deployment)
                .and_then(|account| book.paused.get(account))
                .is_some_and(|until| now < *until)
        {
            return None;
        }
        let track = book.tracks.get(&deployment)?;
        let (class, said) = track.passing?;
        let until = track.until.filter(|until| now < *until);
        let at = match track.state {
            HealthState::Cooldown => until,
            HealthState::OpenCircuit => until.or_else(|| {
                // Its hold passed, and another call is trying it.
                track
                    .trial
                    .filter(|claimed| now < claimed.saturating_add(TRIAL_HOLD))
                    .map(|_| now.saturating_add(TRIAL_LOOK))
            }),
            _ => None,
        }?;
        Some(Passing { class, at, said })
    }

    /// Note that the hold on `deployment` that lasts until `at` was waited
    /// through, as long as it was to last: it is over whatever the clock says,
    /// which may have been set back meanwhile. A hold made since stands.
    pub fn waited_out(&self, deployment: DeploymentId, at: Timestamp) {
        if let Some(track) = self.book().tracks.get_mut(&deployment)
            && track.until == Some(at)
        {
            track.until = None;
        }
    }

    /// Note what `deployment` is reached by, as it is configured now, in place of what it was before: the `plan`'s
    /// account, whose limit pauses its every deployment; whether its credential is `renewed` as it runs out; and how
    /// what it has is read. A refused one of the first two holds it for a while, and any until another is there.
    pub fn reached_by(
        &self,
        deployment: DeploymentId,
        plan: Option<&str>,
        renewed: bool,
        now: Option<CredentialNow>,
    ) {
        let mut book = self.book();
        let takes_none = plan.is_none() && !renewed && now.is_none();
        let mut took_one = match plan {
            Some(account) => book.plans.insert(deployment, account.to_owned()),
            None => book.plans.remove(&deployment),
        }
        .is_some();
        took_one |= if renewed {
            !book.renewed.insert(deployment)
        } else {
            book.renewed.remove(&deployment)
        };
        took_one |= match now {
            Some(now) => book.credentials.insert(deployment, now),
            None => book.credentials.remove(&deployment),
        }
        .is_some();
        // One that takes none any more has none to hold against it.
        if takes_none && took_one {
            Self::lift(&mut book, deployment);
        }
    }

    /// The credential `deployment` has, where that is read. Nothing of this is held meanwhile, since a keyring may
    /// take its time.
    fn credential_of(&self, deployment: DeploymentId) -> Option<CredentialRead> {
        let now = self.book().credentials.get(&deployment).cloned()?;
        Some(now.read())
    }

    /// Hold nothing against `deployment` for a credential that was refused, where another is there at `now`: looked at
    /// every so often, and not for each decision.
    fn lift_replaced(&self, deployment: DeploymentId, now: Timestamp) {
        let refused = {
            let mut book = self.book();
            let Some(refused) = book.refused.get_mut(&deployment) else {
                return;
            };
            if now < refused.looked.saturating_add(LOOKED_AT_AGAIN) {
                return;
            }
            refused.looked = now;
            *refused
        };
        if let Some(CredentialRead::There(is)) = self.credential_of(deployment)
            && refused.was != Some(is)
        {
            Self::lift(&mut self.book(), deployment);
        }
    }

    /// Somebody has signed in, or given a key: nothing that was refused before is held against any deployment,
    /// and each is tried again.
    pub fn signed_in_again(&self) {
        let mut book = self.book();
        let refused: Vec<DeploymentId> = book.refused.keys().copied().collect();
        for deployment in refused {
            Self::lift(&mut book, deployment);
        }
    }

    fn lift(book: &mut Book, deployment: DeploymentId) {
        book.refused.remove(&deployment);
        book.credential_failed.remove(&deployment);
        if let Some(track) = book.tracks.get_mut(&deployment)
            && track.opened_by == Some(OpenedBy::Credential)
        {
            // Its next call is the trial.
            track.until = None;
        }
    }

    /// Whether `deployment` is held at `now` for a credential that was refused.
    #[must_use]
    pub fn is_signed_out(&self, deployment: DeploymentId, now: Timestamp) -> bool {
        let book = self.book();
        book.credential_failed.contains(&deployment)
            || (book.tracks.get(&deployment)).is_some_and(|track| {
                track.state == HealthState::OpenCircuit
                    && track.opened_by == Some(OpenedBy::Credential)
                    && track.until.is_some_and(|until| now < until)
            })
    }

    /// Whether `account`'s plan is paused for its usage limit at `now`.
    #[must_use]
    pub fn plan_paused(&self, account: &str, now: Timestamp) -> bool {
        self.book()
            .paused
            .get(account)
            .is_some_and(|until| now < *until)
    }

    /// Give back an open circuit's trial claimed by a decision that chose
    /// another route, or by a call that ended saying nothing of the
    /// deployment: refused, cancelled, or failed for a cause not its own.
    /// The circuit stays open, its hold passed, so the next decision may
    /// try it.
    pub fn release_trial(&self, deployment: DeploymentId) {
        if let Some(track) = self.book().tracks.get_mut(&deployment)
            && track.state == HealthState::OpenCircuit
        {
            track.trial = None;
        }
    }

    /// Record what one call observed, at `now`. Returns the change of state
    /// it made, if it made one.
    pub fn record(
        &self,
        deployment: DeploymentId,
        observed: Observed,
        now: Timestamp,
    ) -> Option<Transition> {
        let refused = self.refused_by(deployment, &observed, now);
        let mut book = self.book();
        let changed = Self::apply(&mut book, deployment, observed, now);
        Self::refuses(&mut book, deployment, refused);
        changed
    }

    /// What was refused, where that is what was `observed`: read as the refusal is recorded, a moment after the
    /// call that used it.
    fn refused_by(
        &self,
        deployment: DeploymentId,
        observed: &Observed,
        now: Timestamp,
    ) -> Option<RefusedCredential> {
        let refuses = matches!(
            observed,
            Observed::Failed {
                class: ErrorClass::Authentication | ErrorClass::Authorization,
                ..
            }
        );
        refuses.then(|| RefusedCredential {
            was: match self.credential_of(deployment) {
                Some(CredentialRead::There(was)) => Some(was),
                _ => None,
            },
            looked: now,
        })
    }

    fn refuses(book: &mut Book, deployment: DeploymentId, refused: Option<RefusedCredential>) {
        if let Some(refused) = refused {
            book.refused.insert(deployment, refused);
        }
    }

    /// [`Health::record`], with `commit` given the change it made, if any,
    /// before any other observation of the host's can be made: so that
    /// changes of one deployment observed by several sessions at once are
    /// recorded in the order they were made. The change is kept if `commit`
    /// fails, since health is an observation, not a record; the event alone is
    /// lost.
    ///
    /// # Errors
    ///
    /// Returns `commit`'s error.
    pub fn record_then<E>(
        &self,
        deployment: DeploymentId,
        observed: Observed,
        now: Timestamp,
        commit: impl FnOnce(&Transition) -> Result<(), E>,
    ) -> Result<(), E> {
        let refused = self.refused_by(deployment, &observed, now);
        let mut book = self.book();
        let changed = Self::apply(&mut book, deployment, observed, now);
        Self::refuses(&mut book, deployment, refused);
        match changed {
            Some(changed) => commit(&changed),
            None => Ok(()),
        }
    }

    fn apply(
        book: &mut Book,
        deployment: DeploymentId,
        observed: Observed,
        now: Timestamp,
    ) -> Option<Transition> {
        let plan = book.plans.get(&deployment).cloned();
        // How long a refused credential that may be put right with no restart
        // is held, before one trial.
        let lifts_after = if plan.is_some() {
            Some(PLAN_CREDENTIAL_HOLD)
        } else {
            book.renewed
                .contains(&deployment)
                .then_some(RENEWED_CREDENTIAL_HOLD)
        };
        match observed {
            // A plan's limit pauses its account, every deployment on it with
            // this one.
            Observed::Failed {
                class: ErrorClass::UsageLimit,
                ..
            } => {
                if let Some(account) = plan {
                    book.paused.insert(account, now.saturating_add(PLAN_PAUSE));
                }
                let track = book.tracks.entry(deployment).or_default();
                let from = track.state;
                track.trial = None;
                track.passing = None;
                track.until = Some(now.saturating_add(PLAN_PAUSE));
                track.state = HealthState::Cooldown;
                return (from != HealthState::Cooldown).then_some(Transition {
                    deployment_id: deployment,
                    from,
                    to: HealthState::Cooldown,
                    error_class: Some(ErrorClass::UsageLimit),
                });
            }
            // On a plan, or one a cloud identity is given, a refused
            // credential is held, then tried once: a person who signs in
            // again, or whose identity is good again, is served without a
            // restart.
            Observed::Failed {
                class: class @ (ErrorClass::Authentication | ErrorClass::Authorization),
                ..
            } if lifts_after.is_some() => {
                let track = book.tracks.entry(deployment).or_default();
                let from = track.state;
                track.trial = None;
                track.passing = None;
                track.opened_by = Some(OpenedBy::Credential);
                track.until = lifts_after.map(|hold| now.saturating_add(hold));
                track.state = HealthState::OpenCircuit;
                return (from != HealthState::OpenCircuit).then_some(Transition {
                    deployment_id: deployment,
                    from,
                    to: HealthState::OpenCircuit,
                    error_class: Some(class),
                });
            }
            Observed::Failed {
                class: ErrorClass::Authentication | ErrorClass::Authorization,
                ..
            } => {
                book.credential_failed.insert(deployment);
                return None;
            }
            // An account that cannot pay holds its deployment out at once, for a
            // while or until its provider said access returns where that is
            // sooner, then one trial.
            Observed::Failed {
                class: ErrorClass::Billing,
                resumes_at,
                ..
            } => {
                let track = book.tracks.entry(deployment).or_default();
                let from = track.state;
                let hold = now.saturating_add(BILLING_HOLD);
                track.trial = None;
                track.passing = None;
                track.opened_by = Some(OpenedBy::Billing(resumes_at.filter(|at| *at > now)));
                track.until = Some(
                    resumes_at
                        .filter(|at| *at > now)
                        .map_or(hold, |at| at.min(hold)),
                );
                track.state = HealthState::OpenCircuit;
                return (from != HealthState::OpenCircuit).then_some(Transition {
                    deployment_id: deployment,
                    from,
                    to: HealthState::OpenCircuit,
                    error_class: Some(ErrorClass::Billing),
                });
            }
            // A model or endpoint its provider says does not exist holds the
            // deployment out at once, for a while, then one trial: a failed
            // trial holds it again.
            Observed::Failed {
                class: ErrorClass::NotFound,
                ..
            } => {
                let track = book.tracks.entry(deployment).or_default();
                let from = track.state;
                track.push(Call {
                    answered: false,
                    latency: None,
                });
                track.trial = None;
                track.passing = None;
                track.opened_by = Some(OpenedBy::NotFound);
                track.until = Some(now.saturating_add(NOT_FOUND_HOLD));
                track.state = HealthState::OpenCircuit;
                return (from != HealthState::OpenCircuit).then_some(Transition {
                    deployment_id: deployment,
                    from,
                    to: HealthState::OpenCircuit,
                    error_class: Some(ErrorClass::NotFound),
                });
            }
            Observed::Failed { class, .. } if !is_availability_failure(class) => {
                // It says nothing of the deployment, so a trial it was is
                // given back for another call to decide.
                if let Some(track) = book.tracks.get_mut(&deployment) {
                    track.trial = None;
                }
                return None;
            }
            _ => {}
        }
        let track = book.tracks.entry(deployment).or_default();
        let from = track.state;
        let (to, error_class) = match observed {
            Observed::Answered { latency } => {
                let call = Call {
                    answered: true,
                    latency: Some(latency),
                };
                track.push(call);
                track.consecutive_failures = 0;
                track.limited = 0;
                track.passing = None;
                track.until = None;
                track.trial = None;
                track.opened_by = None;
                // An open circuit's trial succeeding closes it outright.
                if from == HealthState::OpenCircuit {
                    track.window.clear();
                    track.window.push_back(call);
                }
                (track.by_window(), None)
            }
            Observed::Failed {
                class,
                retry_after_ms,
                ..
            } => {
                track.push(Call {
                    answered: false,
                    latency: None,
                });
                track.consecutive_failures = track.consecutive_failures.saturating_add(1);
                track.trial = None;
                track.opened_by = None;
                track.passing = None;
                // A provider with no room that says when to come back is
                // waited for as a rate is.
                let to = if class == ErrorClass::RateLimit
                    || (class == ErrorClass::Overloaded && retry_after_ms.is_some())
                {
                    track.limited = track.limited.saturating_add(1);
                    track.passing = Some((class, retry_after_ms.is_some()));
                    let wait = retry_after_ms.map_or_else(
                        || unhinted(track.limited),
                        |hint| Duration::from_millis(hint).min(COOLDOWN_MAX),
                    );
                    track.until = Some(now.saturating_add(wait));
                    HealthState::Cooldown
                } else if from == HealthState::OpenCircuit
                    || track.consecutive_failures >= OPEN_AFTER
                {
                    // A failed trial opens it again, for another hold.
                    track.until = Some(now.saturating_add(OPEN_HOLD));
                    if class == ErrorClass::Overloaded {
                        track.passing = Some((class, false));
                    }
                    HealthState::OpenCircuit
                } else {
                    track.until = None;
                    // Only a success makes a deployment `HEALTHY`: one never
                    // seen to answer stays `UNKNOWN`.
                    match track.by_window() {
                        HealthState::Healthy if from == HealthState::Unknown => {
                            HealthState::Unknown
                        }
                        windowed => windowed,
                    }
                };
                (to, Some(class))
            }
        };
        track.state = to;
        (from != to).then_some(Transition {
            deployment_id: deployment,
            from,
            to,
            error_class,
        })
    }

    /// Note that `deployment`'s provider counted `reported` input tokens for
    /// a request the host estimated at `estimated`, as it overflowed. Only a
    /// count above the estimate corrects it, and only upward: an estimate is
    /// a ceiling, and a later, smaller ratio does not undo what an earlier
    /// overflow showed.
    pub fn correct_estimate(&self, deployment: DeploymentId, reported: u64, estimated: u64) {
        if estimated == 0 || reported <= estimated {
            return;
        }
        let mut book = self.book();
        let larger = book
            .estimate_scale
            .get(&deployment)
            .is_none_or(|&(count, estimate)| {
                u128::from(reported) * u128::from(estimate)
                    > u128::from(count) * u128::from(estimated)
            });
        if larger {
            book.estimate_scale
                .insert(deployment, (reported, estimated));
        }
    }

    /// Note that `deployment`, declaring a window of `declared`, served
    /// only `served` input tokens of a prompt it cut short without saying
    /// so ([`silent_overflow`]): its limit is lowered to the least it was seen
    /// to serve, for as long as it declares `declared`.
    pub fn served_window(&self, deployment: DeploymentId, declared: u64, served: u64) {
        let mut book = self.book();
        let lower = match book.served.get(&deployment) {
            Some(&(was, known)) if was == declared => served.min(known),
            _ => served,
        };
        book.served
            .insert(deployment, (declared, lower.min(declared)));
    }

    /// The window `deployment` is routed and compiled for, when it declares
    /// `declared`: the window it was seen to serve, where one was and it
    /// declares the same as it did then; otherwise what it declares. A new
    /// declaration is believed until a call shows otherwise again.
    #[must_use]
    pub fn context_limit(&self, deployment: DeploymentId, declared: u64) -> u64 {
        match self.book().served.get(&deployment) {
            Some(&(was, served)) if was == declared => served.min(declared),
            _ => declared,
        }
    }

    /// Note that `deployment` counted `counted` tokens in text the host
    /// estimated at `estimated`, as it answered or was asked: the images beside
    /// it are counted by their own rule and left out of both. A short prompt
    /// says little of a ratio and is not taken; nor is one counted under half,
    /// which is a prompt cut short or one its provider did not count whole.
    pub fn measure_estimate(&self, deployment: DeploymentId, counted: u64, estimated: u64) {
        if estimated < MEASURED_FROM || counted < estimated / 2 {
            return;
        }
        let mut book = self.book();
        let latest = book.measured.entry(deployment).or_default();
        if latest.len() == MEASURED {
            latest.pop_front();
        }
        latest.push_back((counted, estimated));
    }

    /// What `deployment`'s estimates of text are to be scaled by, as a count
    /// over an estimate: the largest of what its latest calls and any overflow
    /// showed, so that text denser than the last is allowed for; nothing where
    /// neither showed any.
    #[must_use]
    pub fn estimate_scale(&self, deployment: DeploymentId) -> Option<(u64, u64)> {
        let book = self.book();
        book.measured
            .get(&deployment)
            .into_iter()
            .flatten()
            .chain(book.estimate_scale.get(&deployment))
            .copied()
            .max_by(|a, b| {
                (u128::from(a.0) * u128::from(b.1)).cmp(&(u128::from(b.0) * u128::from(a.1)))
            })
    }

    /// Note what `deployment` charged of its price for a call, in hundredths:
    /// nothing where it charged the price itself.
    pub fn charged(&self, deployment: DeploymentId, percent: Option<u32>) {
        let mut book = self.book();
        match percent {
            Some(percent) => book.charged.insert(deployment, percent),
            None => book.charged.remove(&deployment),
        };
    }

    /// What `deployment` last charged of its price, in hundredths, which its
    /// next call is admitted at: its price where nothing said otherwise.
    #[must_use]
    pub fn charges(&self, deployment: DeploymentId) -> u32 {
        self.book().charged.get(&deployment).copied().unwrap_or(100)
    }

    /// Where `deployment`'s last connection went, as this host saw it;
    /// nothing for one it has not seen connect.
    #[must_use]
    pub fn place(&self, deployment: DeploymentId) -> Option<PolicyTag> {
        self.places
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&deployment)
            .copied()
    }

    /// Note that a call to `deployment` reached `place`, where it was last
    /// known to be `known` if this host has seen none of its connections.
    /// Where that changes where it is, `record` records it first, and only
    /// what it recorded is kept, so that a failed record is tried again by
    /// the next call to see it. Says whether it changed.
    ///
    /// # Errors
    ///
    /// Returns `record`'s error, keeping what was known.
    pub fn reached<E>(
        &self,
        deployment: DeploymentId,
        place: PolicyTag,
        known: Option<PolicyTag>,
        record: impl FnOnce(PolicyTag) -> Result<(), E>,
    ) -> Result<bool, E> {
        let mut places = self
            .places
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if places.get(&deployment).copied().or(known) == Some(place) {
            places.insert(deployment, place);
            return Ok(false);
        }
        record(place)?;
        places.insert(deployment, place);
        Ok(true)
    }

    /// Note the state `deployment` was admitted in as `lease` began on it
    /// at `now`: a cooldown already past is what its window says, as the
    /// router admitted it, so that a later `DEGRADED` is judged worse than
    /// how it began.
    pub fn lease_began(&self, lease: RouteLeaseId, deployment: DeploymentId, now: Timestamp) {
        let mut book = self.book();
        let state = book
            .tracks
            .get(&deployment)
            .map_or(HealthState::Unknown, |track| track.effective(now));
        book.lease_began.insert(lease, state);
    }

    /// The state a lease's deployment was in as it began, `UNKNOWN` for one
    /// this host did not see begin.
    #[must_use]
    pub fn began(&self, lease: RouteLeaseId) -> HealthState {
        self.book()
            .lease_began
            .get(&lease)
            .copied()
            .unwrap_or(HealthState::Unknown)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(seconds: u64) -> Timestamp {
        Timestamp::UNIX_EPOCH.saturating_add(Duration::from_secs(seconds))
    }

    const ANSWERED: Observed = Observed::Answered {
        latency: Duration::ZERO,
    };

    fn failed(class: ErrorClass) -> Observed {
        Observed::Failed {
            class,
            retry_after_ms: None,
            resumes_at: None,
        }
    }

    fn reported(input: u64, cached: Option<u64>) -> oath_core::inference::Usage {
        oath_core::inference::Usage {
            input_tokens: input,
            output_tokens: 4,
            reasoning_tokens: None,
            thinking_tokens: None,
            cached_input_tokens: cached,
            cache_write_tokens: None,
            lasting_cache_write_tokens: None,
            sound_millis: None,
            price_percent: None,
            cost_micros: None,
            provider_reported: true,
            cost_source: None,
            searches: None,
        }
    }

    // A hold waited through is over though the clock says otherwise, set back
    // while a turn slept; one made since is not.
    #[test]
    fn a_hold_waited_through_is_over_whatever_the_clock_says() {
        let health = Health::new();
        let one: DeploymentId = oath_core::testing::DeterministicWorld::new(1).next_id();
        let limited = |wait| Observed::Failed {
            class: ErrorClass::RateLimit,
            retry_after_ms: Some(wait),
            resumes_at: None,
        };
        health.record(one, limited(8_000), at(100));
        let held = health.returns(one, at(100)).unwrap();
        health.record(one, limited(20_000), at(101));
        health.waited_out(one, held.at);
        assert!(matches!(health.admit(one, at(100)), Admission::Refused(_)));
        let held = health.returns(one, at(100)).unwrap();
        health.waited_out(one, held.at);
        assert_eq!(health.returns(one, at(100)), None);
        assert!(matches!(health.admit(one, at(100)), Admission::Admitted(_)));
    }

    // Every answer corrects the estimate, up or down, by the densest of the
    // latest; an overflow's correction is never lowered; and what says little
    // of a ratio is not taken.
    #[test]
    fn an_estimate_is_corrected_by_what_each_answer_counted() {
        let health = Health::new();
        let one: DeploymentId = oath_core::testing::DeterministicWorld::new(1).next_id();
        for (counted, estimated) in [(90, 100), (4_000, 10_000)] {
            health.measure_estimate(one, counted, estimated);
        }
        assert_eq!(health.estimate_scale(one), None);
        health.measure_estimate(one, 7_000, 10_000);
        health.measure_estimate(one, 8_000, 10_000);
        assert_eq!(health.estimate_scale(one), Some((8_000, 10_000)));
        assert_eq!(scaled(1_001, health.estimate_scale(one)), 801);
        for _ in 0..MEASURED {
            health.measure_estimate(one, 7_500, 10_000);
        }
        assert_eq!(health.estimate_scale(one), Some((7_500, 10_000)));
        health.correct_estimate(one, 1_300, 1_000);
        health.measure_estimate(one, 7_500, 10_000);
        assert_eq!(health.estimate_scale(one), Some((1_300, 1_000)));
    }

    // Calls about to go together are spread over what is left of a limit, each
    // after those before it; one given up frees its place; and what is not
    // known, or would be waited for too long, holds nobody.
    #[test]
    fn calls_going_together_are_spread_over_what_is_left() {
        let health = Health::new();
        let one: DeploymentId = oath_core::testing::DeterministicWorld::new(1).next_id();
        let needs = Needs {
            input_tokens: 30_000,
            cached_tokens: 0,
        };
        assert_eq!(health.pace(one, needs, at(0)).wait, Duration::ZERO);
        // 60,000 of 100,000 spent, back in a minute: a thousand a second.
        let said = [Allowance {
            counted: crate::allowance::Counted::UncachedTokens,
            limit: 100_000,
            remaining: 40_000,
            whole_in_ms: 60_000,
        }];
        health.allowed(one, &said, at(0));
        let first = health.pace(one, needs, at(0));
        let second = health.pace(one, needs, at(0));
        let third = health.pace(one, needs, at(0));
        assert_eq!(first.wait, Duration::ZERO);
        assert_eq!(second.wait, Duration::from_secs(20));
        assert_eq!(third.wait, Duration::from_secs(50));
        assert_eq!(
            health.pace(one, needs, at(0)).wait,
            Duration::ZERO,
            "past a minute its provider is asked"
        );
        drop((first, second));
        // A prompt its provider holds in a cache takes only what is new.
        let known = Needs {
            input_tokens: 100_000,
            cached_tokens: 95_000,
        };
        assert_eq!(health.pace(one, known, at(0)).wait, Duration::ZERO);
        drop(third);
        // Nothing said since leaves what was known.
        health.allowed(one, &[], at(5));
        assert_eq!(
            health
                .pace(
                    one,
                    Needs {
                        input_tokens: 50_000,
                        cached_tokens: 0,
                    },
                    at(5)
                )
                .wait,
            Duration::from_secs(5)
        );
    }

    // A Chat Completions server reporting under half the input estimated, above
    // 2,000 tokens, cut the prompt short; what it reported, cached input
    // included, is the window it served.
    #[test]
    fn a_compatible_server_reporting_under_half_the_estimate_overflowed_silently() {
        use oath_core::inference::ProviderKind;
        let compatible = ProviderKind::OpenaiCompatible;
        assert_eq!(
            silent_overflow(compatible, 10_000, &reported(3_000, Some(1_000))),
            Some(4_000)
        );
        assert_eq!(
            silent_overflow(compatible, 10_000, &reported(4_999, None)),
            Some(4_999)
        );
        // Within the estimator's tolerance: half is no overflow.
        assert_eq!(
            silent_overflow(compatible, 10_000, &reported(5_000, None)),
            None
        );
        assert_eq!(
            silent_overflow(compatible, 10_000, &reported(9_500, None)),
            None
        );
    }

    // A small prompt is left alone, a server's own template able to dominate
    // it; a server reporting no usage says nothing.
    #[test]
    fn a_small_prompt_or_a_silent_server_is_never_judged() {
        use oath_core::inference::ProviderKind;
        let compatible = ProviderKind::OpenaiCompatible;
        assert_eq!(
            silent_overflow(
                compatible,
                SILENT_OVERFLOW_MIN_ESTIMATE,
                &reported(10, None)
            ),
            None
        );
        assert_eq!(
            silent_overflow(
                compatible,
                SILENT_OVERFLOW_MIN_ESTIMATE + 1,
                &reported(10, None)
            ),
            Some(10)
        );
        let silent = oath_core::inference::Usage::default();
        assert_eq!(silent_overflow(compatible, 100_000, &silent), None);
    }

    // Anthropic and Responses refuse an overlong prompt rather than cut it, and
    // are not judged.
    #[test]
    fn anthropic_and_responses_are_never_judged_to_overflow_silently() {
        use oath_core::inference::ProviderKind;
        for provider in [
            ProviderKind::Anthropic,
            ProviderKind::Openai,
            ProviderKind::Scripted,
        ] {
            assert_eq!(
                silent_overflow(provider, 100_000, &reported(10, None)),
                None,
                "{provider:?}"
            );
        }
    }

    // The window served is what the deployment is routed and compiled for while
    // it declares what it declared then, lowered again by a smaller one and
    // never raised by a larger; a new declaration is believed afresh.
    #[test]
    fn a_served_window_narrows_the_limit_until_another_is_declared() {
        let health = Health::new();
        let d = DeploymentId::generate();
        assert_eq!(health.context_limit(d, 32_000), 32_000);
        health.served_window(d, 32_000, 8_000);
        assert_eq!(health.context_limit(d, 32_000), 8_000);
        health.served_window(d, 32_000, 12_000);
        assert_eq!(health.context_limit(d, 32_000), 8_000, "never raised");
        health.served_window(d, 32_000, 4_000);
        assert_eq!(health.context_limit(d, 32_000), 4_000);
        assert_eq!(
            health.context_limit(d, 16_000),
            16_000,
            "a new declaration is believed"
        );
        assert_eq!(
            Health::new().context_limit(d, 32_000),
            32_000,
            "a host restarted knows nothing of it"
        );
    }

    // Three availability failures in a row open the circuit, which is held,
    // then admits one trial; its success closes it.
    #[test]
    fn three_failures_open_the_circuit_and_one_trial_closes_it() {
        let health = Health::new();
        let d = DeploymentId::generate();
        assert_eq!(
            health.admit(d, at(0)),
            Admission::Admitted(HealthState::Unknown)
        );
        assert_eq!(
            health.record(d, failed(ErrorClass::Overloaded), at(0)),
            None,
            "a failure alone does not make it healthy"
        );
        health.record(d, failed(ErrorClass::Timeout), at(1));
        let opened = health
            .record(d, failed(ErrorClass::Network), at(2))
            .expect("a change");
        assert_eq!(opened.to, HealthState::OpenCircuit);
        assert!(
            matches!(health.admit(d, at(30)), Admission::Refused(r) if r.starts_with("OPEN_CIRCUIT"))
        );
        assert_eq!(
            health.admit(d, at(62)),
            Admission::Admitted(HealthState::OpenCircuit),
            "the trial"
        );
        assert!(
            matches!(health.admit(d, at(63)), Admission::Refused(_)),
            "and only one"
        );
        let closed = health.record(d, ANSWERED, at(64)).unwrap();
        assert_eq!(closed.to, HealthState::Healthy);
    }

    // A failed trial opens the circuit again, for another hold.
    #[test]
    fn a_failed_trial_opens_the_circuit_again() {
        let health = Health::new();
        let d = DeploymentId::generate();
        for second in 0..3 {
            health.record(d, failed(ErrorClass::ProviderInternal), at(second));
        }
        assert!(matches!(health.admit(d, at(70)), Admission::Admitted(_)));
        assert_eq!(
            health.record(d, failed(ErrorClass::ProviderInternal), at(70)),
            None,
            "still open, no change of state"
        );
        assert!(matches!(health.admit(d, at(100)), Admission::Refused(_)));
        assert!(matches!(health.admit(d, at(131)), Admission::Admitted(_)));
    }

    // A rate limit cools a deployment for its hint, or a minute without one,
    // and for no more than ten minutes.
    #[test]
    fn a_rate_limit_cools_for_its_hint_bounded() {
        let health = Health::new();
        let d = DeploymentId::generate();
        let cooled = health
            .record(
                d,
                Observed::Failed {
                    class: ErrorClass::RateLimit,
                    retry_after_ms: Some(5_000),
                    resumes_at: None,
                },
                at(0),
            )
            .unwrap();
        assert_eq!(cooled.to, HealthState::Cooldown);
        assert!(
            matches!(health.admit(d, at(4)), Admission::Refused(r) if r.starts_with("COOLDOWN"))
        );
        assert!(matches!(health.admit(d, at(5)), Admission::Admitted(_)));

        let e = DeploymentId::generate();
        health.record(
            e,
            Observed::Failed {
                class: ErrorClass::RateLimit,
                retry_after_ms: Some(86_400_000),
                resumes_at: None,
            },
            at(0),
        );
        assert!(matches!(health.admit(e, at(3_599)), Admission::Refused(_)));
        assert!(matches!(health.admit(e, at(3_600)), Admission::Admitted(_)));
    }

    // A rate limit that names no wait cools for longer each time it comes again
    // with no answer between, to a minute, and an answer begins it again.
    #[test]
    fn a_rate_limit_that_names_no_wait_cools_for_longer_each_time() {
        let health = Health::new();
        let d = DeploymentId::generate();
        let mut now = 0;
        for wait in [2, 4, 8, 16, 32, 60, 60] {
            health.record(d, failed(ErrorClass::RateLimit), at(now));
            assert_eq!(
                health.returns(d, at(now)),
                Some(Passing {
                    class: ErrorClass::RateLimit,
                    at: at(now + wait),
                    said: false,
                }),
                "after {now} s"
            );
            assert!(matches!(
                health.admit(d, at(now + wait - 1)),
                Admission::Refused(_)
            ));
            now += wait;
            assert!(matches!(health.admit(d, at(now)), Admission::Admitted(_)));
            assert_eq!(health.returns(d, at(now)), None, "nothing to wait for");
        }
        health.record(d, ANSWERED, at(now));
        health.record(d, failed(ErrorClass::RateLimit), at(now));
        assert_eq!(
            health.returns(d, at(now)).map(|passing| passing.at),
            Some(at(now + 2))
        );
        assert_eq!(unhinted(u32::MAX), COOLDOWN_LONGEST);
    }

    // Only a limit that passes by itself is waited for: a server that does not
    // answer, a missing model, a refused credential and an account that cannot
    // pay are not.
    #[test]
    fn only_a_rate_or_a_provider_at_capacity_is_worth_waiting_for() {
        for (class, waits) in [
            (ErrorClass::RateLimit, true),
            (ErrorClass::Overloaded, true),
            (ErrorClass::Network, false),
            (ErrorClass::Timeout, false),
            (ErrorClass::ProviderInternal, false),
            (ErrorClass::NotFound, false),
            (ErrorClass::Billing, false),
            (ErrorClass::Authentication, false),
        ] {
            let health = Health::new();
            let d = DeploymentId::generate();
            for second in 0..u64::from(OPEN_AFTER) {
                health.record(d, failed(class), at(second));
            }
            assert!(
                matches!(health.admit(d, at(3)), Admission::Refused(_)),
                "{class:?}"
            );
            assert_eq!(health.returns(d, at(3)).is_some(), waits, "{class:?}");
        }
        // One whose trial another call has claimed is looked at again shortly.
        let health = Health::new();
        let d = DeploymentId::generate();
        for _ in 0..OPEN_AFTER {
            health.record(d, failed(ErrorClass::Overloaded), at(0));
        }
        let passed = OPEN_HOLD.as_secs();
        assert!(matches!(
            health.admit(d, at(passed)),
            Admission::Admitted(_)
        ));
        assert_eq!(
            health.returns(d, at(passed)).map(|passing| passing.at),
            Some(at(passed + 2))
        );
    }

    // A provider with no room that says when to come back is held out until
    // then, as one that limits a rate is, and what it said is known for its own.
    #[test]
    fn a_provider_with_no_room_is_held_until_it_said_to_come_back() {
        let health = Health::new();
        let d = DeploymentId::generate();
        health.record(
            d,
            Observed::Failed {
                class: ErrorClass::Overloaded,
                retry_after_ms: Some(90_000),
                resumes_at: None,
            },
            at(0),
        );
        assert_eq!(
            health.returns(d, at(1)),
            Some(Passing {
                class: ErrorClass::Overloaded,
                at: at(90),
                said: true,
            })
        );
        assert!(matches!(health.admit(d, at(89)), Admission::Refused(_)));
        assert!(matches!(health.admit(d, at(90)), Admission::Admitted(_)));
    }

    // An account that cannot pay is held for a while and not for the host's
    // life, so a person who adds credit is served with nothing restarted; its
    // refusal says until when, where the provider did.
    #[test]
    fn an_account_that_cannot_pay_is_tried_again_and_says_until_when() {
        let health = Health::new();
        let d = DeploymentId::generate();
        let hold = BILLING_HOLD.as_secs();
        let unpaid = |resumes_at| Observed::Failed {
            class: ErrorClass::Billing,
            retry_after_ms: None,
            resumes_at,
        };
        let opened = health
            .record(d, unpaid(Some(at(1_000_000))), at(0))
            .unwrap();
        assert_eq!(opened.to, HealthState::OpenCircuit);
        assert_eq!(opened.error_class, Some(ErrorClass::Billing));
        match health.admit(d, at(hold - 1)) {
            Admission::Refused(why) => {
                assert!(why.contains("until 1970-01-12 13:46 UTC"), "{why}");
            }
            admitted => panic!("{admitted:?}"),
        }
        assert!(matches!(health.admit(d, at(hold)), Admission::Admitted(_)));
        health.record(d, ANSWERED, at(hold + 1));
        assert_eq!(health.state(d), HealthState::Healthy);

        health.record(d, unpaid(Some(at(hold + 32))), at(hold + 2));
        assert!(matches!(
            health.admit(d, at(hold + 31)),
            Admission::Refused(_)
        ));
        assert!(
            matches!(health.admit(d, at(hold + 32)), Admission::Admitted(_)),
            "as soon as the provider said"
        );
    }

    // A quarter of the window failed is `DEGRADED`, and the window recovering
    // is `HEALTHY` again.
    #[test]
    fn a_quarter_of_the_window_failed_degrades_and_recovering_heals() {
        let health = Health::new();
        let d = DeploymentId::generate();
        let mut second = 0;
        let mut call = |observed| {
            second += 1;
            health.record(d, observed, at(second))
        };
        for _ in 0..DEGRADED_FAILURES - 1 {
            call(failed(ErrorClass::Overloaded));
            call(ANSWERED);
        }
        assert_eq!(health.state(d), HealthState::Healthy);
        call(failed(ErrorClass::Overloaded));
        assert_eq!(health.state(d), HealthState::Degraded);
        for _ in 0..WINDOW {
            call(ANSWERED);
        }
        assert_eq!(health.state(d), HealthState::Healthy);
    }

    // A model or endpoint its provider says does not exist opens the circuit at
    // once, recorded with its class; it is refused, saying why, until the hold
    // has passed, then one trial is admitted; a trial that finds it missing
    // again holds it again, and one that is answered closes it.
    #[test]
    fn a_missing_model_holds_its_deployment_out_then_tries_it_once() {
        let health = Health::new();
        let d = DeploymentId::generate();
        assert_eq!(
            health.record(d, failed(ErrorClass::NotFound), at(0)),
            Some(Transition {
                deployment_id: d,
                from: HealthState::Unknown,
                to: HealthState::OpenCircuit,
                error_class: Some(ErrorClass::NotFound),
            }),
            "the first one opens it"
        );
        let hold = NOT_FOUND_HOLD.as_secs();
        match health.admit(d, at(hold - 1)) {
            Admission::Refused(why) => assert!(why.contains("does not exist"), "{why}"),
            admitted => panic!("held out within the hold: {admitted:?}"),
        }
        assert_eq!(
            health.admit(d, at(hold)),
            Admission::Admitted(HealthState::OpenCircuit),
            "one trial once the hold has passed"
        );
        assert!(matches!(health.admit(d, at(hold)), Admission::Refused(_)));
        assert_eq!(
            health.record(d, failed(ErrorClass::NotFound), at(hold + 1)),
            None
        );
        assert!(
            matches!(health.admit(d, at(2 * hold)), Admission::Refused(_)),
            "a trial that finds it missing holds it again"
        );
        assert_eq!(
            health.admit(d, at(2 * hold + 1)),
            Admission::Admitted(HealthState::OpenCircuit)
        );
        assert_eq!(
            health.record(d, ANSWERED, at(2 * hold + 2)).map(|t| t.to),
            Some(HealthState::Healthy),
            "an answered trial closes it"
        );
        assert!(
            !matches!(health.admit(d, at(2 * hold + 3)), Admission::Refused(_)),
            "and it is not held for the host's life, as a credential is"
        );
    }

    // Only an availability failure counts; a refusal, an invalid request or a
    // cancellation says nothing of the deployment, and a rejected credential
    // marks it until another is in its place.
    #[test]
    fn only_availability_failures_count_and_a_rejected_credential_marks_it() {
        let health = Health::new();
        let d = DeploymentId::generate();
        for class in [
            ErrorClass::SafetyRefusal,
            ErrorClass::ContentPolicy,
            ErrorClass::InvalidRequest,
            ErrorClass::Cancelled,
            ErrorClass::UnsupportedParameter,
            ErrorClass::Unknown,
        ] {
            for second in 0..4 {
                assert_eq!(health.record(d, failed(class), at(second)), None);
            }
        }
        assert_eq!(health.state(d), HealthState::Unknown);
        assert_eq!(
            health.record(d, failed(ErrorClass::Authentication), at(9)),
            None
        );
        assert!(
            matches!(health.admit(d, at(10_000)), Admission::Refused(r) if r.starts_with("CREDENTIAL_FAILED"))
        );
        // An account refused its use is marked as a rejected key is.
        let unpaid = DeploymentId::generate();
        assert_eq!(
            health.record(unpaid, failed(ErrorClass::Authorization), at(9)),
            None
        );
        assert!(
            matches!(health.admit(unpaid, at(10_000)), Admission::Refused(r) if r.starts_with("CREDENTIAL_FAILED"))
        );
    }

    // A key that was refused is held against its deployment while it is the one there, whoever asks and however often; one
    // in its place is tried with no restart, and held too where it is refused. Whether another is there is not looked at for
    // each decision, unless somebody says that they gave one.
    #[test]
    fn a_refused_key_is_held_until_another_is_in_its_place() {
        use std::sync::atomic::{AtomicU64, Ordering};
        let health = Health::new();
        let d = DeploymentId::generate();
        let (key, looks) = (
            std::sync::Arc::new(AtomicU64::new(1)),
            std::sync::Arc::new(AtomicU64::new(0)),
        );
        let (reads, counts) = (std::sync::Arc::clone(&key), std::sync::Arc::clone(&looks));
        let now = CredentialNow::new(move || {
            counts.fetch_add(1, Ordering::Relaxed);
            match reads.load(Ordering::Relaxed) {
                0 => CredentialRead::Absent,
                key => CredentialRead::There(key),
            }
        });
        health.reached_by(d, None, false, Some(now));
        let refused = |second| matches!(health.admit(d, at(second)), Admission::Refused(r) if r.starts_with("CREDENTIAL_FAILED"));
        // By the way a turn records what a call came to.
        let fails = |second| {
            health
                .record_then(d, failed(ErrorClass::Authentication), at(second), |_| {
                    Ok::<_, ()>(())
                })
                .unwrap();
        };
        fails(1);
        assert!(refused(2) && refused(3) && refused(1_000) && health.is_signed_out(d, at(1_000)));
        assert_eq!(
            looks.load(Ordering::Relaxed),
            2,
            "as it was refused, and once since"
        );
        // None at all is no other.
        key.store(0, Ordering::Relaxed);
        assert!(refused(1_010));
        key.store(2, Ordering::Relaxed);
        assert!(refused(1_011), "looked at a second ago");
        assert!(!refused(1_020) && !health.is_signed_out(d, at(1_020)));
        fails(1_021);
        assert!(refused(1_030));
        health.signed_in_again();
        assert!(!refused(1_030), "its person says that they gave another");
        // One that is set up to take none any more.
        fails(1_040);
        health.reached_by(d, None, false, None);
        assert!(!refused(1_040));
        // And one that takes none and is refused all the same stays so, however often it is read anew.
        fails(1_050);
        health.reached_by(d, None, false, None);
        assert!(refused(1_051));
    }

    // A plan whose sign-in ended is held for a while, and no longer once its person has signed in again.
    #[test]
    fn a_plan_is_tried_as_soon_as_its_person_has_signed_in_again() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let health = Health::new();
        let d = DeploymentId::generate();
        let signed_in = std::sync::Arc::new(AtomicBool::new(false));
        let is = std::sync::Arc::clone(&signed_in);
        let now = CredentialNow::new(move || {
            if is.load(Ordering::Relaxed) {
                CredentialRead::There(1)
            } else {
                CredentialRead::Absent
            }
        });
        health.reached_by(d, Some("chatgpt"), false, Some(now));
        health.record(d, failed(ErrorClass::Authentication), at(1));
        let admits = |second| matches!(health.admit(d, at(second)), Admission::Admitted(_));
        assert!(!admits(60) && health.is_signed_out(d, at(60)));
        signed_in.store(true, Ordering::Relaxed);
        assert!(admits(70), "ten minutes were not over");
    }

    // A lease remembers how its deployment was as it began.
    #[test]
    fn a_lease_remembers_the_state_it_began_in() {
        let health = Health::new();
        let d = DeploymentId::generate();
        let lease = RouteLeaseId::generate();
        assert_eq!(health.began(lease), HealthState::Unknown);
        for second in 0..DEGRADED_FAILURES as u64 {
            health.record(d, failed(ErrorClass::Overloaded), at(second * 10));
            health.record(d, ANSWERED, at(second * 10 + 1));
        }
        health.lease_began(lease, d, at(1_000));
        assert_eq!(health.began(lease), HealthState::Degraded);
    }

    // A lease begun on a cooldown already past begins in the state the router
    // admitted it in, so that the deployment turning `DEGRADED` later is worse
    // than how the lease began.
    #[test]
    fn a_lease_on_a_passed_cooldown_begins_as_its_window_says() {
        let health = Health::new();
        let d = DeploymentId::generate();
        health.record(d, ANSWERED, at(0));
        health.record(d, failed(ErrorClass::RateLimit), at(1));
        assert_eq!(health.state(d), HealthState::Cooldown);
        let lease = RouteLeaseId::generate();
        let after = at(1 + COOLDOWN_FIRST.as_secs());
        assert_eq!(
            health.admit(d, after),
            Admission::Admitted(HealthState::Healthy)
        );
        health.lease_began(lease, d, after);
        assert_eq!(health.began(lease), HealthState::Healthy);
    }

    // An open circuit's trial that ends saying nothing of the deployment, a
    // request wrong anywhere, a refusal or a cancellation, is given back for
    // another call to decide, and a claim nothing gave back lapses after
    // `TRIAL_HOLD`; the circuit stays open meanwhile.
    #[test]
    fn a_trial_that_says_nothing_of_the_deployment_is_given_back() {
        let health = Health::new();
        let d = DeploymentId::generate();
        for second in 0..u64::from(OPEN_AFTER) {
            health.record(d, failed(ErrorClass::Overloaded), at(second));
        }
        let open = at(2 + OPEN_HOLD.as_secs());
        assert_eq!(
            health.admit(d, open),
            Admission::Admitted(HealthState::OpenCircuit)
        );
        assert_eq!(
            health.record(d, failed(ErrorClass::InvalidRequest), open),
            None
        );
        assert_eq!(health.state(d), HealthState::OpenCircuit);
        assert_eq!(
            health.admit(d, open),
            Admission::Admitted(HealthState::OpenCircuit),
            "given back by an observation that says nothing of it"
        );
        // A refusal or a cancellation is never observed: the turn gives it
        // back.
        health.release_trial(d);
        assert_eq!(
            health.admit(d, open),
            Admission::Admitted(HealthState::OpenCircuit)
        );
        // Claimed, and given back by nothing: refused while it may be in
        // flight, then claimable again.
        assert!(matches!(health.admit(d, open), Admission::Refused(_)));
        assert_eq!(
            health.admit(d, open.saturating_add(TRIAL_HOLD)),
            Admission::Admitted(HealthState::OpenCircuit)
        );
    }

    // A change committed through `record_then` is committed before another
    // observation can be made, and none is offered where nothing changed.
    #[test]
    fn a_change_is_committed_as_it_is_made() {
        let health = Health::new();
        let d = DeploymentId::generate();
        let mut committed = Vec::new();
        health
            .record_then(d, ANSWERED, at(0), |changed| {
                committed.push(changed.to);
                Ok::<(), ()>(())
            })
            .unwrap();
        health
            .record_then(d, ANSWERED, at(1), |changed| {
                committed.push(changed.to);
                Ok::<(), ()>(())
            })
            .unwrap();
        assert_eq!(committed, vec![HealthState::Healthy]);
    }

    // Latency is the median of the window's answered calls, a failure's
    // duration counting for nothing, and nothing until one answered.
    #[test]
    fn latency_is_the_median_of_the_windows_answers() {
        let health = Health::new();
        let d = DeploymentId::generate();
        assert_eq!(health.latency(d), None);
        health.record(d, failed(ErrorClass::Timeout), at(0));
        assert_eq!(health.latency(d), None, "a failure is no answer");
        for (second, millis) in [(1, 900), (2, 100), (3, 300)] {
            health.record(
                d,
                Observed::Answered {
                    latency: Duration::from_millis(millis),
                },
                at(second),
            );
        }
        assert_eq!(health.latency(d), Some(Duration::from_millis(300)));
        health.record(
            d,
            Observed::Answered {
                latency: Duration::from_millis(50),
            },
            at(4),
        );
        assert_eq!(
            health.latency(d),
            Some(Duration::from_millis(100)),
            "the lower middle of an even count"
        );
        for second in 0..WINDOW as u64 {
            health.record(
                d,
                Observed::Answered {
                    latency: Duration::from_secs(2),
                },
                at(10 + second),
            );
        }
        assert_eq!(
            health.latency(d),
            Some(Duration::from_secs(2)),
            "only the window counts"
        );
    }

    // An overflow's count corrects the estimate upward, by the largest ratio
    // any overflow showed, and never downward.
    #[test]
    fn an_overflows_count_corrects_the_estimate_upward_only() {
        let health = Health::new();
        let d = DeploymentId::generate();
        assert_eq!(health.estimate_scale(d), None);
        health.correct_estimate(d, 900, 1_000);
        assert_eq!(
            health.estimate_scale(d),
            None,
            "a smaller count corrects nothing"
        );
        health.correct_estimate(d, 1_500, 1_000);
        assert_eq!(health.estimate_scale(d), Some((1_500, 1_000)));
        health.correct_estimate(d, 1_200, 1_000);
        assert_eq!(
            health.estimate_scale(d),
            Some((1_500, 1_000)),
            "a smaller ratio does not undo a larger"
        );
        health.correct_estimate(d, 400, 200);
        assert_eq!(health.estimate_scale(d), Some((400, 200)));
        health.correct_estimate(d, 5, 0);
        assert_eq!(
            health.estimate_scale(d),
            Some((400, 200)),
            "no estimate, no ratio"
        );
    }

    // Where a deployment is changes only by a record of it, made once per
    // change and in the order the calls saw it; a record that fails leaves it
    // as it was, for the next call to record.
    #[test]
    fn a_change_of_place_is_recorded_once_and_only_what_was_recorded_is_kept() {
        let health = Health::new();
        let d = DeploymentId::generate();
        let mut records = Vec::new();
        let mut record = |place| -> Result<(), ()> {
            records.push(place);
            Ok(())
        };
        assert_eq!(health.place(d), None);
        assert_eq!(
            health.reached(d, PolicyTag::Cloud, Some(PolicyTag::Cloud), &mut record),
            Ok(false),
            "where it was registered is no change"
        );
        assert_eq!(health.place(d), Some(PolicyTag::Cloud));
        assert_eq!(
            health.reached(d, PolicyTag::Lan, Some(PolicyTag::Cloud), &mut record),
            Ok(true)
        );
        assert_eq!(
            health.reached(d, PolicyTag::Lan, Some(PolicyTag::Cloud), &mut record),
            Ok(false),
            "what this host saw last stands over what was registered"
        );
        assert_eq!(records, [PolicyTag::Lan]);
        assert_eq!(
            health.reached(d, PolicyTag::Cloud, None, |_| Err("the store is busy")),
            Err("the store is busy")
        );
        assert_eq!(
            health.place(d),
            Some(PolicyTag::Lan),
            "a failed record changes nothing"
        );
    }
}
