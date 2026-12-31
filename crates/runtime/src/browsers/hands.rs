//! A browser its person watches, and takes over.
//!
//! They see it as it is, whichever of its agent's browsers it is, and may stop it. While they have
//! it their agent waits before its next step, and nothing they do there is asked about: it is
//! theirs. As they give it back the agent is told that they had it and where it is, and nothing of
//! what its pages logged or sent meanwhile.
//!
//! Where they typed at a site of the web, it is from then on as one they signed in with at that
//! site is ([`super::sites`]): it goes there alone, no script of the agent's runs, and each change
//! is put to them. They gave it over themselves, so the agent is not asked about being let in.

use std::sync::Arc;
use std::time::{Duration, Instant};

use oath_browser::work::{Browser as Pages, ByHand, Felt, Seen};
use oath_core::browser::BrowserEndReason;
use oath_core::event::{BrowserTakenOver, DomainEvent, NewEvent, StreamRef};
use oath_core::ids::{AgentId, BrowserId, PrincipalId, SessionId, TaskId};
use oath_core::sandbox::BrowserPages;
use oath_execution::capability::browser::Site;
use tokio::sync::OwnedMutexGuard;

use super::{Browsers, Whose, Worker, goes_to, is_at_sites, lock};

/// How long the step its agent is at is waited for before its person has it. **Provisional**.
const FOR_ITS_STEP: Duration = Duration::from_secs(10);

/// How long nobody looks at one its person has before it is taken as given back. **Provisional**:
/// a page left open looks every second, and one closed looks no more.
const NOBODY_LOOKS: Duration = Duration::from_secs(60);

/// A person who has one of a worker's browsers.
#[derive(Debug)]
pub(super) struct InHands {
    pub(super) by: PrincipalId,
    pub(super) browser: BrowserId,
    looked: Instant,
    /// The file they are giving its page, as much as has come of it.
    file: Vec<u8>,
    /// What its agent's next step waits for.
    _waits: OwnedMutexGuard<()>,
}

/// One at work, for a person who would watch it.
#[derive(Debug, Clone, PartialEq)]
pub struct AtWork {
    /// It.
    pub id: BrowserId,
    /// The session it is of.
    pub session_id: SessionId,
    /// The agent whose it is.
    pub agent_id: AgentId,
    /// The task of an agent program, where it is that one's.
    pub program: Option<TaskId>,
    /// What it is for.
    pub pages: BrowserPages,
    /// The site its person is signed in to with it.
    pub site: Option<String>,
    /// Each tab: what it is called, where it is and its title.
    pub tabs: Vec<(String, String, String)>,
    /// The step its agent is at.
    pub doing: Option<String>,
    /// Who has it, where a person does.
    pub taken_by: Option<PrincipalId>,
}

/// What a person sees of one.
#[derive(Debug, Clone, PartialEq)]
pub struct Look {
    /// It.
    pub at_work: AtWork,
    /// Its page.
    pub seen: Seen,
}

/// One given back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GivenBack {
    /// The site its agent goes on at as them, where they typed there.
    pub as_them_at: Option<String>,
    /// The site that knows them by something new though they typed nothing: whether that is theirs
    /// is to be said before it is given back.
    pub asks_about: Option<String>,
}

/// Why a person's word to a browser came to nothing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NotDone {
    /// It has ended, or was never there.
    #[error("no browser is there by that name any more")]
    Gone,
    /// Somebody else has it.
    #[error("somebody else has taken it over")]
    Anothers,
    /// They do not have it.
    #[error("take it over first")]
    NotTaken,
    /// Its agent is at a step that does not end.
    #[error(
        "its agent is in the middle of a step, which may wait for an answer of yours: answer that \
         first, or stop it"
    )]
    AtAStep,
    /// It could not be, for this.
    #[error("{0}")]
    Said(String),
}

struct Found {
    whose: Whose,
    worker: Arc<Worker>,
    pages: Arc<Pages>,
    which: BrowserPages,
    /// The site its person is signed in to with it.
    site: Option<String>,
}

impl Browsers {
    async fn all(&self, session: Option<SessionId>) -> Vec<(BrowserId, Found)> {
        let workers: Vec<(Whose, Arc<Worker>)> = lock(&self.0.workers)
            .iter()
            .filter(|(whose, _)| session.is_none_or(|session| session == whose.session))
            .map(|(whose, worker)| (*whose, Arc::clone(worker)))
            .collect();
        let mut all = Vec::new();
        for (whose, worker) in workers {
            let open = worker.open.lock().await;
            let own = open.own.iter().map(|live| (live, BrowserPages::Own, None));
            let web = open.web.iter().map(|live| (live, BrowserPages::Web, None));
            let near = (open.near.iter()).map(|live| (live, BrowserPages::Near, None));
            let as_them = (open.signed_in.iter())
                .map(|(site, live)| (live, BrowserPages::SignedIn, Some(site.clone())));
            for (live, which, site) in own.chain(web).chain(near).chain(as_them) {
                if live.pages.is_gone() {
                    continue;
                }
                all.push((
                    live.id,
                    Found {
                        whose,
                        worker: Arc::clone(&worker),
                        pages: Arc::clone(&live.pages),
                        which,
                        site,
                    },
                ));
            }
        }
        all.sort_by_key(|(id, _)| *id);
        all
    }

    async fn find(&self, id: BrowserId) -> Result<Found, NotDone> {
        let all = self.all(None).await;
        all.into_iter()
            .find(|(of, _)| *of == id)
            .map(|(_, found)| found)
            .ok_or(NotDone::Gone)
    }

    fn told(id: BrowserId, found: &Found, tabs: Vec<(String, String, String)>) -> AtWork {
        let hands = lock(&found.worker.hands);
        AtWork {
            id,
            session_id: found.whose.session,
            agent_id: found.whose.agent,
            program: found.whose.program,
            pages: found.which,
            site: found.site.clone(),
            tabs,
            doing: lock(&found.worker.doing).clone(),
            taken_by: hands
                .as_ref()
                .filter(|hands| hands.browser == id)
                .map(|hands| hands.by),
        }
    }

    /// Those at work now, of `session` where one is named.
    pub async fn at_work(&self, session: Option<SessionId>) -> Vec<AtWork> {
        self.all(session)
            .await
            .iter()
            .map(|(id, found)| Self::told(*id, found, found.pages.shown()))
            .collect()
    }

    /// The one of `id` as it is now, waiting at most `within` for a picture after the one numbered
    /// `after`.
    pub async fn look(
        &self,
        by: PrincipalId,
        id: BrowserId,
        after: u64,
        within: Duration,
    ) -> Result<Look, NotDone> {
        let found = self.find(id).await?;
        self.watch_the_idle();
        self.see_where_it_leads(&found).await;
        let seen = found.pages.look(after, within).await;
        let mut seen = seen.map_err(|_| NotDone::Gone)?;
        // What they type at its own pages makes nothing theirs.
        if found.which == BrowserPages::Own {
            seen.typed_at.clear();
        }
        self.see_where_it_leads(&found).await;
        if let Some(hands) = &mut *lock(&found.worker.hands)
            && hands.browser == id
            && hands.by == by
        {
            hands.looked = Instant::now();
            *lock(&found.worker.used) = Instant::now();
        }
        Ok(Look {
            at_work: Self::told(id, &found, seen.tabs.clone()),
            seen,
        })
    }

    /// Give it to the person `by`, its agent waiting before its next step until they give it back.
    pub async fn take_over(&self, by: PrincipalId, id: BrowserId) -> Result<(), NotDone> {
        let found = self.find(id).await?;
        if let Some(hands) = &*lock(&found.worker.hands) {
            return if hands.by == by && hands.browser == id {
                Ok(())
            } else {
                Err(NotDone::Anothers)
            };
        }
        let waits = tokio::time::timeout(FOR_ITS_STEP, Arc::clone(&found.worker.step).lock_owned())
            .await
            .map_err(|_| NotDone::AtAStep)?;
        found.pages.take().await;
        *lock(&found.worker.hands) = Some(InHands {
            by,
            browser: id,
            looked: Instant::now(),
            file: Vec::new(),
            _waits: waits,
        });
        *lock(&found.worker.used) = Instant::now();
        self.record_hands(&found, by, id, true, false);
        // One that nobody looks at any more is given back.
        let browsers = Arc::downgrade(&self.0);
        let worker = Arc::downgrade(&found.worker);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(5)).await;
                let (Some(host), Some(worker)) = (browsers.upgrade(), worker.upgrade()) else {
                    return;
                };
                let left = match &*lock(&worker.hands) {
                    Some(hands) if hands.browser == id => hands.looked.elapsed() >= NOBODY_LOOKS,
                    _ => return,
                };
                if left {
                    // Whoever left it said nothing: what is new there is taken to be theirs.
                    let host = Self(host);
                    if let Ok(GivenBack {
                        asks_about: Some(_),
                        ..
                    }) = host.give_back(by, id, None).await
                    {
                        let _ = host.give_back(by, id, Some(true)).await;
                    }
                    return;
                }
            }
        });
        Ok(())
    }

    /// Give it back to its agent, `of_mine` being what they said of whether they signed in there, or
    /// gave it anything of theirs, without typing.
    pub async fn give_back(
        &self,
        by: PrincipalId,
        id: BrowserId,
        of_mine: Option<bool>,
    ) -> Result<GivenBack, NotDone> {
        let found = self.find(id).await;
        let found = match found {
            Ok(found) => found,
            Err(why) => {
                // It ended in their hands: its agent waits for nobody.
                let workers: Vec<Arc<Worker>> = lock(&self.0.workers).values().cloned().collect();
                for worker in workers {
                    let mut hands = lock(&worker.hands);
                    if hands.as_ref().is_some_and(|hands| hands.browser == id) {
                        *hands = None;
                    }
                }
                return Err(why);
            }
        };
        match &*lock(&found.worker.hands) {
            Some(hands) if hands.browser == id && hands.by == by => {}
            Some(_) => return Err(NotDone::Anothers),
            None => return Err(NotDone::NotTaken),
        }
        let here = oath_browser::address::read(&found.pages.at())
            .ok()
            .filter(|at| at.leads == oath_browser::address::Leads::Web);
        let mut theirs_too = None;
        if is_at_sites(found.which)
            && let Some(here) = &here
            && found.pages.knows_them_anew().await
        {
            theirs_too = match of_mine {
                // A file of theirs is theirs, whatever is said.
                _ if found.pages.gave_a_file() => Some(here.host.clone()),
                Some(true) => Some(here.host.clone()),
                Some(false) => None,
                None if found.pages.has_been_typed_in() => None,
                None => {
                    let site = Site::of(&here.host, here.port)
                        .map_or_else(|_| here.host.clone(), |site| site.name);
                    return Ok(GivenBack {
                        as_them_at: None,
                        asks_about: Some(site),
                    });
                }
            };
        }
        let mut handed = found.pages.give_back();
        handed.typed_at.extend(theirs_too);
        let mut typed: Vec<String> = handed
            .typed_at
            .iter()
            .filter_map(|host| Site::of(host, 443).ok())
            .map(|site| site.name)
            .collect();
        typed.sort();
        typed.dedup();
        let now = found.pages.at();
        let now = oath_browser::address::read(&now)
            .ok()
            .filter(|at| at.leads == oath_browser::address::Leads::Web)
            .and_then(|at| Site::of(&at.host, at.port).ok());
        let as_them_at = match found.which {
            BrowserPages::Own => None,
            BrowserPages::Web | BrowserPages::Near if typed.is_empty() => {
                let mut known = lock(&found.worker.known);
                // Where the steps go on is another's where they are done in that.
                if known.here == found.which {
                    known.at = now;
                }
                None
            }
            BrowserPages::Web | BrowserPages::Near => self.is_theirs_now(&found, &typed, now).await,
            BrowserPages::SignedIn => {
                self.hold_again(&found, &typed).await;
                found.site.clone()
            }
        };
        let typed_any = !typed.is_empty() && found.which != BrowserPages::Own;
        self.record_hands(&found, by, id, false, typed_any);
        let at = oath_browser::seen::cut(&found.pages.is_at(), 300);
        lock(&found.worker.news).push(match (&as_them_at, found.which) {
            (Some(site), BrowserPages::Web | BrowserPages::Near) => format!(
                "your person took this browser over, was at {site} as themselves and has given it back: it is \
                 theirs there from now on. Go on in it with `signed_in` \"{site}\", where it is \
                 at {at}; it goes to that site alone, and each change a page there would send is \
                 put to them. Read the page again: what was done there meanwhile is not told, and \
                 no `ref` you had is good"
            ),
            _ => format!(
                "your person took this browser over and has given it back, at {at}; read the page \
                 again: what was done there meanwhile is not told, and no `ref` you had is good"
            ),
        });
        if !handed.given.is_empty() {
            let files: Vec<String> = handed
                .given
                .iter()
                .map(|(by, name)| {
                    let name = oath_browser::seen::cut(&oath_browser::seen::tidy(name), 200);
                    format!("{name} (`save` \"{by}\")")
                })
                .collect();
            lock(&found.worker.news).push(format!(
                "its pages gave these files while your person had it: {}",
                files.join(", ")
            ));
        }
        found
            .worker
            .given_back
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        // Its agent goes on.
        *lock(&found.worker.hands) = None;
        Ok(GivenBack {
            as_them_at,
            asks_about: None,
        })
    }

    /// Have the browser its person typed in be, from here on, one they are signed in with where they
    /// are, and the agent's next for such sites another.
    async fn is_theirs_now(
        &self,
        found: &Found,
        typed: &[String],
        now: Option<Site>,
    ) -> Option<String> {
        // Where they left it, if they typed there or were sent there by where they did.
        let site = now.or_else(|| Site::of(typed.last()?, 443).ok())?;
        let with: Vec<String> = typed
            .iter()
            .filter(|other| **other != site.name)
            .cloned()
            .collect();
        let machines = super::machines_of(&found.pages.went_by());
        let site = super::sites::as_signed_in(&site.name, &machines).unwrap_or(site);
        found.pages.hold_from_here(&site.name, &with).await;
        let mut open = found.worker.open.lock().await;
        let live = open.take(found.which, None)?;
        self.reach_theirs(&live, &site, &with, &machines).await;
        let before = open.signed_in.insert(site.name.clone(), live);
        drop(open);
        {
            let mut known = lock(&found.worker.known);
            let next = || self.0.supervisor.next_process_id();
            let process = known.process(found.which, next);
            known.is_another(found.which, next());
            known.sites.retain(|site| goes_to(site) != found.which);
            known.at = None;
            known.signed_in.insert(site.name.clone(), process);
            known.handed_over.insert(site.name.clone());
            (known.with_it).insert(site.name.clone(), super::Handed { with, machines });
        }
        if let Some(before) = before {
            self.close(
                found.whose.session,
                found.whose.agent,
                before,
                BrowserEndReason::Finished,
            )
            .await;
        }
        Some(site.name)
    }

    /// Hold one they were signed in with before to what it was, and where they typed since.
    async fn hold_again(&self, found: &Found, typed: &[String]) {
        let Some(name) = &found.site else { return };
        let mut known = self.signed_in_with(&found.worker, name);
        (known.machines).extend(super::machines_of(&found.pages.went_by()));
        known.machines.sort();
        known.machines.dedup();
        let Ok(site) = super::sites::as_signed_in(name, &known.machines) else {
            return;
        };
        for other in typed {
            if *other != site.name && !known.with.contains(other) {
                known.with.push(other.clone());
            }
        }
        found.pages.hold_from_here(&site.name, &known.with).await;
        let open = found.worker.open.lock().await;
        if let Some(live) = open.signed_in.get(&site.name) {
            self.reach_theirs(live, &site, &known.with, &known.machines)
                .await;
        }
        drop(open);
        // What they typed at since is theirs there too, for as long as this browser is.
        (lock(&found.worker.known).with_it).insert(name.clone(), known);
    }

    async fn reach_theirs(
        &self,
        live: &super::Live,
        site: &Site,
        with: &[String],
        machines: &[String],
    ) {
        let sites = super::with_those(site, with, machines);
        if let Err(error) = self.reach_found(live, &sites).await {
            tracing::warn!(%error, "a browser was not held to where its person typed");
        }
    }

    /// Do each of `what`, by the hand of `by`, who has it.
    pub async fn by_hand(
        &self,
        by: PrincipalId,
        id: BrowserId,
        what: &[ByHand],
    ) -> Result<Felt, NotDone> {
        let found = self.find(id).await?;
        match &mut *lock(&found.worker.hands) {
            Some(hands) if hands.browser == id && hands.by == by => {
                hands.looked = Instant::now();
            }
            Some(_) => return Err(NotDone::Anothers),
            None => return Err(NotDone::NotTaken),
        }
        let mut felt = Felt::default();
        for one in what {
            let came = found.pages.by_hand(one).await;
            let came = came.map_err(|why| match why {
                oath_browser::work::Stopped::Said(why) => NotDone::Said(why),
                oath_browser::work::Stopped::Gone => NotDone::Gone,
                other => NotDone::Said(format!("{other:?}")),
            })?;
            felt.pointer = came.pointer.or(felt.pointer);
            felt.choices = came.choices.or(felt.choices);
            felt.copied = came.copied.or(felt.copied);
            self.see_where_it_leads(&found).await;
        }
        Ok(felt)
    }

    /// Give its page the file it asks for, a `part` of it at a time, from `by`, who has it.
    ///
    /// # Errors
    ///
    /// Why it was not given.
    pub async fn hand_it_a_file(
        &self,
        by: PrincipalId,
        id: BrowserId,
        name: &str,
        part: Vec<u8>,
        last: bool,
    ) -> Result<(), NotDone> {
        /// The largest file taken.
        const MOST: usize = 64 << 20;
        let found = self.find(id).await?;
        let whole = match &mut *lock(&found.worker.hands) {
            Some(hands) if hands.browser == id && hands.by == by => {
                hands.looked = Instant::now();
                if hands.file.len() + part.len() > MOST {
                    hands.file = Vec::new();
                    return Err(NotDone::Said(format!(
                        "a file given by hand is at most {} megabytes",
                        MOST >> 20
                    )));
                }
                hands.file.extend(part);
                if !last {
                    return Ok(());
                }
                std::mem::take(&mut hands.file)
            }
            Some(_) => return Err(NotDone::Anothers),
            None => return Err(NotDone::NotTaken),
        };
        let files = {
            let open = found.worker.open.lock().await;
            let live = open.of(found.which, found.site.as_deref());
            Arc::clone(&live.ok_or(NotDone::Gone)?.files)
        };
        let name = name.rsplit(['/', '\\']).next().unwrap_or("file");
        let path = files
            .give(name, &whole)
            .map_err(|error| NotDone::Said(format!("it could not be given: {error}")))?;
        found.pages.hand_it_a_file(&path).await.map_err(|why| {
            NotDone::Said(match why {
                oath_browser::work::Stopped::Said(why) => why,
                _ => "the browser has ended".to_owned(),
            })
        })
    }

    /// Let it go where its person's hand sends it: anywhere on the web, and one of the agent's own
    /// pages on this computer nowhere else.
    async fn see_where_it_leads(&self, found: &Found) {
        use oath_browser::address::Leads;
        let Some(to) = found.pages.leads() else {
            return;
        };
        let to = oath_browser::address::read(&to).ok();
        let may = match (found.which, to) {
            (BrowserPages::Own, Some(to)) => to.leads == Leads::Own,
            (_, Some(to)) if to.leads == Leads::Web => match Site::of(&to.host, to.port) {
                Ok(site) => self.also_reach(found, &site).await,
                Err(_) => false,
            },
            _ => false,
        };
        found.pages.let_go(may);
    }

    async fn also_reach(&self, found: &Found, site: &Site) -> bool {
        let own = self.0.supervisor.own_network();
        if let Err(oath_execution::CapabilityError::NamesToFind { names }) = site.reaches(own)
            && let Some(own) = own
        {
            own.find(&names).await;
        }
        // A site of the web is opened in another browser than a machine of theirs is, signed in too.
        let is_of_its_kind = match (&found.site, found.which) {
            (_, BrowserPages::Own) => false,
            (Some(at), _) => Site::of(at, 443).is_ok_and(|at| at.is_near() == site.is_near()),
            (None, which) => goes_to(site) == which,
        };
        if !is_of_its_kind {
            return false;
        }
        let open = found.worker.open.lock().await;
        let Some(live) = open.of(found.which, found.site.as_deref()) else {
            return false;
        };
        // Where its tabs are, with what it was let and signed in to already.
        let mut sites: Vec<Site> = (live.pages.addresses().iter())
            .filter_map(|(_, address)| oath_browser::address::read(address).ok())
            .filter_map(|at| Site::of(&at.host, at.port).ok())
            .collect();
        sites.extend(lock(&found.worker.known).sites_of(found.which));
        if let Some(name) = &found.site {
            let known = self.signed_in_with(&found.worker, name);
            if let Ok(at) = super::sites::as_signed_in(name, &known.machines) {
                sites.extend(super::with_those(&at, &known.with, &known.machines));
            }
        }
        sites.push(site.clone());
        self.reach(live, &sites).is_ok()
    }

    /// End it, whatever its agent is at.
    pub async fn end_one(&self, id: BrowserId) -> Result<(), NotDone> {
        let found = self.find(id).await?;
        let live = {
            let mut open = found.worker.open.lock().await;
            open.take(found.which, found.site.as_deref())
        }
        .ok_or(NotDone::Gone)?;
        {
            let next = self.0.supervisor.next_process_id();
            let mut known = lock(&found.worker.known);
            match (found.which, &found.site) {
                (BrowserPages::Own, _) => known.own = next,
                (BrowserPages::Web | BrowserPages::Near, _) => {
                    known.is_another(found.which, next);
                    known.sites.retain(|site| goes_to(site) != found.which);
                    known.at = None;
                }
                (BrowserPages::SignedIn, Some(site)) => {
                    known.is_gone_from(site);
                }
                (BrowserPages::SignedIn, None) => {}
            }
        }
        lock(&found.worker.news).push(
            "your person ended this browser, and its pages with it; ask them before you open \
             them again"
                .to_owned(),
        );
        self.close(
            found.whose.session,
            found.whose.agent,
            live,
            BrowserEndReason::Requested,
        )
        .await;
        *lock(&found.worker.hands) = None;
        Ok(())
    }

    fn record_hands(
        &self,
        found: &Found,
        by: PrincipalId,
        browser_id: BrowserId,
        taken: bool,
        typed: bool,
    ) {
        let event = NewEvent::builder(
            StreamRef::session(found.whose.session),
            self.0.clock.now(),
            DomainEvent::BrowserTakenOver(BrowserTakenOver {
                browser_id,
                by,
                taken,
                typed,
            }),
        )
        .principal(by)
        .session(found.whose.session)
        .agent(found.whose.agent)
        .build();
        if let Err(error) = self.0.writer.commit(event, Vec::new()) {
            tracing::warn!(%error, browser = %browser_id, "whose hands a browser is in was not recorded");
        }
    }
}
