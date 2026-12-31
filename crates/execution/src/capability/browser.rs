//! The authority to work a browser.
//!
//! Reading a page and working one are apart, so that a role that may only look is given only
//! that. What an agent serves itself it may open with no question, since nothing leaves. A site
//! of the web is `network.connect` for the browser that is to go there, over the site and what is
//! below its name, and a machine of the person's own network is `network.lan`, asked for by its
//! name and where it is: each held by the browser's own process, for the one call, so that an
//! answer given to a command says nothing for a browser but where a person let it stand.
//!
//! What an agent does on a page of the web, once its task holds private data or a secret, is a
//! send, and is asked about each time as any other is ([`crate::taint`]).
//!
//! A browser signed in as its person at a site is `browser.signed_in`, over that site; and each
//! change a page there would send is `browser.send`, over where it goes, or
//! `browser.send_secret`, which is asked about each time, where a password or a payment card's
//! number is filled in on it.

use std::sync::Arc;

use oath_core::capability::{Capability, GrantLifetime, ResourceScope};
use oath_core::egress::{HostName, NetworkDestination, Port};
use oath_core::ids::ProcessId;
use oath_store::repository::grant;
use oath_store::{Database, SqliteEventStore};

use super::{Authorization, CapabilityContext};
use crate::broker::CapabilityBroker;
use crate::egress::own_network::{NotPlaced, OwnNetwork};
use crate::error::{CapabilityError, CapabilityResult};

/// The capability that opens and reads pages.
#[must_use]
pub fn read_capability() -> Capability {
    "browser.read"
        .parse()
        .expect("browser.read is a valid capability")
}

/// The capability that works them: pressing, typing, running a script in one.
#[must_use]
pub fn act_capability() -> Capability {
    "browser.act"
        .parse()
        .expect("browser.act is a valid capability")
}

/// Refuse what `authorization` does not cover of a browser's: opening and reading pages, or, where
/// it `acts`, working them.
///
/// # Errors
///
/// Returns [`CapabilityError::NotAuthorized`].
pub fn require(authorization: &Authorization, acts: bool) -> CapabilityResult<()> {
    authorization.require(&[if acts {
        act_capability()
    } else {
        read_capability()
    }])
}

/// Refuse what `authorization` does not cover of trusting a certificate nobody else vouches for.
///
/// # Errors
///
/// Returns [`CapabilityError::NotAuthorized`].
pub fn require_trust(authorization: &Authorization) -> CapabilityResult<()> {
    let trust: Capability = "browser.trust"
        .parse()
        .expect("a capability of the host's own");
    authorization.require(&[trust])
}

/// Refuse what `authorization` does not cover of what a page sends.
///
/// # Errors
///
/// Returns [`CapabilityError::NotAuthorized`].
pub fn require_send(authorization: &Authorization) -> CapabilityResult<()> {
    let send: Capability = "browser.send"
        .parse()
        .expect("a capability of the host's own");
    let with_a_secret = "browser.send_secret"
        .parse()
        .expect("a capability of the host's own");
    authorization
        .require(&[send])
        .or_else(|_| authorization.require(&[with_a_secret]))
}

/// A site a browser goes to: what is asked for, and what its gateway is told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Site {
    /// The name it goes by: `example.com`, `nas.local`, `192.168.1.13`.
    pub name: String,
    /// Where it is reached, itself and what is below its name.
    destinations: Vec<NetworkDestination>,
    /// Whether it is on the person's own network.
    own_network: bool,
}

impl Site {
    /// The site `host` is of, asked for at `port`: for a name of the web, all that whoever has
    /// it registered has below it; for a machine of a person's own network, that machine.
    ///
    /// # Errors
    ///
    /// Why it is none, for whoever named it.
    pub fn of(host: &str, port: u16) -> Result<Self, String> {
        let port_of = |port: u16| Port::new(port).map_err(|error| error.to_string());
        let own_network = oath_core::address::is_named_on_own_network(host);
        let written = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.to_owned()
        };
        if own_network {
            let here = NetworkDestination::on_own_network(&format!("{written}:{port}"))
                .map_err(|error| error.to_string())?;
            return Ok(Self {
                name: host.to_owned(),
                destinations: vec![here],
                own_network,
            });
        }
        if host.parse::<std::net::IpAddr>().is_ok() {
            let here = format!("{written}:{port}")
                .parse()
                .map_err(|error: oath_core::DomainError| error.to_string())?;
            return Ok(Self {
                name: host.to_owned(),
                destinations: vec![here],
                own_network,
            });
        }
        let host = HostName::new(host).map_err(|error| error.to_string())?;
        let name = registered(host.as_str());
        let site = HostName::new(&name).map_err(|error| error.to_string())?;
        let mut destinations = Vec::new();
        let mut ports = vec![443, 80];
        if !ports.contains(&port) {
            ports.push(port);
        }
        for port in ports {
            let port = port_of(port)?;
            destinations.push(NetworkDestination::Host {
                host: site.clone(),
                port,
            });
            // Below a name anyone may register under is anybody's.
            if !site.is_public_suffix() {
                destinations.push(NetworkDestination::HostSuffix {
                    suffix: site.clone(),
                    port,
                });
            }
        }
        Ok(Self {
            name,
            destinations,
            own_network,
        })
    }

    /// The same where its person is signed in to it: a machine of their own network at each of
    /// `ports`, since what one keeps of them is sent to all of these alike; at the usual ones where
    /// none is known.
    ///
    /// # Errors
    ///
    /// As [`Self::of`].
    pub fn signed_in_at(host: &str, ports: &[u16]) -> Result<Self, String> {
        let ports = if ports.is_empty() { &[443, 80] } else { ports };
        let mut site = Self::of(host, ports[0])?;
        if site.own_network {
            for port in &ports[1..] {
                for more in Self::of(host, *port)?.destinations {
                    if !site.destinations.contains(&more) {
                        site.destinations.push(more);
                    }
                }
            }
        }
        Ok(site)
    }

    /// Whether `host` is this site's.
    #[must_use]
    pub fn holds(&self, host: &str) -> bool {
        host == self.name
            || (!self.own_network
                && host
                    .strip_suffix(self.name.as_str())
                    .is_some_and(|below| below.ends_with('.')))
    }

    /// Whether it is a machine of its person's own network.
    #[must_use]
    pub const fn is_near(&self) -> bool {
        self.own_network
    }

    /// What a machine of its person's own network shows for itself, by which they know it: the
    /// digest of its certificate, asked of the machine where `own` found it.
    ///
    /// # Errors
    ///
    /// That it is none of theirs, or why it could not be asked.
    pub async fn certificate(&self, own: Option<&OwnNetwork>, port: u16) -> Result<String, String> {
        let (_, placed) = self.reaches(own).map_err(|error| error.to_string())?;
        let at = placed.iter().find_map(|to| match to {
            NetworkDestination::AddressRange { range, .. } => Some(range.address()),
            _ => None,
        });
        let at = at.ok_or_else(|| "it is no machine of your own network".to_owned())?;
        crate::egress::certificate::fingerprint((at, port).into(), &self.name).await
    }

    /// What a gateway is told of it, those of the web and those of the person's own network,
    /// each machine of these with where `own` found it.
    ///
    /// # Errors
    ///
    /// As [`BrowserCapability::authorize`] says of a machine that cannot be placed.
    pub fn reaches(
        &self,
        own: Option<&OwnNetwork>,
    ) -> CapabilityResult<(Vec<NetworkDestination>, Vec<NetworkDestination>)> {
        if !self.own_network {
            return Ok((self.destinations.clone(), Vec::new()));
        }
        let own = own.ok_or_else(|| CapabilityError::UnsupportedOperation {
            detail: "this host runs no egress gateway, which a browser needs".to_owned(),
        })?;
        own.placed(&self.destinations)
            .map(|placed| (Vec::new(), placed))
            .map_err(|why| match why {
                NotPlaced::ToFind(names) => CapabilityError::NamesToFind { names },
                NotPlaced::Refused(detail) => CapabilityError::InvalidArguments { detail },
            })
    }
}

/// The part of `host` its owner registered: `example.co.uk` of `www.example.co.uk`.
fn registered(host: &str) -> String {
    let Some(suffix) = oath_core::public_suffix::public_suffix(host) else {
        return host.to_owned();
    };
    match host.strip_suffix(suffix.as_str()) {
        Some(below) if !below.is_empty() => {
            let below = below.trim_end_matches('.');
            let own = below.rsplit('.').next().unwrap_or(below);
            format!("{own}.{suffix}")
        }
        _ => host.to_owned(),
    }
}

/// Deciding a browser's authority, behind the broker.
pub trait BrowserCapability: Send + Sync + std::fmt::Debug {
    /// Authorize opening and reading pages (`browser.read`), working them (`browser.act`) where
    /// `acts`, and going to each of `sites`, by the browser that is or will be the process named with
    /// it: one that is at it already is asked about only where what is sent there is to be asked
    /// about each time.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::ApprovalRequired`] where its person is to be asked,
    /// [`CapabilityError::NamesToFind`] where a machine of theirs has to be found first,
    /// [`CapabilityError::InvalidArguments`] for one that is not where its name says, and
    /// [`CapabilityError::Denied`] if authority refuses.
    fn authorize(
        &self,
        context: &CapabilityContext,
        sites: &[(Site, bool, ProcessId)],
        acts: bool,
    ) -> CapabilityResult<Authorization>;

    /// Authorize the same of the browser that is or will be `process`, signed in as its person at
    /// `site`, where it goes and nowhere else.
    ///
    /// # Errors
    ///
    /// As [`Self::authorize`].
    fn authorize_signed_in(
        &self,
        context: &CapabilityContext,
        process: ProcessId,
        site: &Site,
        acts: bool,
    ) -> CapabilityResult<Authorization>;

    /// Authorize the same where its person gave the browser over at `site` themselves, by their own
    /// hand: they are asked only where what the task has read is to be sent nowhere unasked.
    ///
    /// # Errors
    ///
    /// As [`Self::authorize`].
    fn authorize_given(
        &self,
        context: &CapabilityContext,
        process: ProcessId,
        site: &Site,
        acts: bool,
    ) -> CapabilityResult<Authorization>;

    /// Whether sending to `site` is asked about though it was let, for what the task has read since.
    ///
    /// # Errors
    ///
    /// The store's.
    fn is_asked_again(
        &self,
        context: &CapabilityContext,
        process: ProcessId,
        site: &Site,
    ) -> CapabilityResult<bool>;

    /// Authorize `process` to trust the certificate `site` made itself.
    ///
    /// # Errors
    ///
    /// As [`Self::authorize`].
    fn authorize_trust(
        &self,
        context: &CapabilityContext,
        process: ProcessId,
        site: &Site,
    ) -> CapabilityResult<Authorization>;

    /// Authorize the pages of `process`, a browser signed in as its person or one something was
    /// done with, to send changes to
    /// `sites`, a password or a payment card's number filled in on the page where it is `guarded`;
    /// and whether what answered stands for more than this once.
    ///
    /// # Errors
    ///
    /// As [`Self::authorize`].
    fn authorize_send(
        &self,
        context: &CapabilityContext,
        process: ProcessId,
        sites: &[Site],
        guarded: bool,
    ) -> CapabilityResult<(Authorization, bool)>;
}

/// The broker's decision, and nothing else.
#[derive(Debug)]
pub struct BrokeredBrowser {
    broker: Arc<dyn CapabilityBroker>,
    db: Arc<Database>,
    events: SqliteEventStore,
    supervisor: Arc<crate::supervisor::ProcessSupervisor>,
}

impl BrokeredBrowser {
    /// Deciding through `broker`, over what `db` and `events` say of a task, for browsers
    /// `supervisor` runs.
    #[must_use]
    pub fn new(
        broker: Arc<dyn CapabilityBroker>,
        db: Arc<Database>,
        events: SqliteEventStore,
        supervisor: Arc<crate::supervisor::ProcessSupervisor>,
    ) -> Self {
        Self {
            broker,
            db,
            events,
            supervisor,
        }
    }

    /// The request `name` over `site`, for `process` to hold.
    fn over(
        &self,
        context: &CapabilityContext,
        name: &str,
        process: ProcessId,
        site: &Site,
    ) -> CapabilityResult<crate::broker::CapabilityRequest> {
        let (web, own) = site.reaches(self.supervisor.own_network())?;
        let capability: Capability = name.parse().expect("a capability of the host's own");
        let mut request = context.request_for(&capability);
        request.resource_scope = ResourceScope::Network {
            destinations: if site.own_network { own } else { web },
        };
        request.process = Some(process);
        Ok(request)
    }
}

impl BrowserCapability for BrokeredBrowser {
    fn authorize(
        &self,
        context: &CapabilityContext,
        sites: &[(Site, bool, ProcessId)],
        acts: bool,
    ) -> CapabilityResult<Authorization> {
        let mut requests = vec![context.request_for(&read_capability())];
        requests.extend(acts.then(|| context.request_for(&act_capability())));
        for (site, is_there, process) in sites {
            let name = if site.own_network {
                "network.lan"
            } else {
                "network.connect"
            };
            let goes = self.over(context, name, *process, site)?;
            if !is_there || crate::taint::constraining(&self.db, &self.events, &goes)?.is_some() {
                requests.push(goes);
            }
        }
        context.authorize_requests(self.broker.as_ref(), &requests)
    }

    fn authorize_signed_in(
        &self,
        context: &CapabilityContext,
        process: ProcessId,
        site: &Site,
        acts: bool,
    ) -> CapabilityResult<Authorization> {
        let mut requests = vec![context.request_for(&read_capability())];
        requests.extend(acts.then(|| context.request_for(&act_capability())));
        requests.push(self.over(context, "browser.signed_in", process, site)?);
        context.authorize_requests(self.broker.as_ref(), &requests)
    }

    fn authorize_given(
        &self,
        context: &CapabilityContext,
        process: ProcessId,
        site: &Site,
        acts: bool,
    ) -> CapabilityResult<Authorization> {
        let mut requests = vec![context.request_for(&read_capability())];
        requests.extend(acts.then(|| context.request_for(&act_capability())));
        let goes = self.over(context, "browser.signed_in", process, site)?;
        if crate::taint::constraining(&self.db, &self.events, &goes)?.is_some() {
            requests.push(goes);
        }
        context.authorize_requests(self.broker.as_ref(), &requests)
    }

    fn is_asked_again(
        &self,
        context: &CapabilityContext,
        process: ProcessId,
        site: &Site,
    ) -> CapabilityResult<bool> {
        let goes = self.over(context, "network.connect", process, site)?;
        Ok(crate::taint::constraining(&self.db, &self.events, &goes)?.is_some())
    }

    fn authorize_trust(
        &self,
        context: &CapabilityContext,
        process: ProcessId,
        site: &Site,
    ) -> CapabilityResult<Authorization> {
        let trusts = self.over(context, "browser.trust", process, site)?;
        context.authorize_requests(self.broker.as_ref(), &[trusts])
    }

    fn authorize_send(
        &self,
        context: &CapabilityContext,
        process: ProcessId,
        sites: &[Site],
        guarded: bool,
    ) -> CapabilityResult<(Authorization, bool)> {
        let name = if guarded {
            "browser.send_secret"
        } else {
            "browser.send"
        };
        let requests = sites
            .iter()
            .map(|site| self.over(context, name, process, site))
            .collect::<CapabilityResult<Vec<_>>>()?;
        let authorization = context.authorize_requests(self.broker.as_ref(), &requests)?;
        // The browser's own grant is for this once; the one it derives from says for how long its
        // person's answer is.
        let reader = self.db.reader()?;
        let mut stands = !guarded;
        for id in authorization.grant_ids() {
            let from = grant::get(&reader, id)?.and_then(|held| held.parent_grant_id);
            let answered = from
                .map(|id| grant::get(&reader, id))
                .transpose()?
                .flatten();
            stands &= answered.is_some_and(|by| by.lifetime != GrantLifetime::OneUse);
        }
        Ok((authorization, stands))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_site_is_all_its_owner_has_registered_and_nothing_beside_it() {
        let shown = |host: &str, port: u16| {
            let site = Site::of(host, port).unwrap();
            let to: Vec<String> = site.destinations.iter().map(ToString::to_string).collect();
            (site.name, to.join(" "), site.own_network)
        };
        assert_eq!(
            shown("www.example.co.uk", 443),
            (
                "example.co.uk".into(),
                "example.co.uk:443 *.example.co.uk:443 example.co.uk:80 *.example.co.uk:80".into(),
                false
            )
        );
        // A site of one who shares a name with everybody is that one's.
        assert_eq!(shown("someone.github.io", 443).0, "someone.github.io");
        assert!(!shown("github.io", 443).1.contains('*'));
        assert!(shown("example.com", 8443).1.contains("example.com:8443"));
        for (host, port) in [("nas", 5000), ("nas.local", 5000), ("192.168.1.13", 80)] {
            let (name, to, own) = shown(host, port);
            assert!(own);
            assert_eq!((name.as_str(), to), (host, format!("{host}:{port}")));
        }
        let site = Site::of("docs.example.com", 443).unwrap();
        assert!(site.holds("example.com") && site.holds("a.b.example.com"));
        assert!(!site.holds("notexample.com") && !site.holds("example.com.evil.org"));
        assert!(!Site::of("nas.local", 80).unwrap().holds("other.nas.local"));
    }
}
