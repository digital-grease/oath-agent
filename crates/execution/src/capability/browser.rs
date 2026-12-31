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

use std::sync::Arc;

use oath_core::capability::{Capability, ResourceScope};
use oath_core::egress::{HostName, NetworkDestination, Port};
use oath_core::ids::ProcessId;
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
        let own_network = is_of_a_persons_own_network(host);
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

    /// Whether `host` is this site's.
    #[must_use]
    pub fn holds(&self, host: &str) -> bool {
        host == self.name
            || (!self.own_network
                && host
                    .strip_suffix(self.name.as_str())
                    .is_some_and(|below| below.ends_with('.')))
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

/// Whether `host` is one a person's own network has: by a private address, by a name of one
/// word, or below one of the names kept for such networks. Told by the name alone, since looking
/// one up would say it to whoever answers for names before its person was asked.
fn is_of_a_persons_own_network(host: &str) -> bool {
    if let Ok(address) = host.parse::<std::net::IpAddr>() {
        return oath_core::address::on_own_network(address);
    }
    !host.contains('.')
        || [
            ".local",
            ".lan",
            ".home",
            ".internal",
            ".intranet",
            ".private",
            ".corp",
            ".home.arpa",
        ]
        .iter()
        .any(|kept| host.ends_with(kept))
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
    /// `acts`, and the browser that is or will be `process` to go to each of `sites`: one it is
    /// at already is asked about only where what is sent there is to be asked about each time.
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
        process: ProcessId,
        sites: &[(Site, bool)],
        acts: bool,
    ) -> CapabilityResult<Authorization>;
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
}

impl BrowserCapability for BrokeredBrowser {
    fn authorize(
        &self,
        context: &CapabilityContext,
        process: ProcessId,
        sites: &[(Site, bool)],
        acts: bool,
    ) -> CapabilityResult<Authorization> {
        let mut requests = vec![context.request_for(&read_capability())];
        requests.extend(acts.then(|| context.request_for(&act_capability())));
        for (site, is_there) in sites {
            let (web, own) = site.reaches(self.supervisor.own_network())?;
            let (name, destinations) = if site.own_network {
                ("network.lan", own)
            } else {
                ("network.connect", web)
            };
            let capability: Capability = name.parse().expect("a capability of the host's own");
            let mut goes = context.request_for(&capability);
            goes.resource_scope = ResourceScope::Network { destinations };
            goes.process = Some(process);
            if !is_there || crate::taint::constraining(&self.db, &self.events, &goes)?.is_some() {
                requests.push(goes);
            }
        }
        context.authorize_requests(self.broker.as_ref(), &requests)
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
