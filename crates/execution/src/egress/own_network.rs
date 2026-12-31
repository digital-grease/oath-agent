//! A person's own network, as a process asks to reach it: a router, a NAS, a
//! server in the next room.
//!
//! `network.connect` reaches none of it, whatever it names, since a name on the
//! web may be made to resolve to any address inside. `network.lan` is asked for
//! by name and address: the host finds each name's addresses before it asks,
//! the question says both, and the gateway then connects to those addresses and
//! no other. So whoever answers for a name cannot send a process on to another
//! machine after its person said yes, and a name that has moved is asked about
//! again.
//!
//! What is on it is [`oath_core::address::on_own_network`]: never this
//! computer's loopback, and never where a cloud keeps a machine's credentials.

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use oath_core::address::{canonical, on_own_network, refused};
use oath_core::egress::{AddressRange, NetworkDestination};

use super::resolve::Resolver;

/// How long finding one name may take before its question is given up.
/// **Provisional**: a name announced on the network itself is answered within
/// a second or not at all.
const FINDING: Duration = Duration::from_secs(5);

/// The most addresses of one name a question gives. **Provisional**.
const ADDRESSES: usize = 8;

/// How long what a name was found at is good for a question: long enough to ask
/// it, and past that the name is found anew. **Provisional**.
const GOOD_FOR: Duration = Duration::from_secs(30);

/// The names a host was asked to find on its person's own network, and where
/// each was found, and when.
#[derive(Debug)]
pub struct OwnNetwork {
    resolver: Arc<dyn Resolver>,
    found: Mutex<HashMap<String, (Instant, Vec<IpAddr>)>>,
}

/// Why what a process named of its person's own network is not asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotPlaced {
    /// These names have to be found first ([`OwnNetwork::find`]).
    ToFind(Vec<NetworkDestination>),
    /// One is not on it, said for whoever named it.
    Refused(String),
}

impl OwnNetwork {
    pub(super) fn new(resolver: Arc<dyn Resolver>) -> Self {
        Self {
            resolver,
            found: Mutex::default(),
        }
    }

    /// Find each name among `destinations`, all at once, for [`Self::placed`]
    /// to give the addresses of.
    pub async fn find(&self, destinations: &[NetworkDestination]) {
        let mut finding = tokio::task::JoinSet::new();
        for destination in destinations {
            let NetworkDestination::Host { host, port } = destination else {
                continue;
            };
            let (resolver, name, port) = (
                Arc::clone(&self.resolver),
                host.as_str().to_owned(),
                port.get(),
            );
            finding.spawn(async move {
                let addresses = tokio::time::timeout(FINDING, resolver.resolve(&name, port))
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .unwrap_or_default();
                (name, (Instant::now(), addresses))
            });
        }
        let found = finding.join_all().await;
        let mut known = self.found.lock().unwrap_or_else(PoisonError::into_inner);
        known.retain(|_, (at, _)| at.elapsed() < GOOD_FOR);
        known.extend(found);
    }

    /// `destinations`, each name with the addresses it is found at now: for a
    /// launch whose person agreed to them beforehand.
    ///
    /// # Errors
    ///
    /// What is wrong with one, for whoever named it.
    pub async fn found(
        &self,
        destinations: &[NetworkDestination],
    ) -> Result<Vec<NetworkDestination>, String> {
        self.find(destinations).await;
        self.placed(destinations).map_err(|why| match why {
            NotPlaced::Refused(why) => why,
            NotPlaced::ToFind(_) => "this host could not find it in time".to_owned(),
        })
    }

    /// `destinations` as they are asked for: each name with the addresses it
    /// was found at after it.
    ///
    /// # Errors
    ///
    /// Names to find first, or what is wrong with one.
    pub fn placed(
        &self,
        destinations: &[NetworkDestination],
    ) -> Result<Vec<NetworkDestination>, NotPlaced> {
        use NotPlaced::Refused;
        let known = self.found.lock().unwrap_or_else(PoisonError::into_inner);
        let at = |name: &str| known.get(name).filter(|(at, _)| at.elapsed() < GOOD_FOR);
        let to_find: Vec<NetworkDestination> = destinations
            .iter()
            .filter(|destination| match destination {
                NetworkDestination::Host { host, .. } => at(host.as_str()).is_none(),
                _ => false,
            })
            .cloned()
            .collect();
        if !to_find.is_empty() {
            return Err(NotPlaced::ToFind(to_find));
        }
        let mut placed: Vec<NetworkDestination> = Vec::new();
        let mut add = |destination: NetworkDestination| {
            if !placed.contains(&destination) {
                placed.push(destination);
            }
        };
        for destination in destinations {
            match destination {
                NetworkDestination::HostSuffix { .. } => {
                    return Err(Refused(format!(
                        "{destination} names no one machine; network.lan takes each by its name \
                         or its address, as nas.local:5000"
                    )));
                }
                NetworkDestination::AddressRange { range, .. } => {
                    if !range.on_own_network() {
                        return Err(Refused(not_on_it(
                            &destination.to_string(),
                            range.address(),
                        )));
                    }
                    add(destination.clone());
                }
                NetworkDestination::Host { host, port } => {
                    let addresses = at(host.as_str()).map_or(&[][..], |(_, found)| found);
                    let Some(first) = addresses.first() else {
                        return Err(Refused(format!("no address was found for {host}")));
                    };
                    let own: BTreeSet<IpAddr> = addresses
                        .iter()
                        .copied()
                        .filter(|address| on_own_network(*address))
                        .map(canonical)
                        .take(ADDRESSES)
                        .collect();
                    if own.is_empty() {
                        return Err(Refused(not_on_it(&destination.to_string(), *first)));
                    }
                    add(destination.clone());
                    for address in own {
                        let range = one(address).map_err(|error| Refused(error.to_string()))?;
                        add(NetworkDestination::AddressRange { range, port: *port });
                    }
                }
            }
        }
        Ok(placed)
    }
}

/// The range that is `address` alone.
pub(super) fn one(address: IpAddr) -> Result<AddressRange, oath_core::DomainError> {
    AddressRange::new(address, if address.is_ipv4() { 32 } else { 128 })
}

/// Why `named`, at `address`, is not network.lan's to reach.
fn not_on_it(named: &str, address: IpAddr) -> String {
    use oath_core::address::RefusedClass;
    match refused(address) {
        None => format!("{named} is at a public address, {address}, which network.connect reaches"),
        Some(RefusedClass::Loopback | RefusedClass::Unspecified) => format!(
            "{named} is this computer itself, which no command reaches; what your own commands \
             serve is at localhost, and needs no grant"
        ),
        Some(_) => format!("{named} is at {address}, which is on no network of a person's own"),
    }
}

/// Whether `address` is one of this computer's own, so that what answers there
/// is a program of its person's here and not another machine.
#[must_use]
pub fn is_this_computer(address: IpAddr) -> bool {
    // Only an address of its own is one a socket can be bound to. Nothing is
    // sent, and nothing listens.
    std::net::UdpSocket::bind((address, 0)).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct Names(HashMap<&'static str, Vec<IpAddr>>);

    #[async_trait::async_trait]
    impl Resolver for Names {
        async fn resolve(&self, name: &str, _: u16) -> std::io::Result<Vec<IpAddr>> {
            Ok(self.0.get(name).cloned().unwrap_or_default())
        }
    }

    async fn placed(named: &[&str]) -> Result<Vec<String>, String> {
        let at = |texts: &[&str]| -> Vec<IpAddr> {
            texts.iter().map(|text| text.parse().unwrap()).collect()
        };
        let own = OwnNetwork::new(Arc::new(Names(HashMap::from([
            ("nas", at(&["192.168.1.13"])),
            (
                "nas.local",
                at(&["fe80::1", "192.168.1.13", "192.168.1.13"]),
            ),
            ("both.example.com", at(&["93.184.215.14", "10.0.0.2"])),
            ("example.com", at(&["93.184.215.14"])),
            ("localhost", at(&["127.0.0.1", "::1"])),
            ("cloud.internal", at(&["100.100.100.200"])),
        ]))));
        let destinations: Vec<NetworkDestination> = named
            .iter()
            .map(|text| NetworkDestination::on_own_network(text).unwrap())
            .collect();
        if let Err(NotPlaced::ToFind(names)) = own.placed(&destinations) {
            own.find(&names).await;
        }
        match own.placed(&destinations) {
            Ok(placed) => Ok(placed.iter().map(ToString::to_string).collect()),
            Err(NotPlaced::Refused(why)) => Err(why),
            Err(NotPlaced::ToFind(names)) => panic!("{names:?} were found"),
        }
    }

    // Each name is asked for with the addresses it was found at, and with those
    // on a person's own network alone; an address or a range stands for itself.
    #[tokio::test]
    async fn a_name_is_asked_for_with_its_addresses_on_the_persons_own_network() {
        assert_eq!(
            placed(&[
                "nas:22",
                "nas.local:5000",
                "both.example.com:443",
                "10.1.0.0/16:22"
            ])
            .await
            .unwrap(),
            [
                "nas:22",
                "192.168.1.13:22",
                "nas.local:5000",
                "192.168.1.13:5000",
                "both.example.com:443",
                "10.0.0.2:443",
                "10.1.0.0/16:22",
            ]
        );
    }

    // What is not on it is refused, saying what it is and what reaches it.
    #[tokio::test]
    async fn what_is_not_on_the_persons_own_network_is_said_to_be_elsewhere() {
        for (named, why) in [
            ("example.com:443", "which network.connect reaches"),
            ("93.184.215.14:443", "which network.connect reaches"),
            ("localhost:3000", "this computer itself"),
            ("127.0.0.1:3000", "this computer itself"),
            ("169.254.169.254:80", "no network of a person's own"),
            ("cloud.internal:80", "no network of a person's own"),
            ("nobody.local:80", "no address was found"),
            ("*.home.local:443", "names no one machine"),
            ("0.0.0.0/0:443", "this computer itself"),
        ] {
            let refused = placed(&[named]).await.unwrap_err();
            assert!(refused.contains(why), "{named}: {refused}");
        }
    }

    #[test]
    fn an_address_of_this_computers_is_known_for_one() {
        assert!(is_this_computer("127.0.0.1".parse().unwrap()));
        assert!(!is_this_computer("203.0.113.7".parse().unwrap()));
    }
}
