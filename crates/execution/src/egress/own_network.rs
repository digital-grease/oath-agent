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

/// Where an address is, seen from this computer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Near {
    /// This computer's own.
    Here,
    /// On a network this computer is on, reached with no router between: another machine in the same
    /// house, though its address be one the whole internet may reach.
    Beside,
    /// Anywhere else.
    Away,
}

/// Where `address` is, as this computer's interfaces and its routes have it now.
#[must_use]
pub fn near(address: IpAddr) -> Near {
    let address = canonical(address);
    if is_this_computer(address) {
        return Near::Here;
    }
    let read = |of: &str| std::fs::read_to_string(of).unwrap_or_default();
    let beside = match address {
        IpAddr::V4(address) => on_link_v4(&read("/proc/net/route"), address),
        IpAddr::V6(address) => on_link_v6(&read("/proc/net/ipv6_route"), address),
    };
    if beside { Near::Beside } else { Near::Away }
}

/// How much of an address is the same on one network of a house's, at the least. **Provisional**: what is
/// wider is a tunnel's, which a way to everywhere may be laid as, `0.0.0.0/1` and `2000::/3`.
const LEAST_OF_V4: u32 = 16;
const LEAST_OF_V6: u32 = 48;

/// Whether one of `routes`, `/proc/net/route`'s lines, leads to `address` with no gateway: each names its
/// interface, its destination, its gateway, and its mask in the eighth, in this machine's own order.
fn on_link_v4(routes: &str, address: std::net::Ipv4Addr) -> bool {
    // The kernel prints each as this machine holds it, its first byte the address's first.
    let number = |text: &str| {
        let held = u32::from_str_radix(text, 16).ok()?;
        Some(u32::from_be_bytes(held.to_ne_bytes()))
    };
    routes.lines().skip(1).any(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [_, to, gateway, _, _, _, _, mask, ..] = fields[..] else {
            return false;
        };
        let (Some(to), Some(0), Some(mask)) = (number(to), number(gateway), number(mask)) else {
            return false;
        };
        mask.leading_ones() >= LEAST_OF_V4 && u32::from(address) & mask == to
    })
}

/// Whether one of `routes`, `/proc/net/ipv6_route`'s lines, leads to `address` with no gateway: each names
/// its destination, how much of it counts, a source and its, and then the gateway.
fn on_link_v6(routes: &str, address: std::net::Ipv6Addr) -> bool {
    routes.lines().any(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [to, length, _, _, gateway, ..] = fields[..] else {
            return false;
        };
        let to = u128::from_str_radix(to, 16);
        let length = u32::from_str_radix(length, 16);
        let (Ok(to), Ok(length @ LEAST_OF_V6..=128)) = (to, length) else {
            return false;
        };
        let by_none = gateway.bytes().all(|b| b == b'0');
        by_none && (u128::from(address) ^ to) >> (128 - length) == 0
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // Another machine of the house is known for one by the routes, whatever its address; what is behind
    // a router is not, nor what only the way to everywhere else leads to.
    #[test]
    fn a_machine_beside_this_one_is_known_by_the_routes_whatever_its_address() {
        let v4 = |to: [u8; 4], gateway: [u8; 4], mask: [u8; 4]| {
            let hex = |of: [u8; 4]| format!("{:08X}", u32::from_ne_bytes(of));
            format!(
                "eth0\t{}\t{}\t0001\t0\t0\t0\t{}\t0\t0\t0\n",
                hex(to),
                hex(gateway),
                hex(mask)
            )
        };
        let routes = format!(
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n{}{}{}",
            v4([0, 0, 0, 0], [93, 184, 215, 1], [0, 0, 0, 0]),
            v4([93, 184, 215, 0], [0, 0, 0, 0], [255, 255, 255, 0]),
            // A tunnel's way to half of everywhere.
            v4([0, 0, 0, 0], [0, 0, 0, 0], [128, 0, 0, 0]),
        );
        let on = |address: &str| on_link_v4(&routes, address.parse().unwrap());
        assert!(on("93.184.215.14") && !on("93.184.216.14") && !on("8.8.8.8"));
        let routes = "20010db8000100020000000000000000 40 00000000000000000000000000000000 00 \
                      00000000000000000000000000000000 00000400 00000001 00000000 00000001 eth0\n\
                      20010db8000100000000000000000000 30 00000000000000000000000000000000 00 \
                      fe800000000000000000000000000001 00000400 00000001 00000000 00000003 eth0\n\
                      20000000000000000000000000000000 03 00000000000000000000000000000000 00 \
                      00000000000000000000000000000000 00000400 00000001 00000000 00000001 tun0\n\
                      00000000000000000000000000000000 00 00000000000000000000000000000000 00 \
                      00000000000000000000000000000000 ffffffff 00000001 00000000 00200200 lo\n";
        let on = |address: &str| on_link_v6(routes, address.parse().unwrap());
        assert!(on("2001:db8:1:2::5") && !on("2001:db8:1:3::5") && !on("2001:db9::1"));
        assert_eq!(near("127.0.0.1".parse().unwrap()), Near::Here);
    }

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
