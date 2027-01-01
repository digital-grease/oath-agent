//! Which addresses the host refuses to connect to on another's say: the
//! egress gateway's rule for a sandboxed process, and the rule the host applies
//! to its own fetches of a URL a remote server chose, an MCP server's protected
//! resource and authorization server metadata.
//!
//! Pure: nothing here resolves a name or connects. Kept in the domain so the
//! gateway in `oath-execution` and the host's own HTTPS client in
//! `oath-inference`, which may not depend on each other, judge an address by
//! the one table.
//!
//! One rule, the same for an address a name resolved to and an address a
//! process named, and never injected: the gateway's tests reach a loopback
//! server only by a resolver and a connector of their own, never by
//! loosening this. A caller checks every address a name resolves to and
//! refuses the name when any is refused, then connects only to an address it
//! checked. The host's own fetches of an MCP server's metadata allow, beside
//! public addresses, only the classes the integration's own URL is in
//! ([`ClassSet`]), so a server a person configured on this machine or their
//! network can name metadata there and no other can.
//!
//! **Refused**, IPv4: this network (`0.0.0.0/8`, the unspecified address
//! among it), private (`10/8`, `172.16/12`, `192.168/16`), shared address
//! space (`100.64/10`, carrier-grade NAT and Alibaba's metadata endpoint
//! among it), loopback (`127/8`), link-local (`169.254/16`, the common
//! metadata endpoint `169.254.169.254` among it), the IETF's protocol
//! assignments (`192.0.0.0/24`), the documentation ranges (`192.0.2.0/24`,
//! `198.51.100.0/24`, `203.0.113.0/24`), the deprecated 6to4 relay anycast
//! (`192.88.99.0/24`), benchmarking (`198.18/15`), multicast (`224/4`), and
//! the reserved `240/4` with the limited broadcast address in it; and Azure's
//! platform endpoint `168.63.129.16`, a metadata endpoint at an address that
//! is otherwise public.
//!
//! IPv6 is allowed only in the global unicast space, `2000::/3`, outside its
//! IETF protocol assignments (`2001::/23`, Teredo among them), its
//! documentation ranges (`2001:db8::/32`, `3fff::/20`); an address embedding
//! an IPv4 one is judged as that IPv4 address: an IPv4-mapped address
//! (`::ffff:0:0/96`), the well-known NAT64 prefix (`64:ff9b::/96`) and 6to4
//! (`2002::/16`). Everything else is refused: the unspecified address and
//! loopback, the IPv4-compatible `::/96`, the local-use NAT64 prefix, unique
//! local addresses (`fc00::/7`, the metadata endpoint `fd00:ec2::254` among
//! them), link-local (`fe80::/10`), the old site-local (`fec0::/10`),
//! multicast (`ff00::/8`) and every range not yet allocated.
//!
//! **Provisional**: the IANA special-purpose registries' ranges that are not
//! globally reachable, read strictly, with `192.0.0.0/24` refused whole and
//! Azure's endpoint added. A private address is refused whatever `network.connect`
//! reaches: only `network.lan`, asked for by name and address, reaches one, and
//! only one that is on a person's own network ([`on_own_network`]).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Why an address is refused, for the host's log and the tests. The record
/// says only `ADDRESS_REFUSED` and the address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RefusedClass {
    /// `0.0.0.0/8` or `::`.
    Unspecified,
    /// `127/8` or `::1`.
    Loopback,
    /// `169.254/16` or `fe80::/10`.
    LinkLocal,
    /// A cloud's metadata endpoint at an address no other class refuses.
    Metadata,
    /// `10/8`, `172.16/12`, `192.168/16`, `100.64/10` or `fc00::/7`.
    Private,
    /// `224/4` or `ff00::/8`.
    Multicast,
    /// `255.255.255.255`.
    Broadcast,
    /// A documentation range.
    Documentation,
    /// Reserved, set aside for a protocol, deprecated, or not allocated.
    Reserved,
}

/// The well-known metadata endpoints, each also in a class refused above it:
/// link-local and unique local.
pub const METADATA_ENDPOINTS: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
    IpAddr::V6(Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)),
];

/// Where clouds answer for a machine's credentials at an address that looks
/// like a person's own network: Amazon's, Google's and Alibaba's.
const PRIVATE_METADATA: [(u128, u32); 3] = [
    // `fd00:ec2::/32`, all of it Amazon's own services.
    (0xfd00_0ec2_0000_0000_0000_0000_0000_0000, 32),
    // `fd20:ce::254`.
    (0xfd20_00ce_0000_0000_0000_0000_0000_0254, 128),
    // `100.100.100.200`, as an IPv4-mapped address.
    (0x0000_0000_0000_0000_0000_ffff_6464_64c8, 128),
];

/// Azure's platform endpoint, which answers its virtual machines' metadata
/// and agent requests at an address no other class covers.
const AZURE_PLATFORM: Ipv4Addr = Ipv4Addr::new(168, 63, 129, 16);

/// Whether `address` is refused, and why: the gateway connects to none
/// that is, and the host's own fetches to none outside a [`ClassSet`] they
/// allow.
#[must_use]
pub fn refused(address: IpAddr) -> Option<RefusedClass> {
    match address {
        IpAddr::V4(v4) => refused_v4(v4),
        IpAddr::V6(v6) => refused_v6(v6),
    }
}

/// The address the gateway connects to for `address`: an IPv4-mapped IPv6
/// address as the IPv4 address it maps, so a socket of the family checked
/// is the one opened, and anything else as it is.
#[must_use]
pub fn canonical(address: IpAddr) -> IpAddr {
    address.to_canonical()
}

/// Whether `address` is one of a person's own network, which `network.lan` may
/// reach: private, or shared as a private overlay's are, and no cloud's metadata
/// endpoint. One carried in another address's form is not: what answers there is
/// the network that translates it.
#[must_use]
pub fn on_own_network(address: IpAddr) -> bool {
    let address = canonical(address);
    let bits = match address {
        IpAddr::V4(v4) => u128::from(v4.to_ipv6_mapped()),
        IpAddr::V6(v6) if in_v6(v6, 0xfc00_0000_0000_0000_0000_0000_0000_0000, 7) => u128::from(v6),
        IpAddr::V6(_) => return false,
    };
    refused(address) == Some(RefusedClass::Private)
        && !PRIVATE_METADATA
            .iter()
            .any(|(network, prefix)| in_v6(Ipv6Addr::from(bits), *network, *prefix))
}

/// Whether `host` is one a person's own network has: by a private address, by a name of one word, or
/// below one of the names kept for such networks. Told by the name alone, since looking one up would
/// say it to whoever answers for names before its person was asked.
#[must_use]
pub fn is_named_on_own_network(host: &str) -> bool {
    if let Ok(address) = host.parse::<IpAddr>() {
        return on_own_network(address);
    }
    let host = host.trim_end_matches('.');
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

/// Of the refused classes, those a fetch may still reach because the
/// integration a person configured is itself in them: loopback, link-local
/// and private alone, never a metadata endpoint's own class, multicast or
/// the rest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ClassSet(u8);

impl ClassSet {
    /// None: public addresses alone.
    pub const NONE: Self = Self(0);

    const fn bit(class: RefusedClass) -> u8 {
        match class {
            RefusedClass::Loopback => 1,
            RefusedClass::LinkLocal => 2,
            RefusedClass::Private => 4,
            _ => 0,
        }
    }

    /// The classes of `addresses` a fetch may follow them into: of each one
    /// refused, its class when it is loopback, link-local or private.
    #[must_use]
    pub fn of(addresses: impl IntoIterator<Item = IpAddr>) -> Self {
        Self(
            addresses
                .into_iter()
                .filter_map(refused)
                .fold(0, |bits, class| bits | Self::bit(class)),
        )
    }

    /// Whether `class` is among them.
    #[must_use]
    pub const fn contains(self, class: RefusedClass) -> bool {
        let bit = Self::bit(class);
        bit != 0 && self.0 & bit != 0
    }

    /// Whether `address` may be reached under them: a public address, or one
    /// whose refused class is among them.
    #[must_use]
    pub fn allows(self, address: IpAddr) -> bool {
        refused(address).is_none_or(|class| self.contains(class))
    }
}

fn in_v4(address: Ipv4Addr, network: [u8; 4], prefix: u32) -> bool {
    let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
    u32::from(address) & mask == u32::from(Ipv4Addr::from(network)) & mask
}

fn refused_v4(address: Ipv4Addr) -> Option<RefusedClass> {
    use RefusedClass::{
        Broadcast, Documentation, LinkLocal, Loopback, Metadata, Multicast, Private, Reserved,
        Unspecified,
    };
    let table: &[([u8; 4], u32, RefusedClass)] = &[
        ([0, 0, 0, 0], 8, Unspecified),
        ([10, 0, 0, 0], 8, Private),
        ([100, 64, 0, 0], 10, Private),
        ([127, 0, 0, 0], 8, Loopback),
        ([169, 254, 0, 0], 16, LinkLocal),
        ([172, 16, 0, 0], 12, Private),
        ([192, 0, 0, 0], 24, Reserved),
        ([192, 0, 2, 0], 24, Documentation),
        ([192, 88, 99, 0], 24, Reserved),
        ([192, 168, 0, 0], 16, Private),
        ([198, 18, 0, 0], 15, Reserved),
        ([198, 51, 100, 0], 24, Documentation),
        ([203, 0, 113, 0], 24, Documentation),
        ([224, 0, 0, 0], 4, Multicast),
        ([255, 255, 255, 255], 32, Broadcast),
        ([240, 0, 0, 0], 4, Reserved),
    ];
    if address == AZURE_PLATFORM {
        return Some(Metadata);
    }
    table
        .iter()
        .find(|(network, prefix, _)| in_v4(address, *network, *prefix))
        .map(|(_, _, class)| *class)
}

fn in_v6(address: Ipv6Addr, network: u128, prefix: u32) -> bool {
    let mask = u128::MAX.checked_shl(128 - prefix).unwrap_or(0);
    u128::from(address) & mask == network & mask
}

fn refused_v6(address: Ipv6Addr) -> Option<RefusedClass> {
    use RefusedClass::{
        Documentation, LinkLocal, Loopback, Multicast, Private, Reserved, Unspecified,
    };
    let bits = u128::from(address);
    if address.is_unspecified() {
        return Some(Unspecified);
    }
    if address.is_loopback() {
        return Some(Loopback);
    }
    // An IPv4 address carried in an IPv6 one is judged as itself.
    if let Some(v4) = address.to_ipv4_mapped() {
        return refused_v4(v4);
    }
    if in_v6(address, 0x0064_ff9b_0000_0000_0000_0000_0000_0000, 96) {
        return refused_v4(Ipv4Addr::from(bits as u32));
    }
    if in_v6(address, 0x2002_0000_0000_0000_0000_0000_0000_0000, 16) {
        return refused_v4(Ipv4Addr::from((bits >> 80) as u32));
    }
    let table: &[(u128, u32, RefusedClass)] = &[
        (0, 96, Reserved),
        (0xfc00_0000_0000_0000_0000_0000_0000_0000, 7, Private),
        (0xfe80_0000_0000_0000_0000_0000_0000_0000, 10, LinkLocal),
        (0xfec0_0000_0000_0000_0000_0000_0000_0000, 10, Reserved),
        (0xff00_0000_0000_0000_0000_0000_0000_0000, 8, Multicast),
        (0x2001_0db8_0000_0000_0000_0000_0000_0000, 32, Documentation),
        (0x3fff_0000_0000_0000_0000_0000_0000_0000, 20, Documentation),
        (0x2001_0000_0000_0000_0000_0000_0000_0000, 23, Reserved),
    ];
    if let Some((_, _, class)) = table
        .iter()
        .find(|(network, prefix, _)| in_v6(address, *network, *prefix))
    {
        return Some(*class);
    }
    // Global unicast alone, beside the forms judged above.
    if in_v6(address, 0x2000_0000_0000_0000_0000_0000_0000_0000, 3) {
        None
    } else {
        Some(Reserved)
    }
}

/// Whose process holds the end `theirs` of the connection to `ours`, as the kernel's `table` of
/// connections says; nothing where no row is that end, which this process's own end is not.
#[must_use]
pub fn owner_in(
    table: &str,
    theirs: std::net::SocketAddr,
    ours: std::net::SocketAddr,
) -> Option<u32> {
    let written = |at: std::net::SocketAddr| {
        let std::net::IpAddr::V4(ip) = at.ip() else {
            return None;
        };
        Some(format!(
            "{:08X}:{:04X}",
            u32::from_ne_bytes(ip.octets()),
            at.port()
        ))
    };
    let (theirs, ours) = (written(theirs)?, written(ours)?);
    table.lines().skip(1).find_map(|row| {
        let columns: Vec<&str> = row.split_whitespace().collect();
        let is_theirs =
            columns.get(1) == Some(&theirs.as_str()) && columns.get(2) == Some(&ours.as_str());
        is_theirs.then(|| columns.get(7)?.parse().ok()).flatten()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn class(text: &str) -> Option<RefusedClass> {
        refused(text.parse().unwrap())
    }

    #[test]
    fn every_refused_class_is_refused_in_both_families() {
        for (address, expected) in [
            ("127.0.0.1", RefusedClass::Loopback),
            ("127.255.255.254", RefusedClass::Loopback),
            ("::1", RefusedClass::Loopback),
            ("0.0.0.0", RefusedClass::Unspecified),
            ("0.1.2.3", RefusedClass::Unspecified),
            ("::", RefusedClass::Unspecified),
            ("169.254.169.254", RefusedClass::LinkLocal),
            ("169.254.0.1", RefusedClass::LinkLocal),
            ("fe80::1", RefusedClass::LinkLocal),
            ("fd00:ec2::254", RefusedClass::Private),
            ("168.63.129.16", RefusedClass::Metadata),
            ("10.0.0.1", RefusedClass::Private),
            ("172.16.0.1", RefusedClass::Private),
            ("172.31.255.255", RefusedClass::Private),
            ("192.168.1.23", RefusedClass::Private),
            ("100.64.0.1", RefusedClass::Private),
            ("100.100.100.200", RefusedClass::Private),
            ("fc00::1", RefusedClass::Private),
            ("224.0.0.1", RefusedClass::Multicast),
            ("239.255.255.250", RefusedClass::Multicast),
            ("ff02::1", RefusedClass::Multicast),
            ("255.255.255.255", RefusedClass::Broadcast),
            ("240.0.0.1", RefusedClass::Reserved),
            ("192.0.0.8", RefusedClass::Reserved),
            ("198.18.0.1", RefusedClass::Reserved),
            ("192.0.2.1", RefusedClass::Documentation),
            ("198.51.100.1", RefusedClass::Documentation),
            ("203.0.113.7", RefusedClass::Documentation),
            ("2001:db8::1", RefusedClass::Documentation),
            ("2001::1", RefusedClass::Reserved),
            ("fec0::1", RefusedClass::Reserved),
            ("::5", RefusedClass::Reserved),
            ("100::1", RefusedClass::Reserved),
            ("5f00::1", RefusedClass::Reserved),
        ] {
            assert_eq!(class(address), Some(expected), "{address}");
        }
        for endpoint in METADATA_ENDPOINTS {
            assert!(refused(endpoint).is_some(), "{endpoint}");
        }
    }

    #[test]
    fn an_ipv4_address_carried_in_ipv6_is_judged_as_itself() {
        // An IPv4 address in its IPv4-mapped form is judged as itself. NAT64's
        // well-known prefix and 6to4 carry an IPv4 address the same way.
        for refused_form in [
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
            "::ffff:0.0.0.0",
            "64:ff9b::7f00:1",
            "64:ff9b::a9fe:a9fe",
            "2002:7f00:0001::1",
            "2002:c0a8:010d::1",
        ] {
            assert!(class(refused_form).is_some(), "{refused_form}");
        }
        for allowed_form in [
            "::ffff:93.184.215.14",
            "64:ff9b::5db8:d70e",
            "2002:5db8:d70e::1",
        ] {
            assert_eq!(class(allowed_form), None, "{allowed_form}");
        }
        assert_eq!(
            canonical("::ffff:93.184.215.14".parse().unwrap()),
            "93.184.215.14".parse::<IpAddr>().unwrap()
        );
    }

    // A person's own network is what is private and nothing else: never this
    // computer's loopback, never where a cloud keeps a machine's credentials, and
    // never an address another one carries.
    #[test]
    fn a_persons_own_network_holds_no_loopback_and_no_metadata() {
        let own = |text: &str| on_own_network(text.parse().unwrap());
        for address in [
            "10.0.0.1",
            "172.17.0.2",
            "192.168.1.13",
            "100.64.0.7",
            "::ffff:192.168.1.13",
            "fd12:3456:789a::1",
        ] {
            assert!(own(address), "{address}");
        }
        for address in [
            "127.0.0.1",
            "::1",
            "0.0.0.0",
            "169.254.169.254",
            "169.254.1.1",
            "fe80::1",
            "100.100.100.200",
            "::ffff:100.100.100.200",
            "168.63.129.16",
            "fd00:ec2::254",
            "fd00:ec2::23",
            "fd20:ce::254",
            "64:ff9b::c0a8:10d",
            "2002:c0a8:010d::1",
            "93.184.215.14",
            "224.0.0.251",
        ] {
            assert!(!own(address), "{address}");
        }
    }

    // A fetch follows a remote server's URL to loopback, link-local or a
    // private network only when the integration's own URL is there; a metadata
    // endpoint's own class, multicast and the rest are never allowed.
    #[test]
    fn a_class_set_allows_only_the_integrations_own_local_classes() {
        let addr = |text: &str| text.parse::<IpAddr>().unwrap();
        assert!(ClassSet::NONE.allows(addr("93.184.215.14")));
        assert!(!ClassSet::NONE.allows(addr("127.0.0.1")));
        let loopback = ClassSet::of([addr("127.0.0.1")]);
        assert!(loopback.allows(addr("127.0.0.2")));
        assert!(loopback.allows(addr("::1")));
        assert!(!loopback.allows(addr("10.0.0.1")));
        assert!(!loopback.allows(addr("169.254.169.254")));
        let private = ClassSet::of([addr("192.168.1.23")]);
        assert!(private.allows(addr("10.1.2.3")));
        assert!(!private.allows(addr("127.0.0.1")));
        // The classes no integration can lend.
        let odd = ClassSet::of([addr("168.63.129.16"), addr("224.0.0.1"), addr("0.0.0.0")]);
        assert_eq!(odd, ClassSet::NONE);
        assert!(!odd.allows(addr("168.63.129.16")));
    }

    #[test]
    fn a_global_unicast_address_is_allowed() {
        for address in [
            "93.184.215.14",
            "1.1.1.1",
            "8.8.8.8",
            "172.32.0.1",
            "100.128.0.1",
            "2606:2800:21f:cb07:6820:80da:af6b:8b2c",
            "2a00:1450:4001:830::200e",
        ] {
            assert_eq!(class(address), None, "{address}");
        }
    }
}
