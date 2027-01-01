//! Where a sandboxed process may connect, and what the egress gateway
//! records of it.
//!
//! A [`NetworkDestination`] is one typed matcher, never a free pattern: a host
//! name exactly, every name below a domain, or a range of literal addresses, each
//! with a port. One type serves the three places a destination is written: a
//! `Network` resource scope, a sandbox spec's `GATEWAY` policy, and a
//! `process:<name>` credential binding's `destinations`, so a destination a
//! person approved, a spec recorded and a binding declared are compared as the
//! same value.
//!
//! Nothing here connects, resolves or checks an address class. The gateway
//! that does is `oath-execution`'s; this module is the record and the pure rule
//! of which destination covers which.
//!
//! # A wildcard on a public suffix
//!
//! `*.github.io:443` would reach every site anyone may register beneath
//! `github.io`, so a wildcard whose domain is itself a public suffix, by the
//! vendored list ([`crate::public_suffix`]), is refused wherever a
//! destination is parsed from what a person, a configuration or a manifest
//! wrote: [`NetworkDestination::from_str`] refuses it, naming the suffix. A name
//! beneath one, `example.github.io:443`, and a wildcard one label further down,
//! `*.example.co.uk:443`, are not refused.
//!
//! One stored before such wildcards were refused still decodes, so a grant, a
//! rule, a spec or an event naming it reads back as it was recorded; but it
//! covers nothing and nothing covers it ([`NetworkDestination::covers`]), so
//! no grant, rule, gateway or binding honours it, and a scope naming one is
//! judged unreadable as a whole
//! ([`crate::capability::ResourceScope::contains`]).

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::DomainError;

/// The longest host name, in bytes (RFC 1035).
pub const MAX_HOST_NAME_BYTES: usize = 253;

/// The longest label of a host name, in bytes (RFC 1035).
pub const MAX_LABEL_BYTES: usize = 63;

/// A host name in its one canonical form: lowercase letters, digits and
/// hyphens in dot-separated labels, with no trailing dot.
///
/// **Provisional**: a name has at least two labels, since a single-label name
/// is resolved through the host's search domains, so what it names would be the
/// host's configuration rather than the grant; but for a machine of a person's
/// own network, asked for with the address it is at
/// ([`Self::on_own_network`]). And its last label is not all
/// digits, so a name is never read as an address. An underscore is refused,
/// since no host a process connects to needs one. Only the canonical form
/// decodes, so a stored destination serializes back to the bytes it was stored
/// as.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HostName(String);

impl HostName {
    /// A name already in canonical form.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Malformed`] for anything else, an uppercase
    /// letter included: [`NetworkDestination::from_str`] lowercases what a
    /// person wrote before it gets here.
    pub fn new(name: &str) -> Result<Self, DomainError> {
        let name = Self::on_own_network(name)?;
        if name.0.contains('.') {
            Ok(name)
        } else {
            Err(DomainError::Malformed {
                field: "network_destination.host",
                reason: "a host name has at least two labels, since a single label is resolved \
                         through the host's search domains",
            })
        }
    }

    /// The same, or a name of one label, as machines at home are often called:
    /// `nas`. Only for one whose address is asked for with it, so that it is the
    /// address and not the host's search domains that says where it is.
    ///
    /// # Errors
    ///
    /// As [`Self::new`], but for the number of labels.
    pub fn on_own_network(name: &str) -> Result<Self, DomainError> {
        let malformed = |reason| DomainError::Malformed {
            field: "network_destination.host",
            reason,
        };
        if name.is_empty() || name.len() > MAX_HOST_NAME_BYTES {
            return Err(malformed("a host name is 1 to 253 bytes"));
        }
        let labels: Vec<&str> = name.split('.').collect();
        for label in &labels {
            if label.is_empty()
                || label.len() > MAX_LABEL_BYTES
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                return Err(malformed(
                    "each label is 1 to 63 lowercase letters, digits and inner hyphens",
                ));
            }
        }
        if labels
            .last()
            .is_some_and(|last| last.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err(malformed(
                "a host name's last label is not all digits, so it is never an address",
            ));
        }
        Ok(Self(name.to_owned()))
    }

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether the name is a public suffix by the vendored list,
    /// [`crate::public_suffix::is_public_suffix`]: `co.uk`, `github.io`.
    #[must_use]
    pub fn is_public_suffix(&self) -> bool {
        crate::public_suffix::is_public_suffix(&self.0)
    }

    /// Whether `self` is `domain` itself or a name below it.
    fn is_within(&self, domain: &Self) -> bool {
        self.0 == domain.0
            || (self.0.len() > domain.0.len()
                && self.0.ends_with(domain.0.as_str())
                && self.0.as_bytes()[self.0.len() - domain.0.len() - 1] == b'.')
    }
}

impl fmt::Display for HostName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for HostName {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for HostName {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        // A stored name of one label was asked for on a person's own network.
        let raw = String::deserialize(d)?;
        Self::on_own_network(&raw).map_err(serde::de::Error::custom)
    }
}

#[cfg(feature = "schemars")]
impl schemars::JsonSchema for HostName {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("HostName")
    }
    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "description": "A host name in canonical form: lowercase labels, at least two but for a machine of a person's own network, no trailing dot.",
        })
    }
}

/// A range of literal addresses: an address and a prefix length, the
/// address's bits past the prefix all zero.
///
/// One canonical text form, `address/prefix`, the address as the standard
/// library writes it, so a stored range serializes back to its own bytes.
/// One address is a range of one, `/32` or `/128`. An IPv4-mapped IPv6 range
/// is refused, so an IPv4 range has one spelling (**Provisional**).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AddressRange {
    address: IpAddr,
    prefix: u8,
}

impl AddressRange {
    /// The range of `prefix` bits at `address`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Malformed`] for a prefix longer than the
    /// address, an address with bits set past the prefix, or an IPv4-mapped
    /// IPv6 address.
    pub fn new(address: IpAddr, prefix: u8) -> Result<Self, DomainError> {
        let malformed = |reason| DomainError::Malformed {
            field: "network_destination.range",
            reason,
        };
        let width = match address {
            IpAddr::V4(_) => 32,
            IpAddr::V6(v6) => {
                if v6.to_ipv4_mapped().is_some() {
                    return Err(malformed(
                        "an IPv4 range is written as IPv4, never as a mapped IPv6 address",
                    ));
                }
                128
            }
        };
        if prefix > width {
            return Err(malformed("a prefix is no longer than its address"));
        }
        if Self::masked(address, prefix) != address {
            return Err(malformed(
                "a range's address has no bits set past its prefix",
            ));
        }
        Ok(Self { address, prefix })
    }

    /// The range's first address.
    #[must_use]
    pub const fn address(&self) -> IpAddr {
        self.address
    }

    /// Its prefix length.
    #[must_use]
    pub const fn prefix(&self) -> u8 {
        self.prefix
    }

    /// Whether `address` lies in this range.
    #[must_use]
    pub fn contains_address(&self, address: IpAddr) -> bool {
        match (self.address, address) {
            (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_)) => {
                Self::masked(address, self.prefix) == self.address
            }
            _ => false,
        }
    }

    /// Whether every address of `other` lies in this range.
    #[must_use]
    pub fn contains_range(&self, other: &Self) -> bool {
        other.prefix >= self.prefix && self.contains_address(other.address)
    }

    /// Whether the whole range is one a person's own network is made of. Each
    /// address of it is judged again as it is reached
    /// ([`crate::address::on_own_network`]), so a cloud's endpoint inside one is
    /// refused still.
    #[must_use]
    pub fn on_own_network(&self) -> bool {
        const OWN: [([u8; 4], u8); 4] = [
            ([10, 0, 0, 0], 8),
            ([172, 16, 0, 0], 12),
            ([192, 168, 0, 0], 16),
            ([100, 64, 0, 0], 10),
        ];
        let unique_local = Self {
            address: IpAddr::V6(std::net::Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0)),
            prefix: 7,
        };
        OWN.iter()
            .map(|(address, prefix)| Self {
                address: IpAddr::from(*address),
                prefix: *prefix,
            })
            .chain([unique_local])
            .any(|own| own.contains_range(self))
    }

    fn masked(address: IpAddr, prefix: u8) -> IpAddr {
        match address {
            IpAddr::V4(v4) => {
                let bits = u32::from(v4);
                let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
                IpAddr::V4((bits & mask).into())
            }
            IpAddr::V6(v6) => {
                let bits = u128::from(v6);
                let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
                IpAddr::V6((bits & mask).into())
            }
        }
    }
}

impl fmt::Display for AddressRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.prefix)
    }
}

impl FromStr for AddressRange {
    type Err = DomainError;

    /// The canonical form, `address/prefix`, and nothing else.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let malformed = DomainError::Malformed {
            field: "network_destination.range",
            reason: "a range is written address/prefix",
        };
        let (address, prefix) = s.split_once('/').ok_or_else(|| malformed.clone())?;
        let address: IpAddr = address.parse().map_err(|_| malformed.clone())?;
        if !prefix.bytes().all(|b| b.is_ascii_digit()) || prefix.len() > 3 || prefix.is_empty() {
            return Err(malformed);
        }
        let prefix: u8 = prefix.parse().map_err(|_| malformed.clone())?;
        let range = Self::new(address, prefix)?;
        if range.to_string() != s {
            return Err(malformed);
        }
        Ok(range)
    }
}

impl Serialize for AddressRange {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for AddressRange {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(d)?;
        raw.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(feature = "schemars")]
impl schemars::JsonSchema for AddressRange {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("AddressRange")
    }
    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "description": "A range of literal addresses, `address/prefix`, e.g. `203.0.113.0/24`.",
        })
    }
}

/// Where a process may connect through the egress gateway, with the port.
/// Closed in its kinds.
///
/// Its text form is the one a person writes and a reader sees:
/// `crates.io:443`, `*.example.com:443`, `203.0.113.0/24:443`,
/// `[2001:db8::/32]:443`, and a single address without its prefix,
/// `203.0.113.7:443`. Stored and recorded as its typed form, tagged by
/// `kind`.
///
/// The text form refuses a wildcard on a public suffix; the typed form
/// still decodes one, since a record or an event written before the text form
/// refused it may hold it and must read back as it was written. What reads one
/// honours nothing by it: [`NetworkDestination::covers`] says it covers
/// nothing.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind", deny_unknown_fields)]
pub enum NetworkDestination {
    /// One host name, exactly.
    Host {
        /// The name.
        host: HostName,
        /// The port.
        port: Port,
    },
    /// Every host name below a domain, written `*.<suffix>`; not the domain
    /// itself, which is a [`NetworkDestination::Host`] of its own.
    HostSuffix {
        /// The domain the names lie below.
        suffix: HostName,
        /// The port.
        port: Port,
    },
    /// A literal address within a range, for a process that connects to an
    /// address rather than a name. Never covered by a name, nor a name by
    /// it: a name is resolved by the gateway alone.
    AddressRange {
        /// The range.
        range: AddressRange,
        /// The port.
        port: Port,
    },
}

/// A TCP port a destination names: 1 to 65535, never 0, which names no
/// port a process can connect to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(transparent)]
pub struct Port(u16);

impl Port {
    /// The port numbered `port`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Malformed`] for 0.
    pub fn new(port: u16) -> Result<Self, DomainError> {
        if port == 0 {
            return Err(DomainError::Malformed {
                field: "network_destination.port",
                reason: "a port is 1 to 65535",
            });
        }
        Ok(Self(port))
    }

    /// Its number.
    #[must_use]
    pub const fn get(self) -> u16 {
        self.0
    }
}

impl<'de> Deserialize<'de> for Port {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Self::new(u16::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

impl NetworkDestination {
    /// The port it names.
    #[must_use]
    pub const fn port(&self) -> Port {
        match self {
            Self::Host { port, .. }
            | Self::HostSuffix { port, .. }
            | Self::AddressRange { port, .. } => *port,
        }
    }

    /// The public suffix this destination is a wildcard on, if it is one:
    /// `github.io` for `*.github.io:443`, never for `example.github.io:443`
    /// or `*.example.co.uk:443`. Refused wherever a destination is parsed; one
    /// stored before that refusal existed covers nothing.
    #[must_use]
    pub fn public_suffix_wildcard(&self) -> Option<&HostName> {
        match self {
            Self::HostSuffix { suffix, .. } if suffix.is_public_suffix() => Some(suffix),
            _ => None,
        }
    }

    /// Whether a grant or binding naming `self` covers a request for
    /// `requested`.
    ///
    /// The port must be the same. A name covers itself; a suffix covers each
    /// name below it and each narrower suffix, never the domain itself; a
    /// range covers each range within it. A name never covers an address nor
    /// an address a name, whatever the name resolves to: resolution is the
    /// gateway's, at connection, and a grant is not widened by it.
    ///
    /// A wildcard on a public suffix covers nothing and is covered by
    /// nothing: one a grant, a spec or a binding stored before it was refused
    /// is never honoured, and one asked for is never answered.
    #[must_use]
    pub fn covers(&self, requested: &Self) -> bool {
        if self.port() != requested.port() {
            return false;
        }
        if self.public_suffix_wildcard().is_some() || requested.public_suffix_wildcard().is_some() {
            return false;
        }
        match (self, requested) {
            (Self::Host { host: granted, .. }, Self::Host { host: asked, .. }) => granted == asked,
            (Self::HostSuffix { suffix, .. }, Self::Host { host: asked, .. }) => {
                asked != suffix && asked.is_within(suffix)
            }
            (Self::HostSuffix { suffix, .. }, Self::HostSuffix { suffix: asked, .. }) => {
                asked.is_within(suffix)
            }
            (Self::AddressRange { range, .. }, Self::AddressRange { range: asked, .. }) => {
                range.contains_range(asked)
            }
            _ => false,
        }
    }
}

impl fmt::Display for NetworkDestination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Host { host, port } => write!(f, "{host}:{}", port.get()),
            Self::HostSuffix { suffix, port } => write!(f, "*.{suffix}:{}", port.get()),
            Self::AddressRange { range, port } => {
                let full = matches!(
                    (range.address(), range.prefix()),
                    (IpAddr::V4(_), 32) | (IpAddr::V6(_), 128)
                );
                match (range.address(), full) {
                    (IpAddr::V4(address), true) => write!(f, "{address}:{}", port.get()),
                    (IpAddr::V4(_), false) => write!(f, "{range}:{}", port.get()),
                    (IpAddr::V6(address), true) => write!(f, "[{address}]:{}", port.get()),
                    (IpAddr::V6(_), false) => write!(f, "[{range}]:{}", port.get()),
                }
            }
        }
    }
}

impl FromStr for NetworkDestination {
    type Err = DomainError;

    /// The text form a person writes, lowercased first. An IPv6 address or
    /// range is bracketed, as in a URL.
    ///
    /// A wildcard on a public suffix is refused, naming the suffix and why,
    /// as [`DomainError::WildcardOnPublicSuffix`].
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::read(s, HostName::new)
    }
}

impl NetworkDestination {
    /// The text form of a machine of a person's own network, or of addresses on
    /// it: as any destination's, but that its name may be of one label
    /// ([`HostName::on_own_network`]).
    ///
    /// # Errors
    ///
    /// As any destination's.
    pub fn on_own_network(s: &str) -> Result<Self, DomainError> {
        Self::read(s, HostName::on_own_network)
    }

    fn read(
        s: &str,
        host: impl Fn(&str) -> Result<HostName, DomainError>,
    ) -> Result<Self, DomainError> {
        let malformed = DomainError::Malformed {
            field: "network_destination",
            reason: "a destination is host:port, *.domain:port, address:port, \
                     address/prefix:port, or a bracketed IPv6 form",
        };
        let text = s.trim().to_ascii_lowercase();
        let (target, port, bracketed) = if let Some(rest) = text.strip_prefix('[') {
            let (inner, port) = rest.split_once("]:").ok_or_else(|| malformed.clone())?;
            (inner.to_owned(), port.to_owned(), true)
        } else {
            let (target, port) = text.rsplit_once(':').ok_or_else(|| malformed.clone())?;
            if target.contains(':') {
                return Err(malformed);
            }
            (target.to_owned(), port.to_owned(), false)
        };
        if port.is_empty() || port.len() > 5 || !port.bytes().all(|b| b.is_ascii_digit()) {
            return Err(malformed);
        }
        let port = Port::new(port.parse().map_err(|_| malformed.clone())?)?;
        let literal = |text: &str| -> Result<AddressRange, DomainError> {
            if text.contains('/') {
                text.parse()
            } else {
                let address: IpAddr = text.parse().map_err(|_| malformed.clone())?;
                let prefix = if address.is_ipv4() { 32 } else { 128 };
                AddressRange::new(address, prefix)
            }
        };
        if bracketed {
            let range = literal(&target)?;
            if range.address().is_ipv4() {
                return Err(malformed);
            }
            return Ok(Self::AddressRange { range, port });
        }
        let address_like = target.contains('/') || target.parse::<IpAddr>().is_ok();
        if address_like {
            let range = literal(&target)?;
            if range.address().is_ipv6() {
                return Err(malformed);
            }
            return Ok(Self::AddressRange { range, port });
        }
        if let Some(suffix) = target.strip_prefix("*.") {
            let suffix = HostName::new(suffix)?;
            if suffix.is_public_suffix() {
                return Err(DomainError::WildcardOnPublicSuffix {
                    suffix: suffix.to_string(),
                });
            }
            return Ok(Self::HostSuffix { suffix, port });
        }
        Ok(Self::Host {
            host: host(&target)?,
            port,
        })
    }
}

/// Why the egress gateway refused a connection, as `egress.denied` records
/// it. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EgressDenialReason {
    /// No `network.connect` the process holds covers the destination.
    NotGranted,
    /// The name resolved to, or the literal named, an address of a refused
    /// class: loopback, unspecified, link-local and the metadata endpoints,
    /// private, multicast, broadcast or reserved.
    AddressRefused,
    /// The gateway's resolver found no address for the name.
    NotResolved,
    /// The request was not one the gateway serves: anything but `CONNECT`
    /// or an absolute-form HTTP/1.1 request.
    ProtocolRefused,
    /// A limit of the process's egress was reached: connections at once, new
    /// connections a minute, or bytes either way.
    LimitReached,
    /// A stand-in was sent somewhere other than where its binding's form
    /// puts the credential at one of its binding's destinations: another
    /// destination, plain HTTP, a URL, a body, or another header.
    StandInElsewhere,
    /// A stand-in was sent after its binding was revoked, or no longer
    /// covers the destination, or after the process's `secrets.use` for it
    /// ended: the gateway stops swapping at once.
    StandInRevoked,
    /// A server the gateway terminates TLS for did not present a
    /// certificate the system's roots verify for the name asked.
    ServerNotVerified,
    /// A rule denies the place, to a process whose way out is open to any site or
    /// any machine and which nobody was asked about it for.
    DeniedByRule,
}

/// What a server of its person's editor may reach beyond itself, which they said as they let it run: any
/// site, any machine of their own network, or neither. Never this computer itself, by whatever address.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct OpenNetwork {
    /// Any host at a public address that is none of its person's own network's.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub web: bool,
    /// Any machine of its person's own network.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub own_network: bool,
}

impl OpenNetwork {
    /// Whether it reaches nothing.
    #[must_use]
    pub const fn is_shut(self) -> bool {
        !self.web && !self.own_network
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dest(text: &str) -> NetworkDestination {
        text.parse().unwrap()
    }

    #[test]
    fn each_text_form_reads_as_its_kind_and_writes_back_the_same() {
        // A host exactly, a `*.` suffix, or an address range for a literal
        // address, each with a port.
        for (text, kind) in [
            ("crates.io:443", "HOST"),
            ("*.example.com:443", "HOST_SUFFIX"),
            ("203.0.113.0/24:443", "ADDRESS_RANGE"),
            ("203.0.113.7:8080", "ADDRESS_RANGE"),
            ("[2001:db8::/32]:443", "ADDRESS_RANGE"),
            ("[2001:db8::1]:443", "ADDRESS_RANGE"),
        ] {
            let read = dest(text);
            assert_eq!(read.to_string(), text);
            let json = serde_json::to_value(&read).unwrap();
            assert_eq!(json["kind"], kind, "{text}");
            let back: NetworkDestination = serde_json::from_value(json).unwrap();
            assert_eq!(back, read);
        }
        assert_eq!(dest("Crates.IO:443").to_string(), "crates.io:443");
    }

    #[test]
    fn a_destination_that_could_name_more_than_it_says_is_refused() {
        // Each is refused: a single label resolves through the host's search
        // domains, `*.com` is a whole top-level domain, a port of 0 or none
        // names nothing, an IPv6 literal unbracketed is ambiguous, and a range
        // with host bits set is not canonical.
        for text in [
            "localhost:443",
            "*.com:443",
            "crates.io",
            "crates.io:0",
            "crates.io:65536",
            "2001:db8::1:443",
            "203.0.113.7/24:443",
            "[::ffff:10.0.0.0/104]:443",
            "[203.0.113.7]:443",
            "*.*.example.com:443",
            "ex_ample.com:443",
            "-bad.example.com:443",
            "example.123:443",
            "*.203.0.113.0/24:443",
            "",
        ] {
            assert!(text.parse::<NetworkDestination>().is_err(), "{text}");
        }
    }

    #[test]
    fn only_the_canonical_form_decodes_so_a_stored_destination_keeps_its_bytes() {
        // The spec digest is over the spec's serialization, so a stored
        // destination must serialize back to the bytes it was stored as. A form
        // the encoder would write differently does not decode.
        for json in [
            r#"{"kind":"HOST","host":"Crates.io","port":443}"#,
            r#"{"kind":"ADDRESS_RANGE","range":"2001:0db8::/32","port":443}"#,
            r#"{"kind":"ADDRESS_RANGE","range":"203.0.113.0/024","port":443}"#,
            r#"{"kind":"HOST","host":"crates.io","port":0}"#,
            r#"{"kind":"HOST","host":"crates.io","port":443,"extra":1}"#,
            r#"{"kind":"ANYWHERE","port":443}"#,
        ] {
            assert!(
                serde_json::from_str::<NetworkDestination>(json).is_err(),
                "{json}"
            );
        }
        let good = r#"{"kind":"HOST_SUFFIX","suffix":"example.com","port":443}"#;
        let read: NetworkDestination = serde_json::from_str(good).unwrap();
        assert_eq!(serde_json::to_string(&read).unwrap(), good);
    }

    #[test]
    fn a_destination_covers_only_what_lies_within_it_on_the_same_port() {
        // Attenuation: a narrower request is covered, a wider one or another
        // port never is, and a suffix does not cover its own domain.
        let suffix = dest("*.example.com:443");
        assert!(suffix.covers(&dest("api.example.com:443")));
        assert!(suffix.covers(&dest("a.b.example.com:443")));
        assert!(suffix.covers(&dest("*.api.example.com:443")));
        assert!(suffix.covers(&suffix));
        assert!(!suffix.covers(&dest("example.com:443")));
        assert!(!suffix.covers(&dest("badexample.com:443")));
        assert!(!suffix.covers(&dest("api.example.com:80")));
        assert!(!dest("api.example.com:443").covers(&suffix));

        let host = dest("crates.io:443");
        assert!(host.covers(&host));
        assert!(!host.covers(&dest("static.crates.io:443")));

        let range = dest("203.0.113.0/24:443");
        assert!(range.covers(&dest("203.0.113.7:443")));
        assert!(range.covers(&dest("203.0.113.128/25:443")));
        assert!(!range.covers(&dest("203.0.112.0/23:443")));
        assert!(!range.covers(&dest("203.0.114.1:443")));
        assert!(!dest("[2001:db8::/32]:443").covers(&dest("203.0.113.7:443")));
        assert!(dest("[2001:db8::/32]:443").covers(&dest("[2001:db8::1]:443")));
    }

    // A wildcard on a public suffix, of the list's ICANN section or of its
    // private one, is refused, the refusal naming the suffix and why; so is one
    // on a name the list's wildcard rule makes a suffix, in any case and in
    // either form of an internationalized name. A host beneath one, a wildcard
    // one label further down, a wildcard an exception rule frees, and a public
    // suffix named exactly, are not.
    #[test]
    fn a_wildcard_on_a_public_suffix_is_refused_naming_the_suffix() {
        for (text, suffix) in [
            ("*.co.uk:443", "co.uk"),
            ("*.github.io:443", "github.io"),
            ("*.s3.amazonaws.com:443", "s3.amazonaws.com"),
            ("*.GitHub.IO:443", "github.io"),
            ("*.anything.ck:443", "anything.ck"),
            ("*.xn--55qx5d.cn:443", "xn--55qx5d.cn"),
        ] {
            let refused = text.parse::<NetworkDestination>().unwrap_err();
            assert_eq!(
                refused,
                DomainError::WildcardOnPublicSuffix {
                    suffix: suffix.into()
                },
                "{text}"
            );
            let said = refused.to_string();
            assert!(
                said.starts_with(&format!(
                    "*.{suffix} would reach any site anyone can register beneath {suffix}, \
                     which is a public suffix"
                )),
                "{said}"
            );
        }
        for text in [
            "*.example.co.uk:443",
            "example.github.io:443",
            "*.example.github.io:443",
            "bucket.s3.amazonaws.com:443",
            "*.www.ck:443",
            "co.uk:443",
            "github.io:443",
        ] {
            assert!(text.parse::<NetworkDestination>().is_ok(), "{text}");
        }
    }

    // A wildcard on a public suffix stored before such wildcards were refused
    // still decodes to the bytes it was stored as, and is never honoured: it
    // covers nothing, itself included, and nothing covers it, not even a wider
    // wildcard the list does not make a suffix.
    #[test]
    fn a_stored_wildcard_on_a_public_suffix_decodes_and_covers_nothing() {
        let json = r#"{"kind":"HOST_SUFFIX","suffix":"github.io","port":443}"#;
        let stored: NetworkDestination = serde_json::from_str(json).unwrap();
        assert_eq!(serde_json::to_string(&stored).unwrap(), json);
        assert_eq!(
            stored.public_suffix_wildcard().map(HostName::as_str),
            Some("github.io")
        );
        assert!(!stored.covers(&dest("example.github.io:443")));
        assert!(!stored.covers(&dest("*.example.github.io:443")));
        assert!(!stored.covers(&stored));

        let bucket: NetworkDestination = serde_json::from_str(
            r#"{"kind":"HOST_SUFFIX","suffix":"s3.amazonaws.com","port":443}"#,
        )
        .unwrap();
        let wider = dest("*.amazonaws.com:443");
        assert_eq!(wider.public_suffix_wildcard(), None);
        assert!(!wider.covers(&bucket));
        assert!(wider.covers(&dest("bucket.s3.amazonaws.com:443")));
        assert_eq!(dest("*.example.co.uk:443").public_suffix_wildcard(), None);
        assert_eq!(dest("example.github.io:443").public_suffix_wildcard(), None);
    }

    #[test]
    fn a_name_never_covers_an_address_nor_an_address_a_name() {
        // The gateway resolves a name only for a destination granted by name,
        // and connects to the address it checked; a grant is never widened by
        // what a name resolves to.
        assert!(!dest("crates.io:443").covers(&dest("203.0.113.7:443")));
        assert!(!dest("0.0.0.0/0:443").covers(&dest("crates.io:443")));
        assert!(!dest("*.example.com:443").covers(&dest("203.0.113.7:443")));
    }

    #[test]
    fn the_whole_address_space_is_a_range_and_contains_every_address_of_its_family() {
        let all: AddressRange = "0.0.0.0/0".parse().unwrap();
        assert!(all.contains_address("198.51.100.1".parse().unwrap()));
        assert!(!all.contains_address("::1".parse().unwrap()));
        let all6: AddressRange = "::/0".parse().unwrap();
        assert!(all6.contains_address("2001:db8::1".parse().unwrap()));
    }
}
