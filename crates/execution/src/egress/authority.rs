//! The host's own certificate authority, which the egress gateway signs a
//! short-lived leaf with for each connection it terminates
//! ("Termination").
//!
//! # Where it is, and where it is not
//!
//! Made once, the first time a process holding a stand-in is launched, and
//! kept in the host's state directory, `egress-authority/` there: its key in
//! `authority.key`, the base64 of its PKCS #8 encoding on one line, and its
//! certificate with what the host needs to sign under it again in
//! `authority.json`. Both are the person's alone, made `0600` in a `0700`
//! directory, written whole and renamed into place, and refused, never
//! read, when a link, another user's, or readable by anyone else, as the
//! host's accounts are (`crate::account`). Hosts on one machine sharing a
//! state directory take a lock on `authority.lock` to make it, so two never
//! make two.
//!
//! It is never put in the host's trust store, and its key never enters a
//! sandbox. What a sandbox is given is a bundle of the system's roots and
//! this authority's certificate ([`bundle`]), and only a sandbox of a
//! process holding a stand-in is given it, so only such a process trusts a
//! certificate the gateway signs.
//!
//! # Keys and lifetimes
//!
//! **Provisional** ([`AUTHORITY_VALIDITY`], [`AUTHORITY_RENEWAL`],
//! [`LEAF_VALIDITY`]): ECDSA over P-256 with SHA-256 for both, which every
//! TLS client verifies and `ring` makes in microseconds; the authority valid
//! for a year and replaced, under the same lock, once less than thirty days
//! remain, so a stolen key is useful for a bounded time; a leaf made for one
//! connection, in memory, for the one name its `CONNECT` asked, valid from
//! five minutes before it is made, for clocks a little behind, to an hour
//! after, longer than any handshake takes and no longer. A certificate's
//! validity is judged by its verifier's clock, the machine's, so it is read
//! here from the system's clock, never a test's.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use base64::Engine as _;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, SanType, SerialNumber,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::{Deserialize, Serialize};

/// The directory in the host's state directory the authority is kept in.
pub const AUTHORITY_DIRECTORY: &str = "egress-authority";

/// The authority's key: the base64 of its PKCS #8 encoding, one line.
pub const KEY_FILE: &str = "authority.key";

/// The authority's certificate and what signing under it needs.
pub const RECORD_FILE: &str = "authority.json";

/// The lock hosts take to make or replace it.
pub const LOCK_FILE: &str = "authority.lock";

/// The record's schema version.
pub const RECORD_VERSION: u32 = 1;

/// How long an authority is valid. **Provisional**: a year.
pub const AUTHORITY_VALIDITY: Duration = Duration::from_secs(365 * 24 * 60 * 60);

/// How long before its end an authority is replaced. **Provisional**: thirty
/// days, longer than any process runs, so a sandbox given the old one's
/// bundle never meets a leaf it cannot verify.
pub const AUTHORITY_RENEWAL: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// How long a leaf is valid after it is made. **Provisional**: an hour.
pub const LEAF_VALIDITY: Duration = Duration::from_secs(60 * 60);

/// How long before it is made a leaf is valid from. **Provisional**: five
/// minutes, for a verifier's clock a little behind.
pub const LEAF_BACKDATE: Duration = Duration::from_secs(5 * 60);

/// How long a host waits for another host making the authority.
/// **Provisional**: making one takes milliseconds.
pub const LOCK_WAIT: Duration = Duration::from_secs(30);

/// The common name every authority carries, with the time it was made.
const COMMON_NAME: &str = "oath egress gateway authority";

/// What `authority.json` holds: nothing secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    schema_version: u32,
    /// The subject's common name, which a leaf names as its issuer.
    common_name: String,
    /// Seconds since the epoch.
    not_before: u64,
    /// Seconds since the epoch.
    not_after: u64,
    /// The certificate, DER, base64.
    certificate: String,
}

/// One authority, ready to sign.
pub struct Authority {
    certificate: CertificateDer<'static>,
    not_after: SystemTime,
    issuer: Issuer<'static, KeyPair>,
}

impl std::fmt::Debug for Authority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Authority")
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

/// A leaf the gateway presents to one connection: its chain, the leaf
/// alone, and its key, which lives as long as the connection's TLS
/// configuration.
pub struct Leaf {
    /// The leaf's certificate.
    pub chain: Vec<CertificateDer<'static>>,
    /// Its key.
    pub key: PrivateKeyDer<'static>,
}

impl std::fmt::Debug for Leaf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Leaf").finish_non_exhaustive()
    }
}

/// What a leaf is made for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeafName {
    /// A host name, lowercase.
    Host(String),
    /// A literal address.
    Address(IpAddr),
}

impl Authority {
    /// Its certificate, which a stand-in's sandbox trusts.
    #[must_use]
    pub fn certificate(&self) -> &CertificateDer<'static> {
        &self.certificate
    }

    /// When it stops being valid.
    #[must_use]
    pub fn not_after(&self) -> SystemTime {
        self.not_after
    }

    /// A leaf for `name`, a host name or an address, signed now.
    ///
    /// # Errors
    ///
    /// Returns why it could not be made.
    pub fn leaf(&self, name: &LeafName) -> Result<Leaf, String> {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .map_err(|e| format!("a leaf's key could not be made: {e}"))?;
        let now = SystemTime::now();
        let mut params = CertificateParams::default();
        params.not_before = (now - LEAF_BACKDATE).into();
        params.not_after = (now + LEAF_VALIDITY).into();
        params.serial_number = Some(serial()?);
        let mut subject = DistinguishedName::new();
        let san = match name {
            LeafName::Host(host) => {
                subject.push(DnType::CommonName, host.as_str());
                SanType::DnsName(
                    host.as_str()
                        .try_into()
                        .map_err(|e| format!("{host} is not a name a certificate holds: {e}"))?,
                )
            }
            LeafName::Address(address) => {
                subject.push(DnType::CommonName, address.to_string());
                SanType::IpAddress(*address)
            }
        };
        params.distinguished_name = subject;
        params.subject_alt_names = vec![san];
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        let certificate = params
            .signed_by(&key, &self.issuer)
            .map_err(|e| format!("a leaf could not be signed: {e}"))?;
        Ok(Leaf {
            chain: vec![certificate.der().clone()],
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        })
    }
}

/// The host's authority, in a state directory: made at its first use, read
/// back after, replaced when near its end.
pub struct HostAuthority {
    directory: PathBuf,
    current: Mutex<Option<Arc<Authority>>>,
}

impl std::fmt::Debug for HostAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostAuthority")
            .field("directory", &self.directory)
            .finish_non_exhaustive()
    }
}

impl HostAuthority {
    /// The authority kept in the state directory `state`, under
    /// [`AUTHORITY_DIRECTORY`]. Nothing is read or made until it is used.
    #[must_use]
    pub fn in_state_directory(state: impl AsRef<Path>) -> Self {
        Self {
            directory: state.as_ref().join(AUTHORITY_DIRECTORY),
            current: Mutex::new(None),
        }
    }

    /// Where it is kept.
    #[must_use]
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    /// The authority in force: the one already read, while it has more than
    /// [`AUTHORITY_RENEWAL`] left; otherwise the one kept, read under the
    /// lock, or a new one made and kept there when none is kept or the kept
    /// one is near its end.
    ///
    /// # Errors
    ///
    /// Returns why none can be had: a directory or file that is not the
    /// person's alone, a record this build does not read, another host
    /// holding the lock past [`LOCK_WAIT`], or a key that cannot be made.
    pub fn current(&self) -> Result<Arc<Authority>, String> {
        let mut current = self
            .current
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(authority) = current.as_ref().filter(|a| fresh(a.not_after)) {
            return Ok(Arc::clone(authority));
        }
        let authority = Arc::new(self.load_or_make()?);
        *current = Some(Arc::clone(&authority));
        Ok(authority)
    }

    fn load_or_make(&self) -> Result<Authority, String> {
        let at = |e: crate::account::AccountError| e.to_string();
        crate::account::private_dir(&self.directory).map_err(at)?;
        let mode = std::os::unix::fs::MetadataExt::mode(
            &std::fs::symlink_metadata(&self.directory)
                .map_err(|e| format!("{} could not be read: {e}", self.directory.display()))?,
        );
        if mode & 0o077 != 0 {
            return Err(format!(
                "{} is open to other users; the host's authority is not kept there",
                self.directory.display()
            ));
        }
        let _lock = self.lock()?;
        if let Some(kept) = self.read()?.filter(|a| fresh(a.not_after)) {
            return Ok(kept);
        }
        let made = make()?;
        // The key first, so a record never names a certificate whose key
        // was not kept.
        crate::account::write_private(&self.directory.join(KEY_FILE), made.key.as_bytes())
            .map_err(at)?;
        crate::account::write_private(&self.directory.join(RECORD_FILE), &made.record)
            .map_err(at)?;
        Ok(made.authority)
    }

    fn lock(&self) -> Result<std::fs::File, String> {
        let path = self.directory.join(LOCK_FILE);
        let file = crate::account::open_private(&path, false).map_err(|e| e.to_string())?;
        let deadline = std::time::Instant::now() + LOCK_WAIT;
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(file),
                Err(std::fs::TryLockError::WouldBlock) => {
                    if std::time::Instant::now() >= deadline {
                        return Err(
                            "another host is making the egress gateway's authority".to_owned()
                        );
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(std::fs::TryLockError::Error(e)) => {
                    return Err(format!("{} could not be locked: {e}", path.display()));
                }
            }
        }
    }

    /// The authority kept, if both its files are.
    fn read(&self) -> Result<Option<Authority>, String> {
        let at = |e: crate::account::AccountError| e.to_string();
        let record_path = self.directory.join(RECORD_FILE);
        let (Some(record), Some(key)) = (
            crate::account::read_private(&record_path).map_err(at)?,
            crate::account::read_private(&self.directory.join(KEY_FILE)).map_err(at)?,
        ) else {
            return Ok(None);
        };
        let key = zeroize::Zeroizing::new(key);
        let malformed = |why: &str| {
            format!(
                "{} is not an authority this build reads: {why}",
                record_path.display()
            )
        };
        let record: Record =
            serde_json::from_str(&record).map_err(|e| malformed(&e.to_string()))?;
        if record.schema_version != RECORD_VERSION {
            return Err(malformed("another version's"));
        }
        let der = base64::engine::general_purpose::STANDARD
            .decode(&record.certificate)
            .map_err(|_| malformed("its certificate is not base64"))?;
        let key_der = zeroize::Zeroizing::new(
            base64::engine::general_purpose::STANDARD
                .decode(key.trim())
                .map_err(|_| malformed("its key is not base64"))?,
        );
        let key = KeyPair::from_pkcs8_der_and_sign_algo(
            &PrivatePkcs8KeyDer::from(key_der.as_slice()),
            &rcgen::PKCS_ECDSA_P256_SHA256,
        )
        .map_err(|e| malformed(&format!("its key does not read: {e}")))?;
        let params = authority_params(
            &record.common_name,
            SystemTime::UNIX_EPOCH + Duration::from_secs(record.not_before),
            SystemTime::UNIX_EPOCH + Duration::from_secs(record.not_after),
        );
        Ok(Some(Authority {
            certificate: CertificateDer::from(der),
            not_after: SystemTime::UNIX_EPOCH + Duration::from_secs(record.not_after),
            issuer: Issuer::new(params, key),
        }))
    }
}

/// Whether an authority ending at `not_after` has more than
/// [`AUTHORITY_RENEWAL`] left.
fn fresh(not_after: SystemTime) -> bool {
    not_after
        .duration_since(SystemTime::now())
        .is_ok_and(|left| left > AUTHORITY_RENEWAL)
}

/// The parameters an authority is made with, and signed under after: the
/// same subject, key usages and key identifier, so a leaf signed by an
/// authority read back names exactly the certificate kept.
fn authority_params(
    common_name: &str,
    not_before: SystemTime,
    not_after: SystemTime,
) -> CertificateParams {
    let mut params = CertificateParams::default();
    let mut subject = DistinguishedName::new();
    subject.push(DnType::CommonName, common_name);
    subject.push(DnType::OrganizationName, "oath-agent");
    params.distinguished_name = subject;
    params.not_before = not_before.into();
    params.not_after = not_after.into();
    // No intermediate below it: it signs leaves alone.
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params
}

struct Made {
    authority: Authority,
    key: zeroize::Zeroizing<String>,
    record: Vec<u8>,
}

/// A new authority, valid from now for [`AUTHORITY_VALIDITY`].
fn make() -> Result<Made, String> {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|e| format!("the authority's key could not be made: {e}"))?;
    let seconds = |t: SystemTime| {
        t.duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    };
    // Whole seconds, so the record names exactly what was signed.
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(seconds(SystemTime::now()));
    let not_after = now + AUTHORITY_VALIDITY;
    let common_name = format!("{COMMON_NAME} {}", seconds(now));
    let mut params = authority_params(&common_name, now, not_after);
    params.serial_number = Some(serial()?);
    let certificate = params
        .self_signed(&key)
        .map_err(|e| format!("the authority could not be signed: {e}"))?;
    let record = serde_json::to_vec_pretty(&Record {
        schema_version: RECORD_VERSION,
        common_name,
        not_before: seconds(now),
        not_after: seconds(not_after),
        certificate: base64::engine::general_purpose::STANDARD.encode(certificate.der()),
    })
    .map_err(|e| e.to_string())?;
    let encoded = zeroize::Zeroizing::new(key.serialize_der());
    let key_text = zeroize::Zeroizing::new(format!(
        "{}\n",
        base64::engine::general_purpose::STANDARD.encode(encoded.as_slice())
    ));
    let der = certificate.der().clone();
    Ok(Made {
        authority: Authority {
            certificate: der,
            not_after,
            issuer: Issuer::new(params, key),
        },
        key: key_text,
        record,
    })
}

/// A positive serial number of 16 random bytes (RFC 5280).
fn serial() -> Result<SerialNumber, String> {
    let mut bytes = [0u8; 16];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes)
        .map_err(|_| "the system's random source failed".to_owned())?;
    bytes[0] &= 0x7f;
    bytes[0] |= 0x01;
    Ok(SerialNumber::from_slice(&bytes))
}

/// A certificate in PEM's armour.
#[must_use]
pub fn certificate_pem(der: &[u8]) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in encoded.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap_or_default());
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

/// The bundle a stand-in's sandbox trusts: `roots`, the system's, then
/// `authority`'s certificate, each in PEM's armour, and nothing else.
#[must_use]
pub fn bundle(roots: &[CertificateDer<'_>], authority: &CertificateDer<'_>) -> String {
    let mut out = String::new();
    for root in roots {
        out.push_str(&certificate_pem(root));
    }
    out.push_str("# The oath egress gateway's authority, trusted by this sandbox alone.\n");
    out.push_str(&certificate_pem(authority));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    // The key is the person's alone, made once and read back, and the authority
    // it signs under is the one kept.
    #[test]
    fn the_authority_is_made_once_its_key_0600_and_read_back_the_same() {
        let state = tempfile::tempdir().unwrap();
        let first = HostAuthority::in_state_directory(state.path());
        let made = first.current().unwrap();
        let dir = state.path().join(AUTHORITY_DIRECTORY);
        let mode = |name: &str| {
            std::fs::metadata(dir.join(name))
                .unwrap()
                .permissions()
                .mode()
                & 0o777
        };
        assert_eq!(mode(KEY_FILE), 0o600);
        assert_eq!(mode(RECORD_FILE), 0o600);
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let key = std::fs::read(dir.join(KEY_FILE)).unwrap();
        // Another host on the same state directory reads the same one.
        let second = HostAuthority::in_state_directory(state.path());
        let read = second.current().unwrap();
        assert_eq!(read.certificate(), made.certificate());
        assert_eq!(std::fs::read(dir.join(KEY_FILE)).unwrap(), key);
        // A leaf signed by the one read back, for a name and an address.
        let leaf = read
            .leaf(&LeafName::Host("api.example.com".into()))
            .unwrap();
        assert_eq!(leaf.chain.len(), 1);
        let leaf = read
            .leaf(&LeafName::Address("203.0.113.7".parse().unwrap()))
            .unwrap();
        assert_eq!(leaf.chain.len(), 1);
    }

    // Hosts sharing a state directory make one authority, never two, however
    // they race.
    #[test]
    fn hosts_racing_on_one_state_directory_make_one_authority() {
        let state = tempfile::tempdir().unwrap();
        let path = state.path().to_owned();
        let barrier = Arc::new(std::sync::Barrier::new(8));
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let (path, barrier) = (path.clone(), Arc::clone(&barrier));
                std::thread::spawn(move || {
                    let host = HostAuthority::in_state_directory(&path);
                    barrier.wait();
                    host.current().unwrap().certificate().to_vec()
                })
            })
            .collect();
        let made: Vec<Vec<u8>> = threads.into_iter().map(|t| t.join().unwrap()).collect();
        assert!(made.windows(2).all(|w| w[0] == w[1]), "one authority");
    }

    // A key a link points at, or one others may read, is refused, never read.
    #[test]
    fn a_key_that_is_not_the_persons_alone_is_refused() {
        let state = tempfile::tempdir().unwrap();
        HostAuthority::in_state_directory(state.path())
            .current()
            .unwrap();
        let key = state.path().join(AUTHORITY_DIRECTORY).join(KEY_FILE);
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            HostAuthority::in_state_directory(state.path())
                .current()
                .is_err()
        );
        std::fs::remove_file(&key).unwrap();
        let elsewhere = state.path().join("elsewhere");
        std::fs::write(&elsewhere, b"x").unwrap();
        std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &key).unwrap();
        assert!(
            HostAuthority::in_state_directory(state.path())
                .current()
                .is_err()
        );
    }

    // What a sandbox is given holds certificates alone, never the authority's
    // key.
    #[test]
    fn a_bundle_holds_the_roots_and_the_authority_and_never_the_key() {
        let state = tempfile::tempdir().unwrap();
        let authority = HostAuthority::in_state_directory(state.path())
            .current()
            .unwrap();
        let root = CertificateDer::from(vec![1u8, 2, 3]);
        let text = bundle(&[root], authority.certificate());
        assert_eq!(text.matches("-----BEGIN CERTIFICATE-----").count(), 2);
        let key =
            std::fs::read_to_string(state.path().join(AUTHORITY_DIRECTORY).join(KEY_FILE)).unwrap();
        let key = key.trim();
        assert!(!text.contains(key));
        assert!(!text.contains(&key[..32]));
    }
}
