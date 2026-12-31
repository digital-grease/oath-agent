//! The sites a person signed in to for their agents.
//!
//! They sign in themselves, in a window of their own with nobody else at it, and what the site
//! then keeps of them is kept here as any sign-in is: sealed in a file, its key in their keyring. A
//! browser of an agent's is given it at their word, one browser at a time, since a site that
//! gives a new sign-in for each old one would end both of two; and what the site gave it instead
//! meanwhile is kept in its place.

use std::sync::Arc;
use std::time::Duration;

use oath_browser::keeps::Keeps;
use oath_core::time::Timestamp;
use oath_execution::account::{
    SignInKind, SignInLock, SignInRecord, SignInStore, StateDirectory, StoreError, TokenPlace,
};
use oath_execution::capability::browser::Site;
use oath_execution::credential::{Secret, SecretServiceKeyring};
use serde::{Deserialize, Serialize};

/// Sites' sign-ins: `sites/`, and `site:<name>` in the keyring.
pub const SITE_SIGN_INS: SignInKind = SignInKind {
    directory: "sites",
    keyring_prefix: "site",
    valid_name: valid_file_name,
    sealed: true,
};

/// The version of a record this build writes and reads.
const VERSION: u32 = 1;

/// The name a site's sign-in is kept under: no host's name has either sign put in place of the
/// two a file's name is not to have here.
fn file_name(site: &str) -> String {
    site.replace('.', "_").replace(':', "+")
}

fn valid_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 230
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_+".contains(&b))
}

/// What is known of a sign-in to a site, none of it secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedInSite {
    schema_version: u32,
    name: String,
    /// The site, as its owner registered it: `example.com`.
    pub site: String,
    /// The sites it signs its person in through, whose own sign-in is kept with it at their word.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub with: Vec<String>,
    /// Where the machines of their own network among these were, each with its port, as they signed
    /// in: `nas.local:5001`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub machines: Vec<String>,
    /// The names what it keeps is sent to, each beginning with a dot where it is to all below it.
    pub reaches: Vec<String>,
    /// When they signed in.
    pub signed_in_at: Timestamp,
    /// When a browser last kept what the site gave it since.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renewed_at: Option<Timestamp>,
    tokens: Option<TokenPlace>,
}

impl SignInRecord for SignedInSite {
    fn name(&self) -> &str {
        &self.name
    }

    fn check(&self, name: &str) -> Result<(), String> {
        if self.schema_version != VERSION || self.name != name || file_name(&self.site) != name {
            return Err("another version's, or another site's".to_owned());
        }
        Ok(())
    }

    fn tokens(&self) -> Option<TokenPlace> {
        self.tokens
    }

    fn set_tokens(&mut self, place: Option<TokenPlace>) {
        self.tokens = place;
    }

    /// Never known: only the site says when it is over.
    fn access_expires_at(&self) -> Option<i64> {
        None
    }

    fn set_access_expires_at(&mut self, _at: Option<i64>) {}

    fn sign_out(&mut self) {
        self.tokens = None;
    }
}

/// Every site a person signed in to for their agents.
#[derive(Debug, Clone)]
pub struct Sites(Arc<SignInStore>);

/// A sign-in given to one browser, which no other has while this is there.
#[derive(Debug)]
pub(crate) struct Taken {
    pub(crate) record: SignedInSite,
    pub(crate) keeps: Keeps,
    _alone: SignInLock,
}

impl Sites {
    /// Those `store` keeps.
    #[must_use]
    pub fn of(store: SignInStore) -> Self {
        Self(Arc::new(store))
    }

    /// A person's own, in their state directory and their keyring; none where there is no such
    /// directory.
    #[must_use]
    pub fn installed() -> Option<Self> {
        let state = StateDirectory::host().ok()?;
        let keyring = Arc::new(SecretServiceKeyring::new());
        Some(Self::of(SignInStore::new(state, keyring, SITE_SIGN_INS)))
    }

    /// Those signed in to now, by name.
    ///
    /// # Errors
    ///
    /// Why they could not be read.
    pub fn list(&self) -> Result<Vec<SignedInSite>, StoreError> {
        let mut all = self.0.list::<SignedInSite>()?;
        all.retain(|one| one.tokens.is_some());
        Ok(all)
    }

    /// The sign-in to `site`, where there is one.
    ///
    /// # Errors
    ///
    /// Why it could not be read.
    pub fn get(&self, site: &str) -> Result<Option<SignedInSite>, StoreError> {
        let record = self.0.read::<SignedInSite>(&file_name(site))?;
        Ok(record.filter(|one| one.tokens.is_some()))
    }

    /// Keep what `site` and those `with` it `keeps` of its person, those of these on their own
    /// network being where `machines` says, in the keyring or, where
    /// `place` says so or there is none, in a file of theirs alone.
    ///
    /// # Errors
    ///
    /// Why it could not be.
    pub fn keep(
        &self,
        site: &str,
        with: Vec<String>,
        machines: Vec<String>,
        keeps: &Keeps,
        place: TokenPlace,
        now: Timestamp,
    ) -> Result<(SignedInSite, TokenPlace), StoreError> {
        let _written = self.written(site)?;
        let mut record = SignedInSite {
            schema_version: VERSION,
            name: file_name(site),
            site: site.to_owned(),
            with,
            machines,
            reaches: reaches(keeps),
            signed_in_at: now,
            renewed_at: None,
            tokens: None,
        };
        let place = self.0.save_anywhere(&mut record, &secret(keeps), place)?;
        Ok((record, place))
    }

    /// Forget the sign-in to `site`. A browser at work with it has it no more once its list of
    /// steps is done.
    ///
    /// # Errors
    ///
    /// [`StoreError::Unknown`] where there is none, or why it could not be.
    pub fn sign_out(&self, site: &str) -> Result<(), StoreError> {
        let _written = self.written(site)?;
        if self.get(site)?.is_none() {
            return Err(StoreError::Unknown(site.to_owned()));
        }
        self.0.forget::<SignedInSite>(&file_name(site))
    }

    /// Hold off whoever else would write what is kept of `site`, for as long as this is there: one
    /// signed out of is not kept again by a browser that was about to.
    fn written(&self, site: &str) -> Result<SignInLock, StoreError> {
        self.0.lock(
            &format!("{}-written", file_name(site)),
            Duration::from_secs(5),
        )
    }

    /// Take the sign-in to `site` for one browser.
    ///
    /// # Errors
    ///
    /// [`StoreError::Busy`] where another has it, [`StoreError::Unknown`] where there is none, or
    /// why it could not be read.
    pub(crate) fn take(&self, site: &str) -> Result<Taken, StoreError> {
        let name = file_name(site);
        let alone = self.0.lock(&name, Duration::ZERO)?;
        let record = self
            .get(site)?
            .ok_or_else(|| StoreError::Unknown(site.to_owned()))?;
        let keeps = self.kept(&record)?;
        Ok(Taken {
            record,
            keeps,
            _alone: alone,
        })
    }

    fn kept(&self, record: &SignedInSite) -> Result<Keeps, StoreError> {
        let material = self.0.tokens(record)?;
        serde_json::from_str(material.expose_to_send()).map_err(|_| {
            StoreError::Malformed(
                self.0.directory().join(format!("{}.sealed", record.name)),
                "it is not what this build keeps of a site".to_owned(),
            )
        })
    }

    /// Why what was kept of a sign-in cannot be read now; nothing where it can.
    #[must_use]
    pub fn unread(&self, record: &SignedInSite) -> Option<String> {
        self.kept(record).err().map(|error| error.to_string())
    }

    /// Whether the sign-in a browser `took` is still the one that is kept.
    pub(crate) fn is_still(&self, took: &SignedInSite) -> bool {
        self.get(&took.site)
            .ok()
            .flatten()
            .is_some_and(|now| now.signed_in_at == took.signed_in_at)
    }

    /// Keep what the site gave the browser that `taken` is with since, where it is still signed in
    /// with that.
    ///
    /// # Errors
    ///
    /// Why it could not be.
    pub(crate) fn renew(
        &self,
        taken: &mut Taken,
        now: Keeps,
        at: Timestamp,
    ) -> Result<(), StoreError> {
        if now == taken.keeps {
            return Ok(());
        }
        let _written = self.written(&taken.record.site)?;
        if !self.is_still(&taken.record) {
            return Ok(());
        }
        taken.record.reaches = reaches(&now);
        taken.record.renewed_at = Some(at);
        self.0.save(&taken.record, &secret(&now))?;
        taken.keeps = now;
        Ok(())
    }
}

fn secret(keeps: &Keeps) -> Secret {
    // What was read as words is written as words.
    Secret::new(serde_json::to_string(keeps).unwrap_or_default())
}

fn reaches(keeps: &Keeps) -> Vec<String> {
    keeps
        .hosts()
        .into_iter()
        .map(|(host, below)| if below { format!(".{host}") } else { host })
        .collect()
}

/// The site `written` names, as its owner registered it, and the address its sign-in begins at.
///
/// # Errors
///
/// Why it names none.
pub fn site_named(written: &str) -> Result<(Site, String), String> {
    let address = oath_browser::address::read(written)?;
    if address.leads == oath_browser::address::Leads::Own {
        return Err(
            "a page of this computer is your agents' own, and nobody signs in to it for them"
                .to_owned(),
        );
    }
    Ok((Site::of(&address.host, address.port)?, address.text))
}

/// Of the hosts a window `went_by` as somebody signed in to `site`, the other sites, each once: for
/// a site of the web those of the web, and for a machine of their own network others there; and then
/// those of the other kind, which no browser has beside it.
#[must_use]
pub fn went_through(
    site: &Site,
    went_by: &std::collections::BTreeSet<String>,
) -> (Vec<String>, Vec<String>) {
    let mut through: Vec<Site> = went_by
        .iter()
        .map(|address| oath_browser::window::host_of(address))
        .filter(|host| !site.holds(host))
        .filter_map(|host| Site::of(host, 443).ok())
        .collect();
    through.sort_by(|a, b| a.name.cmp(&b.name));
    through.dedup_by(|a, b| a.name == b.name);
    let (same, others): (Vec<Site>, Vec<Site>) = through
        .into_iter()
        .partition(|other| other.is_near() == site.is_near());
    let names = |sites: Vec<Site>| sites.into_iter().map(|site| site.name).collect();
    (names(same), names(others))
}

/// Of the addresses somebody `went_by`, where the machines of their own network were, each with its
/// port.
#[must_use]
pub fn machines_of(went_by: &std::collections::BTreeSet<String>) -> Vec<String> {
    let mut machines: Vec<String> = went_by
        .iter()
        .filter_map(|address| oath_browser::address::read(address).ok())
        .filter(|at| Site::of(&at.host, at.port).is_ok_and(|site| site.is_near()))
        .map(|at| format!("{}:{}", at.host, at.port))
        .collect();
    machines.sort();
    machines.dedup();
    machines
}

/// The site called `name`, where its person is signed in to it, a machine of theirs being where
/// `machines` says.
pub(crate) fn as_signed_in(name: &str, machines: &[String]) -> Result<Site, String> {
    let ports: Vec<u16> = machines
        .iter()
        .filter_map(|at| at.rsplit_once(':'))
        .filter(|(host, _)| *host == name)
        .filter_map(|(_, port)| port.parse().ok())
        .collect();
    Site::signed_in_at(name, &ports)
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_execution::account::AccountKeyring;
    use oath_execution::credential::Keyring;

    /// One no sign-in can be kept in, so that each is in a file.
    #[derive(Debug)]
    struct NoKeyring;

    impl Keyring for NoKeyring {
        fn get(&self, _: &str, _: &str) -> Result<Option<Secret>, String> {
            Err("none".to_owned())
        }
    }

    impl AccountKeyring for NoKeyring {
        fn set(&self, _: &str, _: &str, _: &Secret) -> Result<(), String> {
            Err("none".to_owned())
        }

        fn delete(&self, _: &str, _: &str) -> Result<(), String> {
            Err("none".to_owned())
        }
    }

    fn keeps(value: &str) -> Keeps {
        serde_json::from_value(serde_json::json!({
            "cookies": [
                { "name": "a", "value": value, "url": "https://example.com/" },
                { "name": "b", "value": value, "domain": ".example.com" },
            ]
        }))
        .unwrap()
    }

    // A sign-in whose secret is gone is still listed, and is told of without its site's name.
    #[test]
    fn a_sign_in_that_cannot_be_read_is_told_of_and_not_by_name() {
        let dir = tempfile::tempdir().unwrap();
        let state = StateDirectory::at(dir.path().join("oath"));
        let sites = Sites::of(SignInStore::new(state, Arc::new(NoKeyring), SITE_SIGN_INS));
        let at = Timestamp::from_unix_nanos(1_000_000_000).unwrap();
        for site in ["example.com", "other.example"] {
            sites
                .keep(
                    site,
                    Vec::new(),
                    Vec::new(),
                    &keeps("1"),
                    TokenPlace::File,
                    at,
                )
                .unwrap();
        }
        assert!(crate::doctor::environment::site_sign_ins(&sites).is_none());
        let sealed = sites.0.directory().join("example_com.sealed");
        std::fs::write(&sealed, "not it").unwrap();
        let all = sites.list().unwrap();
        let unread: Vec<_> = all.iter().filter_map(|one| sites.unread(one)).collect();
        assert_eq!((all.len(), unread.len()), (2, 1), "{unread:?}");
        let told = crate::doctor::environment::site_sign_ins(&sites).unwrap();
        assert!(told.detail.contains("1 of the 2 sites"), "{}", told.detail);
        assert!(!told.detail.contains("example"), "{}", told.detail);
    }

    // One browser has a sign-in at a time; what the site gave it since is kept in its place; and
    // once its person signed out, or in again, what an old one has is kept nowhere.
    #[test]
    fn a_sites_sign_in_is_one_browsers_at_a_time_and_renewed_only_while_it_stands() {
        let dir = tempfile::tempdir().unwrap();
        let state = StateDirectory::at(dir.path().join("oath"));
        let sites = Sites::of(SignInStore::new(state, Arc::new(NoKeyring), SITE_SIGN_INS));
        let at = |seconds: i128| Timestamp::from_unix_nanos(seconds * 1_000_000_000).unwrap();
        assert!(matches!(
            sites.take("example.com"),
            Err(StoreError::Unknown(_))
        ));
        let (record, place) = sites
            .keep(
                "example.com",
                vec![],
                vec![],
                &keeps("one"),
                TokenPlace::Keyring,
                at(1),
            )
            .unwrap();
        assert_eq!(place, TokenPlace::File);
        assert_eq!(record.reaches, ["example.com", ".example.com"]);
        assert_eq!(sites.list().unwrap().len(), 1);

        let mut taken = sites.take("example.com").unwrap();
        assert!(matches!(
            sites.take("example.com"),
            Err(StoreError::Busy(_))
        ));
        sites.renew(&mut taken, keeps("two"), at(2)).unwrap();
        drop(taken);
        let mut taken = sites.take("example.com").unwrap();
        assert_eq!(taken.keeps, keeps("two"));
        assert_eq!(taken.record.renewed_at, Some(at(2)));

        sites
            .keep(
                "example.com",
                vec![],
                vec![],
                &keeps("three"),
                TokenPlace::File,
                at(3),
            )
            .unwrap();
        assert!(!sites.is_still(&taken.record));
        sites.renew(&mut taken, keeps("old"), at(4)).unwrap();
        drop(taken);
        assert_eq!(sites.take("example.com").unwrap().keeps, keeps("three"));

        sites.sign_out("example.com").unwrap();
        assert!(sites.list().unwrap().is_empty());
        assert!(matches!(
            sites.sign_out("example.com"),
            Err(StoreError::Unknown(_))
        ));
        let left: Vec<_> = std::fs::read_dir(dir.path().join("oath/sites"))
            .unwrap()
            .map(|file| file.unwrap().file_name().into_string().unwrap())
            .collect();
        assert!(left.iter().all(|file| file.ends_with(".lock")), "{left:?}");
    }

    // Signed out of as a browser gives its sign-in back, a site is signed out of.
    #[test]
    fn a_site_signed_out_of_is_not_signed_in_to_again_by_a_browser_that_ends() {
        let dir = tempfile::tempdir().unwrap();
        let state = StateDirectory::at(dir.path().join("oath"));
        let sites = Sites::of(SignInStore::new(state, Arc::new(NoKeyring), SITE_SIGN_INS));
        let at = Timestamp::from_unix_nanos(1_000_000_000).unwrap();
        for _ in 0..50 {
            sites
                .keep(
                    "example.com",
                    vec![],
                    vec![],
                    &keeps("one"),
                    TokenPlace::File,
                    at,
                )
                .unwrap();
            let mut taken = sites.take("example.com").unwrap();
            std::thread::scope(|both| {
                both.spawn(|| sites.renew(&mut taken, keeps("two"), at).unwrap());
                both.spawn(|| sites.sign_out("example.com").unwrap());
            });
            assert!(sites.list().unwrap().is_empty());
            let sealed = sites.0.directory().join("example_com.sealed");
            assert!(!sealed.exists());
        }
    }

    #[test]
    fn a_sign_in_is_to_a_site_and_tells_the_others_it_went_through() {
        let (site, begins) = site_named("mail.example.co.uk/inbox").unwrap();
        assert_eq!(site.name, "example.co.uk");
        assert_eq!(begins, "https://mail.example.co.uk/inbox");
        assert!(site_named("localhost:3000").is_err());
        let went = [
            "https://mail.example.co.uk",
            "https://login.other.example",
            "https://other.example",
        ]
        .map(str::to_owned)
        .into();
        assert_eq!(went_through(&site, &went).0, ["other.example"]);
        let went = ["https://auth.lan:9443".to_owned()].into();
        assert_eq!(
            went_through(&site, &went),
            (vec![], vec!["auth.lan".to_owned()])
        );
        assert_eq!(machines_of(&went), ["auth.lan:9443"]);
        let machine = as_signed_in("auth.lan", &machines_of(&went)).unwrap();
        assert_eq!(went_through(&machine, &went), (vec![], vec![]));
        for site in ["example.co.uk", "192.168.1.13", "::1", "nas"] {
            assert!(valid_file_name(&file_name(site)), "{site}");
        }
    }
}
