//! A window somebody signs in to a site in themselves, by their own hand.
//!
//! Nothing here touches a page of theirs. It hears which addresses the window goes by, and once
//! they are done reads what the site keeps of them ([`Keeps`]), by a page of the host's own.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde_json::json;

use crate::keeps::{Keeps, is_of, with_nothing};
use crate::wire::{Fault, Wire};

#[derive(Debug, Default)]
struct Went {
    /// Every address a page of it was at: `https://example.com`.
    by: BTreeSet<String>,
    /// The pages that are open, each by the browser's name for it, with where it is.
    pages: BTreeMap<String, String>,
    /// The host's own, and what it is spoken to by.
    blank: Option<(String, Option<String>)>,
}

/// One window.
#[derive(Debug)]
pub struct Window {
    wire: Wire,
    went: Arc<Mutex<Went>>,
}

fn lock(went: &Mutex<Went>) -> MutexGuard<'_, Went> {
    went.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The address a page at `url` stores its things under, where it is of the web.
#[must_use]
pub fn address_of(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    if !matches!(scheme, "http" | "https") {
        return None;
    }
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    // Whoever is named before the host is no part of it.
    let host = host.rsplit('@').next().unwrap_or_default();
    (!host.is_empty()).then(|| format!("{scheme}://{host}"))
}

/// The host of `address`, without its port.
#[must_use]
pub fn host_of(address: &str) -> &str {
    let host = address.split_once("://").map_or(address, |(_, rest)| rest);
    match host.strip_prefix('[').and_then(|rest| rest.split_once(']')) {
        Some((numbers, _)) => numbers,
        None => host.split(':').next().unwrap_or(host),
    }
}

impl Window {
    /// Hear where the window at the other end of this pipe goes.
    ///
    /// # Errors
    ///
    /// Why it cannot be: it ended as it started, for one.
    pub async fn open(
        from: impl tokio::io::AsyncRead + Send + Unpin + 'static,
        to: impl tokio::io::AsyncWrite + Send + Unpin + 'static,
    ) -> Result<Self, Fault> {
        let went = Arc::new(Mutex::new(Went::default()));
        let heard = Arc::clone(&went);
        let wire = Wire::open(from, to, move |wire, event| {
            let said = &event.params;
            let mut went = lock(&heard);
            match event.method.as_str() {
                "Target.targetCreated" | "Target.targetInfoChanged" => {
                    let info = &said["targetInfo"];
                    let (Some(target), Some(url)) =
                        (info["targetId"].as_str(), info["url"].as_str())
                    else {
                        return;
                    };
                    let is_own = (went.blank.as_ref()).is_some_and(|(own, _)| own == target);
                    if is_own || !matches!(info["type"].as_str(), Some("page" | "iframe")) {
                        return;
                    }
                    went.by.extend(address_of(url));
                    if info["type"] == "page" {
                        went.pages.insert(target.to_owned(), url.to_owned());
                    }
                }
                "Target.targetDestroyed" => {
                    if let Some(target) = said["targetId"].as_str() {
                        went.pages.remove(target);
                    }
                }
                "Fetch.requestPaused" => {
                    with_nothing(wire, event.session.as_deref(), &said["requestId"]);
                }
                _ => {}
            }
        });
        let started = std::time::Duration::from_secs(60);
        wire.call_within(
            None,
            "Target.setDiscoverTargets",
            json!({ "discover": true }),
            started,
        )
        .await?;
        Ok(Self { wire, went })
    }

    /// Whether it is gone.
    #[must_use]
    pub fn is_gone(&self) -> bool {
        self.wire.ended()
    }

    /// The addresses it went by.
    #[must_use]
    pub fn went_by(&self) -> BTreeSet<String> {
        lock(&self.went).by.clone()
    }

    /// The cookies it has of `sites`, and nothing else of what they keep.
    ///
    /// # Errors
    ///
    /// That it is gone.
    pub async fn cookies(&self, sites: &[String]) -> Result<Keeps, Fault> {
        Keeps::read(&self.wire, None, sites, &BTreeSet::new()).await
    }

    /// What it keeps of `sites`, the pages of those of `addresses` that are theirs read too.
    ///
    /// # Errors
    ///
    /// Why it could not be read.
    pub async fn keeps(
        &self,
        sites: &[String],
        addresses: &BTreeSet<String>,
    ) -> Result<Keeps, Fault> {
        let blank = self.blank().await?;
        let addresses = (addresses.iter())
            .filter(|address| sites.iter().any(|site| is_of(host_of(address), site)))
            .cloned()
            .collect();
        Keeps::read(&self.wire, Some(&blank), sites, &addresses).await
    }

    /// The host's own page in it, made where it is not.
    async fn blank(&self) -> Result<String, Fault> {
        if let Some((_, Some(session))) = &lock(&self.went).blank {
            return Ok(session.clone());
        }
        let made = self
            .wire
            .call(
                None,
                "Target.createTarget",
                json!({ "url": "about:blank", "background": true }),
            )
            .await?;
        let target = made["targetId"].as_str().unwrap_or_default().to_owned();
        {
            let mut went = lock(&self.went);
            went.pages.remove(&target);
            went.blank = Some((target.clone(), None));
        }
        let attached = self
            .wire
            .call(
                None,
                "Target.attachToTarget",
                json!({ "targetId": target, "flatten": true }),
            )
            .await?;
        let session = attached["sessionId"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        self.wire
            .call(
                Some(&session),
                "Fetch.enable",
                json!({ "patterns": [{ "urlPattern": "*" }] }),
            )
            .await?;
        lock(&self.went).blank = Some((target, Some(session.clone())));
        Ok(session)
    }

    /// End it. Its pipe closing ends it too.
    pub async fn close(&self) {
        let _ = self
            .wire
            .call_within(
                None,
                "Browser.close",
                json!({}),
                std::time::Duration::from_secs(5),
            )
            .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_is_its_scheme_its_host_and_its_port() {
        for (url, address) in [
            ("https://a.example/b?c#d", Some("https://a.example")),
            ("http://localhost:80/", Some("http://localhost:80")),
            ("https://me:it@a.example?x", Some("https://a.example")),
            ("about:blank", None),
            ("chrome://newtab/", None),
            ("https://", None),
        ] {
            assert_eq!(address_of(url).as_deref(), address, "{url}");
        }
        assert_eq!(host_of("https://a.example:8443"), "a.example");
        assert_eq!(host_of("http://[::1]:80"), "::1");
    }
}
