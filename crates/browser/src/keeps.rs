//! What a site keeps in a browser of whoever is signed in there: its cookies, and what its pages
//! stored. It is read from one browser and put in another, so that somebody signs in once.
//!
//! It is a sign-in, so nothing here shows it: what is said of it is the names it is for.
//!
//! What a site's pages stored is reached only from a page of that site, so one is opened at its
//! address that is the host's own and empty: the site is asked for nothing and knows of nothing.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::wire::{Fault, Wire};

/// What the pages of an address stored, its local storage and its databases, as words. What can be
/// written as none, a key it will not give out for one, is counted and left.
const STORED: &str = include_str!("scripts/stored.js");
/// Puts it back.
const STORE: &str = include_str!("scripts/store.js");

/// The most of one address's databases that is kept, in bytes: what is larger is what a site
/// fetched for its pages. **Provisional**.
const MOST_STORED: usize = 4 << 20;

/// How long an address's own things are waited for. **Provisional**.
const FOR_AN_ADDRESS: Duration = Duration::from_secs(20);

/// What a site keeps of somebody signed in there.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Keeps {
    cookies: Vec<Value>,
    /// What the pages of each address stored: `https://example.com`.
    #[serde(default)]
    stored: BTreeMap<String, Value>,
}

impl std::fmt::Debug for Keeps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Keeps({} cookies, {} addresses)",
            self.cookies.len(),
            self.stored.len()
        )
    }
}

/// Whether `host` is `site` or below its name.
#[must_use]
pub fn is_of(host: &str, site: &str) -> bool {
    host == site
        || host
            .strip_suffix(site)
            .is_some_and(|below| below.ends_with('.'))
}

impl Keeps {
    /// Whether there is nothing of anybody in it.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.cookies.is_empty() && self.stored.is_empty()
    }

    /// The hosts its cookies are sent to, each with whether they are to every name below it too.
    #[must_use]
    pub fn hosts(&self) -> Vec<(String, bool)> {
        let hosts: BTreeSet<(String, bool)> = (self.cookies.iter())
            .filter_map(host_of_a)
            .map(|(host, below)| (host.to_owned(), below))
            .collect();
        hosts.into_iter().collect()
    }

    /// Of this, what is of `sites` and what is below their names.
    #[must_use]
    pub fn of(&self, sites: &[String]) -> Self {
        let theirs = |host: &str| sites.iter().any(|site| is_of(host, site));
        Self {
            cookies: (self.cookies.iter())
                .filter(|cookie| host_of_a(cookie).is_some_and(|(host, _)| theirs(host)))
                .cloned()
                .collect(),
            stored: (self.stored.iter())
                .filter(|(address, _)| theirs(crate::window::host_of(address)))
                .map(|(address, stored)| (address.clone(), stored.clone()))
                .collect(),
        }
    }

    /// How much of what pages stored could not be kept: a key a page may use and not read, or a
    /// database too large to be a sign-in.
    #[must_use]
    pub fn left(&self) -> u64 {
        (self.stored.values())
            .filter_map(|stored| stored["left"].as_u64())
            .sum()
    }

    /// This, with what `later` has in place of it: a site's cookies are whole each time, and what
    /// was stored is what the addresses it was read from have.
    #[must_use]
    pub fn renewed(&self, later: Self) -> Self {
        let mut stored = self.stored.clone();
        stored.extend(later.stored);
        Self {
            cookies: later.cookies,
            stored,
        }
    }

    /// What a browser spoken to by `wire` keeps of `sites`, and the pages of `addresses` stored,
    /// read by `blank`, a page of the host's own in it.
    pub(crate) async fn read(
        wire: &Wire,
        blank: Option<&str>,
        sites: &[String],
        addresses: &BTreeSet<String>,
    ) -> Result<Self, Fault> {
        let all = wire.call(None, "Storage.getCookies", json!({})).await?;
        let mut cookies: Vec<Value> = all["cookies"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|cookie| {
                let domain = cookie["domain"].as_str().unwrap_or_default();
                let host = domain.trim_start_matches('.');
                sites.iter().any(|site| is_of(host, site))
            })
            .map(as_it_is_set)
            .collect();
        cookies.sort_by_key(ToString::to_string);
        let mut stored = BTreeMap::new();
        for address in addresses {
            let Some(blank) = blank else { break };
            at(wire, blank, address).await?;
            let read = in_it(wire, blank, STORED, json!(MOST_STORED)).await;
            match read {
                Ok(read) => {
                    let read: Value = (read.as_str())
                        .and_then(|read| serde_json::from_str(read).ok())
                        .unwrap_or_default();
                    let has = |what: &Value| match what {
                        Value::Object(some) => !some.is_empty(),
                        Value::Array(some) => !some.is_empty(),
                        _ => false,
                    };
                    if has(&read["local"]) || has(&read["databases"]) {
                        stored.insert(address.clone(), read);
                    }
                }
                Err(Fault::Ended) => return Err(Fault::Ended),
                Err(why) => tracing::debug!(%address, %why, "what its pages stored was not read"),
            }
        }
        Ok(Self { cookies, stored })
    }

    /// Put it in the browser spoken to by `wire`, by `blank`, a page of the host's own in it.
    pub(crate) async fn put(&self, wire: &Wire, blank: &str) -> Result<(), Fault> {
        wire.call(
            None,
            "Storage.setCookies",
            json!({ "cookies": self.cookies }),
        )
        .await?;
        for (address, stored) in &self.stored {
            at(wire, blank, address).await?;
            match in_it(wire, blank, STORE, json!(stored.to_string())).await {
                Err(Fault::Ended) => return Err(Fault::Ended),
                Err(why) => {
                    tracing::warn!(%address, %why, "what its pages stored was not put back");
                }
                Ok(_) => {}
            }
        }
        Ok(())
    }
}

/// The host `cookie` is for, as one is set, and whether it is for all below that name too.
fn host_of_a(cookie: &Value) -> Option<(&str, bool)> {
    match cookie["domain"].as_str() {
        Some(domain) => Some((domain.trim_start_matches('.'), true)),
        None => {
            let address = cookie["url"].as_str()?.trim_end_matches('/');
            Some((crate::window::host_of(address), false))
        }
    }
}

/// `cookie`, as it is told, as one is set.
fn as_it_is_set(cookie: &Value) -> Value {
    let mut set = json!({});
    for known in [
        "name",
        "value",
        "path",
        "httpOnly",
        "secure",
        "sameSite",
        "priority",
        "sourceScheme",
        "sourcePort",
        "partitionKey",
    ] {
        if let Some(value) = cookie.get(known).filter(|value| !value.is_null()) {
            set[known] = value.clone();
        }
    }
    // One with no end is good for as long as its browser is there, and has none here either.
    if let Some(expires) = cookie["expires"].as_f64().filter(|at| *at > 0.0) {
        set["expires"] = json!(expires);
    }
    let domain = cookie["domain"].as_str().unwrap_or_default();
    set["domain"] = json!(domain);
    // One that names no host is for the one that set it alone, and only its address says which.
    if !domain.starts_with('.') {
        let secure = cookie["secure"].as_bool() == Some(true)
            || cookie["sourceScheme"].as_str() == Some("Secure");
        let scheme = if secure { "https" } else { "http" };
        let host = if domain.contains(':') && !domain.starts_with('[') {
            format!("[{domain}]")
        } else {
            domain.to_owned()
        };
        set["url"] = json!(format!("{scheme}://{host}/"));
        set.as_object_mut().map(|set| set.remove("domain"));
    }
    set
}

/// Have `blank` be a page of `address` with nothing on it.
async fn at(wire: &Wire, blank: &str, address: &str) -> Result<(), Fault> {
    let went = wire
        .call_within(
            Some(blank),
            "Page.navigate",
            json!({ "url": format!("{address}/") }),
            FOR_AN_ADDRESS,
        )
        .await?;
    match went["errorText"].as_str() {
        None => Ok(()),
        Some(why) => Err(Fault::Refused {
            method: "Page.navigate".to_owned(),
            code: 0,
            said: why.to_owned(),
        }),
    }
}

/// Call `function` of the host's own with `given` in the page `blank` is, and give what it comes
/// to.
async fn in_it(wire: &Wire, blank: &str, function: &str, given: Value) -> Result<Value, Fault> {
    let came = wire
        .call_within(
            Some(blank),
            "Runtime.evaluate",
            json!({ "expression": format!("({})({given})", function.trim_end()),
                    "awaitPromise": true, "returnByValue": true }),
            FOR_AN_ADDRESS,
        )
        .await?;
    match came.get("exceptionDetails") {
        None => Ok(came["result"]["value"].clone()),
        Some(details) => Err(Fault::Refused {
            method: "Runtime.evaluate".to_owned(),
            code: 0,
            said: details["exception"]["description"]
                .as_str()
                .unwrap_or("it failed")
                .chars()
                .take(300)
                .collect(),
        }),
    }
}

/// Answer what a page of the host's own asks for with nothing, the site it is at asked for
/// nothing.
pub(crate) fn with_nothing(wire: &Wire, session: Option<&str>, request: &Value) {
    wire.tell(
        session,
        "Fetch.fulfillRequest",
        json!({ "requestId": request, "responseCode": 200,
                "responseHeaders": [{ "name": "Content-Type", "value": "text/html" }],
                "body": "" }),
    );
}
