//! The services that search: what each is asked, and what it answers.
//!
//! None has a model of its own between its pages and the agent: what comes back is each
//! page's address, title and passages, as the service gives them.

use std::sync::Arc;
use std::time::Duration;

use http::header::{HeaderName, HeaderValue};
use oath_core::secret::Secret;
use oath_core::time::Timestamp;
use oath_inference::http::{HttpResponse, HttpTransport, Reach};
use oath_inference::search::Found;
use serde_json::{Value, json};

use super::{Query, Since};
use crate::settings::SearchService;

/// Where Tavily and Exa are asked: a key goes there and nowhere else.
const TAVILY: &str = "https://api.tavily.com/search";
const EXA: &str = "https://api.exa.ai/search";

/// How long a service may take. **Provisional**.
const WITHIN: Duration = Duration::from_secs(30);

/// A service as it is asked.
pub(super) struct Service<'a> {
    pub(super) service: SearchService,
    /// The person's own server's, for SearXNG.
    pub(super) address: Option<&'a str>,
    /// Whether that may be another machine of this network's.
    pub(super) local_network: bool,
    /// Whether nothing may leave this network.
    pub(super) kept_here: bool,
    pub(super) key: Option<Secret>,
    pub(super) transport: &'a Arc<dyn HttpTransport>,
    /// Where its person is, by the two letters of their country.
    pub(super) country: Option<&'a str>,
}

impl Service<'_> {
    /// What it finds for `query` at `now`.
    ///
    /// # Errors
    ///
    /// Why it found nothing, in words that hold no key.
    pub(super) async fn find(&self, query: &Query<'_>, now: Timestamp) -> Result<Found, String> {
        let name = self.service.name();
        let failed = |error: oath_inference::http::TransportError| format!("{name}: {error}");
        let response = match self.service {
            SearchService::Tavily => {
                let mut body = json!({
                    "query": query.words,
                    "max_results": query.most,
                    "include_published_date": true,
                });
                put(&mut body, "include_domains", query.sites);
                put(&mut body, "exclude_domains", query.not_sites);
                if let Some(since) = query.since {
                    body["time_range"] = json!(since.word());
                }
                self.post(TAVILY, "authorization", &body)
                    .await
                    .map_err(failed)?
            }
            SearchService::Exa => {
                let mut body = json!({
                    "query": query.words,
                    "numResults": query.most,
                    "contents": { "highlights": true },
                });
                put(&mut body, "includeDomains", query.sites);
                put(&mut body, "excludeDomains", query.not_sites);
                if let Some(since) = query.since {
                    body["startPublishedDate"] = json!(before(now, since));
                }
                if let Some(country) = self.country {
                    body["userLocation"] = json!(country);
                }
                self.post(EXA, "x-api-key", &body).await.map_err(failed)?
            }
            SearchService::Searxng => {
                let address = self
                    .address
                    .ok_or("searxng: `[search] address` does not say where it is")?;
                // It takes a site only as its engines do, in the words.
                let sites: Vec<String> = query
                    .sites
                    .iter()
                    .map(|site| format!("site:{site}"))
                    .collect();
                let words = match sites.as_slice() {
                    [] => query.words.to_owned(),
                    sites => format!("{} {}", query.words, sites.join(" OR ")),
                };
                let mut url = format!("{address}/search?q={}&format=json", encoded(&words));
                if let Some(since) = query.since {
                    // It has no week.
                    let range = if since == Since::Week {
                        Since::Month
                    } else {
                        since
                    };
                    url.push_str(&format!("&time_range={}", range.word()));
                }
                let reach = if self.kept_here || self.local_network {
                    Reach::ThisNetwork {
                        plain_http: self.local_network,
                    }
                } else {
                    Reach::Anywhere
                };
                let headers = self.asked_who().into_iter().collect();
                self.transport
                    .get(&url, headers, WITHIN, reach)
                    .await
                    .map_err(failed)?
            }
        };
        let body = self.answered(&response)?;
        let mut found = Found {
            queries: vec![query.words.to_owned()],
            ..Found::default()
        };
        for result in body["results"].as_array().into_iter().flatten() {
            let address = result["url"].as_str().unwrap_or_default();
            if found.pages.len() >= query.most as usize || !query.keeps(address) {
                continue;
            }
            let title = result["title"].as_str().unwrap_or_default();
            let Some(at) = found.page(address, title) else {
                continue;
            };
            let age = ["published_date", "publishedDate"]
                .iter()
                .find_map(|field| result[*field].as_str())
                .filter(|age| !age.trim().is_empty());
            if let Some(age) = age {
                found.pages[at].age = Some(age.to_owned());
            }
            if let Some(words) = result["content"].as_str() {
                found.passage(at, words);
            }
            for words in result["highlights"].as_array().into_iter().flatten() {
                found.passage(at, words.as_str().unwrap_or_default());
            }
        }
        Ok(found)
    }

    /// Who calls a server of the person's own, where it asks: a name and a password joined by a
    /// colon, or a key.
    fn asked_who(&self) -> Option<(HeaderName, HeaderValue)> {
        use base64::Engine as _;
        let key = self.key.as_ref()?.expose_to_send();
        let said = if key.contains(':') {
            let both = base64::engine::general_purpose::STANDARD.encode(key);
            format!("Basic {both}")
        } else {
            format!("Bearer {key}")
        };
        let mut said = HeaderValue::from_str(&said).ok()?;
        said.set_sensitive(true);
        Some((HeaderName::from_static("authorization"), said))
    }

    async fn post(
        &self,
        url: &str,
        header: &'static str,
        body: &Value,
    ) -> Result<HttpResponse, oath_inference::http::TransportError> {
        let refused = |why: &str| oath_inference::http::TransportError::Refused(why.to_owned());
        let key = self.key.as_ref().ok_or_else(|| refused("it has no key"))?;
        let value = if header == "authorization" {
            format!("Bearer {}", key.expose_to_send())
        } else {
            key.expose_to_send().to_owned()
        };
        let mut value = HeaderValue::from_str(&value).map_err(|_| refused("its key is no key"))?;
        value.set_sensitive(true);
        let headers = vec![
            (
                HeaderName::from_static("content-type"),
                HeaderValue::from_static("application/json"),
            ),
            (HeaderName::from_static(header), value),
        ];
        self.transport
            .post(
                url,
                headers,
                body.to_string().into_bytes(),
                WITHIN,
                Reach::Anywhere,
            )
            .await
    }

    /// The answer's body, or why there is none: by its status, and never its words, which
    /// may hold what it was sent.
    fn answered(&self, response: &HttpResponse) -> Result<Value, String> {
        let name = self.service.name();
        let why = match response.status {
            200..=299 => {
                return serde_json::from_slice(&response.body)
                    .map_err(|_| format!("{name}: its answer is not JSON"));
            }
            401 => "it does not take the key",
            402 | 432 | 433 => "its plan has nothing left",
            403 if self.service == SearchService::Searxng => {
                "it does not allow the json format: add it to `search.formats` in its settings"
            }
            403 => "it refuses this key",
            429 => "it was asked too often",
            _ => "it failed",
        };
        Err(format!("{name}: {why} ({})", response.status))
    }
}

/// The day `since` before `now` was, as Exa writes one.
fn before(now: Timestamp, since: Since) -> String {
    let ago = i128::try_from(since.length().as_nanos()).unwrap_or(0);
    let then = Timestamp::from_unix_nanos(now.unix_nanos() - ago).unwrap_or(now);
    let then = then.to_rfc3339();
    let day = then.split('T').next().unwrap_or_default();
    format!("{day}T00:00:00.000Z")
}

fn put(body: &mut Value, field: &str, hosts: &[String]) {
    if !hosts.is_empty() {
        body[field] = json!(hosts);
    }
}

/// `text` as a part of an address.
fn encoded(text: &str) -> String {
    text.bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                char::from(byte).to_string()
            }
            byte => format!("%{byte:02X}"),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    use oath_inference::http::TransportError;

    /// An address, its headers and its body.
    type Asked = (String, Vec<(HeaderName, HeaderValue)>, Value);

    /// A service that keeps what it was asked, and answers with this.
    #[derive(Debug)]
    struct Stands {
        status: u16,
        body: Value,
        asked: Mutex<Vec<Asked>>,
    }

    impl Stands {
        fn with(status: u16, body: Value) -> Arc<Self> {
            Arc::new(Self {
                status,
                body,
                asked: Mutex::default(),
            })
        }

        fn answer(
            &self,
            url: &str,
            headers: Vec<(HeaderName, HeaderValue)>,
            body: Value,
        ) -> HttpResponse {
            self.asked
                .lock()
                .unwrap()
                .push((url.to_owned(), headers, body));
            HttpResponse {
                status: self.status,
                headers: Vec::new(),
                body: self.body.to_string().into_bytes(),
                peer: None,
            }
        }
    }

    #[async_trait::async_trait]
    impl HttpTransport for Stands {
        async fn post(
            &self,
            url: &str,
            headers: Vec<(HeaderName, HeaderValue)>,
            body: Vec<u8>,
            _: Duration,
            _: Reach,
        ) -> Result<HttpResponse, TransportError> {
            Ok(self.answer(url, headers, serde_json::from_slice(&body).unwrap()))
        }

        async fn get(
            &self,
            url: &str,
            headers: Vec<(HeaderName, HeaderValue)>,
            _: Duration,
            _: Reach,
        ) -> Result<HttpResponse, TransportError> {
            Ok(self.answer(url, headers, Value::Null))
        }
    }

    async fn find(service: SearchService, stands: &Arc<Stands>) -> Result<Found, String> {
        find_with(service, stands, Some("the-key")).await
    }

    async fn find_with(
        service: SearchService,
        stands: &Arc<Stands>,
        key: Option<&str>,
    ) -> Result<Found, String> {
        let sites = ["docs.rs".to_owned()];
        let transport = Arc::clone(stands) as Arc<dyn HttpTransport>;
        Service {
            service,
            address: Some("http://127.0.0.1:8080"),
            local_network: false,
            kept_here: false,
            key: key.map(|key| Secret::new(key.to_owned())),
            transport: &transport,
            country: Some("DE"),
        }
        .find(
            &Query {
                words: "tokio & rust",
                sites: &sites,
                not_sites: &[],
                since: Some(Since::Month),
                most: 2,
            },
            Timestamp::parse_rfc3339("2026-12-29T12:00:00Z").unwrap(),
        )
        .await
    }

    // Each service is asked in its own words at its own address, its key in its own header and
    // nowhere else, and its pages come back alike, no more than were asked for and none from
    // elsewhere.
    #[tokio::test]
    async fn each_service_is_asked_in_its_own_words_and_answers_alike() {
        let results = json!([
            { "url": "https://docs.rs/tokio", "title": "tokio", "content": "An async runtime",
              "published_date": "2026-12-01" },
            { "url": "https://elsewhere.example/", "title": "no", "content": "no" },
            { "url": "https://docs.rs/mio", "title": "mio", "highlights": ["Low level", "IO"],
              "publishedDate": "2026-12-02" },
            { "url": "https://docs.rs/bytes", "title": "bytes" },
        ]);
        for (service, url, header, sent) in [
            (
                SearchService::Tavily,
                TAVILY,
                ("authorization", "Bearer the-key"),
                json!({ "query": "tokio & rust", "max_results": 2, "time_range": "month",
                        "include_published_date": true, "include_domains": ["docs.rs"] }),
            ),
            (
                SearchService::Exa,
                EXA,
                ("x-api-key", "the-key"),
                json!({ "query": "tokio & rust", "numResults": 2, "includeDomains": ["docs.rs"],
                        "contents": { "highlights": true }, "userLocation": "DE",
                        "startPublishedDate": "2026-11-28T00:00:00.000Z" }),
            ),
        ] {
            let stands = Stands::with(200, json!({ "results": results }));
            let found = find(service, &stands).await.unwrap();
            let asked = stands.asked.lock().unwrap();
            let (at, headers, body) = &asked[0];
            assert_eq!((at.as_str(), body), (url, &sent));
            assert!(!body.to_string().contains("the-key"));
            let key = headers.iter().find(|(name, _)| name == header.0).unwrap();
            assert_eq!(key.1, header.1);
            assert!(key.1.is_sensitive());
            let pages: Vec<(&str, Option<&str>)> = found
                .pages
                .iter()
                .map(|page| (page.address.as_str(), page.age.as_deref()))
                .collect();
            assert_eq!(
                pages,
                [
                    ("https://docs.rs/tokio", Some("2026-12-01")),
                    ("https://docs.rs/mio", Some("2026-12-02")),
                ]
            );
            assert_eq!(found.pages[0].passages, ["An async runtime"]);
            assert_eq!(found.pages[1].passages, ["Low level", "IO"]);
        }
        let stands = Stands::with(200, json!({ "results": results }));
        for key in [None, Some("me:open sesame"), Some("a-token")] {
            find_with(SearchService::Searxng, &stands, key)
                .await
                .unwrap();
        }
        let asked = stands.asked.lock().unwrap();
        assert_eq!(
            asked[0].0,
            "http://127.0.0.1:8080/search?q=tokio%20%26%20rust%20site%3Adocs.rs&format=json\
             &time_range=month"
        );
        let who = |at: usize| asked[at].1.first().map(|(_, who)| who.to_str().unwrap());
        assert_eq!(
            [who(0), who(1), who(2)],
            [
                None,
                Some("Basic bWU6b3BlbiBzZXNhbWU="),
                Some("Bearer a-token")
            ]
        );
    }

    // What a service refuses is said by what it means, and never in its words, which may hold
    // what it was sent.
    #[tokio::test]
    async fn a_service_that_refuses_is_told_by_what_it_means() {
        for (service, status, said) in [
            (SearchService::Tavily, 401, "does not take the key"),
            (SearchService::Tavily, 432, "nothing left"),
            (SearchService::Exa, 429, "too often"),
            (SearchService::Searxng, 403, "search.formats"),
        ] {
            let stands = Stands::with(status, json!({ "error": "bad key the-key" }));
            let why = find(service, &stands).await.unwrap_err();
            assert!(why.contains(said) && !why.contains("the-key"), "{why}");
        }
    }
}
