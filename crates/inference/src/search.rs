//! Searching the web with a provider's own search: what a call asks it with, and what the
//! answer says was found.
//!
//! The provider's servers search as their model writes, and the answer names each page it
//! was given and which of them stand behind each statement. Both are read here into the
//! same words whoever answered ([`Found`]), by the fields that say so and never by what the
//! model wrote, so that no page can pass for another.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// The name of Anthropic's search tool in a request and in its answers.
const NAME: &str = "web_search";

/// The longest address kept: longer is no page's anybody would open.
const LONGEST_ADDRESS: usize = 2_048;

/// Where a person is, for what is found near them. Each as they wrote it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Near {
    /// The country, by its two letters: `US`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    /// The region or state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// The city.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    /// The time zone, by its IANA name: `Europe/Paris`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
}

impl Near {
    /// It in both providers' form, which is the same.
    fn told(&self) -> Value {
        let mut near = json!(self);
        near["type"] = json!("approximate");
        near
    }
}

/// What a call may search the web for its answer with.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Searching {
    /// The most searches it may make.
    pub most: u32,
    /// The sites to keep to, by their hosts' names; every one where there are none.
    pub sites: Vec<String>,
    /// The sites to leave out. Never beside `sites`.
    pub not_sites: Vec<String>,
    /// Where its person is, where they said.
    pub near: Option<Near>,
}

impl Searching {
    /// Put Anthropic's tool for it in `body`, beside any other: the form every model there
    /// takes, whose results reach the model as they are. The newer ones have the model sift
    /// them by code it writes and Anthropic runs.
    pub(crate) fn anthropic(&self, body: &mut Value) {
        let mut tool = json!({
            "type": "web_search_20250305",
            "name": NAME,
            "max_uses": self.most,
        });
        if !self.sites.is_empty() {
            tool["allowed_domains"] = json!(self.sites);
        } else if !self.not_sites.is_empty() {
            tool["blocked_domains"] = json!(self.not_sites);
        }
        if let Some(near) = &self.near {
            tool["user_location"] = near.told();
        }
        push(body, "tools", tool);
    }

    /// What is left of it in `body`, Anthropic's request, once `content`, the answer so far,
    /// has made some: one at least, since the tool stays named while its calls do.
    pub(crate) fn less(body: &mut Value, content: &[Value]) {
        let made = content
            .iter()
            .filter(|block| block["type"] == "server_tool_use")
            .count() as u64;
        for tool in body["tools"].as_array_mut().into_iter().flatten() {
            if tool["name"] == NAME
                && let Some(most) = tool["max_uses"].as_u64()
            {
                tool["max_uses"] = json!(most.saturating_sub(made).max(1));
            }
        }
    }

    /// Put OpenAI's tool for it in `body`, beside any other: the model is held to using a
    /// tool, and asked for every page it was given and what stood on each. A server that
    /// refused to be told how many, or to say what stood on them, is not asked again.
    pub(crate) fn openai(&self, body: &mut Value, bounded: bool, shown: bool) {
        let mut tool = json!({ "type": NAME });
        if !self.sites.is_empty() {
            tool["filters"] = json!({ "allowed_domains": self.sites });
        } else if !self.not_sites.is_empty() {
            tool["filters"] = json!({ "blocked_domains": self.not_sites });
        }
        if let Some(near) = &self.near {
            tool["user_location"] = near.told();
        }
        push(body, "tools", tool);
        body["tool_choice"] = json!("required");
        if bounded {
            body["max_tool_calls"] = json!(self.most);
        }
        push(body, "include", json!("web_search_call.action.sources"));
        if shown {
            push(body, "include", json!("web_search_call.results"));
        }
    }
}

fn push(body: &mut Value, field: &str, value: Value) {
    match body[field].as_array_mut() {
        Some(list) => list.push(value),
        None => body[field] = json!([value]),
    }
}

/// Whether a deployment's provider can search the web for its model's answer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Searches {
    /// It has no search, or none this host knows how to ask for.
    #[default]
    Never,
    /// It may have one, and is asked only where its person named it for this: a gateway,
    /// whose own servers nobody here knows, or a place that sends the words outside what
    /// its customer agreed.
    WhereNamed,
    /// It has one.
    Itself,
}

impl Searches {
    /// Whether what a file declares of a deployment, `provider`'s at `endpoint` or served on a
    /// plan, is one that searches.
    #[must_use]
    pub fn at(
        provider: oath_core::inference::ProviderKind,
        endpoint: &str,
        on_a_plan: bool,
    ) -> Self {
        use oath_core::inference::ProviderKind;
        match provider {
            ProviderKind::Anthropic => crate::places::ClaudeAt::of(endpoint).searches(),
            ProviderKind::Openai if on_a_plan || endpoint == crate::openai::DEFAULT_ENDPOINT => {
                Self::Itself
            }
            ProviderKind::Openai => Self::WhereNamed,
            _ => Self::Never,
        }
    }
}

/// A page a search found.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Page {
    /// Its address, `http` or `https`.
    pub address: String,
    /// Its title, empty where none was given.
    pub title: String,
    /// When it was written or last changed, as it was given.
    pub age: Option<String>,
    /// What stands on it, as far as it was given: its own words, not a model's.
    pub passages: Vec<String>,
}

/// Something the searching model said, and the pages it said it from.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Said {
    /// Its words.
    pub text: String,
    /// The pages behind them, by their place among [`Found::pages`]; none where it gave
    /// none, and they are its own.
    pub pages: Vec<usize>,
}

/// What an answer's searches came to.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Found {
    /// The words searched for, as they were sent, in order.
    pub queries: Vec<String>,
    /// Each page found, once, in the order it was.
    pub pages: Vec<Page>,
    /// What the searching model said of them, in order.
    pub said: Vec<Said>,
    /// Why each search that failed did, in its provider's word.
    pub failed: Vec<String>,
}

impl Found {
    /// The place of the page at `address`, `title` its title where one is known; nothing
    /// for what is no page's address.
    pub fn page(&mut self, address: &str, title: &str) -> Option<usize> {
        let address = address_of(address)?;
        let at = self
            .pages
            .iter()
            .position(|page| page.address == address)
            .unwrap_or_else(|| {
                self.pages.push(Page {
                    address,
                    ..Page::default()
                });
                self.pages.len() - 1
            });
        let page = &mut self.pages[at];
        if page.title.is_empty() {
            page.title = one_line(title);
        }
        Some(at)
    }

    /// Keep `words`, which stand on the page at `at`, unless they are kept already.
    pub fn passage(&mut self, at: usize, words: &str) {
        let words = one_line(words);
        let Some(page) = self.pages.get_mut(at).filter(|_| !words.is_empty()) else {
            return;
        };
        if !page.passages.iter().any(|kept| kept.contains(&words)) {
            page.passages.push(words);
        }
    }

    fn say(&mut self, text: &str, mut pages: Vec<usize>) {
        if text.is_empty() {
            return;
        }
        pages.dedup();
        match self.said.last_mut().filter(|last| last.pages == pages) {
            Some(last) => last.text.push_str(text),
            None => self.said.push(Said {
                text: text.to_owned(),
                pages,
            }),
        }
    }

    /// What the content of an answer of Anthropic's holds of its searches.
    pub(crate) fn of_messages(content: &Value) -> Self {
        let mut found = Self::default();
        for block in content.as_array().into_iter().flatten() {
            match block["type"].as_str().unwrap_or_default() {
                "server_tool_use" => {
                    if let Some(query) = block["input"]["query"].as_str() {
                        found.queries.push(one_line(query));
                    }
                }
                "web_search_tool_result" => {
                    let results = &block["content"];
                    if let Some(code) = results["error_code"].as_str() {
                        found.failed.push(code.to_owned());
                    }
                    for result in results.as_array().into_iter().flatten() {
                        let at = found.page(
                            result["url"].as_str().unwrap_or_default(),
                            result["title"].as_str().unwrap_or_default(),
                        );
                        if let (Some(at), Some(age)) = (at, result["page_age"].as_str()) {
                            found.pages[at].age.get_or_insert_with(|| one_line(age));
                        }
                    }
                }
                "text" => {
                    let mut pages = Vec::new();
                    for cited in block["citations"].as_array().into_iter().flatten() {
                        let Some(at) = found.page(
                            cited["url"].as_str().unwrap_or_default(),
                            cited["title"].as_str().unwrap_or_default(),
                        ) else {
                            continue;
                        };
                        found.passage(at, cited["cited_text"].as_str().unwrap_or_default());
                        pages.push(at);
                    }
                    found.say(block["text"].as_str().unwrap_or_default(), pages);
                }
                _ => {}
            }
        }
        found
    }

    /// What the output of an answer of OpenAI's holds of its searches.
    pub(crate) fn of_responses(output: &Value) -> Self {
        let mut found = Self::default();
        let items = || output.as_array().into_iter().flatten();
        for item in items().filter(|item| item["type"] == "web_search_call") {
            let action = &item["action"];
            if item["status"] == "failed" {
                found.failed.push("failed".to_owned());
            }
            let queries = action["queries"].as_array().map(Vec::as_slice);
            let asked = queries.unwrap_or(std::slice::from_ref(&action["query"]));
            let asked = asked.iter().filter_map(Value::as_str).map(one_line);
            found.queries.extend(asked);
            if let Some(opened) = action["url"].as_str() {
                found.page(opened, "");
            }
            for result in item["results"].as_array().into_iter().flatten() {
                let at = found.page(
                    result["url"].as_str().unwrap_or_default(),
                    result["title"].as_str().unwrap_or_default(),
                );
                if let Some(at) = at {
                    found.passage(at, result["snippet"].as_str().unwrap_or_default());
                }
            }
            for source in action["sources"].as_array().into_iter().flatten() {
                found.page(source["url"].as_str().unwrap_or_default(), "");
            }
        }
        for item in items().filter(|item| item["type"] == "message") {
            for part in item["content"].as_array().into_iter().flatten() {
                found.read_marked(part);
            }
        }
        found
    }

    /// `part`, a text whose citations are places in it, as statements each with its pages:
    /// the mark that stands at such a place is dropped, and the words before it since the
    /// last one are what it stands behind.
    fn read_marked(&mut self, part: &Value) {
        let text: Vec<char> = part["text"].as_str().unwrap_or_default().chars().collect();
        let mut marks: Vec<(usize, usize, usize)> = part["annotations"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|one| one["type"] == "url_citation")
            .filter_map(|one| {
                let place = |field: &str| usize::try_from(one[field].as_u64()?).ok();
                let (start, end) = (place("start_index")?, place("end_index")?);
                let page = self.page(one["url"].as_str()?, one["title"].as_str().unwrap_or(""))?;
                (start <= end && end <= text.len()).then_some((start, end, page))
            })
            .collect();
        marks.sort_unstable();
        let words = |from: usize, to: usize| text[from.min(to)..to].iter().collect::<String>();
        let (mut from, mut index) = (0, 0);
        while let Some(&(start, first_end, _)) = marks.get(index) {
            let mut end = first_end;
            let mut pages = Vec::new();
            // Marks beside one another stand behind the same words.
            while let Some(&(next, until, page)) = marks.get(index) {
                if next > end && !words(end, next).chars().all(char::is_whitespace) {
                    break;
                }
                end = end.max(until);
                pages.push(page);
                index += 1;
            }
            let marked = words(start, end);
            let is_mark = marked.contains("http") || marked.contains("](");
            let until = if is_mark { start } else { end };
            let said = words(from, until);
            // The full stop that follows a mark ends what it stands behind.
            let after: String = text[end..]
                .iter()
                .take_while(|letter| matches!(letter, '.' | ',' | ';' | ':' | '!' | '?'))
                .collect();
            self.say(&format!("{}{after}", said.trim_end()), pages);
            from = end + after.chars().count();
        }
        self.say(&words(from, text.len()), Vec::new());
    }
}

/// `address` as a page's is kept: `http` or `https`, on one line, without the mark a
/// provider puts on it to say whose reader comes.
#[must_use]
pub fn address_of(address: &str) -> Option<String> {
    let address = address.trim();
    let rest = address
        .strip_prefix("https://")
        .or_else(|| address.strip_prefix("http://"))?;
    let odd = |letter: char| {
        letter.is_whitespace() || letter.is_control() || matches!(letter, '"' | '<' | '>' | '\\')
    };
    if rest.is_empty() || address.len() > LONGEST_ADDRESS || address.contains(odd) {
        return None;
    }
    let mut kept = address.to_owned();
    for (mark, left) in [("?utm_source=openai&", "?"), ("&utm_source=openai&", "&")] {
        kept = kept.replace(mark, left);
    }
    for mark in ["?utm_source=openai", "&utm_source=openai"] {
        if let Some(at) = kept.find(mark) {
            let after = kept[at + mark.len()..].to_owned();
            if after.is_empty() || after.starts_with('#') {
                kept.truncate(at);
                kept.push_str(&after);
            }
        }
    }
    Some(kept)
}

/// `text` on one line, its spaces single and nothing in it that a terminal obeys.
fn one_line(text: &str) -> String {
    text.split(|letter: char| letter.is_whitespace() || letter.is_control())
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    // Each statement keeps the pages it was said from, the marks a model writes in its words
    // dropped, and what it gave no page for is known for its own.
    #[test]
    fn a_statement_stands_with_its_own_pages() {
        let text = "Rust 2.0 is out ([a.org](https://a.org/x?utm_source=openai)) \
                    ([b.org](https://b.org/y)). I like it. Ünïcode é ([a.org](https://a.org/x)).";
        let place = |mark: &str, nth: usize| {
            let at = text.match_indices(mark).nth(nth).unwrap().0;
            let start = text[..at].chars().count();
            (start, start + mark.chars().count())
        };
        let cite = |(start, end): (usize, usize), url: &str| {
            json!({ "type": "url_citation", "start_index": start, "end_index": end,
                    "url": url, "title": "A page" })
        };
        let output = json!([
            { "type": "web_search_call", "status": "completed", "action": {
                "type": "search", "queries": ["rust 2.0"],
                "sources": [{ "type": "url", "url": "https://c.org/z" },
                            { "type": "api", "name": "oai-weather" }] },
              "results": [{ "type": "text_result", "url": "https://a.org/x",
                            "title": "A", "snippet": "Rust 2.0\nis out" }] },
            { "type": "message", "content": [{ "type": "output_text", "text": text,
                "annotations": [
                    cite(place("([a.org](https://a.org/x?utm_source=openai))", 0),
                         "https://a.org/x?utm_source=openai"),
                    cite(place("([b.org](https://b.org/y))", 0), "https://b.org/y"),
                    cite(place("([a.org](https://a.org/x))", 0), "https://a.org/x"),
                ] }] },
        ]);
        let found = Found::of_responses(&output);
        assert_eq!(found.queries, ["rust 2.0"]);
        let addresses: Vec<&str> = found.pages.iter().map(|p| p.address.as_str()).collect();
        assert_eq!(
            addresses,
            ["https://a.org/x", "https://c.org/z", "https://b.org/y"]
        );
        assert_eq!(found.pages[0].passages, ["Rust 2.0 is out"]);
        let said: Vec<(&str, &[usize])> = found
            .said
            .iter()
            .map(|said| (said.text.trim(), said.pages.as_slice()))
            .collect();
        assert_eq!(
            said,
            [
                ("Rust 2.0 is out.", [0, 2].as_slice()),
                ("I like it. Ünïcode é.", &[0]),
            ]
        );
    }

    #[test]
    fn only_a_pages_address_is_kept() {
        for (given, kept) in [
            ("https://a.org/x?utm_source=openai", Some("https://a.org/x")),
            (
                "https://a.org/x?b=1&utm_source=openai#c",
                Some("https://a.org/x?b=1#c"),
            ),
            (
                "https://a.org/x?utm_source=openai&b=1",
                Some("https://a.org/x?b=1"),
            ),
            (
                "https://a.org/?utm_source=openaix",
                Some("https://a.org/?utm_source=openaix"),
            ),
            ("file:///etc/passwd", None),
            ("javascript:alert(1)", None),
            ("https://a.org/\u{1b}]8", None),
            ("https://", None),
        ] {
            assert_eq!(address_of(given).as_deref(), kept, "{given}");
        }
    }
}
