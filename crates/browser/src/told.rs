//! What a recording comes to, in words: a trace of how a page came and worked, and all that its
//! scripts hold in memory. The whole is kept as a file; this is what a person would look for in it
//! first.

use std::collections::HashMap;

use serde::Deserialize;
use serde::de::IgnoredAny;
use serde_json::Value;

use crate::seen::{cut, tidy};

/// How many of each kind are told of.
const MOST: usize = 8;

/// A task longer than this holds the page up, in milliseconds.
const LONG: f64 = 50.0;

#[derive(Deserialize)]
struct Trace {
    #[serde(rename = "traceEvents")]
    events: Vec<Happened>,
}

#[derive(Deserialize)]
struct Happened {
    #[serde(default)]
    name: String,
    /// When it began, and how long it took, in microseconds.
    #[serde(default)]
    ts: f64,
    #[serde(default)]
    dur: f64,
    #[serde(default)]
    pid: i64,
    #[serde(default)]
    tid: i64,
    #[serde(default)]
    args: Value,
}

/// What the trace `whole` tells of how a page came and worked; none where it cannot be read.
#[must_use]
pub fn of_a_trace(whole: &[u8]) -> Option<String> {
    let trace: Trace = serde_json::from_slice(whole).ok()?;
    let data = |of: &Happened, name: &str| of.args["data"][name].clone();
    // The last page that was gone to, or all of it where none was.
    let began = trace.events.iter().rfind(|of| {
        of.name == "navigationStart"
            && of.args["data"]["documentLoaderURL"]
                .as_str()
                .is_some_and(|url| url.starts_with("http"))
    });
    let start = match began {
        Some(began) => began.ts,
        None => (trace.events.iter())
            .map(|of| of.ts)
            .filter(|ts| *ts > 0.0)
            .fold(f64::MAX, f64::min),
    };
    let main = began.map(|began| (began.pid, began.tid)).or_else(|| {
        (trace.events.iter())
            .find(|of| of.name == "EvaluateScript" || of.name == "Layout")
            .map(|of| (of.pid, of.tid))
    });
    let mut events: Vec<&Happened> = trace.events.iter().filter(|of| of.ts >= start).collect();
    events.sort_by(|a, b| a.ts.total_cmp(&b.ts));
    let since = |of: &Happened| (of.ts - start) / 1000.0;
    let seconds = |ms: f64| {
        if ms >= 1000.0 {
            format!("{:.2} s", ms / 1000.0)
        } else {
            format!("{ms:.0} ms")
        }
    };
    let short = |url: &Value| cut(&tidy(url.as_str().unwrap_or_default()), 160);
    let mut told = Vec::new();

    let mut came = Vec::new();
    if let Some(first) = events.iter().find(|of| of.name == "firstContentfulPaint") {
        came.push(format!("first drawn after {} (FCP)", seconds(since(first))));
    }
    let largest = (events.iter()).rfind(|of| of.name == "largestContentfulPaint::Candidate");
    if let Some(largest) = largest {
        let what = data(largest, "type").as_str().unwrap_or("text").to_owned();
        let node = tidy(data(largest, "nodeName").as_str().unwrap_or_default());
        came.push(format!(
            "its largest part, {}, after {} (LCP)",
            cut(&if node.is_empty() { what } else { node }, 80),
            seconds(since(largest))
        ));
    }
    came.push(format!(
        "moved about by {:.3} (CLS)",
        shifted(&events, start)
    ));
    let slowest = (events.iter())
        .filter(|of| of.name == "EventTiming" && data(of, "interactionId").as_u64() > Some(0))
        .filter_map(|of| Some((data(of, "duration").as_f64()?, of)))
        .max_by(|(a, _), (b, _)| a.total_cmp(b));
    if let Some((long, of)) = slowest {
        came.push(format!(
            "its slowest answer to a hand, {}, took {} (INP)",
            data(of, "type").as_str().unwrap_or("press"),
            seconds(long)
        ));
    }
    if !came.is_empty() {
        told.push(format!("the page: {}", came.join("; ")));
    }

    let on_main = |of: &&Happened| Some((of.pid, of.tid)) == main;
    let long: Vec<(f64, f64)> = (events.iter().copied())
        .filter(on_main)
        .filter(|of| of.name == "RunTask" && of.dur / 1000.0 > LONG)
        .map(|of| (of.dur / 1000.0, since(of)))
        .collect();
    if let Some((longest, at)) = long.iter().copied().max_by(|(a, _), (b, _)| a.total_cmp(b)) {
        let past: f64 = long.iter().map(|(long, _)| long - LONG).sum();
        told.push(format!(
            "held up: {} task{} of over {LONG:.0} ms, {} past that in all (TBT); the longest {} at {}",
            long.len(),
            if long.len() == 1 { "" } else { "s" },
            seconds(past),
            seconds(longest),
            seconds(at)
        ));
    }

    // What runs within another is that one's time.
    let mut scripts: HashMap<String, f64> = HashMap::new();
    let mut until = 0.0;
    let mut styles = 0.0;
    for of in events.iter().copied().filter(on_main) {
        match of.name.as_str() {
            "EvaluateScript" | "FunctionCall" | "v8.compile" | "v8.run" if of.ts >= until => {
                until = of.ts + of.dur;
                let url = short(&data(of, "url"));
                if !url.is_empty() {
                    *scripts.entry(url).or_default() += of.dur / 1000.0;
                }
            }
            "Layout" | "UpdateLayoutTree" => styles += of.dur / 1000.0,
            _ => {}
        }
    }
    let mut scripts: Vec<(String, f64)> = scripts.into_iter().collect();
    scripts.sort_by(|(_, a), (_, b)| b.total_cmp(a));
    let listed: Vec<String> = (scripts.iter().take(MOST))
        .filter(|(_, long)| *long >= 1.0)
        .map(|(url, long)| format!("{url} {}", seconds(*long)))
        .collect();
    if !listed.is_empty() {
        told.push(format!("scripts that ran longest: {}", listed.join(", ")));
    }
    if styles >= 1.0 {
        told.push(format!("laying it out took {}", seconds(styles)));
    }
    told.extend(asked(&events, start, &seconds));
    (!told.is_empty()).then(|| told.join("\n"))
}

/// How much of what was drawn moved with nobody's hand on it: the worst five seconds of it.
fn shifted(events: &[&Happened], start: f64) -> f64 {
    let (mut worst, mut now, mut first, mut last) = (0.0_f64, 0.0, start, start);
    for of in events.iter().filter(|of| of.name == "LayoutShift") {
        let data = &of.args["data"];
        if data["had_recent_input"].as_bool() == Some(true) {
            continue;
        }
        if of.ts - last > 1e6 || of.ts - first > 5e6 {
            (now, first) = (0.0, of.ts);
        }
        last = of.ts;
        now += data["score"].as_f64().unwrap_or_default();
        worst = worst.max(now);
    }
    worst
}

/// What was asked for that took longest, and what was largest.
fn asked(events: &[&Happened], start: f64, seconds: &impl Fn(f64) -> String) -> Vec<String> {
    #[derive(Default)]
    struct One {
        url: String,
        began: f64,
        took: f64,
        bytes: f64,
    }
    let mut each: HashMap<&str, One> = HashMap::new();
    for of in events {
        let data = &of.args["data"];
        let Some(id) = data["requestId"].as_str() else {
            continue;
        };
        let one = each.entry(id).or_default();
        match of.name.as_str() {
            "ResourceSendRequest" => {
                one.url = cut(&tidy(data["url"].as_str().unwrap_or_default()), 160);
                one.began = (of.ts - start) / 1000.0;
            }
            "ResourceFinish" => {
                one.took = (of.ts - start) / 1000.0 - one.began;
                one.bytes = data["encodedDataLength"].as_f64().unwrap_or_default();
            }
            _ => {}
        }
    }
    let mut each: Vec<One> = each
        .into_values()
        .filter(|one| !one.url.is_empty() && one.took > 0.0)
        .collect();
    if each.is_empty() {
        return Vec::new();
    }
    let bytes: f64 = each.iter().map(|one| one.bytes).sum();
    let mut told = vec![format!(
        "asked for {} things, {:.0} KB in all",
        each.len(),
        bytes / 1000.0
    )];
    each.sort_by(|a, b| b.took.total_cmp(&a.took));
    let slowest: Vec<String> = (each.iter().take(3))
        .map(|one| format!("{} {}", one.url, seconds(one.took)))
        .collect();
    told.push(format!("the slowest: {}", slowest.join(", ")));
    each.sort_by(|a, b| b.bytes.total_cmp(&a.bytes));
    let largest: Vec<String> = (each.iter().take(3))
        .filter(|one| one.bytes >= 1000.0)
        .map(|one| format!("{} {:.0} KB", one.url, one.bytes / 1000.0))
        .collect();
    if !largest.is_empty() {
        told.push(format!("the largest: {}", largest.join(", ")));
    }
    told
}

#[derive(Deserialize)]
struct Heap {
    snapshot: Snapshot,
    nodes: Vec<u64>,
    #[allow(dead_code)]
    #[serde(default)]
    edges: IgnoredAny,
    strings: Vec<String>,
}

#[derive(Deserialize)]
struct Snapshot {
    meta: Meta,
}

#[derive(Deserialize)]
struct Meta {
    node_fields: Vec<String>,
    node_types: Vec<Value>,
}

/// What the heap snapshot `whole` tells of what a page's scripts hold; none where it cannot be
/// read.
#[must_use]
pub fn of_a_heap(whole: &[u8]) -> Option<String> {
    let heap: Heap = serde_json::from_slice(whole).ok()?;
    let fields = &heap.snapshot.meta.node_fields;
    let at = |name: &str| fields.iter().position(|field| field == name);
    let (kind, name, size) = (at("type")?, at("name")?, at("self_size")?);
    let detached = at("detachedness");
    let kinds: Vec<&str> = (heap.snapshot.meta.node_types.first()?.as_array()?)
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let mut all = 0;
    let mut each: HashMap<(&str, &str), (u64, u64)> = HashMap::new();
    let mut gone: HashMap<&str, u64> = HashMap::new();
    for node in heap.nodes.chunks_exact(fields.len().max(1)) {
        let index = |of: u64| usize::try_from(of).unwrap_or(usize::MAX);
        let kind = kinds.get(index(node[kind])).copied().unwrap_or("other");
        let name = heap
            .strings
            .get(index(node[name]))
            .map_or("", String::as_str);
        all += node[size];
        // Every string is itself; what they are together is what is told.
        let name = match kind {
            "object" | "native" | "closure" => name,
            _ => "",
        };
        let one = each.entry((kind, name)).or_default();
        *one = (one.0 + 1, one.1 + node[size]);
        if detached.is_some_and(|at| node[at] == 2) {
            *gone.entry(name).or_default() += 1;
        }
    }
    let mb = |bytes: u64| {
        #[allow(clippy::cast_precision_loss)]
        let bytes = bytes as f64;
        format!("{:.1} MB", bytes / 1e6)
    };
    let mut each: Vec<_> = each.into_iter().collect();
    each.sort_by(|(_, (_, a)), (_, (_, b))| b.cmp(a));
    let listed: Vec<String> = (each.iter().take(MOST))
        .map(|((kind, name), (count, bytes))| {
            let called = cut(&tidy(name), 80);
            let what = if called.is_empty() { *kind } else { &called };
            format!("{count} {what} {}", mb(*bytes))
        })
        .collect();
    let mut told = vec![format!(
        "the page holds {} in all; the most of it: {}",
        mb(all),
        listed.join(", ")
    )];
    if !gone.is_empty() {
        let mut gone: Vec<_> = gone.into_iter().collect();
        gone.sort_by(|(_, a), (_, b)| b.cmp(a));
        let listed: Vec<String> = (gone.iter().take(MOST))
            .map(|(name, count)| format!("{count} {}", cut(&tidy(name), 80)))
            .collect();
        told.push(format!(
            "kept though they are on no page any more: {}",
            listed.join(", ")
        ));
    }
    Some(told.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // What a person looks for in a trace is told: how soon the page came, what moved, what held it
    // up and whose scripts those were, from the page that was last gone to and no other.
    #[test]
    fn a_trace_is_told_in_words() {
        let at = |name: &str, ms: f64, dur: f64, data: Value| {
            json!({ "name": name, "ts": ms * 1000.0, "dur": dur * 1000.0, "pid": 1, "tid": 2,
                    "args": { "data": data } })
        };
        let gone_to = |ms: f64, url: &str| {
            at(
                "navigationStart",
                ms,
                0.0,
                json!({ "documentLoaderURL": url }),
            )
        };
        let trace = json!({ "traceEvents": [
            gone_to(1.0, "http://localhost/before"),
            at("LayoutShift", 5.0, 0.0, json!({ "score": 0.9 })),
            gone_to(100.0, "http://localhost/"),
            gone_to(100.5, ""),
            at("firstContentfulPaint", 300.0, 0.0, json!({})),
            at("largestContentfulPaint::Candidate", 400.0, 0.0, json!({ "type": "text" })),
            at("largestContentfulPaint::Candidate", 2_600.0, 0.0,
               json!({ "type": "image", "nodeName": "IMG class='hero'" })),
            at("LayoutShift", 500.0, 0.0, json!({ "score": 0.1 })),
            at("LayoutShift", 900.0, 0.0, json!({ "score": 0.05 })),
            at("LayoutShift", 950.0, 0.0, json!({ "score": 0.5, "had_recent_input": true })),
            at("LayoutShift", 9_000.0, 0.0, json!({ "score": 0.02 })),
            at("RunTask", 1_000.0, 250.0, json!({})),
            at("RunTask", 1_300.0, 40.0, json!({})),
            at("EvaluateScript", 1_010.0, 200.0, json!({ "url": "http://localhost/app.js" })),
            at("FunctionCall", 1_020.0, 100.0, json!({ "url": "http://localhost/other.js" })),
            at("EventTiming", 3_000.0, 0.0,
               json!({ "type": "click", "duration": 320, "interactionId": 7 })),
            at("ResourceSendRequest", 110.0, 0.0,
               json!({ "requestId": "1", "url": "http://localhost/hero.jpg" })),
            at("ResourceFinish", 2_500.0, 0.0,
               json!({ "requestId": "1", "encodedDataLength": 900_000 })),
        ] });
        let told = of_a_trace(trace.to_string().as_bytes()).unwrap();
        for part in [
            "first drawn after 200 ms (FCP)",
            "IMG class='hero', after 2.50 s (LCP)",
            "moved about by 0.150 (CLS)",
            "click, took 320 ms (INP)",
            "1 task of over 50 ms, 200 ms past that in all (TBT); the longest 250 ms at 900 ms",
            "scripts that ran longest: http://localhost/app.js 200 ms",
            "asked for 1 things, 900 KB in all",
            "http://localhost/hero.jpg 2.39 s",
        ] {
            assert!(told.contains(part), "{part}: {told}");
        }
        assert!(
            !told.contains("other.js"),
            "what runs within another: {told}"
        );
        assert_eq!(of_a_trace(b"not one"), None);
    }

    // What a page's scripts hold is told by what holds the most, and what was taken off the page
    // and is kept all the same.
    #[test]
    fn a_heap_is_told_in_words() {
        let heap = json!({
            "snapshot": { "meta": {
                "node_fields": ["type", "name", "id", "self_size", "edge_count", "detachedness"],
                "node_types": [["hidden", "string", "object", "native"], "string", "number"],
            } },
            "nodes": [
                2, 0, 1, 3_000_000, 0, 0,
                2, 0, 3, 1_000_000, 0, 0,
                1, 1, 5, 500_000, 0, 0,
                3, 2, 7, 100, 0, 2,
                3, 2, 9, 100, 0, 1,
            ],
            "edges": [1, 2, 3],
            "strings": ["Order", "a long string", "Detached <div>"],
        });
        let told = of_a_heap(heap.to_string().as_bytes()).unwrap();
        assert!(
            told.starts_with(
                "the page holds 4.5 MB in all; the most of it: 2 Order 4.0 MB, 1 string 0.5 MB"
            ),
            "{told}"
        );
        assert!(
            told.ends_with("on no page any more: 1 Detached <div>"),
            "{told}"
        );
        assert_eq!(of_a_heap(b"{}"), None);
    }
}
