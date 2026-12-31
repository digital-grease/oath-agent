//! What is for whoever makes the pages: running a script in one, giving it files, showing it on
//! another device, loading an extension, recording, and keeping what it gives.

use std::sync::PoisonError;
use std::time::Duration;

use base64::Engine as _;
use serde_json::{Value, json};

use super::{Browser, Done, FileMade, LOADING, LONGEST_READING, Stopped, said};
use crate::seen;
use crate::state::VIEW;
use crate::step::{Device, Kept, Recorded, Target};
use crate::wire::Fault;

const RECORDER: &str = include_str!("../scripts/recorder.js");
const TAKES_FILES: &str = include_str!("../scripts/takes_files.js");

/// How long a script may run. **Provisional**.
const SCRIPT: Duration = Duration::from_secs(30);

/// The largest file made at once, in bytes. **Provisional**: past it a film or a snapshot is
/// refused rather than half kept.
pub(super) const LARGEST_FILE: usize = 256 << 20;

/// How much of a file is asked for at a time.
const PART: usize = 3 << 20;

/// What of a browser's doing is traced: what its own tools show as a page's performance.
const TRACED: [&str; 9] = [
    "-*",
    "devtools.timeline",
    "v8.execute",
    "disabled-by-default-devtools.timeline",
    "disabled-by-default-devtools.timeline.frame",
    "disabled-by-default-v8.cpu_profiler",
    "blink.user_timing",
    "loading",
    "latencyInfo",
];

fn decoded(text: &Value) -> Result<Vec<u8>, Stopped> {
    base64::engine::general_purpose::STANDARD
        .decode(text.as_str().unwrap_or_default())
        .map_err(|_| Stopped::Said("the browser gave no file that can be read".to_owned()))
}

impl Browser {
    /// Run `code` in the page, as its own scripts run.
    pub(super) async fn javascript(&self, code: &str) -> Result<Done, Stopped> {
        let (session, _) = self.here()?;
        {
            let mut known = self.state.known();
            if let Some(tab) = known.here().map(|tab| tab.name.clone()) {
                known.scripted.insert(tab);
            }
        }
        let ran = self.wire.call_within(
            Some(&session),
            "Runtime.evaluate",
            json!({ "expression": code, "replMode": true, "awaitPromise": true,
                    "userGesture": true, "returnByValue": true,
                    "timeout": SCRIPT.as_millis() as u64 }),
            SCRIPT + Duration::from_secs(5),
        );
        tokio::pin!(ran);
        let mut changes = self.state.changes();
        // A box of the page's own holds it, and is told of instead.
        let ran = loop {
            tokio::select! {
                biased;
                ran = &mut ran => break ran,
                _ = changes.changed() => {
                    if self.interrupted() {
                        self.settle().await?;
                        return Ok(Done::told("it runs, and the page waits on a box of its own"));
                    }
                }
            }
        };
        let ran = match ran {
            Ok(ran) => ran,
            Err(Fault::Slow(_)) => {
                self.wire
                    .tell(Some(&session), "Runtime.terminateExecution", json!({}));
                return said(format!(
                    "it had not ended in {} seconds, and was stopped",
                    SCRIPT.as_secs()
                ));
            }
            Err(fault) => return Err(fault.into()),
        };
        if let Some(details) = ran.get("exceptionDetails") {
            let threw = details["exception"]["description"]
                .as_str()
                .or_else(|| details["text"].as_str())
                .unwrap_or("something");
            return said(format!("it threw {}", seen::cut(&seen::tidy(threw), 1_000)));
        }
        self.settle().await?;
        let came = &ran["result"];
        let told = match (&came["value"], came["unserializableValue"].as_str()) {
            (_, Some(number)) => number.to_owned(),
            (Value::String(words), _) => oath_core::text::reveal_keeping_lines(words).into_owned(),
            (Value::Null, _) if came["type"] == "undefined" => "undefined".to_owned(),
            (Value::Null, _) if came["subtype"] != "null" => came["description"]
                .as_str()
                .map(seen::tidy)
                .unwrap_or_default(),
            (value, _) => serde_json::to_string_pretty(value).unwrap_or_default(),
        };
        Ok(Done::read(if told.len() > LONGEST_READING {
            format!(
                "{}\n({} bytes in all; have the script give less)",
                seen::cut(&told, LONGEST_READING),
                told.len()
            )
        } else {
            told
        }))
    }

    /// Whether a page is open that a script of the agent's has run in, or could have reached.
    #[must_use]
    pub fn scripted(&self) -> bool {
        !self.state.known().scripted.is_empty()
    }

    /// Empty the tab steps are done in where a script of the agent's has run in its page, so that
    /// nothing of it is there when the tab goes elsewhere.
    ///
    /// # Errors
    ///
    /// Why it could not be.
    pub async fn leave_the_script(&self) -> Result<(), Stopped> {
        let session = {
            let known = self.state.known();
            known
                .here()
                .filter(|tab| known.scripted.contains(&tab.name))
                .map(|tab| tab.session.clone())
        };
        let Some(session) = session else {
            return Ok(());
        };
        self.act(&session, "Page.navigate", json!({ "url": "about:blank" }))
            .await?;
        self.until(LOADING, |browser| {
            browser
                .state
                .known()
                .here()
                .is_none_or(|tab| tab.address == "about:blank")
        })
        .await;
        Ok(())
    }

    /// Give files to the element `reference`, or to the one the page asked for them by.
    pub(super) async fn upload(
        &self,
        reference: Option<&str>,
        paths: &[String],
    ) -> Result<Done, Stopped> {
        let count = match paths.len() {
            1 => "1 file".to_owned(),
            more => format!("{more} files"),
        };
        let Some(reference) = reference else {
            let asked = self
                .state
                .known()
                .here_mut()
                .and_then(|tab| tab.chooser.take());
            let Some(asked) = asked else {
                return said("the page asks for no file; name the element that takes one, `ref`");
            };
            self.act(
                &asked.session,
                "DOM.setFileInputFiles",
                json!({ "files": paths, "backendNodeId": asked.element }),
            )
            .await?;
            self.settle().await?;
            return Ok(Done::told(format!(
                "gave the page the {count} it asked for"
            )));
        };
        let referred = self.referred(reference)?;
        self.bring_into_view(&referred).await?;
        let takes = self.object_of(&referred, TAKES_FILES).await?;
        if let Some(takes) = takes {
            self.act(
                &referred.session,
                "DOM.setFileInputFiles",
                json!({ "files": paths, "objectId": takes }),
            )
            .await?;
        } else {
            // One that takes them dropped on it.
            let spot = self
                .spot(
                    &Target::Element {
                        reference: reference.to_owned(),
                    },
                    true,
                )
                .await?;
            let (session, _) = self.here()?;
            for how in ["dragEnter", "dragOver", "drop"] {
                self.act(
                    &session,
                    "Input.dispatchDragEvent",
                    json!({ "type": how, "x": spot.x, "y": spot.y,
                            "data": { "items": [], "files": paths, "dragOperationsMask": 1 } }),
                )
                .await?;
            }
        }
        self.settle().await?;
        Ok(Done::told(format!("gave {count} to {}", referred.was)))
    }

    /// Have the tab be on `device`.
    pub(super) async fn emulate(&self, device: &Device) -> Result<Done, Stopped> {
        let (session, _) = self.here()?;
        let (width, height) = (
            device.width.unwrap_or(VIEW.0),
            device.height.unwrap_or(VIEW.1),
        );
        // Those that may be refused first, so that one that is changes nothing.
        let zone = device.time_zone.as_deref().unwrap_or_default();
        let no_zone = || format!("{zone:?} is no time zone, as Europe/Berlin is");
        let set = self
            .call(
                &session,
                "Emulation.setTimezoneOverride",
                json!({ "timezoneId": zone }),
            )
            .await;
        // Some it does not know it takes, and then keeps none.
        let keeps = self
            .call(
                &session,
                "Runtime.evaluate",
                json!({ "expression": "Intl.DateTimeFormat().resolvedOptions().timeZone",
                        "returnByValue": true }),
            )
            .await?;
        if set.is_err() || !(zone.is_empty() || keeps["result"]["value"] == zone) {
            let _ = self
                .call(
                    &session,
                    "Emulation.setTimezoneOverride",
                    json!({ "timezoneId": "" }),
                )
                .await;
            return said(no_zone());
        }
        let locale = device.locale.as_deref();
        if self
            .call(
                &session,
                "Emulation.setLocaleOverride",
                locale.map_or_else(|| json!({}), |locale| json!({ "locale": locale })),
            )
            .await
            .is_err()
        {
            return said(format!("{locale:?} is no language and place, as de-DE is"));
        }
        let version = self
            .wire
            .call(None, "Browser.getVersion", json!({}))
            .await?;
        self.call(
            &session,
            "Emulation.setUserAgentOverride",
            json!({ "userAgent": version["userAgent"], "acceptLanguage": locale.unwrap_or("en-US") }),
        )
        .await?;
        self.call(
            &session,
            "Emulation.setDeviceMetricsOverride",
            json!({ "width": width, "height": height,
                    "deviceScaleFactor": device.scale.unwrap_or(1.0), "mobile": device.mobile }),
        )
        .await?;
        self.call(
            &session,
            "Emulation.setTouchEmulationEnabled",
            json!({ "enabled": device.touch, "maxTouchPoints": 5 }),
        )
        .await?;
        self.call(
            &session,
            "Emulation.setEmitTouchEventsForMouse",
            json!({ "enabled": device.touch,
                    "configuration": if device.mobile { "mobile" } else { "desktop" } }),
        )
        .await?;
        let mut prefers = Vec::new();
        if device.dark {
            prefers.push(json!({ "name": "prefers-color-scheme", "value": "dark" }));
        }
        if device.reduced_motion {
            prefers.push(json!({ "name": "prefers-reduced-motion", "value": "reduce" }));
        }
        self.call(
            &session,
            "Emulation.setEmulatedMedia",
            json!({ "media": if device.print { "print" } else { "" }, "features": prefers }),
        )
        .await?;
        match device.position {
            Some([north, east]) => {
                self.wire
                    .call(
                        None,
                        "Browser.grantPermissions",
                        json!({ "permissions": ["geolocation"] }),
                    )
                    .await?;
                self.call(
                    &session,
                    "Emulation.setGeolocationOverride",
                    json!({ "latitude": north, "longitude": east, "accuracy": 10 }),
                )
                .await?;
            }
            None => {
                self.call(&session, "Emulation.clearGeolocationOverride", json!({}))
                    .await?;
            }
        }
        let mut captured = Vec::new();
        captured.extend(device.camera.is_some().then_some("videoCapture"));
        captured.extend(device.microphone.is_some().then_some("audioCapture"));
        if !captured.is_empty() {
            self.wire
                .call(
                    None,
                    "Browser.grantPermissions",
                    json!({ "permissions": captured }),
                )
                .await?;
        }
        // Its frames of other sites are other processes', and as slow and as far away.
        let sessions: Vec<String> = {
            let mut known = self.state.known();
            let Some(tab) = known.here_mut() else {
                return said("no tab is open");
            };
            tab.view = (width, height);
            let name = tab.name.clone();
            known
                .sessions
                .iter()
                .filter(|(_, of)| of.tab == name)
                .map(|(session, _)| session.clone())
                .collect()
        };
        let bytes = |kilobits: Option<u32>| kilobits.map_or(-1.0, |k| f64::from(k) * 1000.0 / 8.0);
        for of in sessions {
            let _ = self
                .call(
                    &of,
                    "Network.emulateNetworkConditions",
                    json!({ "offline": device.offline,
                            "latency": device.latency_ms.unwrap_or(0),
                            "downloadThroughput": bytes(device.down_kbps),
                            "uploadThroughput": bytes(device.up_kbps) }),
                )
                .await;
        }
        self.call(
            &session,
            "Emulation.setCPUThrottlingRate",
            json!({ "rate": device.slowdown.unwrap_or(1.0) }),
        )
        .await?;
        *self.pointer.lock().unwrap_or_else(PoisonError::into_inner) = (0.0, 0.0);
        self.settle().await?;
        Ok(Done::told(if *device == Device::default() {
            format!("the tab is as it was at first, {width} by {height}")
        } else {
            format!("the tab is {width} by {height}, and as you say besides; read it again")
        }))
    }

    /// Load the extension whose folder is at `path`.
    pub(super) async fn load_extension(&self, path: &str) -> Result<Done, Stopped> {
        let loaded = self
            .wire
            .call(None, "Extensions.loadUnpacked", json!({ "path": path }))
            .await
            .map_err(|fault| match fault {
                Fault::Ended => Stopped::Gone,
                other => Stopped::Said(format!("the browser does not load it: {other}")),
            })?;
        let id = loaded["id"].as_str().unwrap_or_default().to_owned();
        self.state.known().extensions.insert(id.clone());
        Ok(Done::told(format!(
            "it is loaded, as {id}: its pages are at chrome-extension://{id}/, and it works on \
             those opened from now on"
        )))
    }

    // ── Recording ──────────────────────────────────────────────────────────

    pub(super) async fn record(&self, what: Recorded) -> Result<Done, Stopped> {
        let (session, _) = self.here()?;
        match what {
            Recorded::Trace => {
                if self.state.known().traced.is_some() {
                    return said("a trace is being recorded already; save it first");
                }
                self.call(
                    &session,
                    "Tracing.start",
                    json!({ "transferMode": "ReturnAsStream",
                            "traceConfig": { "recordMode": "recordAsMuchAsPossible",
                                             "includedCategories": TRACED } }),
                )
                .await?;
                self.state.known().traced = Some((session, None));
                Ok(Done::told("a trace is being recorded, until it is saved"))
            }
            Recorded::Video => {
                self.film(&session).await?;
                Ok(Done::told(
                    "what the tab shows is being filmed, until it is saved or for ten minutes",
                ))
            }
        }
    }

    async fn film(&self, session: &str) -> Result<(), Stopped> {
        let (width, height) = {
            let mut known = self.state.known();
            if known.filmed.is_some() || known.hiding {
                return said("a film is being made already; save it first");
            }
            known.hiding = true;
            known.here().map_or(VIEW, |tab| tab.view)
        };
        self.wire
            .call(
                None,
                "Target.createTarget",
                json!({ "url": "about:blank", "background": true }),
            )
            .await?;
        self.until(LOADING, |browser| browser.state.known().filmed.is_some())
            .await;
        let into = {
            let mut known = self.state.known();
            known.hiding = false;
            match &mut known.filmed {
                Some(film) => {
                    session.clone_into(&mut film.of);
                    film.into.clone()
                }
                None => return said("the browser makes no film"),
            }
        };
        let script = RECORDER
            .replace("WIDTH", &width.to_string())
            .replace("HEIGHT", &height.to_string());
        self.in_the_film(&into, &script).await?;
        self.call(
            session,
            "Page.startScreencast",
            json!({ "format": "jpeg", "quality": 80, "maxWidth": width, "maxHeight": height,
                    "everyNthFrame": 1 }),
        )
        .await?;
        Ok(())
    }

    /// Run a script of the host's own in the page that makes the film.
    async fn in_the_film(&self, session: &str, script: &str) -> Result<Value, Stopped> {
        let ran = self
            .call(
                session,
                "Runtime.evaluate",
                json!({ "expression": script, "awaitPromise": true, "returnByValue": true }),
            )
            .await?;
        if let Some(details) = ran.get("exceptionDetails") {
            tracing::debug!(%details, "a film was not made");
            return said("the browser makes no film");
        }
        Ok(ran["result"]["value"].clone())
    }

    async fn filmed(&self) -> Result<Vec<u8>, Stopped> {
        let film = self.state.known().filmed.take();
        let Some(film) = film else {
            return said("nothing is being filmed; record says to");
        };
        let _ = self.call(&film.of, "Page.stopScreencast", json!({})).await;
        let made = async {
            let size = self.in_the_film(&film.into, "stop()").await?;
            let size = usize::try_from(size.as_u64().unwrap_or_default()).unwrap_or(usize::MAX);
            if size > LARGEST_FILE {
                return said(format!(
                    "the film is {size} bytes, which is too large to keep"
                ));
            }
            let mut bytes = Vec::with_capacity(size);
            while bytes.len() < size {
                let part = self
                    .in_the_film(&film.into, &format!("part({}, {PART})", bytes.len()))
                    .await?;
                let part = decoded(&part)?;
                if part.is_empty() {
                    break;
                }
                bytes.extend(part);
            }
            Ok(bytes)
        }
        .await;
        self.wire.tell(
            None,
            "Target.closeTarget",
            json!({ "targetId": film.target }),
        );
        made
    }

    async fn traced(&self) -> Result<Vec<u8>, Stopped> {
        let session = match &self.state.known().traced {
            Some((session, _)) => session.clone(),
            None => return said("no trace is being recorded; record says to"),
        };
        let ended = self.call(&session, "Tracing.end", json!({})).await;
        let came = self
            .until(LOADING, |browser| {
                matches!(browser.state.known().traced, Some((_, Some(_))))
            })
            .await;
        let traced = self.state.known().traced.take();
        ended?;
        match traced {
            Some((session, Some(stream))) if came => self.whole(&session, &stream).await,
            _ => said("the browser gave no trace"),
        }
    }

    /// The whole of what the browser hands over as `stream`.
    async fn whole(&self, session: &str, stream: &str) -> Result<Vec<u8>, Stopped> {
        let mut bytes = Vec::new();
        loop {
            let part = self
                .call(
                    session,
                    "IO.read",
                    json!({ "handle": stream, "size": PART }),
                )
                .await?;
            if part["base64Encoded"].as_bool() == Some(true) {
                bytes.extend(decoded(&part["data"])?);
            } else {
                bytes.extend(part["data"].as_str().unwrap_or_default().as_bytes());
            }
            let over = part["eof"].as_bool() != Some(false);
            if over || bytes.len() > LARGEST_FILE {
                self.wire
                    .tell(Some(session), "IO.close", json!({ "handle": stream }));
                return if over {
                    Ok(bytes)
                } else {
                    said("it is too large to keep")
                };
            }
        }
    }

    // ── Keeping ────────────────────────────────────────────────────────────

    pub(super) async fn save(&self, what: &Kept, name: Option<&str>) -> Result<Done, Stopped> {
        let (session, address) = self.here()?;
        let called = |ending: &str| {
            name.map_or_else(
                || format!("{}.{ending}", named_after(&address)),
                str::to_owned,
            )
        };
        let made = |name: String, media_type: &str, bytes: Vec<u8>| Done {
            file: Some(FileMade::Bytes {
                name,
                media_type: media_type.to_owned(),
                bytes,
            }),
            ..Done::told("kept")
        };
        Ok(match what {
            Kept::Recorded(Recorded::Video) => {
                made(called("webm"), "video/webm", self.filmed().await?)
            }
            Kept::Recorded(Recorded::Trace) => {
                made(called("json"), "application/json", self.traced().await?)
            }
            Kept::Pdf => {
                let printed = self
                    .call(
                        &session,
                        "Page.printToPDF",
                        json!({ "printBackground": true, "preferCSSPageSize": true,
                                "transferMode": "ReturnAsStream" }),
                    )
                    .await?;
                let stream = printed["stream"].as_str().unwrap_or_default();
                let bytes = self.whole(&session, stream).await?;
                made(called("pdf"), "application/pdf", bytes)
            }
            Kept::Page => {
                let page = self
                    .call(
                        &session,
                        "Page.captureSnapshot",
                        json!({ "format": "mhtml" }),
                    )
                    .await?;
                let bytes = page["data"]
                    .as_str()
                    .unwrap_or_default()
                    .as_bytes()
                    .to_vec();
                made(called("mhtml"), "multipart/related", bytes)
            }
            Kept::Picture => {
                let taken = self.screenshot(true).await?;
                let Some(picture) = taken.picture else {
                    return said("the browser gave no picture");
                };
                made(called("png"), "image/png", picture.bytes)
            }
            Kept::Heap => {
                self.state.known().heap = Some(String::new());
                let taken = self
                    .wire
                    .call_within(
                        Some(&session),
                        "HeapProfiler.takeHeapSnapshot",
                        json!({ "reportProgress": false }),
                        Duration::from_secs(120),
                    )
                    .await;
                let heap = self.state.known().heap.take().unwrap_or_default();
                taken.map_err(Stopped::from)?;
                if heap.is_empty() {
                    return said("it is too large to keep");
                }
                made(
                    called("heapsnapshot"),
                    "application/json",
                    heap.into_bytes(),
                )
            }
            Kept::Download(number) => return self.downloaded(*number, name).await,
            Kept::Response(number) => {
                let (id, of, address) = self.answered(*number)?;
                let answered = self
                    .call(&of, "Network.getResponseBody", json!({ "requestId": id }))
                    .await
                    .map_err(|_| {
                        Stopped::Said("what it was answered with is not kept any more".to_owned())
                    })?;
                let bytes = if answered["base64Encoded"].as_bool() == Some(true) {
                    decoded(&answered["body"])?
                } else {
                    answered["body"]
                        .as_str()
                        .unwrap_or_default()
                        .as_bytes()
                        .to_vec()
                };
                let name = name.map_or_else(|| last_of(&address), str::to_owned);
                made(name, "application/octet-stream", bytes)
            }
        })
    }

    async fn downloaded(&self, number: usize, name: Option<&str>) -> Result<Done, Stopped> {
        let of = |browser: &Self| {
            browser
                .state
                .known()
                .downloads
                .get(number.wrapping_sub(1))
                .cloned()
        };
        if of(self).is_none() {
            return said(format!("no page has given a download-{number}"));
        }
        self.until(LOADING, |browser| {
            of(browser).is_none_or(|download| download.whole.is_some())
        })
        .await;
        match of(self) {
            Some(download) if download.whole == Some(true) => Ok(Done {
                file: Some(FileMade::Given {
                    id: download.id,
                    name: name.map_or_else(|| last_of(&download.name), str::to_owned),
                }),
                ..Done::told("kept")
            }),
            Some(download) if download.whole == Some(false) => {
                said(format!("download-{number} was given up"))
            }
            Some(download) => said(format!(
                "download-{number} is still coming, {} bytes of it so far; save it later",
                download.bytes
            )),
            None => said(format!("no page has given a download-{number}")),
        }
    }
}

/// A file's name made of the last part of an address or a path, one no folder is in.
fn last_of(address: &str) -> String {
    let path = address.split(['?', '#']).next().unwrap_or_default();
    let last = path
        .rsplit(['/', '\\'])
        .find(|part| !part.is_empty())
        .unwrap_or_default();
    let name: String = last
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, ':' | '*' | '"' | '<' | '>' | '|'))
        .take(150)
        .collect();
    let name = name.trim_start_matches('.').trim();
    if name.is_empty() {
        "file".to_owned()
    } else {
        name.to_owned()
    }
}

/// What a page's own file is called: after the last part of its address, or its host.
fn named_after(address: &str) -> String {
    let path = address
        .split_once("://")
        .map_or(address, |(_, rest)| rest.trim_end_matches('/'));
    let last = last_of(path);
    let stem = match last.rsplit_once('.') {
        Some((stem, ending)) if ending.len() <= 5 && path.contains('/') => stem,
        _ => &last,
    };
    stem.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_is_named_after_what_it_is_of_and_is_in_no_folder() {
        for (address, name) in [
            ("http://localhost:3000/", "localhost3000"),
            ("https://example.com/docs/start.html?x=1", "start"),
            ("https://example.com/docs/", "docs"),
            ("about:blank", "aboutblank"),
        ] {
            assert_eq!(named_after(address), name, "{address}");
        }
        for (given, name) in [
            ("../../etc/passwd", "passwd"),
            ("..", "file"),
            ("a\\b\\c.exe", "c.exe"),
            (".bashrc", "bashrc"),
            ("report.pdf", "report.pdf"),
        ] {
            assert_eq!(last_of(given), name, "{given}");
        }
    }
}
