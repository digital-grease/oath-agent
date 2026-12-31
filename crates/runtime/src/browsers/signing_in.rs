//! A person signing in to a site for their agents, in a window of the browser they have installed.
//!
//! It is their own browser with a profile made for this, started as they would start it, with no
//! sandbox of oath's in the way: the site's real address in its bar, their keyboard, their passkeys
//! and their phone. No agent is there. Nothing here touches a page of theirs or hears what they
//! type: only which addresses the window goes by, and, once they say they are done or close it,
//! what the site keeps of them ([`Keeps`]). The profile then goes, with all else that is in it.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use oath_browser::keeps::Keeps;
use oath_browser::window::Window;
use oath_browser::work::{Browser as Pages, ByHand};
use oath_execution::browser::Browser;
use oath_execution::capability::browser::Site;
use oath_execution::sandbox::shared::Folder;
use tokio::process::{Child, Command};

use super::sites::{machines_of, went_through};

/// How often what the site keeps is looked at while the window is open, so that a window closed
/// has been. **Provisional**.
const LOOKED_AT: Duration = Duration::from_secs(1);

/// How long a window that was closed is waited for to be gone. **Provisional**.
const TO_GO: Duration = Duration::from_secs(15);

/// What the window is started with beside its profile and where it begins. It is worked by nobody
/// but its person, and says so where a page asks, which it would not by itself with a pipe open.
const ITS_OWN: [&str; 6] = [
    "--remote-debugging-pipe",
    "--disable-blink-features=AutomationControlled",
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-sync",
    // What it would keep in their keyring goes with it.
    "--password-store=basic",
];

/// One window, until what the site keeps is read or it is let go of.
#[derive(Debug)]
pub struct SigningIn {
    site: Site,
    window: Window,
    child: Child,
    browser: Browser,
    /// What the site and every other the window went by had as cookies when last looked at.
    cookies: Keeps,
    more: Vec<String>,
    folder: Folder,
}

/// Whether there is a screen here for a window to be on.
#[must_use]
pub fn there_is_a_screen() -> bool {
    ["WAYLAND_DISPLAY", "DISPLAY"]
        .iter()
        .any(|name| std::env::var_os(name).is_some_and(|at| !at.is_empty()))
}

fn start(browser: &Browser, profile: &Path, args: &[String]) -> std::io::Result<Child> {
    Command::new("/bin/sh")
        // It reads and writes its pipe at 3 and 4, and says nothing else there.
        .args(["-c", "exec \"$0\" \"$@\" 3<&0 4>&1 </dev/null >/dev/null"])
        .arg(&browser.program)
        .arg(format!("--user-data-dir={}", profile.display()))
        .args(ITS_OWN)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        // What ends this command is not told to it too, so that this sees it out.
        .process_group(0)
        .spawn()
}

/// Where the profile of a window somebody signs in in is, below the folder of what is this
/// machine's.
pub(super) const PROFILES: &str = "signing-in";

/// A folder below `state` for a new profile, which goes when it is let go of.
fn a_profile(state: &Path) -> Result<Folder, String> {
    let all = state.join(PROFILES);
    crate::session::private_folder(&all).map_err(|error| error.to_string())?;
    // Those a command before this one was ended with.
    Folder::sweep(&all);
    Folder::at(all.join(std::process::id().to_string()))
        .map_err(|error| format!("its profile could not be made: {error}"))
}

async fn speak(child: &mut Child) -> Result<Window, String> {
    let (Some(to), Some(from)) = (child.stdin.take(), child.stdout.take()) else {
        return Err("it was given no pipe".to_owned());
    };
    Window::open(from, to).await.map_err(|why| why.to_string())
}

impl SigningIn {
    /// Open a window of `browser` at `begins`, an address of `site`, its profile below `state`,
    /// the host's own folder of what is this machine's.
    ///
    /// # Errors
    ///
    /// Why none came up.
    pub async fn open(
        browser: &Browser,
        state: &Path,
        site: Site,
        begins: &str,
    ) -> Result<Self, String> {
        Self::open_with(browser, state, site, begins, Vec::new()).await
    }

    async fn open_with(
        browser: &Browser,
        state: &Path,
        site: Site,
        begins: &str,
        more: Vec<String>,
    ) -> Result<Self, String> {
        let folder = a_profile(state)?;
        let mut args = more.clone();
        args.extend(["--new-window".to_owned(), begins.to_owned()]);
        let mut child = start(browser, &folder.path().join("profile"), &args)
            .map_err(|error| format!("{} could not be started: {error}", browser.label))?;
        let window = speak(&mut child)
            .await
            .map_err(|why| format!("{} opened no window: {why}", browser.label))?;
        Ok(Self {
            site,
            window,
            child,
            browser: browser.clone(),
            cookies: Keeps::default(),
            more,
            folder,
        })
    }

    /// Wait until its person closes it, looking at what the site keeps meanwhile.
    pub async fn until_closed(&mut self) {
        while !self.window.is_gone() {
            self.look().await;
            tokio::select! {
                _ = self.child.wait() => return,
                () = tokio::time::sleep(LOOKED_AT) => {}
            }
        }
    }

    async fn look(&mut self) {
        let sites = self.sites(&self.went_through().0);
        if let Ok(cookies) = self.window.cookies(&sites).await {
            self.cookies = cookies;
        }
    }

    fn sites(&self, with: &[String]) -> Vec<String> {
        std::iter::once(&self.site.name)
            .chain(with)
            .cloned()
            .collect()
    }

    /// The other sites the window went by, each of which may be one it was signed in through; and
    /// those of them that no browser has beside it.
    #[must_use]
    pub fn went_through(&self) -> (Vec<String>, Vec<String>) {
        went_through(&self.site, &self.window.went_by())
    }

    /// Where the machines of their own network that it went by are, each with its port.
    #[must_use]
    pub fn machines(&self) -> Vec<String> {
        machines_of(&self.window.went_by())
    }

    /// What the site and those `with` it keep of its person, and the window closed.
    ///
    /// # Errors
    ///
    /// Why it could not be read.
    pub async fn keeps(mut self, with: &[String]) -> Result<Keeps, String> {
        let sites = self.sites(with);
        let mut addresses: BTreeSet<String> = self.window.went_by();
        // Where its pages go once they are signed in, whether the window was there or not.
        addresses.insert(format!("https://{}", self.site.name));
        if !self.window.is_gone()
            && let Ok(keeps) = self.window.keeps(&sites, &addresses).await
        {
            self.window.close().await;
            let _ = tokio::time::timeout(TO_GO, self.child.wait()).await;
            return Ok(keeps);
        }
        // They closed it: what its pages stored is on the disk, and is read with nobody asked for
        // anything, by a browser that reaches nothing. What was to last only as long as the window
        // is as it was last seen.
        let gone = tokio::time::timeout(TO_GO, self.child.wait()).await;
        if gone.is_err() {
            let _ = self.child.kill().await;
        }
        let mut args = self.more.clone();
        args.extend(
            [
                "--headless",
                "--proxy-server=http://127.0.0.1:9",
                "--proxy-bypass-list=<-loopback>",
            ]
            .map(str::to_owned),
        );
        let mut child = start(&self.browser, &self.folder.path().join("profile"), &args)
            .map_err(|error| format!("what it kept could not be read: {error}"))?;
        let window = speak(&mut child)
            .await
            .map_err(|why| format!("what it kept could not be read: {why}"))?;
        let stored = window
            .keeps(&sites, &addresses)
            .await
            .map_err(|why| format!("what it kept could not be read: {why}"))?;
        window.close().await;
        let _ = tokio::time::timeout(TO_GO, child.wait()).await;
        Ok(stored.renewed(self.cookies.of(&sites)))
    }
}

/// The same where there is no screen for a window: the browser draws on none, and its person works
/// it by what they are shown of it on a page of this host's ([`oath_browser::work::ByHand`]). No
/// passkey answers there, since what they see is not at the site's own address.
#[derive(Debug)]
pub struct SigningInUnseen {
    site: Site,
    pages: Arc<Pages>,
    child: Child,
    _folder: Folder,
}

impl SigningInUnseen {
    /// Start `browser` at `begins`, an address of `site`, its profile below `state`, in its
    /// person's hands from the first.
    ///
    /// # Errors
    ///
    /// Why it did not come up.
    pub async fn open(
        browser: &Browser,
        state: &Path,
        site: Site,
        begins: &str,
    ) -> Result<Self, String> {
        Self::open_with(browser, state, site, begins, Vec::new()).await
    }

    async fn open_with(
        browser: &Browser,
        state: &Path,
        site: Site,
        begins: &str,
        more: Vec<String>,
    ) -> Result<Self, String> {
        let folder = a_profile(state)?;
        let mut args = more;
        args.push("--ozone-platform=headless".to_owned());
        let mut child = start(browser, &folder.path().join("profile"), &args)
            .map_err(|error| format!("{} could not be started: {error}", browser.label))?;
        let (Some(to), Some(from)) = (child.stdin.take(), child.stdout.take()) else {
            return Err("it was given no pipe".to_owned());
        };
        let kept = folder.path().join("downloads");
        let pages = Pages::open(from, to, None, &kept.to_string_lossy(), None)
            .await
            .map_err(|why| format!("{} did not start: {why}", browser.label))?;
        pages.take().await;
        pages
            .by_hand(&ByHand::Go(begins.to_owned()))
            .await
            .map_err(|why| format!("{begins} could not be opened: {why:?}"))?;
        Ok(Self {
            site,
            pages: Arc::new(pages),
            child,
            _folder: folder,
        })
    }

    /// It, to be seen and worked by hand.
    #[must_use]
    pub fn pages(&self) -> Arc<Pages> {
        Arc::clone(&self.pages)
    }

    /// The other sites it went by, each of which may be one its person was signed in through; and
    /// those of them that no browser has beside it.
    #[must_use]
    pub fn went_through(&self) -> (Vec<String>, Vec<String>) {
        went_through(&self.site, &self.pages.went_by())
    }

    /// Where the machines of their own network that it went by are, each with its port.
    #[must_use]
    pub fn machines(&self) -> Vec<String> {
        machines_of(&self.pages.went_by())
    }

    /// What the site and those `with` it keep of its person, and it ended.
    ///
    /// # Errors
    ///
    /// Why it could not be read.
    pub async fn keeps(mut self, with: &[String]) -> Result<Keeps, String> {
        let sites: Vec<String> = std::iter::once(&self.site.name)
            .chain(with)
            .cloned()
            .collect();
        let keeps = self.pages.keeps_of(&sites).await;
        self.pages.close().await;
        let _ = tokio::time::timeout(TO_GO, self.child.wait()).await;
        keeps.map_err(|why| format!("what it kept could not be read: {why}"))
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};

    use super::*;

    const PAGE: &str = "<!doctype html><title>Club</title><script>\
        document.cookie = 'who=ada'; localStorage.token = 'abc'; \
        if (location.host === 'club.example') location = 'http://door.example/';</script>";

    /// Serve [`PAGE`] to whoever asks, and tell each host that was asked for.
    fn served() -> (u16, std::sync::mpsc::Receiver<String>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tell, told) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let tell = tell.clone();
                std::thread::spawn(move || {
                    let mut buffer = vec![0; 16 * 1024];
                    let read = stream.read(&mut buffer).unwrap_or(0);
                    let said = String::from_utf8_lossy(&buffer[..read]).to_lowercase();
                    let host = said.lines().find_map(|line| line.strip_prefix("host: "));
                    if let (Some(host), false) = (host, said.contains("favicon")) {
                        let _ = tell.send(host.to_owned());
                    }
                    let _ = write!(
                        stream,
                        "HTTP/1.1 200 OK\r\ncontent-type: text/html\r\ncontent-length: {}\r\n\
                         connection: close\r\n\r\n{PAGE}",
                        PAGE.len()
                    );
                });
            }
        });
        (port, told)
    }

    // What a site keeps of whoever signs in is had whether they say that they are done or close
    // the window, what was to last as long as the window too; with the other sites they went by
    // only where they say so; and the profile goes.
    #[tokio::test(flavor = "multi_thread")]
    #[allow(clippy::print_stderr)]
    async fn a_person_signs_in_in_a_window_of_their_own_and_its_profile_goes() {
        let browser = match Browser::find(None) {
            Ok(browser) => browser,
            Err(why) => {
                assert!(std::env::var_os("OATH_TEST_BROWSER").is_none(), "{why}");
                eprintln!("passed over: {why}");
                return;
            }
        };
        for closed in [false, true] {
            let (port, told) = served();
            let dir = tempfile::tempdir().unwrap();
            // On no screen, its two sites this test's server.
            let more = vec![
                "--ozone-platform=headless".to_owned(),
                format!("--host-resolver-rules=MAP *.example 127.0.0.1:{port}"),
            ];
            let site = Site::of("club.example", 80).unwrap();
            let mut signing =
                SigningIn::open_with(&browser, dir.path(), site, "http://club.example/", more)
                    .await
                    .unwrap();
            let there = tokio::task::spawn_blocking(move || {
                while told.recv_timeout(Duration::from_secs(20)).unwrap() != "door.example" {}
            });
            there.await.unwrap();
            for _ in 0..100 {
                signing.look().await;
                if signing.cookies.hosts().len() == 2 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            assert_eq!(signing.went_through().0, ["door.example"]);
            if closed {
                signing.window.close().await;
                signing.until_closed().await;
            }
            let with: &[String] = if closed {
                &["door.example".to_owned()]
            } else {
                &[]
            };
            let keeps = signing.keeps(with).await.unwrap();
            let hosts: Vec<String> = keeps.hosts().into_iter().map(|(host, _)| host).collect();
            if closed {
                assert_eq!(hosts, ["club.example", "door.example"]);
            } else {
                assert_eq!(hosts, ["club.example"]);
            }
            let words = serde_json::to_string(&keeps).unwrap();
            assert!(words.contains("\"token\":\"abc\""), "{words}");
            let left = std::fs::read_dir(dir.path().join("signing-in")).unwrap();
            assert_eq!(left.count(), 0, "its profile goes with it");
        }
    }

    // Where there is no screen its person works it by hand, as they are shown it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_person_signs_in_by_hand_where_there_is_no_screen() {
        let Ok(browser) = Browser::find(None) else {
            assert!(std::env::var_os("OATH_TEST_BROWSER").is_none());
            return;
        };
        let (port, told) = served();
        let dir = tempfile::tempdir().unwrap();
        let more = vec![format!(
            "--host-resolver-rules=MAP *.example 127.0.0.1:{port}"
        )];
        let site = Site::of("club.example", 80).unwrap();
        let signing =
            SigningInUnseen::open_with(&browser, dir.path(), site, "http://club.example/", more)
                .await
                .unwrap();
        let there = tokio::task::spawn_blocking(move || {
            while told.recv_timeout(Duration::from_secs(20)).unwrap() != "door.example" {}
        });
        there.await.unwrap();
        let pages = signing.pages();
        let mut seen = pages.look(0, Duration::from_secs(5)).await.unwrap();
        for _ in 0..100 {
            if seen.tabs[0].1.contains("door.example") && seen.picture.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            seen = pages.look(0, Duration::from_secs(1)).await.unwrap();
        }
        assert!(seen.picture.is_some(), "{:?}", seen.tabs);
        assert_eq!(signing.went_through().0, ["door.example"]);
        let keeps = signing.keeps(&[]).await.unwrap();
        assert_eq!(keeps.hosts(), [("club.example".to_owned(), false)]);
        assert!(
            serde_json::to_string(&keeps)
                .unwrap()
                .contains("\"token\":\"abc\"")
        );
    }
}
