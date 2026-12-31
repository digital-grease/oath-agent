//! A browser its person has installed, run for an agent.
//!
//! The browser is the person's own Chromium or one made from it, and nothing of the
//! person's is in it: it runs in a sandbox of oath's, sees no home and no project, keeps
//! a new profile in memory, and is spoken to over the pipe it was started with and by no
//! port. It keeps its own sandbox inside oath's, which is why its filter leaves it the
//! namespaces it confines each page in ([`crate::sandbox::with_browser`]).
//!
//! What it may reach is its gateway's to say ([`crate::egress::Told`]), and its proxy is
//! named on its command line, since a browser asks a desktop's settings before its
//! environment.

pub mod files;

use std::path::{Path, PathBuf};

use oath_core::process::CommandLine;
use oath_core::sandbox::BrowserPages;

use crate::sandbox::{BROWSER_FILES_TARGET, ExtensionMount, HOME_TARGET};

/// A browser this host can run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Browser {
    /// What it is called.
    pub label: String,
    /// Its program.
    pub program: PathBuf,
    /// The folder its files are in, where that is not one every sandbox shows.
    folder: Option<PathBuf>,
}

/// A browser as its packages install it: what it is called, and where its program is,
/// the program itself and not a script that starts it, which reads its person's own
/// settings for it.
struct Known {
    label: &'static str,
    programs: &'static [&'static str],
}

/// Those looked for, the first found taken.
const KNOWN: [Known; 5] = [
    Known {
        label: "Chromium",
        programs: &[
            "/usr/lib/chromium/chromium",
            "/usr/lib64/chromium-browser/chromium-browser",
            "/usr/lib64/chromium/chromium",
            "/usr/bin/chromium",
        ],
    },
    Known {
        label: "Google Chrome",
        programs: &["/opt/google/chrome/chrome"],
    },
    Known {
        label: "Brave",
        programs: &["/opt/brave.com/brave/brave", "/opt/brave-bin/brave"],
    },
    Known {
        label: "Microsoft Edge",
        programs: &["/opt/microsoft/msedge/msedge"],
    },
    Known {
        label: "Vivaldi",
        programs: &["/opt/vivaldi/vivaldi-bin"],
    },
];

/// Why no browser is run.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NoBrowser {
    /// None of those this host knows is installed.
    #[error(
        "no browser this host can run is installed: Chromium, Google Chrome, Brave, Microsoft \
         Edge or Vivaldi, by your system's packages"
    )]
    NotFound,
    /// The one its person named is no program.
    #[error("{} is not a program that can be run", .0.display())]
    NotAProgram(PathBuf),
}

impl Browser {
    /// The browser at `named`, or the first installed of those this host knows.
    ///
    /// # Errors
    ///
    /// Why there is none.
    pub fn find(named: Option<&Path>) -> Result<Self, NoBrowser> {
        if let Some(named) = named {
            let program = std::fs::canonicalize(named)
                .ok()
                .filter(|program| crate::program_agent::known::runnable(program))
                .ok_or_else(|| NoBrowser::NotAProgram(named.to_owned()))?;
            let label = KNOWN
                .iter()
                .find(|known| known.programs.iter().any(|at| Path::new(at) == program))
                .map_or_else(|| program.display().to_string(), |known| known.label.into());
            return Ok(Self::at(label, program));
        }
        KNOWN
            .iter()
            .flat_map(|known| known.programs.iter().map(|at| (known.label, Path::new(at))))
            .find_map(|(label, at)| {
                let program = std::fs::canonicalize(at).ok()?;
                // A system's own name for one it keeps elsewhere, a script that asks
                // for a package, is none.
                (is_a_binary(&program) && crate::program_agent::known::runnable(&program))
                    .then(|| Self::at(label.to_owned(), program))
            })
            .ok_or(NoBrowser::NotFound)
    }

    fn at(label: String, program: PathBuf) -> Self {
        let folder = (!program.starts_with("/usr"))
            .then(|| program.parent().map(Path::to_owned))
            .flatten();
        Self {
            label,
            program,
            folder,
        }
    }

    /// What shows it in a sandbox.
    #[must_use]
    pub fn mounts(&self) -> Vec<ExtensionMount> {
        self.folder
            .iter()
            .map(|folder| ExtensionMount::package(folder.to_string_lossy().into_owned(), folder))
            .collect()
    }

    /// What starts it for `pages`, its pipe its standard input and output.
    #[must_use]
    pub fn command(&self, pages: BrowserPages) -> CommandLine {
        let mut args: Vec<String> = [
            "-c",
            // It reads and writes its pipe at 3 and 4, and says nothing else there. The
            // proxy is the one its sandbox was given, or none that answers.
            "exec \"$0\" --proxy-server=\"${http_proxy:-http://127.0.0.1:9}\" \"$@\" \
             3<&0 4>&1 </dev/null >/dev/null",
        ]
        .map(str::to_owned)
        .to_vec();
        args.push(self.program.to_string_lossy().into_owned());
        args.push(format!("--user-data-dir={HOME_TARGET}/profile"));
        // Its agent's own servers are reached as they are; from the web no page reaches
        // one, and what asks for this computer is refused by the gateway.
        args.push(format!(
            "--proxy-bypass-list={}",
            match pages {
                BrowserPages::Own => "localhost;*.localhost;127.0.0.1;[::1]",
                BrowserPages::Web | BrowserPages::SignedIn => "<-loopback>",
            }
        ));
        if pages != BrowserPages::SignedIn {
            // Pages that draw by the graphics card's language, on no graphics card.
            args.push("--enable-unsafe-swiftshader".to_owned());
        }
        if pages == BrowserPages::Own {
            // Its agent may load an extension it is making, and have a page that asks for a
            // camera and a microphone be given these.
            args.push("--enable-unsafe-extension-debugging".to_owned());
            args.push("--use-fake-device-for-media-stream".to_owned());
            for (flag, file) in [("video", CAMERA), ("audio", MICROPHONE)] {
                args.push(format!(
                    "--use-file-for-fake-{flag}-capture={BROWSER_FILES_TARGET}/{file}"
                ));
            }
        }
        args.extend(ALWAYS.map(str::to_owned));
        CommandLine {
            program: "/bin/sh".to_owned(),
            args,
        }
    }
}

/// What a page that asks for a camera sees, in the folder a browser and its host pass files by.
pub const CAMERA: &str = "camera.y4m";
/// What one that asks for a microphone hears.
pub const MICROPHONE: &str = "microphone.wav";

/// What every browser is started with.
const ALWAYS: [&str; 17] = [
    "--headless",
    "--remote-debugging-pipe",
    // Pages may ask whether a program works them, and are told so.
    "--enable-automation",
    "--no-first-run",
    "--no-default-browser-check",
    // It speaks to nobody on its own account: no updates, no lists, no reports.
    "--disable-background-networking",
    "--disable-component-update",
    "--disable-domain-reliability",
    "--disable-breakpad",
    "--disable-sync",
    "--no-pings",
    "--metrics-recording-only",
    // Nothing goes around the proxy.
    "--disable-quic",
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
    // It has no keyring to ask, and what it would keep is gone with it.
    "--password-store=basic",
    // A page that is left is gone, and what runs in it with it.
    "--disable-features=BackForwardCache",
    "--hide-scrollbars",
];

fn is_a_binary(program: &Path) -> bool {
    use std::io::Read as _;
    let mut magic = [0u8; 4];
    std::fs::File::open(program)
        .and_then(|mut file| file.read_exact(&mut magic))
        .is_ok()
        && magic == *b"\x7fELF"
}

#[cfg(test)]
mod tests {
    use super::*;

    // One its person names is taken, wherever it is, with the folder its files are in; and
    // one that is no program is said to be none.
    #[test]
    fn a_named_browser_is_taken_with_its_folder_and_a_missing_one_is_said() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let dir = std::fs::canonicalize(dir.path()).unwrap();
        let program = dir.join("browser");
        std::fs::write(&program, "#!/bin/sh\n").unwrap();
        assert_eq!(
            Browser::find(Some(&program)),
            Err(NoBrowser::NotAProgram(program.clone()))
        );
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        let found = Browser::find(Some(&program)).unwrap();
        assert_eq!(found.program, program);
        assert_eq!(found.mounts().len(), 1);
        assert_eq!(
            found.mounts(),
            [ExtensionMount::package(
                dir.to_string_lossy().into_owned(),
                &dir
            )]
        );
        assert!(
            Browser::at("Chromium".into(), "/usr/lib/chromium/chromium".into())
                .mounts()
                .is_empty()
        );
    }

    // No page of the web is let past the gateway to this computer, and its own agent's
    // servers are reached as they are by its own pages alone.
    #[test]
    fn a_browser_goes_by_its_gateway_but_to_its_own_agents_servers() {
        let browser = Browser::at("Chromium".into(), "/usr/lib/chromium/chromium".into());
        let says = |pages| browser.command(pages).args.join(" ");
        assert!(says(BrowserPages::Own).contains("--proxy-bypass-list=localhost;"));
        for pages in [BrowserPages::Web, BrowserPages::SignedIn] {
            assert!(says(pages).contains("--proxy-bypass-list=<-loopback>"));
        }
        assert!(!says(BrowserPages::Web).contains("--no-sandbox"));
    }
}
