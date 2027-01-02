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
//!
//! Whatever folder it is installed in, it is run from one place in its sandbox
//! ([`crate::sandbox::BROWSER_TARGET`]), and where the system holds it from making its own
//! sandbox, one rule for that place lets it ([`allow`]).

pub mod allow;
pub mod files;

use std::path::{Path, PathBuf};

use oath_core::process::CommandLine;
use oath_core::sandbox::BrowserPages;

use crate::sandbox::{
    BROWSER_BESIDE, BROWSER_FILES_TARGET, BROWSER_PROGRAM, BROWSER_SHELL, ExtensionMount,
    HOME_TARGET,
};

/// A browser this host can run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Browser {
    /// What it is called.
    pub label: String,
    /// Its program.
    pub program: PathBuf,
}

/// A browser as its packages install it: what it is called, and where its program is,
/// the program itself and not a script that starts it, which reads its person's own
/// settings for it.
struct Known {
    label: &'static str,
    programs: &'static [&'static str],
    /// Where its program is below a folder of Flatpak's apps.
    flatpak: &'static str,
    /// Where it is as a snap, where there is one of its maker's.
    snap: Option<&'static str>,
}

/// Those looked for: each at its place by the system's own packages first, then each as a Flatpak or
/// a snap, whose program runs in this host's sandbox as any other does, with neither's own
/// confinement around it.
const KNOWN: [Known; 5] = [
    Known {
        label: "Chromium",
        programs: &[
            "/usr/lib/chromium/chromium",
            "/usr/lib64/chromium-browser/chromium-browser",
            "/usr/lib64/chromium/chromium",
            "/usr/bin/chromium",
        ],
        flatpak: "org.chromium.Chromium/current/active/files/chromium/chrome",
        snap: Some("/snap/chromium/current/usr/lib/chromium-browser/chrome"),
    },
    Known {
        label: "Google Chrome",
        programs: &["/opt/google/chrome/chrome"],
        flatpak: "com.google.Chrome/current/active/files/extra/chrome",
        snap: None,
    },
    Known {
        label: "Brave",
        programs: &["/opt/brave.com/brave/brave", "/opt/brave-bin/brave"],
        flatpak: "com.brave.Browser/current/active/files/brave/brave",
        snap: Some("/snap/brave/current/opt/brave.com/brave/brave"),
    },
    Known {
        label: "Microsoft Edge",
        programs: &["/opt/microsoft/msedge/msedge"],
        flatpak: "com.microsoft.Edge/current/active/files/extra/msedge",
        snap: None,
    },
    Known {
        label: "Vivaldi",
        // Its program was called the first until its eighth version.
        programs: &["/opt/vivaldi/vivaldi-bin", "/opt/vivaldi/vivaldi"],
        flatpak: "com.vivaldi.Vivaldi/current/active/files/vivaldi/vivaldi",
        snap: Some("/snap/vivaldi/current/opt/vivaldi/vivaldi"),
    },
];

/// Every place one is looked for, with what it is called, in the order they are looked at: `home`'s
/// own Flatpaks after the system's.
fn places(home: Option<&Path>) -> Vec<(&'static str, PathBuf)> {
    let mut flatpaks = vec![PathBuf::from("/var/lib/flatpak/app")];
    flatpaks.extend(home.map(|home| home.join(".local/share/flatpak/app")));
    let mut all: Vec<(&'static str, PathBuf)> = KNOWN
        .iter()
        .flat_map(|known| {
            let programs = known.programs.iter();
            programs.map(|at| (known.label, PathBuf::from(at)))
        })
        .collect();
    for known in &KNOWN {
        let flatpak = |app: &PathBuf| (known.label, app.join(known.flatpak));
        all.extend(flatpaks.iter().map(flatpak));
        all.extend(known.snap.map(|at| (known.label, PathBuf::from(at))));
    }
    all
}

/// Why no browser is run.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NoBrowser {
    /// None of those this host knows is installed.
    #[error(
        "no browser this host can run is installed: Chromium, Google Chrome, Brave, Microsoft \
         Edge or Vivaldi, by your system's packages, as a Flatpak or as a snap"
    )]
    NotFound,
    /// The one its person named is no program.
    #[error("{} is not a program that can be run", .0.display())]
    NotAProgram(PathBuf),
}

impl Browser {
    /// The browser at `named`, or the first installed of those this host knows. Where a package's
    /// own starter of one is named, as `/usr/bin/google-chrome` is, it is the browser that starts.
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
            let places = places(home().as_deref());
            let bins = bins(home().as_deref());
            let program = started_by(named, &program, &places, &bins).unwrap_or(program);
            let label = places
                .into_iter()
                .find(|(_, at)| std::fs::canonicalize(at).is_ok_and(|at| at == program))
                .map_or_else(
                    || program.display().to_string(),
                    |(label, _)| label.to_owned(),
                );
            return Ok(Self { label, program });
        }
        Self::first_of(places(home().as_deref()))
    }

    fn first_of(places: Vec<(&'static str, PathBuf)>) -> Result<Self, NoBrowser> {
        places
            .into_iter()
            .find_map(|(label, at)| {
                let program = std::fs::canonicalize(at).ok()?;
                // A system's own name for one it keeps elsewhere, a script that asks
                // for a package, is none.
                (is_a_binary(&program) && crate::program_agent::known::runnable(&program)).then(
                    || Self {
                        label: label.to_owned(),
                        program,
                    },
                )
            })
            .ok_or(NoBrowser::NotFound)
    }

    /// What shows it in its sandbox, at a browser's own place: its program, by the one name every
    /// browser's has there, and the folder it is in, whose files [`Browser::command`] has beside it.
    #[must_use]
    pub fn mounts(&self) -> Vec<ExtensionMount> {
        let folder = self.program.parent().unwrap_or(Path::new("/"));
        vec![
            ExtensionMount::package(BROWSER_BESIDE, folder),
            ExtensionMount::package(BROWSER_PROGRAM, &self.program),
        ]
    }

    /// Whether an agent is given the files its pages offer. Vivaldi keeps them for a dialog of its
    /// own: whatever it is told of downloads, no file is written and none is told of.
    #[must_use]
    pub fn gives_files(&self) -> bool {
        !self.is_vivaldi()
    }

    fn is_vivaldi(&self) -> bool {
        let name = self.program.file_name().and_then(|name| name.to_str());
        name.is_some_and(|name| name.starts_with("vivaldi"))
    }

    /// What starts it for `pages`, its pipe its standard input and output.
    #[must_use]
    pub fn command(&self, pages: BrowserPages) -> CommandLine {
        let mut args: Vec<String> = [
            "-c",
            // What it looks for beside itself is put there first. It reads and writes its pipe at
            // 3 and 4, and says nothing else there. The proxy is the one its sandbox was given,
            // or none that answers.
            "ln -s \"$1\"/* \"${0%/*}/\" 2>/dev/null; shift; \
             exec \"$0\" --proxy-server=\"${http_proxy:-http://127.0.0.1:9}\" \"$@\" \
             3<&0 4>&1 </dev/null >/dev/null",
        ]
        .map(str::to_owned)
        .to_vec();
        args.extend([BROWSER_PROGRAM, BROWSER_BESIDE].map(str::to_owned));
        args.push(format!("--user-data-dir={HOME_TARGET}/profile"));
        // Its agent's own servers are reached as they are; from the web no page reaches
        // one, and what asks for this computer is refused by the gateway.
        args.push(format!(
            "--proxy-bypass-list={}",
            match pages {
                BrowserPages::Own => "localhost;*.localhost;127.0.0.1;[::1]",
                BrowserPages::Web | BrowserPages::Near | BrowserPages::SignedIn => "<-loopback>",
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
        if self.is_vivaldi() {
            // Without the interface of its own that it draws around every page: a page in it is
            // live only while it is shown, and what one gives is its own dialog's to ask about.
            args.push("--disable-vivaldi".to_owned());
        }
        args.extend(ALWAYS.map(str::to_owned));
        CommandLine {
            program: BROWSER_SHELL.to_owned(),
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
    // A page that is left is gone, and what runs in it with it. And a sandboxed frame made of its
    // page's own words is of that page's process: in one of its own its scripts run before anybody
    // hears that it is there. And no page has the browser pay: it asks whatever address a page names
    // whether it takes payments, itself, and tells nobody that it does.
    "--disable-features=BackForwardCache,IsolateSandboxedIframes,WebPayments",
    "--hide-scrollbars",
];

/// Said of a browser that could not make the sandbox of its own it keeps each page in, and that does
/// not go without one.
pub const NO_SANDBOX_OF_ITS_OWN: &str =
    "it could not make its own sandbox inside oath's, and does not go without one";

/// Why a browser did not start, of all it `said` on its standard error: what it gave as the reason,
/// which the report of a crash comes after, or the last it said where it gave none.
#[must_use]
pub fn why_not_started(said: &str) -> Option<String> {
    let fatal = said
        .lines()
        .filter_map(|line| line.split_once(":FATAL:"))
        .filter_map(|(_, rest)| rest.split_once("] "))
        .map(|(_, reason)| reason.trim())
        .find(|reason| !reason.is_empty());
    if fatal.is_some_and(|reason| reason.to_lowercase().contains("sandbox")) {
        return Some(NO_SANDBOX_OF_ITS_OWN.to_owned());
    }
    let last = || said.lines().map(str::trim).rfind(|line| !line.is_empty());
    let reason: String = fatal.or_else(last)?.chars().take(300).collect();
    Some(format!("it said \"{reason}\""))
}

/// The browser that `named` starts, whose program is `starter`, where it is its package's own way
/// to: the one of `places` beside it, where it is a script, as Chrome's, Brave's and Edge's are; or,
/// where it is in one of `bins`, where a system or a store keeps what starts all it has, the one it
/// is called for, in the same store first. None where it is the browser itself, or a program of its
/// person's own.
///
/// What a starter adds is its person's settings of their own browser, which no agent's has; and a
/// system that lets a browser by the name it is run by lets nothing that it starts.
fn started_by(
    named: &Path,
    starter: &Path,
    places: &[(&'static str, PathBuf)],
    bins: &[PathBuf],
) -> Option<PathBuf> {
    let installed: Vec<(&PathBuf, PathBuf)> = places
        .iter()
        .filter_map(|(_, at)| Some((at, std::fs::canonicalize(at).ok()?)))
        .filter(|(_, at)| is_a_binary(at) && crate::program_agent::known::runnable(at))
        .collect();
    if installed.iter().any(|(_, at)| at == starter) {
        return None;
    }
    if !is_a_binary(starter) {
        let beside = (installed.iter()).find(|(_, at)| at.parent() == starter.parent());
        if let Some((_, at)) = beside {
            return Some(at.clone());
        }
    }
    let name = named.file_name()?;
    let bin = bins.iter().find(|bin| named.parent() == Some(bin))?;
    let shared = |at: &Path| {
        let both = at.components().zip(bin.components());
        both.take_while(|(one, other)| one == other).count()
    };
    installed
        .iter()
        .filter(|(at, _)| at.components().any(|part| part.as_os_str() == name))
        // The first of those that share the most.
        .rev()
        .max_by_key(|(at, _)| shared(at))
        .map(|(_, at)| at.clone())
}

/// Where a system and the stores it has keep what starts a program: nothing in them is its person's.
fn bins(home: Option<&Path>) -> Vec<PathBuf> {
    let mut all: Vec<PathBuf> = [
        "/usr/bin",
        "/bin",
        "/snap/bin",
        "/var/lib/flatpak/exports/bin",
    ]
    .map(PathBuf::from)
    .to_vec();
    all.extend(home.map(|home| home.join(".local/share/flatpak/exports/bin")));
    all
}

/// Its person's home, where their own Flatpaks are.
fn home() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|home| home.is_absolute())
}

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
        assert_eq!(
            found.mounts(),
            [
                ExtensionMount::package(BROWSER_BESIDE, &dir),
                ExtensionMount::package(BROWSER_PROGRAM, &program)
            ]
        );
    }

    // A package's own starter of a browser names the browser it starts, a store's the one it has;
    // and a person's own program is what they named, whatever it is called.
    #[test]
    fn a_starter_of_a_browser_is_taken_for_the_browser_it_starts() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};
        let dir = tempfile::tempdir().unwrap();
        let dir = std::fs::canonicalize(dir.path()).unwrap();
        let program = |at: &str, text: &[u8]| {
            let at = dir.join(at);
            std::fs::create_dir_all(at.parent().unwrap()).unwrap();
            std::fs::write(&at, text).unwrap();
            std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o755)).unwrap();
            at
        };
        let (script, binary) = (b"#!/bin/sh\n", b"\x7fELF and more");
        let chrome = program("opt/google/chrome/chrome", binary);
        let chromium = program("usr/lib/chromium/chromium", binary);
        let snap = program(
            "snap/chromium/current/usr/lib/chromium-browser/chrome",
            binary,
        );
        let flatpak = program("flatpak/app/com.google.Chrome/files/chrome", binary);
        let places = [&chromium, &snap, &chrome, &flatpak].map(|at| ("A browser", at.clone()));
        let bins = ["usr/bin", "snap/bin", "flatpak/exports/bin"].map(|bin| dir.join(bin));
        let started = |named: &Path| {
            let starter = std::fs::canonicalize(named).unwrap();
            started_by(named, &starter, &places, &bins)
        };
        // A script beside its browser, by its own path or by a link to it.
        let beside = program("opt/google/chrome/google-chrome", script);
        std::fs::create_dir_all(dir.join("usr/bin")).unwrap();
        symlink(&beside, dir.join("usr/bin/google-chrome")).unwrap();
        for named in [beside, dir.join("usr/bin/google-chrome")] {
            assert_eq!(started(&named), Some(chrome.clone()), "{named:?}");
        }
        // One among all a system has, a script or a program, and each store's.
        for text in [&script[..], &binary[..]] {
            let named = program("usr/bin/chromium", text);
            assert_eq!(started(&named), Some(chromium.clone()));
        }
        program("usr/bin/snap", binary);
        std::fs::create_dir_all(dir.join("snap/bin")).unwrap();
        symlink(dir.join("usr/bin/snap"), dir.join("snap/bin/chromium")).unwrap();
        assert_eq!(started(&dir.join("snap/bin/chromium")), Some(snap.clone()));
        let named = program("flatpak/exports/bin/com.google.Chrome", script);
        assert_eq!(started(&named), Some(flatpak.clone()));
        // Each itself, another program beside one, and a person's own, called as one is or not.
        for itself in [&chrome, &chromium, &snap, &flatpak] {
            assert_eq!(started(itself), None);
        }
        assert_eq!(started(&program("opt/google/chrome/thorium", binary)), None);
        for theirs in ["home/bin/chromium", "home/start", "usr/bin/start"] {
            assert_eq!(started(&program(theirs, script)), None, "{theirs}");
        }
    }

    // One from the system's own packages is taken before a Flatpak or a snap of any, each found
    // where it links to and a script in its place passed over.
    #[test]
    fn a_flatpak_or_a_snap_is_taken_after_every_one_of_the_systems_own() {
        use std::os::unix::fs::PermissionsExt as _;
        let all = places(Some(Path::new("/home/ada")));
        let apart = |(_, at): &(&str, PathBuf)| {
            at.to_string_lossy().contains("flatpak") || at.starts_with("/snap")
        };
        let first = all.iter().position(apart).unwrap();
        assert!(all[first..].iter().all(apart));
        assert!(all.iter().any(|(label, at)| {
            *label == "Brave"
                && at.starts_with("/home/ada/.local/share/flatpak/app/com.brave.Browser")
        }));

        let dir = tempfile::tempdir().unwrap();
        let dir = std::fs::canonicalize(dir.path()).unwrap();
        let program = dir.join("deploy/files/chrome");
        std::fs::create_dir_all(program.parent().unwrap()).unwrap();
        std::fs::write(&program, b"\x7fELF and more").unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink(dir.join("deploy"), dir.join("active")).unwrap();
        let script = dir.join("script");
        std::fs::write(&script, "#!/bin/sh\n").unwrap();
        let found = Browser::first_of(vec![
            ("Script", script),
            ("Google Chrome", dir.join("active/files/chrome")),
        ])
        .unwrap();
        assert_eq!(
            (found.label.as_str(), &found.program),
            ("Google Chrome", &program)
        );
        assert_eq!(Browser::first_of(Vec::new()), Err(NoBrowser::NotFound));
    }

    // A browser that gave up is quoted by its reason, wherever the report of its crash left it; one
    // with no sandbox of its own is said to have none, and never how to go without.
    #[test]
    fn why_a_browser_did_not_start_is_its_reason_and_not_the_end_of_its_crash() {
        let crash = |reason: &str| {
            format!(
                "[0101/235604.829468:WARNING:chrome/app/chrome_main_linux.cc:84] Read channel\n\
                 [2:2:0101/235604.835242:FATAL:content/browser/some_host_linux.cc:145] {reason}\n\
                 #0 0x5601655e4842 content::Init()\nCrash keys:\n  \"pid\" = \"2\"\n\n\
                 [end of stack trace]\n"
            )
        };
        for reason in [
            "No usable sandbox! If you are certain, --no-sandbox",
            "The SUID sandbox helper binary was found, but is not configured correctly.",
        ] {
            assert_eq!(
                why_not_started(&crash(reason)).as_deref(),
                Some(NO_SANDBOX_OF_ITS_OWN)
            );
        }
        assert_eq!(
            why_not_started(&crash("Check failed: memory.")).as_deref(),
            Some("it said \"Check failed: memory.\"")
        );
        assert_eq!(
            why_not_started("libnss3.so: cannot open shared object file\n\n").as_deref(),
            Some("it said \"libnss3.so: cannot open shared object file\"")
        );
        assert_eq!(why_not_started(" \n"), None);
    }

    // Whatever it is called, it and the shell it is started by are where one rule of a system's finds
    // them, and what was beside it is beside it there.
    #[test]
    fn every_browser_is_run_by_one_name_with_its_own_files_beside_it() {
        let dir = tempfile::tempdir().unwrap();
        let of = |name: &str| dir.path().join(name);
        for folder in ["folder", "its"] {
            std::fs::create_dir(of(folder)).unwrap();
        }
        for file in ["folder/icudtl.dat", "folder/a b", "its/oath-browser"] {
            std::fs::write(of(file), file).unwrap();
        }
        let browser = Browser {
            label: "Thorium".into(),
            program: of("folder/thorium"),
        };
        let command = browser.command(BrowserPages::Web);
        assert_eq!(
            [&command.program, &command.args[2], &command.args[3]],
            [BROWSER_SHELL, BROWSER_PROGRAM, BROWSER_BESIDE]
        );
        // The same words, with the folder and a browser made up.
        let program = of("its/oath-browser");
        std::fs::write(&program, "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$0.told\"\n").unwrap();
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        let ended = std::process::Command::new("/bin/sh")
            .args(&command.args[..2])
            .args([&program, &of("folder")])
            .args(&command.args[4..])
            .status()
            .unwrap();
        assert!(ended.success());
        for (name, is) in [("icudtl.dat", "folder/icudtl.dat"), ("a b", "folder/a b")] {
            assert_eq!(std::fs::read_to_string(of("its").join(name)).unwrap(), is);
        }
        let told = std::fs::read_to_string(of("its/oath-browser.told")).unwrap();
        let told: Vec<&str> = told.lines().collect();
        assert!(told[0].starts_with("--proxy-server="), "{told:?}");
        assert_eq!(told[1..], command.args[4..]);
    }

    // No page of the web is let past the gateway to this computer, and its own agent's
    // servers are reached as they are by its own pages alone.
    #[test]
    fn a_browser_goes_by_its_gateway_but_to_its_own_agents_servers() {
        let browser = Browser {
            label: "Chromium".into(),
            program: "/usr/lib/chromium/chromium".into(),
        };
        let says = |pages| browser.command(pages).args.join(" ");
        assert!(says(BrowserPages::Own).contains("--proxy-bypass-list=localhost;"));
        for pages in [
            BrowserPages::Web,
            BrowserPages::Near,
            BrowserPages::SignedIn,
        ] {
            assert!(says(pages).contains("--proxy-bypass-list=<-loopback>"));
        }
        assert!(!says(BrowserPages::Web).contains("--no-sandbox"));
    }
}
