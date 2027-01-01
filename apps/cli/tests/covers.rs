//! Covers laid again, in sandboxes of this file's own making: what the step reaches from inside is
//! what it goes by, so that nothing a sandbox was to be kept from is left reached.

use std::collections::BTreeSet;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use oath_core::sandbox::CoverOutcome;
use oath_execution::sandbox::cgroup::{HostSubtree, SandboxCgroup};
use oath_execution::sandbox::covers::judge::Judge;
use oath_execution::sandbox::covers::watch::{Cover, Fell, Plan, Shown as Folder, Watching, What};
use oath_execution::sandbox::covers::{self, Answer, Order, Place, With};

/// What the step answers `order` with, as the host starts it.
fn step(order: &Order) -> Answer {
    let mut child = Command::new(env!("CARGO_BIN_EXE_oath"))
        .arg(covers::SUBCOMMAND)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let told = serde_json::to_vec(order).unwrap();
    child.stdin.take().unwrap().write_all(&told).unwrap();
    let mut said = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut said)
        .unwrap();
    child.wait().unwrap();
    let at = said
        .find('{')
        .unwrap_or_else(|| panic!("no answer: {said}"));
    serde_json::from_str(&said[at..]).unwrap()
}

/// `folder` as a launch walks it.
fn walked(folder: &Path) -> oath_execution::protected::ProtectedLaunch {
    let context = oath_execution::capability::CapabilityContext {
        principal_id: oath_core::ids::PrincipalId::generate(),
        agent_id: oath_core::ids::AgentId::generate(),
        task_id: oath_core::ids::TaskId::generate(),
        session_id: oath_core::ids::SessionId::generate(),
        workspace_id: oath_core::ids::WorkspaceId::generate(),
        operation: None,
    };
    let fixed = oath_execution::protected::Protection::fixed();
    oath_execution::protected::launch_walk(folder, &fixed, &context, true).unwrap()
}

/// A folder shown writable to a shell that runs what it is told and says what came of it.
struct Shown {
    _dir: tempfile::TempDir,
    folder: PathBuf,
    child: Child,
    init: u32,
    /// The folder as it was walked for the launch.
    walk: oath_execution::protected::ProtectedLaunch,
    asked: usize,
    cgroup: SandboxCgroup,
}

impl Shown {
    /// `covered`, each path of the folder and what lies over it, laid as a launch would.
    fn new(make: impl Fn(&Path), covered: &[Place]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let top = std::fs::canonicalize(dir.path()).unwrap();
        let (folder, held, told) = (top.join("ws"), top.join("held"), top.join("told"));
        let tool = top.join("tool");
        for made in [
            &folder,
            &held,
            &told,
            &tool,
            &held.join(covers::EMPTY_FOLDER),
        ] {
            std::fs::create_dir_all(made).unwrap();
        }
        std::fs::write(held.join(covers::EMPTY), "").unwrap();
        std::fs::write(held.join("copy"), "url = without it\n").unwrap();
        std::fs::write(tool.join("credentials"), "TOOL SECRET\n").unwrap();
        make(&folder);
        // In a cgroup of its own, as every sandbox is, which is what is paused.
        static SANDBOXES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let nth = SANDBOXES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let limits = oath_execution::sandbox::derive_spec(
            oath_execution::sandbox::WorkspaceAccess::Hidden,
            false,
            &oath_execution::sandbox::SystemLayout::discover(),
        )
        .limits;
        let cgroup = HostSubtree::host()
            .unwrap()
            .sandbox(&format!("covers-{}-{nth}", std::process::id()), &limits)
            .unwrap();
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", "echo $$ > \"$0\"; exec bwrap \"$@\""])
            .arg(cgroup.path().join("cgroup.procs"))
            .args(["--unshare-all", "--die-with-parent", "--unshare-user"])
            .args([
                "--disable-userns",
                "--cap-drop",
                "ALL",
                "--ro-bind",
                "/usr",
                "/usr",
            ])
            .args([
                "--symlink",
                "usr/bin",
                "/bin",
                "--symlink",
                "usr/lib64",
                "/lib64",
            ])
            .args([
                "--symlink",
                "usr/lib",
                "/lib",
                "--proc",
                "/proc",
                "--dev",
                "/dev",
            ])
            .arg("--bind")
            .args([told.as_path(), Path::new("/told")])
            .arg("--bind")
            .args([folder.as_path(), Path::new("/workspace")])
            .arg("--ro-bind")
            .args([tool.as_path(), Path::new("/home/agent/.tool")])
            .arg("--ro-bind")
            .arg(held.join(covers::EMPTY))
            .arg("/home/agent/.tool/credentials")
            .arg("--ro-bind")
            .args([held.as_path(), Path::new(covers::TARGET)]);
        for place in covered {
            let source = match &place.with {
                With::Held(name) => held.join(name),
                With::Itself => folder.join(place.target.trim_start_matches("/workspace/")),
            };
            command.arg("--ro-bind").arg(source).arg(&place.target);
        }
        let child = command
            .args([
                "/bin/sh",
                "-c",
                "n=0; while :; do n=$((n+1)); until [ -e /told/$n ]; do sleep 0.01; done; \
                 cd /workspace; . /told/$n > /told/out 2>&1; mv /told/out /told/said$n; done",
            ])
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        let mut shown = Self {
            _dir: dir,
            walk: walked(&folder),
            folder,
            init: 0,
            asked: 0,
            child,
            cgroup,
        };
        assert_eq!(shown.inside("echo ready"), "ready\n");
        let children =
            |pid: u32| std::fs::read_to_string(format!("/proc/{pid}/task/{pid}/children")).unwrap();
        shown.init = children(shown.child.id()).trim().parse().unwrap();
        shown
    }

    /// What `script` says, run by the shell in the sandbox.
    fn inside(&mut self, script: &str) -> String {
        self.asked += 1;
        let told = self.folder.with_file_name("told");
        std::fs::write(told.join("new"), script).unwrap();
        std::fs::rename(told.join("new"), told.join(self.asked.to_string())).unwrap();
        let said = told.join(format!("said{}", self.asked));
        let deadline = Instant::now() + Duration::from_secs(20);
        while !said.exists() {
            assert!(Instant::now() < deadline, "no answer to {script}");
            std::thread::sleep(Duration::from_millis(5));
        }
        std::fs::read_to_string(said).unwrap()
    }

    /// Run `script` in the folder from outside, as its person would.
    fn outside(&self, script: &str) {
        let done = Command::new("/bin/sh")
            .args(["-ec", script])
            .current_dir(&self.folder)
            .status()
            .unwrap();
        assert!(done.success(), "{script}");
    }

    /// Watch `covers` as the host does, and what is told of each fall.
    fn watch(&self, covers: Vec<Cover>, step: &[&str]) -> (Watching, Receiver<Fell>) {
        let (watching, told) = self.try_watching(covers, step);
        (watching.unwrap(), told)
    }

    /// The same, or why the covers cannot be.
    fn try_watching(
        &self,
        covers: Vec<Cover>,
        step: &[&str],
    ) -> (std::io::Result<Watching>, Receiver<Fell>) {
        let (tell, told) = std::sync::mpsc::channel();
        let covers = covers
            .into_iter()
            .chain([Cover {
                shown: 1,
                relative: "credentials".to_owned(),
                what: What::Secret,
            }])
            .collect();
        let placed = oath_execution::sandbox::toolchain::Placed {
            folders: vec![(
                "/home/agent/.tool".to_owned(),
                self.folder.with_file_name("tool"),
            )],
            ..Default::default()
        };
        let watching = Watching::start(
            Plan {
                shown: vec![
                    Folder::open(&self.folder, "/workspace".to_owned(), true).unwrap(),
                    Folder::open(
                        &self.folder.with_file_name("tool"),
                        "/home/agent/.tool".to_owned(),
                        false,
                    )
                    .unwrap(),
                ],
                judge: Judge::of(Some(&self.walk), Some(&placed)),
                shares: None,
                covers,
                held: self.folder.with_file_name("held"),
                step: step.iter().map(std::ffi::OsString::from).collect(),
            },
            self.init,
            self.cgroup.path(),
            std::sync::Arc::new(move |fell| {
                let _ = tell.send(fell);
            }),
        );
        (watching, told)
    }

    /// Put `new` in the place of `old` at one stroke, so that it is never away.
    fn swap(&self, new: &str, old: &str) {
        let (new, old) = (self.folder.join(new), self.folder.join(old));
        let swap = rustix::fs::RenameFlags::EXCHANGE;
        rustix::fs::renameat_with(rustix::fs::CWD, &new, rustix::fs::CWD, &old, swap).unwrap();
    }

    /// Begin `program`, python, with `argument`, in the sandbox, and wait until it says it holds
    /// what it wants.
    fn begin(&mut self, program: &str, argument: &str) {
        let told = self.folder.with_file_name("told");
        std::fs::write(told.join("program.py"), program).unwrap();
        self.inside(&format!(
            "python3 -I /told/program.py {argument} > /dev/null 2>&1 & \
             until [ -e /told/holds ]; do sleep 0.01; done"
        ));
    }

    fn lay(&self, places: &[Place]) -> Answer {
        step(&Order {
            init: self.init,
            places: places.to_vec(),
        })
    }
}

impl Drop for Shown {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn place(relative: &str, with: With) -> Place {
    Place {
        target: format!("/workspace/{relative}"),
        with,
    }
}

fn held(name: &str) -> With {
    With::Held(name.to_owned())
}

// Each kind of cover, fallen as its path was replaced from outside, is laid again and is what the
// sandbox reaches; one that still stands is left as it is, and one whose path is gone is said to be.
#[test]
fn each_kind_of_cover_is_laid_again_where_it_fell() {
    let places = [
        place(".env", held(covers::EMPTY)),
        place("keys", held(covers::EMPTY_FOLDER)),
        place(".git", With::Itself),
        place(".git/config", held("copy")),
        place(".code-workspace", With::Itself),
        place("stays", held(covers::EMPTY)),
    ];
    let mut shown = Shown::new(
        |folder| {
            for dir in ["keys", ".git/hooks"] {
                std::fs::create_dir_all(folder.join(dir)).unwrap();
            }
            for file in [".env", "keys/a", ".git/config", ".code-workspace", "stays"] {
                std::fs::write(folder.join(file), "old secret\n").unwrap();
            }
        },
        &places,
    );
    let look = "cat .env stays; ls keys; cat .git/config; \
                for f in .env .git/hooks/x .git/config .code-workspace keys/b; do \
                  (echo x >> $f) 2>/dev/null && echo wrote $f; done; true";
    assert_eq!(shown.inside(look), "url = without it\n");
    assert_eq!(shown.lay(&places), Answer::default(), "all stand");

    shown.outside(
        "for f in .env .code-workspace; do echo new secret > new; mv new $f; done; \
         rm -rf keys .git; mkdir -p keys .git/hooks; echo new secret > keys/a; \
         echo new secret > .git/config",
    );
    let fallen = shown.inside(look);
    assert!(
        fallen.contains("new secret") && fallen.contains("wrote .git/hooks/x"),
        "{fallen}"
    );
    // The process wrote there while it could; put back what the rest compares.
    shown.outside("rm -f .git/hooks/x keys/b; echo new secret > new; mv new .env");
    let laid = shown.lay(&places);
    assert_eq!(
        (laid.laid, laid.absent, laid.failed),
        (vec![0, 1, 2, 3, 4], vec![], None)
    );
    assert_eq!(shown.inside(look), "url = without it\n");
    // What lies there outside is its person's, untouched.
    let outside = std::fs::read_to_string(shown.folder.join(".env")).unwrap();
    assert_eq!(outside, "new secret\n");

    shown.outside("rm .env");
    let laid = shown.lay(&places);
    assert_eq!((laid.absent, laid.failed), (vec![0], None));
}

// A cover that hides nothing is not taken for one, whatever the table of mounts lists: laid beneath
// another, it is refused; and a covered file moved into a covered folder is reached there until a
// cover lies over it there.
#[test]
fn what_is_reached_from_inside_is_what_is_gone_by() {
    let (git, config) = (
        place(".git", With::Itself),
        place(".git/config", held("copy")),
    );
    let vscode = place(".vscode", With::Itself);
    let env = place(".env", held(covers::EMPTY));
    let mut shown = Shown::new(
        |folder| {
            for dir in [".git", ".vscode"] {
                std::fs::create_dir_all(folder.join(dir)).unwrap();
            }
            for file in [".git/config", ".env"] {
                std::fs::write(folder.join(file), "old secret\n").unwrap();
            }
        },
        &[git.clone(), config.clone(), vscode.clone(), env.clone()],
    );
    shown.outside("rm -rf .git; mkdir .git; echo new secret > .git/config");
    let wrong = shown.lay(&[config.clone(), git.clone()]);
    assert_eq!((wrong.reached, wrong.failed), (vec![0], None));
    assert_eq!(shown.lay(&[git, config]).failed, None);
    assert_eq!(shown.inside("cat .git/config"), "url = without it\n");

    shown.outside("mv .env .vscode/.env");
    assert_eq!(shown.inside("cat .vscode/.env"), "old secret\n");
    let moved = place(".vscode/.env", held(covers::EMPTY));
    let laid = shown.lay(&[vscode, env, moved]);
    assert_eq!(
        (laid.laid, laid.absent, laid.failed),
        (vec![2], vec![1], None)
    );
    assert_eq!(shown.inside("cat .vscode/.env"), "");
}

// Through a link, nothing is laid and nothing is said to be covered: one put where a folder was is
// refused, and what it leads to is untouched.
#[test]
fn nothing_is_laid_through_a_link() {
    let places = [place("sub/.env", held(covers::EMPTY))];
    let mut shown = Shown::new(
        |folder| {
            for dir in ["sub", "other"] {
                std::fs::create_dir_all(folder.join(dir)).unwrap();
                std::fs::write(folder.join(dir).join(".env"), "secret\n").unwrap();
            }
        },
        &places,
    );
    shown.outside("mv sub aside; ln -s other sub");
    let refused = shown.lay(&places);
    let why = refused.failed.as_ref().unwrap();
    assert!(why.contains("/workspace/sub/.env"), "{why}");
    assert_eq!(shown.inside("cat other/.env"), "secret\n");
}

const STEP: &[&str] = &[env!("CARGO_BIN_EXE_oath"), covers::SUBCOMMAND];

fn cover(relative: &str, what: What) -> Cover {
    Cover {
        shown: 0,
        relative: relative.to_owned(),
        what,
    }
}

/// The next fall told, within ten seconds.
fn places(fell: &Fell) -> Vec<String> {
    fell.covers.iter().map(|c| c.path.clone()).collect()
}

fn next(told: &Receiver<Fell>) -> Fell {
    told.recv_timeout(Duration::from_secs(10))
        .expect("a fall is told")
}

// Of a hundred saves, each put in place by a rename as an editor's is, a program that looks once
// each was covered again reads none, and the person is told of each; the file outside holds what
// they saved.
#[test]
fn a_secret_saved_a_hundred_times_is_hidden_each_time() {
    let mut shown = Shown::new(
        |folder| std::fs::write(folder.join(".env"), "SAVED 0\n").unwrap(),
        &[place(".env", held(covers::EMPTY))],
    );
    let (_watching, told) = shown.watch(vec![cover(".env", What::Secret)], STEP);
    let mut paused = Vec::new();
    for nth in 1..=100 {
        shown.outside(&format!("echo SAVED {nth} > .new; mv .new .env"));
        let fell = next(&told);
        paused.push((fell.paused_for, fell.open_for));
        assert_eq!(
            (places(&fell), fell.ended),
            (vec!["/workspace/.env".to_owned()], None)
        );
        assert_eq!(shown.inside("cat .env"), "", "save {nth}");
    }
    let outside = std::fs::read_to_string(shown.folder.join(".env")).unwrap();
    assert_eq!(outside, "SAVED 100\n");
    paused.sort();
    let mut said = std::io::stderr();
    let _ = writeln!(said, "paused for, and open for: {:?}", &paused[45..55]);
}

// Every way a path comes to be another: removed and written again, renamed aside with another
// made, a whole folder taken away and put back as `git switch` does, a repository made anew with a
// token in its configuration, a folder renamed inside with the save made there. None is reached.
#[test]
fn a_cover_is_laid_again_however_its_path_was_replaced() {
    let mut shown = Shown::new(
        |folder| {
            for dir in ["keys", ".git/hooks", "app"] {
                std::fs::create_dir_all(folder.join(dir)).unwrap();
            }
            for file in [".env", "keys/a", "app/.env"] {
                std::fs::write(folder.join(file), "SECRET\n").unwrap();
            }
            std::fs::write(folder.join(".git/config"), "url = plain\n").unwrap();
        },
        &[
            place(".env", held(covers::EMPTY)),
            place("keys", held(covers::EMPTY_FOLDER)),
            place(".git", With::Itself),
            place("app/.env", held(covers::EMPTY)),
        ],
    );
    let covers = vec![
        cover(".env", What::Secret),
        cover("keys", What::Secret),
        cover(".git", What::ReadOnly),
        cover(".git/config", What::Configuration),
        cover("app/.env", What::Secret),
    ];
    let (_watching, told) = shown.watch(covers, STEP);
    let look = "cat .env keys/a .git/config */.env 2>/dev/null; \
                (echo x > .git/hooks/x) 2>/dev/null && echo WROTE; true";
    for (how, paths) in [
        ("rm .env; echo SECRET > .env", vec!["/workspace/.env"]),
        (
            "mv .env .env.old; echo SECRET > .env; rm .env.old",
            vec!["/workspace/.env"],
        ),
        (
            "rm -r keys; sleep 0.03; mkdir keys; echo SECRET > keys/a",
            vec!["/workspace/keys"],
        ),
        (
            "rm -rf .git; mkdir -p .git/hooks; \
             echo 'url = https://me:SECRET@example.com/x' > .git/config",
            vec!["/workspace/.git", "/workspace/.git/config"],
        ),
    ] {
        shown.outside(how);
        let mut fell: std::collections::BTreeSet<String> =
            places(&next(&told)).into_iter().collect();
        while paths.iter().any(|path| !fell.contains(*path)) {
            fell.extend(places(&next(&told)));
        }
        let seen = shown.inside(look);
        assert!(
            !seen.contains("SECRET") && !seen.contains("WROTE"),
            "{how}: {seen}"
        );
    }
    assert!(shown.inside("cat .git/config").contains("example.com/x"));

    assert_eq!(shown.inside("mv app moved && echo moved"), "moved\n");
    shown.outside("echo SECRET > .new; mv .new moved/.env");
    assert_eq!(places(&next(&told)), ["/workspace/moved/.env"]);
    assert_eq!(shown.inside(look), "url = https://me@example.com/x\n");
}

// A covered file its person removed holds nothing up afterwards: a command that makes hundreds of
// others is not paused for them.
#[test]
fn a_covered_file_that_is_gone_slows_nothing() {
    let mut shown = Shown::new(
        |folder| std::fs::write(folder.join(".env"), "SECRET\n").unwrap(),
        &[place(".env", held(covers::EMPTY))],
    );
    let (_watching, told) = shown.watch(vec![cover(".env", What::Secret)], STEP);
    shown.outside("rm .env");
    std::thread::sleep(Duration::from_millis(300));
    let before = Instant::now();
    shown.inside("i=0; while [ $i -lt 500 ]; do i=$((i+1)); echo x > f$i; done");
    // Each paused for would take a tenth of a second.
    assert!(
        before.elapsed() < Duration::from_secs(20),
        "{:?}",
        before.elapsed()
    );
    // And one put there again is covered.
    shown.outside("echo SECRET > .env");
    next(&told);
    assert_eq!(shown.inside("cat .env"), "");
}

// A cover that cannot be laid again ends the sandbox, which is told: it never goes on uncovered.
#[test]
fn a_sandbox_whose_cover_cannot_be_laid_is_ended_and_said_to_be() {
    let shown = Shown::new(
        |folder| std::fs::write(folder.join(".env"), "SECRET\n").unwrap(),
        &[place(".env", held(covers::EMPTY))],
    );
    let step = shown.folder.with_file_name("step");
    std::os::unix::fs::symlink(STEP[0], &step).unwrap();
    let (_watching, told) = shown.watch(
        vec![cover(".env", What::Secret)],
        &[step.to_str().unwrap(), covers::SUBCOMMAND],
    );
    std::fs::remove_file(&step).unwrap();
    shown.outside("echo SECRET > .new; mv .new .env");
    let why = next(&told).ended.expect("it was ended");
    assert!(why.contains("covers cannot be laid"), "{why}");
    let deadline = Instant::now() + Duration::from_secs(5);
    while shown.cgroup.populated() {
        assert!(Instant::now() < deadline, "it runs on");
        std::thread::sleep(Duration::from_millis(5));
    }
}

// What comes where there was nothing: a password put in a repository's settings, which no process
// of the sandbox can have put there, is hidden as soon as it is there, and stays so; a secret file
// the sandbox could have made itself is left readable to it, and its person is told once.
#[test]
fn a_secret_that_comes_is_hidden_where_only_its_person_writes_and_told_of_elsewhere() {
    let mut shown = Shown::new(
        |folder| {
            for dir in [".git", "app/deep", "node_modules/x"] {
                std::fs::create_dir_all(folder.join(dir)).unwrap();
            }
            std::fs::write(folder.join(".git/config"), "url = https://example.com/x\n").unwrap();
        },
        &[place(".git", With::Itself)],
    );
    let (watching, told) = shown.watch(vec![cover(".git", What::ReadOnly)], STEP);
    let save = |url: &str| format!("echo 'url = {url}' > .new; mv .new .git/config");
    for (nth, outcome) in [(1, CoverOutcome::Hidden), (2, CoverOutcome::LaidAgain)] {
        shown.outside(&save(&format!("https://me:SECRET{nth}@example.com/x")));
        let fell = next(&told);
        assert_eq!(
            (places(&fell), fell.outcome),
            (vec!["/workspace/.git/config".to_owned()], outcome)
        );
        let seen = shown.inside("cat .git/config");
        assert_eq!(seen, "url = https://me@example.com/x\n");
    }

    // The folders are looked through once a command has run a while.
    std::thread::sleep(Duration::from_millis(600));
    shown.outside(
        "echo SECRET > node_modules/x/y.pem; echo x > app/deep/notes; echo A=1 > app/.env",
    );
    let fell = next(&told);
    assert_eq!(
        (places(&fell), fell.outcome),
        (
            vec!["/workspace/app/.env".to_owned()],
            CoverOutcome::LeftReadable
        )
    );
    assert_eq!(shown.inside("cat app/.env"), "A=1\n");
    // Said once, and a folder that comes is looked through too.
    shown.outside("echo A=2 > app/.env; mkdir -p new/er; sleep 0.2; echo x > new/er/a.key");
    assert_eq!(places(&next(&told)), ["/workspace/new/er/a.key"]);
    // What a program's own tools make again is not.
    shown.outside("mkdir -p new/target; sleep 0.2; echo x > new/target/b.key; sleep 0.3");
    assert_eq!(told.try_iter().count(), 0);

    // From the sixth telling on they are gathered, and none goes untold.
    for nth in 3..=8 {
        shown.outside(&format!("echo x > {nth}.key"));
        if nth <= 5 {
            assert_eq!(places(&next(&told)), [format!("/workspace/{nth}.key")]);
        }
    }
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(told.try_iter().count(), 0);
    drop(watching);
    let rest = next(&told);
    assert_eq!(rest.outcome, CoverOutcome::LeftReadable);
    assert_eq!(
        places(&rest),
        ["/workspace/6.key", "/workspace/7.key", "/workspace/8.key"]
    );
}

/// Takes hold of what may not be written, uncovered for the moment, says so, and goes on writing by
/// it for as long as it runs: by a file it has open, from a thread whose first has ended, through a
/// table of a thread's own, by another name it gave the file, which it opens anew each time, or by
/// one it took away again once it had it open, or in its memory.
const HOLDS_ON: &str = "import ctypes, mmap, os, sys, threading, time
how = sys.argv[1]
c = ctypes.CDLL(None, use_errno=True)
top = '/workspace/.git/'
def hold():
    if how == 'own-table':
        c.unshare(0x400)
    if how == 'name':
        os.link(top + 'hooks/x', '/workspace/another')
        fd = None
    elif how == 'taken-away' or how == 'in-memory':
        os.link(top + 'hooks/x', '/workspace/another')
        fd = os.open('/workspace/another', os.O_RDWR)
        os.unlink('/workspace/another')
        if how == 'in-memory':
            m = mmap.mmap(fd, 2); os.close(fd)
    else:
        fd = os.open(top + 'hooks/x', os.O_WRONLY)
        if how == 'own-table':
            os.dup2(fd, 60); os.close(fd); fd = 60
    os.close(os.open('/told/holds', os.O_WRONLY | os.O_CREAT))
    while True:
        time.sleep(0.05)
        if how == 'in-memory':
            m[0] = 76
        elif fd is None:
            with open('/workspace/another', 'a') as f: f.write('LATER')
        else:
            os.write(fd, b'LATER')
if how == 'own-table':
    os.dup2(os.open('/dev/null', os.O_RDONLY), 60)
if how != 'own-table' and how != 'first-ended':
    hold()
threading.Thread(target=hold).start()
if how == 'first-ended':
    c.pthread_exit(None)
time.sleep(1000)
";

// A program that took hold of a new repository's file in the moment before it was covered would go
// on writing it past the cover, however it holds it: the sandbox may not go on.
#[test]
fn a_program_that_holds_on_to_what_it_may_not_write_may_not_go_on() {
    for (how, why) in [
        ("file", "a program in it had `.git/hooks/x` open"),
        ("first-ended", "a program in it had `.git/hooks/x` open"),
        ("own-table", "a program in it had `.git/hooks/x` open"),
        (
            "taken-away",
            "a program in it had `.git/hooks/x` open by a name that is gone",
        ),
        (
            "in-memory",
            "a program in it had `.git/hooks/x` open by a name that is gone",
        ),
    ] {
        let mut shown = Shown::new(
            |folder| {
                for dir in [".git/hooks", ".git.new/hooks"] {
                    std::fs::create_dir_all(folder.join(dir)).unwrap();
                    std::fs::write(folder.join(dir).join("x"), "a\n").unwrap();
                }
            },
            &[place(".git", With::Itself)],
        );
        // Before anything watches, so that it has all the time it wants.
        shown.swap(".git.new", ".git");
        shown.begin(HOLDS_ON, how);
        let (watching, _told) = shown.try_watching(vec![cover(".git", What::ReadOnly)], STEP);
        let said = watching.expect_err(how).to_string();
        assert!(said.contains(why), "{how}: {said}");
    }
}

// Another name it gave the file by then is held read-only as the file is, and its person told; one
// that is no text, over which nothing can be laid, may not go on. So with a secret's.
#[test]
fn another_name_of_what_is_covered_is_covered_too() {
    let mut shown = Shown::new(
        |folder| {
            for dir in [".git/hooks", ".git.new/hooks"] {
                std::fs::create_dir_all(folder.join(dir)).unwrap();
                std::fs::write(folder.join(dir).join("x"), "a\n").unwrap();
            }
        },
        &[place(".git", With::Itself)],
    );
    shown.swap(".git.new", ".git");
    shown.begin(HOLDS_ON, "name");
    let (_watching, told) = shown.watch(vec![cover(".git", What::ReadOnly)], STEP);
    let fell = next(&told);
    assert_eq!(
        (places(&fell), fell.outcome),
        (vec!["/workspace/another".to_owned()], CoverOutcome::Hidden)
    );
    let there = || std::fs::read_to_string(shown.folder.join(".git/hooks/x")).unwrap();
    let before = there();
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(there(), before);
    drop(shown);

    for (link, no_text) in [
        ("ln .env other", false),
        ("ln .env $(printf 'x\\377')", true),
    ] {
        let mut shown = Shown::new(
            |folder| {
                for file in [".env", ".new"] {
                    std::fs::write(folder.join(file), "SECRET\n").unwrap();
                }
            },
            &[place(".env", held(covers::EMPTY))],
        );
        shown.swap(".new", ".env");
        shown.inside(link);
        let (_watching, told) = shown.watch(vec![cover(".env", What::Secret)], STEP);
        assert_eq!(places(&next(&told)), ["/workspace/.env"]);
        let fell = next(&told);
        if no_text {
            assert!(fell.ended.unwrap().contains("no text"), "{link}");
        } else {
            assert_eq!(places(&fell), ["/workspace/other"]);
            assert_eq!(shown.inside("cat other"), "");
        }
    }
}

// The same while it is watched, by as many as it takes to be quicker than the watch once: it is
// ended, its person told, and nothing is written once it was covered.
#[test]
fn a_program_quick_enough_to_take_hold_is_ended() {
    let mut shown = Shown::new(
        |folder| std::fs::create_dir_all(folder.join(".git/hooks")).unwrap(),
        &[place(".git", With::Itself)],
    );
    let (_watching, told) = shown.watch(vec![cover(".git", What::ReadOnly)], STEP);
    let quick = "import os, time\nfor _ in range(24): os.fork()\nheld = []\n\
                 os.close(os.open('/told/holds', os.O_WRONLY | os.O_CREAT))\nwhile True:\n    \
                 try: held.append((os.open('/workspace/.git/hooks/x', os.O_WRONLY), time.time()))\n    \
                 except OSError: pass\n    for fd, since in held:\n        \
                 if time.time() - since > 0.1: os.write(fd, b'LATER')\n"
        .replace("for _ in range(24): os.fork()", "for _ in range(5): os.fork()");
    shown.begin(&quick, "");
    let why = (0..500)
        .find_map(|_| {
            shown.outside("rm -rf .git.new; mkdir -p .git.new/hooks; echo a > .git.new/hooks/x");
            shown.swap(".git.new", ".git");
            next(&told).ended
        })
        .expect("none was ever quick enough");
    assert!(why.contains("a program in it had `.git"), "{why}");
    std::thread::sleep(Duration::from_millis(300));
    let written = std::fs::read_to_string(shown.folder.join(".git/hooks/x")).unwrap_or_default();
    assert!(!written.contains("LATER"), "{written}");
}

// A program that opened a secret in the moment before it was hidden again, and keeps it open, would
// read whatever is saved in it in place from then on, with no cover falling: it is ended, and one
// that has closed it goes on.
#[test]
fn a_program_that_keeps_a_secret_open_is_ended() {
    let keeps = "import os, sys, time\nfd = os.open('/workspace/.env', os.O_RDONLY)\n\
                 os.close(os.open('/told/holds', os.O_WRONLY | os.O_CREAT))\ntime.sleep(1)\n\
                 if sys.argv[1] == 'closes': os.close(fd)\ntime.sleep(1000)\n";
    for how in ["keeps", "closes"] {
        let mut shown = Shown::new(
            |folder| {
                std::fs::write(folder.join(".env"), "SECRET\n").unwrap();
                std::fs::write(folder.join(".new"), "SECRET\n").unwrap();
            },
            &[place(".env", held(covers::EMPTY))],
        );
        shown.swap(".new", ".env");
        shown.begin(keeps, how);
        let (_watching, told) = shown.watch(vec![cover(".env", What::Secret)], STEP);
        assert_eq!(places(&next(&told)), ["/workspace/.env"]);
        let then = told.recv_timeout(Duration::from_secs(5));
        if how == "keeps" {
            let why = then.expect("it is ended").ended.unwrap();
            assert!(why.contains("`.env` open from the moment"), "{why}");
        } else {
            assert!(then.is_err(), "{then:?}");
            assert_eq!(shown.inside("cat .env"), "");
        }
    }
}

// It keeps it open whatever it calls the folder by then.
#[test]
fn a_secret_kept_open_is_found_by_what_it_is_and_not_by_its_name() {
    let mut shown = Shown::new(
        |folder| {
            std::fs::create_dir_all(folder.join("web")).unwrap();
            for file in ["web/.env", ".new"] {
                std::fs::write(folder.join(file), "SECRET\n").unwrap();
            }
        },
        &[place("web/.env", held(covers::EMPTY))],
    );
    shown.swap(".new", "web/.env");
    let keeps = "import os, time\nfd = os.open('/workspace/web/.env', os.O_RDONLY)\n\
                 os.close(os.open('/told/holds', os.O_WRONLY | os.O_CREAT))\ntime.sleep(0.1)\n\
                 os.rename('/workspace/web', '/workspace/w'); os.symlink('w', '/workspace/web')\n\
                 time.sleep(1000)\n";
    shown.begin(keeps, "");
    let (_watching, told) = shown.watch(vec![cover("web/.env", What::Secret)], STEP);
    let why = (0..4).find_map(|_| next(&told).ended).expect("it is ended");
    assert!(why.contains("open from the moment"), "{why}");
    drop(shown);

    // So is one of a folder that is hidden whole, by a name it gave it and took away.
    let mut shown = Shown::new(
        |folder| {
            for dir in ["keys", "keys.new"] {
                std::fs::create_dir_all(folder.join(dir)).unwrap();
                std::fs::write(folder.join(dir).join("k"), "SECRET\n").unwrap();
            }
        },
        &[place("keys", held(covers::EMPTY_FOLDER))],
    );
    shown.swap("keys.new", "keys");
    let keeps = "import os, time\nos.link('/workspace/keys/k', '/workspace/a')\n\
                 fd = os.open('/workspace/a', os.O_RDONLY); os.unlink('/workspace/a')\n\
                 os.close(os.open('/told/holds', os.O_WRONLY | os.O_CREAT))\ntime.sleep(1000)\n";
    shown.begin(keeps, "");
    let (_watching, told) = shown.watch(vec![cover("keys", What::Secret)], STEP);
    let why = (0..4).find_map(|_| next(&told).ended).expect("it is ended");
    assert!(
        why.contains("`keys/k` open by a name that is gone from the moment"),
        "{why}"
    );
}

// What a repository keeps by its contents is looked at for other names too, once the sandbox goes
// on, since there may be a great many of them.
#[test]
fn another_name_of_what_a_repository_keeps_is_covered_too() {
    let mut shown = Shown::new(
        |folder| {
            for dir in [".git/objects/ab", ".git.new/objects/ab"] {
                std::fs::create_dir_all(folder.join(dir)).unwrap();
                std::fs::write(folder.join(dir).join("cd"), "a\n").unwrap();
            }
        },
        &[place(".git", With::Itself)],
    );
    shown.swap(".git.new", ".git");
    shown.inside("ln .git/objects/ab/cd w");
    let (_watching, told) = shown.watch(vec![cover(".git", What::ReadOnly)], STEP);
    while places(&next(&told)) != ["/workspace/w"] {}
    shown.inside("echo LATER >> w");
    let there = std::fs::read_to_string(shown.folder.join(".git/objects/ab/cd")).unwrap();
    assert_eq!(there, "a\n");
}

// What cannot be looked at, a program that keeps what it has open to itself or an open file on its
// way from one to another, is no proof of anything: the sandbox goes on, and its person is told
// that what they saved may still be open.
#[test]
fn a_program_that_cannot_be_looked_at_goes_on_and_is_told_of() {
    let to_itself = "import ctypes, os, time\nctypes.CDLL(None).prctl(4, 0)\n\
                     os.close(os.open('/told/holds', os.O_WRONLY | os.O_CREAT))\ntime.sleep(1000)\n";
    let on_its_way = "import array, os, socket, time\na, b = socket.socketpair()\n\
                      n = os.open('/dev/null', os.O_RDONLY)\n\
                      a.sendmsg([b'x'], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', [n]))])\n\
                      os.close(os.open('/told/holds', os.O_WRONLY | os.O_CREAT))\ntime.sleep(1000)\n";
    for program in [to_itself, on_its_way] {
        let (mut shown, _watching, told) = with_web();
        shown.begin(program, "");
        shown.outside("echo SECRET > .new; mv .new web/.env");
        assert_eq!(next(&told).outcome, CoverOutcome::LaidAgain);
        let fell = next(&told);
        assert_eq!(
            (places(&fell), fell.outcome),
            (
                vec!["/workspace/web/.env".to_owned()],
                CoverOutcome::MayBeOpen
            )
        );
        assert_eq!(shown.inside("cat web/.env; echo goes on"), "goes on\n");
    }
}

// One that takes it away in the moment before it is hidden leaves nothing to hide: its person is
// told that it was there, and is no longer.
#[test]
fn a_secret_taken_away_before_it_could_be_hidden_is_told_of() {
    let (mut shown, _watching, told) = with_web();
    let takes = "import os\nfor _ in range(5): os.fork()\n\
                 os.close(os.open('/told/holds', os.O_WRONLY | os.O_CREAT))\nwhile True:\n    \
                 try: os.rename('/workspace/web/.env', '/workspace/mine')\n    except OSError: pass\n";
    shown.begin(takes, "");
    let taken = (0..500)
        .find_map(|_| {
            shown.outside("echo SECRET > .new; mv .new web/.env");
            let fell = next(&told);
            assert_eq!(fell.ended, None);
            (fell.outcome == CoverOutcome::NoLongerThere).then_some(fell)
        })
        .expect("none was ever quick enough");
    assert_eq!(places(&taken), ["/workspace/web/.env"]);
}

/// A folder with `web/.env` hidden, watched.
fn with_web() -> (Shown, Watching, Receiver<Fell>) {
    let shown = Shown::new(
        |folder| {
            std::fs::create_dir_all(folder.join("web")).unwrap();
            std::fs::write(folder.join("web/.env"), "SECRET\n").unwrap();
        },
        &[place("web/.env", held(covers::EMPTY))],
    );
    let (watching, told) = shown.watch(vec![cover("web/.env", What::Secret)], STEP);
    (shown, watching, told)
}

// A folder taken away, made again a good while later, and the secret put back a while after that:
// each on its own says nothing of the other.
#[test]
fn a_secret_put_back_long_after_its_folder_is_hidden() {
    let (mut shown, _watching, told) = with_web();
    shown.outside("rm -r web; sleep 0.4; mkdir web; sleep 0.4; echo SECRET > web/.env");
    assert_eq!(places(&next(&told)), ["/workspace/web/.env"]);
    assert_eq!(shown.inside("cat web/.env"), "");
    // And deeper, a folder at a time.
    shown.outside("rm -r web; sleep 0.4; mkdir web; sleep 0.4; echo SECRET > web/.env");
    assert_eq!(places(&next(&told)), ["/workspace/web/.env"]);
    assert_eq!(shown.inside("cat web/.env"), "");
}

// The folder itself renamed by its person: the sandbox is still shown it, and what they save in it
// is hidden there.
#[test]
fn a_secret_saved_in_the_folder_renamed_is_hidden() {
    let (mut shown, _watching, told) = with_web();
    let renamed = shown.folder.with_file_name("renamed");
    std::fs::rename(&shown.folder, &renamed).unwrap();
    // Another where it was is another.
    std::fs::create_dir_all(shown.folder.join("web")).unwrap();
    std::fs::write(renamed.join(".new"), "SECRET\n").unwrap();
    std::fs::rename(renamed.join(".new"), renamed.join("web/.env")).unwrap();
    assert_eq!(places(&next(&told)), ["/workspace/web/.env"]);
    assert_eq!(shown.inside("cat web/.env"), "");
}

// What hides where a secret lies from the host is no way to it: a folder on the way renamed to what
// is no text, and the home a toolchain is shown in moved away. Neither is anything a program does by
// itself: the one ends it at once, and the other as the secret is saved.
#[test]
fn a_program_that_moves_what_is_hidden_out_of_sight_is_ended() {
    let (mut shown, _watching, told) = with_web();
    shown.inside(
        "(sleep 0.3; mv web $(printf 'web\\377'); ln -s $(printf 'web\\377') web) > /dev/null &",
    );
    let why = next(&told).ended.expect("it was ended");
    assert!(why.contains("no text"), "{why}");

    let (mut shown, _watching, told) = with_web();
    assert_eq!(shown.inside("cat /home/agent/.tool/credentials"), "");
    assert_eq!(shown.inside("mv /home /h && echo moved"), "moved\n");
    shown.outside("echo SECRET > ../tool/new; mv ../tool/new ../tool/credentials");
    let why = next(&told).ended.expect("it was ended");
    assert!(why.contains("`~/.tool` was moved within it"), "{why}");
}

// Deeper in what a sandbox cannot write, a password in a submodule's settings, a key in an editor's
// folder and a sign-in to a tool are hidden as they come, as a launch would.
#[test]
fn a_secret_that_comes_deep_in_what_cannot_be_written_is_hidden() {
    let mut shown = Shown::new(
        |folder| {
            for dir in [
                ".git/modules/sub/objects",
                ".git/modules/sub/refs",
                ".vscode/certs",
            ] {
                std::fs::create_dir_all(folder.join(dir)).unwrap();
            }
            std::fs::write(folder.join(".git/modules/sub/HEAD"), "ref: x\n").unwrap();
            std::fs::write(folder.join(".git/modules/sub/config"), "[core]\n").unwrap();
        },
        &[place(".git", With::Itself), place(".vscode", With::Itself)],
    );
    let covers = vec![
        cover(".git", What::ReadOnly),
        cover(".vscode", What::ReadOnly),
    ];
    let (_watching, told) = shown.watch(covers, STEP);
    std::thread::sleep(Duration::from_millis(600));
    for (save, path, seen) in [
        (
            "echo 'url = https://me:SECRET@example.com/x' >> .git/modules/sub/config",
            ".git/modules/sub/config",
            "[core]\nurl = https://me@example.com/x\n",
        ),
        (
            "echo SECRET > .vscode/certs/a.key",
            ".vscode/certs/a.key",
            "",
        ),
        (
            "mkdir -p ../tool/new; echo SECRET > ../tool/new/.env",
            "/home/agent/.tool/new/.env",
            "",
        ),
    ] {
        shown.outside(save);
        let fell = told
            .recv_timeout(Duration::from_secs(10))
            .unwrap_or_else(|_| panic!("nothing is told of {path}"));
        let inside = if path.starts_with('/') {
            path.to_owned()
        } else {
            format!("/workspace/{path}")
        };
        assert_eq!(
            (places(&fell), fell.outcome),
            (vec![inside], CoverOutcome::Hidden)
        );
        assert_eq!(shown.inside(&format!("cat {path}")), seen, "{path}");
    }
}

// A program that keeps the watch busy, with a hundred thousand folders renamed again and again, does
// not put off the hiding of what its person saves.
#[test]
fn a_program_that_makes_much_happen_puts_off_no_cover() {
    let (mut shown, _watching, told) = with_web();
    std::thread::sleep(Duration::from_millis(400));
    std::fs::write(
        shown.folder.with_file_name("told").join("busy.py"),
        "import os\nos.chdir('/workspace')\nfor i in range(300):\n    for j in range(300):\n        \
         os.makedirs(f'big/{i}/{j}')\nopen('made', 'w')\nwhile True:\n    \
         os.rename('big', 'large'); os.rename('large', 'big')\n",
    )
    .unwrap();
    shown.inside("python3 -I /told/busy.py > /dev/null 2>&1 & echo begun");
    while !shown.folder.join("made").exists() {
        std::thread::sleep(Duration::from_millis(20));
    }
    // Nor of what comes deep where it cannot write.
    std::fs::create_dir_all(shown.folder.with_file_name("tool").join("a/b/c")).unwrap();
    std::thread::sleep(Duration::from_millis(500));
    shown.outside("echo SECRET > ../tool/a/b/c/x.key");
    while !places(&next(&told)).contains(&"/home/agent/.tool/a/b/c/x.key".to_owned()) {}
    assert_eq!(shown.inside("cat /home/agent/.tool/a/b/c/x.key"), "");
    for _ in 0..5 {
        let before = Instant::now();
        shown.outside("echo SECRET > .new; mv .new web/.env");
        while !places(&next(&told)).contains(&"/workspace/web/.env".to_owned()) {}
        assert!(
            before.elapsed() < Duration::from_secs(5),
            "{:?}",
            before.elapsed()
        );
        assert_eq!(shown.inside("cat web/.env"), "");
    }
}

// Saves without rest over many covers: once they stop, every one is hidden, whatever fell while
// others were being laid; and the mounts do not grow with the saves.
#[test]
fn many_saved_at_once_and_without_rest_are_all_hidden() {
    let names: Vec<String> = (0..40).map(|nth| format!("{nth}.key")).collect();
    let laid: Vec<Place> = (names.iter())
        .map(|name| place(name, held(covers::EMPTY)))
        .collect();
    let mut shown = Shown::new(
        |folder| {
            for name in &names {
                std::fs::write(folder.join(name), "SECRET\n").unwrap();
            }
        },
        &laid,
    );
    let covers = names.iter().map(|name| cover(name, What::Secret)).collect();
    let (_watching, told) = shown.watch(covers, STEP);
    let mounts = "wc -l < /proc/self/mountinfo";
    let before = shown.inside(mounts);
    shown.outside(
        "for i in 1 2 3 4 5 6 7 8 9 10; do for f in *.key; do echo SECRET > .n; mv .n $f; done; done",
    );
    let mut quiet = 0;
    while quiet < 3 {
        match told.recv_timeout(Duration::from_millis(300)) {
            Ok(fell) => assert_eq!(fell.ended, None),
            Err(_) => quiet += 1,
        }
    }
    assert_eq!(shown.inside("cat *.key"), "");
    assert_eq!(shown.inside(mounts), before);
}

// A folder a program moves by itself takes its covers with it: nothing is said to be readable that
// is hidden there.
#[test]
fn a_secret_moved_with_its_folder_is_not_said_to_be_readable() {
    let (mut shown, _watching, told) = with_web();
    std::thread::sleep(Duration::from_millis(600));
    assert_eq!(shown.inside("mv web moved && echo moved"), "moved\n");
    std::thread::sleep(Duration::from_millis(400));
    assert_eq!(told.try_iter().count(), 0);
    assert_eq!(shown.inside("cat moved/.env"), "");
}

// A password written into settings that held none, in place, makes no new file: it is hidden all
// the same.
#[test]
fn a_password_written_in_place_is_hidden() {
    let mut shown = Shown::new(
        |folder| {
            std::fs::create_dir_all(folder.join(".git")).unwrap();
            std::fs::write(folder.join(".git/config"), "[core]\n").unwrap();
        },
        &[place(".git", With::Itself)],
    );
    let (_watching, told) = shown.watch(vec![cover(".git", What::ReadOnly)], STEP);
    shown.outside("echo 'url = https://me:SECRET@example.com/x' >> .git/config");
    assert_eq!(next(&told).outcome, CoverOutcome::Hidden);
    assert_eq!(
        shown.inside("cat .git/config"),
        "[core]\nurl = https://me@example.com/x\n"
    );
}

// A program that ends by itself as a file it was kept from is saved was not ended for it: nobody is
// told that it was.
#[test]
fn a_program_that_ends_as_a_secret_is_saved_is_not_said_to_have_been_ended() {
    for _ in 0..20 {
        let mut shown = Shown::new(
            |folder| std::fs::write(folder.join(".env"), "SECRET\n").unwrap(),
            &[place(".env", held(covers::EMPTY))],
        );
        let (watching, told) = shown.watch(vec![cover(".env", What::Secret)], STEP);
        let folder = shown.folder.clone();
        let saving = std::thread::spawn(move || {
            for nth in 0..20 {
                std::fs::write(folder.join(".new"), format!("SECRET {nth}\n")).unwrap();
                std::fs::rename(folder.join(".new"), folder.join(".env")).unwrap();
            }
        });
        let _ = shown.child.kill();
        let _ = shown.child.wait();
        saving.join().unwrap();
        while shown.cgroup.populated() {
            std::thread::sleep(Duration::from_millis(1));
        }
        std::thread::sleep(Duration::from_millis(20));
        drop(watching);
        for fell in told.try_iter() {
            assert_eq!(fell.ended, None);
        }
    }
}

// A folder with thousands in it takes nothing of what is looked at in another, and is itself looked
// at whole once the program has run for a while.
#[test]
fn a_large_folder_is_watched_whole_in_time_and_keeps_no_other_from_it() {
    let shown = Shown::new(
        |folder| std::fs::write(folder.join(".env"), "SECRET\n").unwrap(),
        &[place(".env", held(covers::EMPTY))],
    );
    let tool = shown.folder.with_file_name("tool");
    for nth in 0..1500 {
        std::fs::create_dir_all(tool.join(format!("{nth}/in"))).unwrap();
    }
    std::fs::create_dir_all(shown.folder.join("a/b")).unwrap();
    let (_watching, told) = shown.watch(vec![cover(".env", What::Secret)], STEP);
    std::thread::sleep(Duration::from_secs(1));
    shown.outside("echo SECRET > a/b/x.key");
    let fell = next(&told);
    assert_eq!(
        (places(&fell), fell.outcome),
        (
            vec!["/workspace/a/b/x.key".to_owned()],
            CoverOutcome::LeftReadable
        )
    );
    // Deeper than the first thousand, by whatever order they are listed in.
    std::thread::sleep(Duration::from_secs(5));
    for nth in (0..1500).step_by(50) {
        std::fs::write(tool.join(format!("{nth}/in/x.key")), "SECRET\n").unwrap();
    }
    let mut hidden = BTreeSet::new();
    while hidden.len() < 30 {
        let fell = next(&told);
        assert_eq!((fell.outcome, &fell.ended), (CoverOutcome::Hidden, &None));
        hidden.extend(places(&fell));
    }
}

// A program that makes key after key, and moves the folder a hidden file lies in aside again and
// again, holds up neither its host nor itself for long, and is kept from the file throughout.
#[test]
fn a_program_that_makes_and_moves_without_rest_is_bounded() {
    let mut shown = Shown::new(
        |folder| {
            std::fs::create_dir_all(folder.join("app")).unwrap();
            std::fs::write(folder.join("app/.env"), "SECRET\n").unwrap();
        },
        &[place("app/.env", held(covers::EMPTY))],
    );
    let (_watching, told) = shown.watch(vec![cover("app/.env", What::Secret)], STEP);
    std::thread::sleep(Duration::from_millis(500));
    let before = Instant::now();
    shown.inside(
        "i=0; while [ $i -lt 2000 ]; do i=$((i+1)); : > $i.key; done; \
         i=0; while [ $i -lt 200 ]; do i=$((i+1)); mv app a$i; mkdir app; rmdir app; mv a$i app; done",
    );
    assert_eq!(shown.inside("cat app/.env"), "");
    assert!(
        before.elapsed() < Duration::from_secs(60),
        "{:?}",
        before.elapsed()
    );
    let said: Vec<Fell> = told.try_iter().collect();
    assert!(said.len() <= 6, "{}", said.len());
    assert!(said.iter().all(|fell| fell.ended.is_none()), "{said:?}");
}
