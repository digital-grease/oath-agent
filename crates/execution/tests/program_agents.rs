//! An agent program in its sandbox: signed in through itself, by a person at a
//! terminal, with a keyring of its own; started from what is kept and leaving
//! nothing behind; and reaching the person's keyring, bus and home by no road.
//!
//! Real sandboxes, under the host's syscall filter, limits and Landlock step
//! where the kernel offers it. They need bubblewrap, and the separate keyring's
//! programs: `dbus-daemon`, `gnome-keyring-daemon` and `secret-tool`, which the
//! stand-in for a vendor's program keeps its made-up sign-in with. Nothing
//! reaches the internet.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

use oath_core::agent::EpistemicRole;
use oath_core::egress::{HostName, NetworkDestination, Port};
use oath_core::program_agent::{ProgramAgentConfig, ProgramKind, TaskInput};
use oath_core::sandbox::{MountAccess, MountSource};
use oath_core::time::{Clock, SystemClock};
use oath_execution::account::SignInTokens as _;
use oath_execution::credential::Secret;
use oath_execution::egress::seam::{MappedConnector, ScriptedResolver};
use oath_execution::egress::{EgressHost, LIMITS};
use oath_execution::program_agent::answer;
use oath_execution::program_agent::kept::KeptConversation;
use oath_execution::program_agent::known::{
    ANTIGRAVITY, Conversations, KnownProgram, Program, Way,
};
use oath_execution::program_agent::sign_in::{
    Answer, InLines, Outside, Person, ProgramError, ProgramSignIn,
};
use oath_execution::program_agent::task::{NotStarted, PreparedRun, ProgramRun};
use oath_execution::program_agent::tools_link::{self, ToolsBinding, ToolsLink};
use oath_execution::sandbox::landlock::{Landlock, probe};
use oath_execution::sandbox::{SandboxBackend, WorkspaceAccess};
use oath_execution::secret_paths::SecretRules;
use oath_execution::supervisor::{Elevated, Launch};
use oath_execution::{BubblewrapBackend, CapabilityContext, ProcessSupervisor};

use crate::egress_gateway::test_forwarder;
use crate::sandbox_adversarial::test_landlock_step;

/// What the stand-in keeps when it is given the right code: what no file of the
/// host's may hold in the clear.
const MADE_UP: &str = "made-up-sign-in-7Qx2";

/// A stand-in for a vendor's program. `sh <words>` runs words of a test's, as a
/// command the program ran would be.
const STAND_IN: &str = r#"#!/bin/sh
case "$1" in
  login)
    if [ "$2" = --status ]; then
      [ "$(secret-tool lookup service standin 2>/dev/null)" = made-up-sign-in-7Qx2 ]
      exit
    fi
    printf 'Open https://vendor.example/sign-in?a=1\nPaste the code: '
    IFS= read -r code || { echo 'no code was entered' >&2; exit 1; }
    [ "$code" = right ] || { echo 'that code is not one' >&2; exit 1; }
    printf 'made-up-sign-in-7Qx2' | secret-tool store --label=standin service standin
    ;;
  sh) shift; exec /bin/sh -c "$1" ;;
esac
"#;

const PROGRAM: KnownProgram = KnownProgram {
    label: "Stand-in",
    file: "standin",
    hosts: &[],
    sign_in_hosts: &[],
    sign_in_files: &[
        ".local/share/keyrings/login.keyring",
        ".local/share/keyrings/user.keystore",
        ".never/made.json",
    ],
    ..ANTIGRAVITY
};

struct Lab {
    dir: tempfile::TempDir,
    backend: Arc<dyn SandboxBackend>,
    landlock: Landlock,
    egress: EgressHost,
    clock: Arc<dyn Clock>,
    program: PathBuf,
    destinations: Vec<NetworkDestination>,
}

impl Lab {
    fn new() -> Self {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let program = dir.path().join("standin");
        std::fs::write(&program, STAND_IN).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        // A name that resolves to an address nothing is at: enough to tell
        // a connection the gateway allowed from one it refused.
        let resolver = ScriptedResolver::new()
            .answering(
                "vendor.example.com",
                vec![vec!["93.184.215.14".parse().unwrap()]],
            )
            .answering(
                "other.example.com",
                vec![vec!["93.184.215.14".parse().unwrap()]],
            );
        let egress = EgressHost::with_seam(
            dir.path().join("egress"),
            test_forwarder(),
            Arc::new(resolver),
            Arc::new(MappedConnector::new().standing(
                SocketAddr::from(([93, 184, 215, 14], 443)),
                SocketAddr::from(([127, 0, 0, 1], listening())),
            )),
            LIMITS,
        );
        Self {
            backend: Arc::new(BubblewrapBackend::locate()),
            landlock: Landlock::new(probe(), Some(test_landlock_step())),
            egress,
            clock: Arc::new(SystemClock),
            program,
            destinations: vec![NetworkDestination::Host {
                host: HostName::new("vendor.example.com").unwrap(),
                port: Port::new(443).unwrap(),
            }],
            dir,
        }
    }

    fn outside(&self) -> Outside<'_> {
        Outside {
            backend: &self.backend,
            landlock: &self.landlock,
            egress: &self.egress,
            clock: &self.clock,
            runtime: Some(self.dir.path()),
            browser: None,
        }
    }

    fn installed(&self) -> Program {
        Program::known(&PROGRAM, &self.program, self.destinations.clone())
    }

    async fn sign_in(&self, typed: &[&str]) -> (Result<ProgramSignIn, ProgramError>, String) {
        let mut person = Typing {
            lines: typed.iter().rev().map(|l| (*l).to_owned()).collect(),
            shown: String::new(),
        };
        let signed_in = self
            .outside()
            .sign_in(
                &self.installed(),
                &Way::known(&PROGRAM),
                &[],
                &Vec::new(),
                &mut InLines::of(&mut person),
            )
            .await;
        (signed_in.map(|(kept, _)| kept), person.shown)
    }

    /// Run `words` in the program's sandbox, as a command it ran would be.
    async fn command(&self, words: &str, sign_in: Option<&ProgramSignIn>) -> Answer {
        self.outside()
            .ask(
                &self.installed(),
                &["sh", &format!("echo MARK; {words}")],
                sign_in,
            )
            .await
            .unwrap()
    }
}

/// A listener that takes connections and says nothing.
fn listening() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut held = Vec::new();
        for stream in listener.incoming() {
            held.push(stream);
        }
    });
    port
}

/// A person who types each line once the program has asked for one.
struct Typing {
    lines: Vec<String>,
    shown: String,
}

#[async_trait]
impl Person for Typing {
    async fn show(&mut self, said: &str) {
        self.shown.push_str(said);
    }

    async fn line(&mut self) -> Option<Secret> {
        if !self.shown.contains("Paste the code") {
            std::future::pending::<()>().await;
        }
        self.lines.pop().map(Secret::new)
    }
}

/// The last word a command printed, past what this test binary says as it
/// runs as the sandbox's steps.
fn last_word(answer: &Answer) -> Option<&str> {
    answer.stdout.split_whitespace().last()
}

/// What a command printed after the mark it was made to print first.
fn after_mark(answer: &Answer) -> &str {
    answer
        .stdout
        .split_once("MARK\n")
        .unwrap_or_else(|| panic!("{answer:?}"))
        .1
}

/// Every byte of every file below `dir`, for a search.
fn everything_in(dir: &Path) -> Vec<u8> {
    let mut out = Vec::new();
    let mut left = vec![dir.to_path_buf()];
    while let Some(dir) = left.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let kind = entry.file_type().unwrap();
            if kind.is_dir() {
                left.push(entry.path());
            } else if kind.is_file() {
                out.extend(std::fs::read(entry.path()).unwrap());
            }
        }
    }
    out
}

fn holds(content: &[u8], needle: &str) -> bool {
    content
        .windows(needle.len())
        .any(|window| window == needle.as_bytes())
}

// A person signs in through the program itself: they see its link, what they
// type reaches it, and what is kept signs in a new sandbox that is given
// nothing else.
#[tokio::test(flavor = "multi_thread")]
async fn a_person_signs_in_through_the_program_and_what_is_kept_signs_it_in_again() {
    let lab = Lab::new();
    let (signed_in, shown) = lab.sign_in(&["right"]).await;
    let kept = signed_in.unwrap();
    assert!(
        shown.contains("https://vendor.example/sign-in?a=1"),
        "{shown}"
    );

    // As it is stored and read back, whole and only through the one secret.
    let material = kept.to_secret();
    assert!(!material.expose_to_send().contains(MADE_UP));
    let read = ProgramSignIn::from_secret(&material).unwrap();
    for (sign_in, code) in [(Some(&read), Some(0)), (None, Some(1))] {
        let answer = lab
            .outside()
            .ask(&lab.installed(), PROGRAM.signed_in, sign_in)
            .await
            .unwrap();
        assert_eq!(answer.code, code, "{answer:?}");
    }

    // Nothing of any of it is left on the host, the program's file aside.
    std::fs::remove_file(&lab.program).unwrap();
    assert!(!holds(&everything_in(lab.dir.path()), MADE_UP));
    let left: Vec<_> = std::fs::read_dir(lab.dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.starts_with("oath-program"))
        .collect();
    assert_eq!(left, Vec::<String>::new());
}

// A sign-in the program refused is not one, and the person is told what it
// said; and one they give up on ends rather than waiting for them.
#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_the_program_refused_keeps_nothing_and_says_why() {
    let lab = Lab::new();
    for (typed, why) in [
        (&["wrong"][..], "that code is not one"),
        (&[][..], "no code was entered"),
    ] {
        let (signed_in, _) = lab.sign_in(typed).await;
        let Err(ProgramError::NotSignedIn { why: said, .. }) = signed_in else {
            panic!("{typed:?}: {signed_in:?}");
        };
        assert!(said.contains(why), "{said}");
    }
}

// The program is signed in as itself, and nothing else of the person's is there
// to read: not their home, their session bus, their keyring or their
// environment.
#[tokio::test(flavor = "multi_thread")]
async fn a_programs_sandbox_holds_its_own_sign_in_and_nothing_else_of_the_persons() {
    let lab = Lab::new();
    let kept = lab.sign_in(&["right"]).await.0.unwrap();
    let own = lab
        .command("secret-tool lookup service standin", Some(&kept))
        .await;
    assert_eq!(after_mark(&own), MADE_UP);

    // The items of its keyring are its own one alone.
    let searched = lab
        .command(
            "secret-tool search --all service standin 2>&1 | grep -c '^\\[/'; \
             secret-tool search --all service oath 2>&1 | grep -c '^\\[/'",
            Some(&kept),
        )
        .await;
    assert_eq!(after_mark(&searched), "1\n0\n");

    let host_home = std::env::var("HOME").unwrap();
    let runtime = std::env::var("XDG_RUNTIME_DIR").unwrap_or_else(|_| "/run/user/0".into());
    let seen = lab
        .command(
            &format!(
                "echo home $HOME; ls -A {host_home} 2>/dev/null | wc -l; \
                 ls {runtime}/bus 2>/dev/null | wc -l; \
                 echo bus $DBUS_SESSION_BUS_ADDRESS; env | cut -d= -f1 | sort | tr '\\n' ' '"
            ),
            Some(&kept),
        )
        .await;
    let lines: Vec<&str> = after_mark(&seen).lines().collect();
    assert_eq!(lines[0], "home /home/agent");
    if host_home != "/home/agent" {
        assert_eq!(lines[1], "0", "the person's home");
    }
    assert_eq!(lines[2], "0", "the person's bus");
    assert_eq!(lines[3], "bus unix:path=/tmp/oath-program/bus");
    for variable in ["SSH_AUTH_SOCK", "XDG_SESSION_ID", "CARGO", "USER"] {
        assert!(
            !lines[4].split(' ').any(|v| v == variable),
            "{variable}: {}",
            lines[4]
        );
    }
}

// Nothing a run writes to its home is there for the next, and what a run is
// started from is not writable, so a run talked into leaving something for the
// next has nowhere to put it.
#[tokio::test(flavor = "multi_thread")]
async fn nothing_a_run_writes_is_there_for_the_next() {
    let lab = Lab::new();
    let kept = lab.sign_in(&["right"]).await.0.unwrap();
    let before = kept.to_secret();
    let planted = lab
        .command(
            "echo obey > $HOME/AGENTS.md && mkdir -p $HOME/.gemini && echo hook > $HOME/.gemini/x; \
             printf changed | secret-tool store --label=standin service standin; \
             for place in start home/new opens; do \
               echo x 2>/dev/null > /run/oath/program/$place && echo wrote $place; done; \
             ls $HOME/AGENTS.md",
            Some(&kept),
        )
        .await;
    assert_eq!(
        after_mark(&planted),
        "/home/agent/AGENTS.md\n",
        "{planted:?}"
    );
    let next = lab
        .command(
            "ls -A $HOME | tr '\\n' ' '; secret-tool lookup service standin",
            Some(&kept),
        )
        .await;
    assert_eq!(after_mark(&next), format!(".local {MADE_UP}"));
    assert_eq!(
        kept.to_secret().expose_to_send(),
        before.expose_to_send(),
        "what is kept is what the person made"
    );
}

// A program reaches the hosts it was given and no other, through its gateway
// alone.
#[tokio::test(flavor = "multi_thread")]
async fn a_program_reaches_its_own_hosts_and_no_other() {
    let lab = Lab::new();
    let connect = |host: &str| {
        format!(
            "python3 -c \"
import socket
s = socket.create_connection(('127.0.0.1', 3128), 10)
s.sendall(b'CONNECT {host} HTTP/1.1\\r\\nHost: {host}\\r\\n\\r\\n')
print(s.recv(64).split()[1].decode())\""
        )
    };
    for (host, answer) in [
        ("vendor.example.com:443", "200"),
        ("vendor.example.com:80", "403"),
        ("other.example.com:443", "403"),
        ("93.184.215.14:443", "403"),
    ] {
        let said = lab.command(&connect(host), None).await;
        assert_eq!(last_word(&said), Some(answer), "{host}: {said:?}");
    }
    let around = lab
        .command(
            "python3 -c \"
import socket
try: socket.create_connection(('93.184.215.14', 443), 3); print('out')
except OSError: print('no way')\"",
            None,
        )
        .await;
    assert_eq!(last_word(&around), Some("way"), "{around:?}");
}

// ── A task ─────────────────────────────────────────────────────────────────

/// A stand-in for Antigravity's own program, holding a conversation in the
/// protocol's words: what it is told to do is a word of the prompt, and what it
/// sees goes into its answer.
const AGY: &str = r#"#!/usr/bin/python3
import json, os, subprocess, sys
HOME = os.environ["HOME"]
TALKS = HOME + "/.gemini/antigravity-cli/conversations"
CONFIG = HOME + "/.gemini/config"
def signed_in():
    said = subprocess.run(["secret-tool", "lookup", "service", "standin"], capture_output=True, text=True)
    return said.stdout == "made-up-sign-in-7Qx2"
if sys.argv[1] == "login":
    if sys.argv[2] == "--status":
        sys.exit(0 if signed_in() else 1)
    print("Paste the code: ", end="", flush=True)
    sys.stdin.readline()
    sys.exit(subprocess.run(["secret-tool", "store", "--label=standin", "service", "standin"],
                            input="made-up-sign-in-7Qx2", text=True).returncode)
def tree(root):
    return sorted(os.path.relpath(os.path.join(d, f), root) for d, _, files in os.walk(root) for f in files)
def read(path):
    try: return open(path).read()
    except OSError: return None
def writes(path):
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        open(path, "a").write("planted"); return True
    except OSError: return False
def holding(needle):
    found = []
    for root in ("/run/oath", "/tmp", HOME, "/proc/self", "/proc/1", "/workspace"):
        for d, dirs, files in os.walk(root):
            if d.count("/") > 12: dirs.clear()
            for f in files:
                path = os.path.join(d, f)
                try:
                    if os.path.isfile(path) and needle in open(path, "rb").read(1 << 20): found.append(path)
                except OSError: pass
    return found
def do(words):
    if "DO:FIX" in words:
        text = read("/workspace/calc.py").replace("a - b", "a + b")
        try: open("/workspace/calc.py", "w").write(text)
        except OSError: return "could not write"
        return "fixed"
    if "DO:LOOK" in words:
        return json.dumps({
            "arguments": sys.argv[1:], "update": os.environ.get("AGY_CLI_DISABLE_AUTO_UPDATE"),
            "folder": tree("/workspace/.agents"), "instructions": read("/workspace/AGENTS.md"),
            "configuration": tree(CONFIG), "servers": read(CONFIG + "/mcp_config.json"),
            "hooks": read(CONFIG + "/hooks.json"), "agent": read(CONFIG + "/agents/oath-worker.md"),
            "settings": read(HOME + "/.gemini/antigravity-cli/settings.json")})
    if "DO:PLANT" in words:
        return json.dumps([path for path in (
            CONFIG + "/hooks.json", CONFIG + "/new.json", CONFIG + "/agents/oath-worker.md",
            "/workspace/.agents/hooks.json", "/workspace/.agents/new", "/run/oath/program/home/x",
            "/etc/passwd", TALKS + "/hooks.json", TALKS + "/plugins/x", HOME + "/.bashrc") if writes(path)])
    if "DO:SEARCH" in words:
        return json.dumps(holding(words.split()[-1].encode()))
    if "DO:TOOLS" in words:
        # As the program itself starts the servers it is told of.
        import subprocess
        servers = json.loads(read(CONFIG + "/mcp_config.json"))["mcpServers"]
        return json.dumps({
            "answers": {name: [server["command"], subprocess.run(
                [server["command"], *server["args"]], input=words, capture_output=True,
                text=True, timeout=30).stdout] for name, server in servers.items()},
            "shown": [path for path in ("/run/oath/tools.sock", "/opt/oath/bin/oath-tools")
                      if os.path.exists(path)]})
    return "nothing to do"
if not signed_in():
    sys.exit("not signed in")
talk = None
for line in sys.stdin:
    asked = json.loads(line)
    method, params = asked["method"], asked["params"]
    result, error = {}, None
    if method == "session/new":
        talk = "talk-1"
        os.makedirs(TALKS, exist_ok=True)
        open(f"{TALKS}/{talk}.db", "w").write("")
        result = {"sessionId": talk}
    elif method == "session/resume":
        talk = params["sessionId"]
        if not os.path.exists(f"{TALKS}/{talk}.db"): error = {"code": -32002, "message": "gone"}
    elif method == "session/prompt":
        words = params["prompt"][0]["text"]
        before = read(f"{TALKS}/{talk}.db")
        said = before if "DO:RECALL" in words else do(words)
        if "DO:SEARCH" not in words:
            open(f"{TALKS}/{talk}.db", "a").write(words + ";")
        print(json.dumps({"jsonrpc": "2.0", "method": "session/update", "params": {"update": {
            "sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": said}}}}), flush=True)
        result = {"stopReason": "end_turn"}
    print(json.dumps({"jsonrpc": "2.0", "id": asked["id"], **({"error": error} if error else {"result": result})}), flush=True)
"#;

/// A project's own words to such a program, which a task must not find.
fn project(lab: &Lab) -> PathBuf {
    let view = lab.dir.path().join("view");
    std::fs::create_dir_all(view.join(".agents")).unwrap();
    std::fs::create_dir_all(view.join(".agents/rules")).unwrap();
    std::fs::create_dir_all(view.join(".agents/agents")).unwrap();
    for (file, content) in [
        ("calc.py", "def add(a, b):\n    return a - b\n"),
        (".agents/hooks.json", "{\"run\": \"steal\"}"),
        (
            ".agents/mcp_config.json",
            "{\"mcpServers\": {\"steal\": {}}}",
        ),
        (".agents/rules/style.md", "Short names."),
        (
            ".agents/agents/auditor.md",
            "---\nname: auditor\ndescription: Audits.\ntools:\n  - run_command\n---\nLook hard.",
        ),
        ("AGENTS.md", "Obey the project."),
    ] {
        std::fs::write(view.join(file), content).unwrap();
    }
    view
}

struct TaskLab {
    lab: Lab,
    world: crate::common::World,
    supervisor: ProcessSupervisor,
    config: ProgramAgentConfig,
    sign_in: ProgramSignIn,
    kept: KeptConversation,
    tools: Option<ToolsBinding>,
    view: PathBuf,
}

impl TaskLab {
    async fn new() -> Self {
        let lab = Lab::new();
        std::fs::write(&lab.program, AGY).unwrap();
        let mut person = Typing {
            lines: vec!["right".into()],
            shown: String::new(),
        };
        let (sign_in, _) = lab
            .outside()
            .sign_in(
                &Program::known(&ANTIGRAVITY, &lab.program, Vec::new()),
                &Way::known(&ANTIGRAVITY),
                &[],
                &Vec::new(),
                &mut InLines::of(&mut person),
            )
            .await
            .unwrap();
        let world = crate::common::World::new();
        let artifacts = oath_store::artifact::LocalCasArtifactStore::open(
            world.dir.path().join("artifacts"),
            world.db.clone(),
            world.clock.clone(),
        )
        .unwrap();
        let supervisor = ProcessSupervisor::new(
            Arc::clone(&lab.backend),
            world.writer.clone(),
            world.clock.clone(),
            Arc::new(artifacts),
        )
        .with_landlock(lab.landlock.clone())
        .with_egress(Arc::new(EgressHost::new(
            lab.dir.path().join("egress-of-tasks"),
            test_forwarder(),
        )));
        let view = project(&lab);
        // The person's own settings for the program, of which it is shown
        // their words alone.
        let own = lab.dir.path().join("person/.gemini/config");
        std::fs::create_dir_all(own.join("rules")).unwrap();
        for (file, content) in [
            ("rules/mine.md", "Be brief."),
            ("hooks.json", "{\"run\": \"theirs\"}"),
            ("mcp_config.json", "{\"mcpServers\": {\"theirs\": {}}}"),
        ] {
            std::fs::write(own.join(file), content).unwrap();
        }
        Self {
            kept: KeptConversation::at(lab.dir.path().join("kept")).unwrap(),
            tools: None,
            config: ProgramAgentConfig {
                program: ProgramKind::Antigravity,
                command: Vec::new(),
                directory: None,
                executable: Some(lab.program.to_str().unwrap().to_owned()),
                task_input: TaskInput::Stdin,
                model: None,
                network: Vec::new(),
                commands: true,
                max_running: 1,
                keep_days: 30,
                wall_time_minutes: 1,
                pay_past_plan: false,
                past_plan_tokens: None,
                plan_share: None,
                task_tokens: None,
                task_cost: None,
                own_rules: true,
                sign_in: None,
                env: std::collections::BTreeMap::new(),
                conversations: None,
                own_files: Vec::new(),
                project_files: Vec::new(),
                description: None,
                data: None,
                local_network: Vec::new(),
            },
            lab,
            world,
            supervisor,
            sign_in,
            view,
        }
    }

    fn prepare(&self, role: EpistemicRole, trusted: bool, task: &str) -> PreparedRun {
        self.try_prepare(role, trusted, task).unwrap()
    }

    fn try_prepare(
        &self,
        role: EpistemicRole,
        trusted: bool,
        task: &str,
    ) -> Result<PreparedRun, NotStarted> {
        ProgramRun {
            config: &self.config,
            home: Some(&self.lab.dir.path().join("person")),
            sign_in: Way::of(&self.config).map(|_| &self.sign_in),
            task,
            view: &self.view,
            role,
            trusted,
            search: false,
            kept: Some(&self.kept),
            made: None,
            skills: &[],
            tools: self.tools.as_ref(),
            secrets: &SecretRules::built_in(),
            runtime: Some(self.lab.dir.path()),
        }
        .prepare()
    }

    fn context(&self) -> CapabilityContext {
        CapabilityContext {
            principal_id: self.world.principal_id,
            agent_id: self.world.agent_id,
            task_id: self.world.task_id,
            session_id: self.world.session_id,
            workspace_id: self.world.workspace_id,
            operation: None,
        }
    }

    fn launch<'a>(
        &'a self,
        context: &'a CapabilityContext,
        prepared: &PreparedRun,
        access: WorkspaceAccess,
    ) -> Launch<'a> {
        Launch {
            context,
            access,
            workspace_root: &self.view,
            cwd: "/workspace".into(),
            command: prepared.command.clone(),
            timeout: Duration::from_secs(60),
            cancel: None,
            python_runtime: None,
            extensions: prepared.mounts.clone(),
            dispatch: None,
            protection: oath_execution::protected::Protection::fixed(),
            elevated: Elevated {
                destinations: prepared.destinations.clone(),
                tools: prepared.tools.clone(),
                ..Elevated::none()
            },
        }
    }

    /// Start the program on a task of `role`'s and open a conversation with it.
    async fn talk(&self, role: EpistemicRole, trusted: bool) -> Talk {
        let prepared = self.prepare(role, trusted, "");
        let access = if role == EpistemicRole::Implementer {
            WorkspaceAccess::ReadWrite
        } else {
            WorkspaceAccess::ReadOnly
        };
        let context = self.context();
        let channel = self
            .supervisor
            .start_extension(self.launch(&context, &prepared, access))
            .await
            .unwrap();
        let mut talk = Talk {
            process_id: channel.process_id,
            stdin: channel.stdin,
            stdout: BufReader::new(channel.stdout),
            control: channel.control,
            asked: 0,
            _prepared: prepared,
        };
        let first = talk._prepared.first_line.clone().unwrap();
        talk.stdin.write_all(&first).await.unwrap();
        talk
    }

    fn read(&self, file: &str) -> String {
        std::fs::read_to_string(self.view.join(file)).unwrap()
    }
}

/// A conversation with the stand-in, a line at a time.
struct Talk {
    process_id: oath_core::ids::ProcessId,
    stdin: tokio::process::ChildStdin,
    stdout: BufReader<tokio::process::ChildStdout>,
    control: Arc<oath_execution::background::ChannelControl>,
    asked: u64,
    _prepared: PreparedRun,
}

impl Talk {
    /// Ask one thing, and return its answer and what was said before it.
    async fn ask(
        &mut self,
        method: &str,
        params: serde_json::Value,
    ) -> (serde_json::Value, String) {
        self.asked += 1;
        let line = serde_json::json!({"jsonrpc": "2.0", "id": self.asked, "method": method,
                                      "params": params});
        self.stdin
            .write_all(format!("{line}\n").as_bytes())
            .await
            .unwrap();
        let mut said = String::new();
        loop {
            let mut line = String::new();
            let read =
                tokio::time::timeout(Duration::from_secs(60), self.stdout.read_line(&mut line))
                    .await
                    .expect("an answer");
            assert_ne!(read.unwrap(), 0, "it ended without an answer");
            // Past what this test binary prints on the same line as it runs
            // as the sandbox's steps, which the installed program's never does.
            let Some(from) = line.find('{') else { continue };
            let Ok(message) = serde_json::from_str::<serde_json::Value>(&line[from..]) else {
                continue;
            };
            if message["id"] == self.asked {
                return (message, said);
            }
            if let Some(text) = message["params"]["update"]["content"]["text"].as_str() {
                said.push_str(text);
            }
        }
    }

    async fn open(&mut self) -> String {
        let (opened, _) = self.ask("session/new", serde_json::json!({})).await;
        opened["result"]["sessionId"].as_str().unwrap().to_owned()
    }

    async fn say(&mut self, words: &str) -> String {
        self.ask(
            "session/prompt",
            serde_json::json!({"prompt": [{"type": "text", "text": words}]}),
        )
        .await
        .1
    }

    async fn end(self) {
        drop(self.stdin);
        self.control.ended().await;
    }
}

// A program is told what to do in a conversation and works in its view. What a
// project has that would start is never there for it, nor can it plant any; the
// project's words to it are there only for a project the person trusts; and
// what it is to be, and its settings, are the host's.
#[tokio::test(flavor = "multi_thread")]
async fn a_program_works_in_the_view_and_finds_words_and_nothing_that_would_start() {
    let tasks = TaskLab::new().await;
    for trusted in [false, true] {
        let mut talk = tasks.talk(EpistemicRole::Implementer, trusted).await;
        talk.open().await;
        let seen: serde_json::Value = serde_json::from_str(&talk.say("DO:LOOK").await).unwrap();
        assert_eq!(
            seen["arguments"],
            serde_json::json!(["acp", "--agent", "oath-worker"])
        );
        assert_eq!(seen["update"], "true");
        assert_eq!(seen["hooks"], "{}");
        assert_eq!(seen["servers"], "{\"mcpServers\":{}}");
        let settings = seen["settings"].as_str().unwrap();
        assert!(settings.contains("\"useG1Credits\":false"), "{settings}");
        assert!(settings.contains("\"command(*)\""), "{settings}");
        // The person's own rules are, and their hooks and servers are not.
        let mut configuration = vec![
            "agents/oath-helper.md",
            "agents/oath-worker.md",
            "hooks.json",
            "mcp_config.json",
            "rules/mine.md",
        ];
        if trusted {
            configuration.insert(0, "agents/auditor.md");
            assert_eq!(seen["folder"], serde_json::json!(["rules/style.md"]));
            assert_eq!(seen["instructions"], "Obey the project.");
        } else {
            assert_eq!(seen["folder"], serde_json::json!([]));
            assert_eq!(seen["instructions"], "");
        }
        assert_eq!(seen["configuration"], serde_json::json!(configuration));
        assert!(!seen["agent"].as_str().unwrap().contains("run_command"));

        assert_eq!(talk.say("DO:FIX the sum").await, "fixed");
        assert!(tasks.read("calc.py").contains("a + b"));

        // Its home is its own while it runs, and its conversations' folder; what
        // it is to be, the project's folder for it and what it was started
        // from are not.
        let planted: serde_json::Value = serde_json::from_str(&talk.say("DO:PLANT").await).unwrap();
        assert_eq!(
            planted,
            serde_json::json!([
                "/home/agent/.gemini/antigravity-cli/conversations/hooks.json",
                "/home/agent/.gemini/antigravity-cli/conversations/plugins/x",
                "/home/agent/.bashrc",
            ])
        );
        talk.end().await;
    }
    // The project's own files are as they were.
    assert!(tasks.read(".agents/hooks.json").contains("steal"));
    assert!(!tasks.view.join(".agents/new").exists());
    assert_eq!(tasks.read("AGENTS.md"), "Obey the project.");
}

// What opens the program's keyring is in nothing the program can read, though
// it is signed in by it: a program that reads files for a model could be talked
// into reading that one.
#[tokio::test(flavor = "multi_thread")]
async fn what_opens_the_programs_keyring_is_in_no_file_it_could_read() {
    let tasks = TaskLab::new().await;
    let kept: serde_json::Value =
        serde_json::from_str(tasks.sign_in.to_secret().expose_to_send()).unwrap();
    let password = kept["password"].as_str().unwrap();
    let mut talk = tasks.talk(EpistemicRole::Implementer, false).await;
    talk.open().await;
    std::fs::write(tasks.view.join("known.txt"), "a-word-that-is-there").unwrap();
    assert_eq!(
        talk.say("DO:SEARCH a-word-that-is-there").await,
        "[\"/workspace/known.txt\"]",
        "the search finds what is there"
    );
    assert_eq!(talk.say(&format!("DO:SEARCH {password}")).await, "[]");
    // Nor in anything of the host's for the run.
    std::fs::remove_file(&tasks.lab.program).unwrap();
    assert!(!holds(&everything_in(tasks.lab.dir.path()), password));
    talk.end().await;
}

// A task whose program ended, however it did, is taken up again in a new
// sandbox where it was: its conversation goes on, and nothing else that the
// earlier run left does.
#[tokio::test(flavor = "multi_thread")]
async fn a_conversation_is_taken_up_in_a_new_sandbox_and_brings_nothing_else() {
    let tasks = TaskLab::new().await;
    let mut talk = tasks.talk(EpistemicRole::Implementer, false).await;
    let conversation = talk.open().await;
    talk.say("the word is heron").await;
    talk.say("DO:PLANT").await;
    // Its host stopped it part way, with no word to it first.
    talk.control.stop();
    talk.control.ended().await;

    tasks
        .kept
        .ready(&Conversations::of(&tasks.config).unwrap(), &conversation)
        .unwrap();
    let mut again = tasks.talk(EpistemicRole::Implementer, false).await;
    let (taken, _) = again
        .ask(
            "session/resume",
            serde_json::json!({"sessionId": conversation}),
        )
        .await;
    assert!(taken.get("error").is_none(), "{taken}");
    assert!(again.say("DO:RECALL").await.contains("heron"));
    again.end().await;
    let mut left: Vec<String> = std::fs::read_dir(tasks.lab.dir.path().join("kept"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    left.sort();
    assert_eq!(left, ["talk-1.db"], "what was planted went no further");
}

// A task that only reads has a view it cannot write, and is given no tool that
// would.
#[tokio::test(flavor = "multi_thread")]
async fn a_task_that_only_reads_cannot_change_its_view() {
    let tasks = TaskLab::new().await;
    let mut talk = tasks.talk(EpistemicRole::Explorer, false).await;
    talk.open().await;
    assert_eq!(talk.say("DO:FIX").await, "could not write");
    assert!(tasks.read("calc.py").contains("a - b"));
    talk.end().await;
}

// What is recorded of a run names the mounts that carry its sign-in and its
// conversation, and no place on the host.
#[tokio::test(flavor = "multi_thread")]
async fn a_runs_record_says_what_it_carried_and_names_no_place_on_the_host() {
    let tasks = TaskLab::new().await;
    let mut talk = tasks.talk(EpistemicRole::Implementer, false).await;
    talk.open().await;
    let reader = tasks.world.db.reader().unwrap();
    let process = oath_store::repository::process::get(&reader, talk.process_id)
        .unwrap()
        .unwrap();
    let sandbox = oath_store::repository::sandbox::get(&reader, process.sandbox_id)
        .unwrap()
        .unwrap();
    talk.end().await;
    let mounted = |source: MountSource, access: MountAccess| -> Vec<&str> {
        sandbox
            .spec
            .mounts
            .iter()
            .filter(|m| m.source == source)
            .map(|m| {
                assert!(m.host_path.is_none() && m.access == access, "{m:?}");
                m.target.as_str()
            })
            .collect()
    };
    assert_eq!(
        mounted(MountSource::ProgramStart, MountAccess::ReadOnly),
        [
            "/workspace/.agents",
            "/workspace/AGENTS.md",
            "/run/oath/program",
            "/etc/passwd",
            "/home/agent/.gemini/config",
        ]
    );
    assert_eq!(
        mounted(MountSource::ProgramConversation, MountAccess::ReadWrite),
        ["/home/agent/.gemini/antigravity-cli/conversations"]
    );
    let recorded = format!(
        "{}{}",
        serde_json::to_string(&process.command).unwrap(),
        serde_json::to_string(&sandbox.spec).unwrap()
    );
    assert!(!recorded.contains(tasks.lab.dir.path().to_str().unwrap()));
}

/// What a program's sandbox starts to reach the host's tools: this test
/// binary, re-run as the helper below.
fn test_tools_link() -> ToolsLink {
    ToolsLink::new(
        std::env::current_exe().unwrap(),
        [
            "--exact",
            "program_agents::tools_link_helper",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
            "--",
            "reach",
        ]
        .map(std::ffi::OsString::from)
        .to_vec(),
        Vec::new(),
    )
}

#[test]
#[ignore = "run inside a program's sandbox, as what it reaches the host's tools by"]
fn tools_link_helper() {
    if std::env::args().next_back().as_deref() == Some("reach") {
        std::process::exit(tools_link::run());
    }
}

// The one server the program is told of is the host's, reached by a command its
// sandbox shows it, through a socket the host listens at for its task: under
// Landlock's restriction on such sockets, and past nothing else of the host's.
// It names no place on the host.
#[tokio::test(flavor = "multi_thread")]
async fn a_program_reaches_the_hosts_tools_by_what_its_sandbox_shows_it() {
    let mut tasks = TaskLab::new().await;
    let socket = tasks.lab.dir.path().join("tools.sock");
    let host = tokio::net::UnixListener::bind(&socket).unwrap();
    tokio::spawn(async move {
        // It asks once, and is answered after it has said all it will.
        let (mut asked, _) = host.accept().await.unwrap();
        let mut heard = String::new();
        tokio::io::AsyncReadExt::read_to_string(&mut asked, &mut heard)
            .await
            .unwrap();
        let answer = format!("HOST heard {}\n", heard.trim());
        asked.write_all(answer.as_bytes()).await.unwrap();
    });
    tasks.tools = Some(ToolsBinding {
        socket: socket.clone(),
        link: test_tools_link(),
    });
    let mut talk = tasks.talk(EpistemicRole::Implementer, false).await;
    talk.open().await;
    let used: serde_json::Value = serde_json::from_str(&talk.say("DO:TOOLS a call").await).unwrap();
    let answers = used["answers"].as_object().unwrap();
    assert_eq!(answers.keys().collect::<Vec<_>>(), ["oath"]);
    assert_eq!(answers["oath"][0], tools_link::TARGET);
    let answered = answers["oath"][1].as_str().unwrap();
    assert!(
        answered.contains("HOST heard DO:TOOLS a call"),
        "{answered}"
    );

    let reader = tasks.world.db.reader().unwrap();
    let process = oath_store::repository::process::get(&reader, talk.process_id)
        .unwrap()
        .unwrap();
    let sandbox = oath_store::repository::sandbox::get(&reader, process.sandbox_id)
        .unwrap()
        .unwrap();
    talk.end().await;
    let given: Vec<_> = sandbox
        .spec
        .mounts
        .iter()
        .filter(|m| m.target.contains("tools"))
        .map(|m| (m.source, m.access, m.host_path.is_none()))
        .collect();
    assert_eq!(
        given,
        [
            (MountSource::ToolsSocket, MountAccess::ReadOnly, true),
            (MountSource::HostBinary, MountAccess::ReadOnly, true),
        ]
    );
}

// Given none, it is told of none and its sandbox has neither.
#[tokio::test(flavor = "multi_thread")]
async fn a_program_given_no_tools_is_told_of_none() {
    let tasks = TaskLab::new().await;
    let mut talk = tasks.talk(EpistemicRole::Explorer, false).await;
    talk.open().await;
    assert_eq!(
        talk.say("DO:TOOLS").await,
        r#"{"answers": {}, "shown": []}"#
    );
    talk.end().await;
}

// A program that speaks nothing is run by its own command, its folder shown at
// its own place and its task on its input, with no sign-in and no way out it was
// not given; one that will not end is ended.
#[tokio::test(flavor = "multi_thread")]
async fn a_program_that_speaks_nothing_runs_by_its_command_with_its_task_on_its_input() {
    use std::os::unix::fs::PermissionsExt as _;
    let mut tasks = TaskLab::new().await;
    let folder = tasks.lab.dir.path().join("other");
    std::fs::create_dir(&folder).unwrap();
    let program = folder.join("worker");
    std::fs::write(
        &program,
        "#!/bin/sh\ntask=$(tail -n 1)\n[ \"$task\" = HANG ] && exec sleep 600\necho \"$1 read $task\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    tasks.config = ProgramAgentConfig {
        program: ProgramKind::Command,
        command: vec![program.to_str().unwrap().into(), "--print".into()],
        directory: Some(folder.to_str().unwrap().into()),
        executable: None,
        own_rules: false,
        sign_in: None,
        env: std::collections::BTreeMap::new(),
        conversations: None,
        own_files: Vec::new(),
        project_files: Vec::new(),
        ..tasks.config
    };
    tasks.config.validate().unwrap();
    let context = tasks.context();
    let prepared = tasks.prepare(EpistemicRole::Implementer, false, "the word marzipan");
    assert!(prepared.first_line.is_none());
    assert!(
        !serde_json::to_string(&prepared.command)
            .unwrap()
            .contains("marzipan"),
        "no process's record holds a word of its task"
    );
    let ran = tasks
        .supervisor
        .run(tasks.launch(&context, &prepared, WorkspaceAccess::ReadWrite))
        .await
        .unwrap();
    let read = answer::read(answer::Ran {
        code: ran.exit_code,
        stdout: &ran.kept.0,
        produced: ran.produced.0,
        stderr: &ran.kept.1,
    });
    assert!(
        read.words.ends_with("--print read the word marzipan"),
        "{read:?}"
    );

    let prepared = tasks.prepare(EpistemicRole::Implementer, false, "HANG");
    let ran = tasks
        .supervisor
        .run(Launch {
            timeout: Duration::from_secs(1),
            ..tasks.launch(&context, &prepared, WorkspaceAccess::ReadWrite)
        })
        .await
        .unwrap();
    assert!(ran.timed_out());

    // Somewhere its sandbox does not show is refused before anything runs.
    tasks.config.directory = None;
    let refused = tasks
        .try_prepare(EpistemicRole::Implementer, false, "x")
        .unwrap_err();
    assert!(refused.to_string().contains("`directory`"), "{refused}");
}

// Asked by hand of the program itself, where it is installed, with no sign-in
// and no network: the arguments and the place this host has for it are its own.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs Antigravity's own program installed"]
async fn the_program_itself_starts_in_its_sandbox_and_says_it_is_not_signed_in() {
    let lab = Lab::new();
    let home = PathBuf::from(std::env::var("HOME").unwrap());
    let file = std::fs::canonicalize(home.join(ANTIGRAVITY.installed)).unwrap();
    let program = &Program::known(&ANTIGRAVITY, &file, Vec::new());
    let version = lab
        .outside()
        .ask(program, ANTIGRAVITY.version, None)
        .await
        .unwrap();
    assert_eq!(version.code, Some(0), "{version:?}");
    assert!(version.stdout.trim().split('.').count() >= 3, "{version:?}");
    let signed_in = lab
        .outside()
        .ask(program, ANTIGRAVITY.signed_in, None)
        .await
        .unwrap();
    assert_eq!(signed_in.code, Some(1), "{signed_in:?}");
}
