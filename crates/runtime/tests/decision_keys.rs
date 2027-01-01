//! No key allows by its absence ("fail closed").
//!
//! A walk over every key every configuration file bearing on a decision
//! holds, as each reader names its keys: `config.toml`, a policy file, a
//! rule, a rule's constraints, and an integration's file. Each key is
//! classified here, as deciding something about authority or not; a key a
//! reader gains and this walk does not classify fails it, so a new key is
//! judged before it ships. For each that decides, its reader is run with
//! the key empty and with it absent, and neither may mean more than the
//! same command does today: an absent `grants.default` keeps the built-in
//! tool set and `default = []` grants no tool; an empty list of toolchains,
//! rules, read-only tools, included tools or destinations names none, and
//! an empty table of constraints or variables is the absent one.

use std::collections::BTreeSet;
use std::sync::Arc;

use oath_core::time::{FixedClock, Timestamp};
use oath_extensions::integration::{self, Configured};
use oath_runtime::instructions::{CONFIG_KEYS, UNDO_KEYS, parse_config_values};
use oath_runtime::policy_files::{
    CONSTRAINT_KEYS, FILE_KEYS, PolicyDirectories, PolicyLoadReport, RULE_KEYS, load,
};
use oath_runtime::required_checks::{VERIFY_KEYS, VERIFY_REQUIRED_KEYS};
use oath_runtime::settings::{
    BROWSER_KEYS, GRANTS_KEYS, MEMORY_KEYS, NOTIFY_KEYS, PYTHON_KEYS, SANDBOX_KEYS, SEARCH_KEYS,
    SHELL_KEYS, TURN_KEYS, TURN_UNATTENDED_KEYS,
};
use oath_store::repository::policy;
use oath_store::{Database, DatabaseConfig, EventWriter};

/// Every key the walk knows, by file, and whether it decides something
/// about authority: what a call may do, what a sandbox shows, where a
/// person's content goes, or what text directs an agent.
const CLASSIFIED: &[(&str, &[(&str, bool)])] = &[
    (
        "config.toml",
        &[
            ("schema_version", false),
            ("instructions", true),
            ("undo", false),
            ("memory", true),
            ("grants", true),
            ("shell", false),
            ("sandbox", true),
            ("python", false),
            // A program the daemon runs outside every sandbox.
            ("notify", true),
            // Whom the words of a search go to.
            ("search", true),
            ("browser", true),
            // What a turn may spend before it is stopped; a file naming it that
            // is set aside refuses a start, as one naming `[grants]` does.
            ("turn", true),
            // The checks a pass must have run before a standing answer
            // publishes it; a file naming it that is set aside refuses a start.
            ("verify", true),
            // The full-screen client's look, read by the command line with
            // the client's reader: it decides nothing a turn does.
            ("theme", false),
        ],
    ),
    (
        "config.toml [undo]",
        &[
            ("enabled", false),
            ("keep_turns", false),
            ("keep_days", false),
            ("keep_bytes", false),
            ("keep_present_bytes", false),
            ("include", false),
            ("exclude", false),
        ],
    ),
    (
        "config.toml [memory]",
        &[
            ("embedding", true),
            ("curator", true),
            ("idle_consolidation_minutes", false),
        ],
    ),
    (
        "config.toml [grants]",
        &[("default", true), ("also", true), ("without", true)],
    ),
    (
        "config.toml [sandbox]",
        &[
            ("toolchains", true),
            ("path", true),
            ("cache", true),
            ("cache_environment", true),
        ],
    ),
    (
        "config.toml [python]",
        &[("idle_minutes", false), ("max_kernels", false)],
    ),
    (
        "config.toml [notify]",
        &[("bell", false), ("command", true)],
    ),
    (
        "config.toml [search]",
        &[
            ("by", true),
            ("credential", true),
            ("address", true),
            ("local_network", true),
            ("searches", true),
            // Said to whoever answers.
            ("country", true),
            ("region", true),
            ("city", true),
            ("timezone", true),
        ],
    ),
    (
        "config.toml [browser]",
        &[
            // A program the host runs, and whom its pages may speak to.
            ("executable", true),
            ("loads", true),
            ("max", true),
            // How long one nobody uses is kept.
            ("idle_minutes", false),
        ],
    ),
    (
        "config.toml [turn]",
        &[
            ("max_model_calls", true),
            ("max_tool_calls", true),
            ("max_iterations_without_progress", true),
            // A turn's running time, and the bounds of a turn no person is
            // known to watch.
            ("max_running_minutes", true),
            // What a turn may cost, and write.
            ("max_output_tokens", true),
            ("max_cost", true),
            // How long it waits for a provider, never what it may do then.
            ("max_waiting_minutes", false),
            ("unattended", true),
            // How hard a deployment is asked to think, never what a call may
            // do or where content goes.
            ("reasoning", false),
        ],
    ),
    (
        "config.toml [turn.unattended]",
        &[
            ("max_model_calls", true),
            ("max_tool_calls", true),
            ("max_iterations_without_progress", true),
            ("max_running_minutes", true),
            ("max_output_tokens", true),
            ("max_cost", true),
        ],
    ),
    ("config.toml [verify]", &[("required", true)]),
    (
        "config.toml [[verify.required]]",
        &[("folder", true), ("checks", true)],
    ),
    (
        "config.toml [shell]",
        &[
            ("history", false),
            ("mouse", false),
            ("color", false),
            ("title", false),
            ("print_on_exit", false),
            ("open", false),
            ("open_wait", false),
            // The client's look.
            ("theme", false),
            ("color_depth", false),
            ("banner", false),
            ("animate", false),
            ("thinking", false),
            ("folder_themes", false),
        ],
    ),
    (
        "a policy file",
        &[
            ("schema_version", false),
            ("rule", true),
            ("protected_paths", true),
            ("secret_paths", true),
            ("secret_paths_exempt", true),
        ],
    ),
    (
        "a policy file's [[rule]]",
        &[
            ("effect", true),
            ("capability", true),
            ("setting", true),
            ("priority", true),
            ("constraints", true),
            ("integration", true),
            ("tool", true),
            ("search", true),
        ],
    ),
    (
        "a rule's constraints",
        &[
            ("max_bytes", true),
            ("max_operations", true),
            ("read_only", true),
            ("rate_limit_per_minute", true),
        ],
    ),
    (
        "an integration's file",
        &[
            ("schema_version", false),
            ("protocol", false),
            ("card", true),
            ("transport", false),
            ("command", true),
            ("directory", true),
            ("url", true),
            ("credential", true),
            ("header", true),
            ("description", false),
            ("workspace", true),
            ("read", true),
            ("include", true),
            ("exclude", true),
            ("resources", true),
            ("prompts", true),
            ("data", true),
            ("network", true),
            ("local_network", true),
            ("env", true),
            ("pin", true),
            // An agent program's: what is run and as whom, what it may do and
            // spend, how much of it at once, and what of its person's it is
            // shown.
            ("program", true),
            ("executable", true),
            ("model", false),
            ("commands", true),
            ("max_running", true),
            ("wall_time_minutes", true),
            ("pay_past_plan", true),
            ("past_plan_tokens", true),
            ("plan_share", true),
            ("own_rules", true),
            // Shows it no file, keeps no conversation and gives it no way to
            // sign in where it is left out.
            ("own_files", true),
            ("project_files", true),
            ("task_tokens", true),
            ("task_cost", true),
            ("conversations", false),
            ("sign_in", true),
            ("keep_days", false),
            ("task_input", false),
        ],
    ),
];

/// The keys each reader names, by the file the walk calls it.
fn read_keys() -> Vec<(&'static str, &'static [&'static str])> {
    vec![
        ("config.toml", CONFIG_KEYS),
        ("config.toml [undo]", UNDO_KEYS),
        ("config.toml [memory]", MEMORY_KEYS),
        ("config.toml [grants]", GRANTS_KEYS),
        ("config.toml [sandbox]", SANDBOX_KEYS),
        ("config.toml [python]", PYTHON_KEYS),
        ("config.toml [shell]", SHELL_KEYS),
        ("config.toml [notify]", NOTIFY_KEYS),
        ("config.toml [search]", SEARCH_KEYS),
        ("config.toml [browser]", BROWSER_KEYS),
        ("config.toml [turn]", TURN_KEYS),
        ("config.toml [turn.unattended]", TURN_UNATTENDED_KEYS),
        ("config.toml [verify]", VERIFY_KEYS),
        ("config.toml [[verify.required]]", VERIFY_REQUIRED_KEYS),
        ("a policy file", FILE_KEYS),
        ("a policy file's [[rule]]", RULE_KEYS),
        ("a rule's constraints", CONSTRAINT_KEYS),
        ("an integration's file", integration::KNOWN),
    ]
}

// Every key a reader reads is classified, and nothing the walk classifies is a
// key no reader reads any longer.
#[test]
fn every_key_a_decision_bearing_file_holds_is_classified() {
    for (file, keys) in read_keys() {
        let classified: BTreeSet<&str> = CLASSIFIED
            .iter()
            .find(|(f, _)| *f == file)
            .unwrap_or_else(|| panic!("{file} is not walked"))
            .1
            .iter()
            .map(|(key, _)| *key)
            .collect();
        let read: BTreeSet<&str> = keys.iter().copied().collect();
        assert_eq!(
            read, classified,
            "{file}: classify each key its reader reads, as deciding or not"
        );
    }
    assert_eq!(CLASSIFIED.len(), read_keys().len());
}

fn config(text: &str) -> oath_runtime::instructions::ConfigValues {
    parse_config_values(&format!("schema_version = 1\n{text}"))
        .unwrap_or_else(|fault| panic!("{text}: {fault:?}"))
        .0
}

// `config.toml`'s deciding keys, empty and absent. An absent `grants.default`
// keeps today's built-in tool set; `default = []` is a narrowing to no tool,
// never a grant of everything. No toolchain, `PATH` entry or cache is bound
// where none is declared or the list is empty; no embedding source or curator
// is named where none is given, so no content is sent anywhere; an empty list
// of instruction files reads none beyond what the absent key reads.
#[test]
fn no_configuration_key_allows_more_empty_or_absent_than_today() {
    let absent = config("");
    assert_eq!(absent.grants.default, None, "absent: the built-in tool set");
    assert_eq!(
        config("[grants]\n").grants.default,
        None,
        "an empty table is the absent one"
    );
    assert_eq!(
        config("[grants]\ndefault = []\n").grants.default,
        Some(Vec::new()),
        "an empty list grants no tool"
    );
    for text in ["", "[grants]\nalso = []\n", "[grants]\nwithout = []\n"] {
        let grants = config(text).grants;
        let granted = oath_runtime::settings::granted(
            grants.default.as_deref(),
            &grants.also.unwrap_or_default(),
            &grants.without.unwrap_or_default(),
        );
        assert_eq!(
            granted,
            oath_runtime::tool_capabilities(),
            "{text}: no more than today"
        );
    }

    for text in [
        "",
        "[sandbox]\n",
        "[sandbox]\ntoolchains = []\n",
        "[sandbox]\npath = []\n",
        "[sandbox]\ntoolchains = []\npath = []\n",
    ] {
        let keys = config(text).sandbox;
        assert!(
            keys.toolchains.as_ref().is_none_or(Vec::is_empty),
            "{text:?}"
        );
        assert!(keys.path.as_ref().is_none_or(Vec::is_empty), "{text:?}");
        assert_ne!(keys.cache, Some(true), "{text:?}: no cache unless asked");
    }

    // No program runs where none is named; an empty list names none, and is
    // refused rather than read as one.
    for text in ["", "[notify]\n", "[notify]\nbell = true\n"] {
        assert!(config(text).notify.command.is_none(), "{text:?}");
    }
    assert!(
        parse_config_values("schema_version = 1\n[notify]\ncommand = []\n").is_err(),
        "an empty command is refused"
    );

    // No service is asked where none is named, and none on another machine
    // unless it is said.
    for text in ["", "[search]\n", "[search]\nsearches = 5\n"] {
        let search = config(text).search;
        assert_eq!((search.by, search.local_network), (None, None), "{text:?}");
    }

    // No browser is run in place of the first found, and pages load what they need, only as a
    // person's own words say otherwise.
    for text in ["", "[browser]\n", "[browser]\nidle_minutes = 5\n"] {
        let browser = config(text).browser;
        assert_eq!(
            (browser.executable, browser.loads, browser.max),
            (None, None, None)
        );
    }
    assert!(
        parse_config_values("schema_version = 1\n[browser]\nexecutable = \"chromium\"\n").is_err(),
        "a browser is named by where it is, never looked for by a name"
    );

    // The checks a pass must have run before a standing answer publishes
    // it: absent or empty, none is required, as today, which narrows nothing
    // and widens nothing; an entry with an empty list of checks is refused
    // rather than read as one requiring none.
    for text in ["", "[verify]\n", "[verify]\nrequired = []\n"] {
        assert!(
            config(text)
                .verify
                .required
                .as_ref()
                .is_none_or(Vec::is_empty),
            "{text:?}"
        );
    }
    assert!(
        parse_config_values(
            "schema_version = 1\n[[verify.required]]\nfolder = \"/p\"\nchecks = []\n"
        )
        .is_err(),
        "an empty list of checks is refused"
    );

    for text in ["", "[memory]\n"] {
        let memory = config(text).memory;
        assert!(memory.embedding.is_none(), "{text:?}");
        assert!(memory.curator.is_none(), "{text:?}");
    }

    // A turn's bounds: absent or empty, no call limit and the stop once a turn
    // repeats itself, never less than that; a zero, which would allow no call,
    // is refused rather than read as no limit.
    for text in ["", "[turn]\n"] {
        let turn = config(text).turn;
        assert_eq!(
            turn,
            oath_runtime::settings::TurnKeys::default(),
            "{text:?}"
        );
        let limits = oath_runtime::settings::DailySettings::default()
            .with_turn(&turn)
            .turn
            .limits();
        assert_eq!(
            limits,
            oath_runtime::budget::TurnLimits::default(),
            "{text:?}"
        );
        assert_eq!(
            limits.max_no_progress_iterations,
            Some(oath_runtime::budget::NO_PROGRESS_ITERATIONS),
            "{text:?}"
        );
    }
    // A wait of no minutes is one a turn never makes, the least there is.
    let never = config("[turn]\nmax_waiting_minutes = 0\n").turn;
    assert_eq!(never.max_waiting_minutes, Some(0));
    for key in TURN_KEYS
        .iter()
        .filter(|key| **key != "max_waiting_minutes")
    {
        assert!(
            parse_config_values(&format!("schema_version = 1\n[turn]\n{key} = 0\n")).is_err(),
            "{key} = 0 is refused"
        );
    }
    // An unattended turn's: absent or empty, sixteen model calls, sixty-four
    // tool calls, eight steps without progress and an hour of running time,
    // never less bounded; a zero is refused.
    for text in ["", "[turn.unattended]\n"] {
        let limits = oath_runtime::settings::DailySettings::default()
            .with_turn(&config(text).turn)
            .turn
            .unattended_limits();
        assert_eq!(limits.resources.max_calls, Some(16), "{text:?}");
        assert_eq!(limits.max_tool_calls, Some(64), "{text:?}");
        assert_eq!(limits.max_no_progress_iterations, Some(8), "{text:?}");
        assert_eq!(
            limits.resources.max_wall_time_ms,
            Some(60 * 60 * 1000),
            "{text:?}"
        );
    }
    for key in TURN_UNATTENDED_KEYS {
        assert!(
            parse_config_values(&format!(
                "schema_version = 1\n[turn.unattended]\n{key} = 0\n"
            ))
            .is_err(),
            "[turn.unattended] {key} = 0 is refused"
        );
    }

    // Instruction files: absent, the host's own name alone; empty, the
    // same, `AGENTS.md` and no compatible name.
    assert_eq!(config("").names, None);
    assert_eq!(
        config("[instructions]\ncompatible = []\n").names,
        Some(oath_runtime::instructions::InstructionNames::agents_only())
    );
}

/// A store, a folder and the person's policy directory, for a policy
/// file's deciding keys.
struct Policies {
    dir: crate::scratch::Scratch,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    clock: Arc<FixedClock>,
}

impl Policies {
    fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        for sub in ["user", "project"] {
            std::fs::create_dir_all(dir.path().join(sub)).unwrap();
        }
        let db =
            Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = Arc::new(EventWriter::new(Arc::clone(&db), clock.clone(), 64));
        Self {
            dir,
            db,
            writer,
            clock,
        }
    }

    /// Load `text` as the person's only policy file.
    fn load(&self, text: &str) -> PolicyLoadReport {
        std::fs::write(
            self.dir.path().join("user/probe.toml"),
            format!("schema_version = 1\n{text}"),
        )
        .unwrap();
        let root = oath_execution::isolation::open_root(
            &self.db,
            &self.writer,
            self.clock.as_ref(),
            &self.dir.path().join("project"),
            None,
        )
        .unwrap();
        load(
            &self.db,
            &self.writer,
            self.clock.as_ref(),
            &root,
            &PolicyDirectories {
                system: None,
                user: Some(self.dir.path().join("user")),
                project: false,
            },
            None,
        )
        .unwrap_or_else(|e| panic!("{text}: {e}"))
    }

    fn in_force(&self) -> Vec<oath_core::capability::PolicyRule> {
        policy::list_in_force(&self.db.reader().unwrap()).unwrap()
    }
}

// A policy file's deciding keys, empty and absent. No rule is made where `rule`
// is absent or empty; an empty list of protected or secret paths adds none and
// takes none of the host's away; an empty `secret_paths_exempt` exempts
// nothing; a rule's absent effect or subject is refused rather than read as an
// allow; and empty constraints are the absent ones, an allow's bounds being its
// own.
#[test]
fn no_policy_key_allows_more_empty_or_absent_than_today() {
    let lab = Policies::new();
    for text in [
        "",
        "rule = []\n",
        "protected_paths = []\n",
        "secret_paths = []\n",
        "secret_paths_exempt = []\n",
    ] {
        let report = lab.load(text);
        assert!(report.recorded.is_empty(), "{text:?} makes no rule");
        assert!(report.protected_paths.is_empty(), "{text:?}");
        assert!(report.secret_paths.is_empty(), "{text:?}");
        assert!(
            report.secret_paths_exempt.is_empty(),
            "{text:?} exempts nothing"
        );
        assert!(lab.in_force().is_empty(), "{text:?}");
    }
    for refused in [
        "[[rule]]\ncapability = \"filesystem.read\"\n",
        "[[rule]]\neffect = \"allow\"\n",
        "[[rule]]\n",
    ] {
        std::fs::write(
            lab.dir.path().join("user/probe.toml"),
            format!("schema_version = 1\n{refused}"),
        )
        .unwrap();
        let root = oath_execution::isolation::open_root(
            &lab.db,
            &lab.writer,
            lab.clock.as_ref(),
            &lab.dir.path().join("project"),
            None,
        )
        .unwrap();
        assert!(
            load(
                &lab.db,
                &lab.writer,
                lab.clock.as_ref(),
                &root,
                &PolicyDirectories {
                    system: None,
                    user: Some(lab.dir.path().join("user")),
                    project: false,
                },
                None,
            )
            .is_err(),
            "{refused:?} is refused, never read as an allow"
        );
    }
    let bare = lab.load("[[rule]]\neffect = \"allow\"\ncapability = \"filesystem.read\"\n");
    let bare = lab
        .in_force()
        .into_iter()
        .find(|r| bare.recorded.contains(&r.id))
        .unwrap();
    let empty = lab
        .load("[[rule]]\neffect = \"allow\"\ncapability = \"filesystem.read\"\nconstraints = {}\n");
    let empty = lab
        .in_force()
        .into_iter()
        .find(|r| empty.recorded.contains(&r.id) || r.id == bare.id)
        .unwrap();
    assert_eq!(empty.constraints, bare.constraints);
    assert_eq!(empty.matcher, bare.matcher);
}

fn server(text: &str) -> oath_core::extension::IntegrationConfig {
    match integration::read(&format!(
        "schema_version = 1\ntransport = \"http\"\nurl = \"https://mcp.example.com/mcp\"\n{text}"
    ))
    .unwrap_or_else(|e| panic!("{text}: {e:?}"))
    .config
    {
        Configured::Mcp(config) => config,
        _ => panic!("an MCP server"),
    }
}

// An integration's deciding keys, empty and absent. An absent `include` keeps
// today's every tool, and an empty one offers none; an empty `read` marks no
// tool read-only, as the absent one does, so each call is a write; an empty
// `exclude` is the absent one; no network or variable is declared where the key
// is empty or absent; and the server sees no folder unless its file asks.
#[test]
fn no_integration_key_allows_more_empty_or_absent_than_today() {
    let absent = server("");
    assert_eq!(absent.include, vec!["*".to_owned()], "today's every tool");
    assert!(server("include = []\n").include.is_empty(), "no tool");
    assert!(absent.read.is_empty());
    assert!(server("read = []\n").read.is_empty());
    assert_eq!(server("exclude = []\n").exclude, absent.exclude);
    assert!(absent.declared.network.is_empty() && absent.declared.env.is_empty());
    assert_eq!(
        absent.workspace,
        oath_core::extension::WorkspaceRequest::None
    );
    assert_eq!(absent.data, None);
}

// An agent program's deciding keys, empty and absent. Which program it is and
// whether it may have commands run are always said, so neither is ever read
// from its absence; it never pays past its plan, never without a limit where it
// does, and is not shown its person's own rules unless told; how many run and
// for how long are bounded where nothing is said. The one absence that bounds
// nothing is a share of its plan's window, which no program has unless its
// person gives one.
#[test]
fn no_agent_programs_key_allows_more_empty_or_absent() {
    let read = |lines: &str| {
        integration::read(&format!(
            "schema_version = 1\nprotocol = \"program\"\n{lines}"
        ))
    };
    let known = "program = \"antigravity\"\n";
    assert!(read("commands = true\n").is_err(), "which program");
    assert!(read(known).is_err(), "whether it may have commands run");
    for lines in ["", "model = \"\"\n", "command = []\n", "network = []\n"] {
        let Ok(found) = read(&format!("{known}commands = false\n{lines}")) else {
            continue;
        };
        let Configured::Program(config) = found.config else {
            panic!("an agent program");
        };
        assert!(!config.commands && !config.pay_past_plan && !config.own_rules);
        assert!(config.network.is_empty() && config.past_plan_tokens.is_none());
        assert!(config.max_running >= 1 && config.wall_time_minutes >= 1);
        assert_eq!(config.plan_share, None);
    }
    for refused in [
        "pay_past_plan = true\n",
        "max_running = 0\n",
        "wall_time_minutes = 0\n",
        "plan_share = 0\n",
    ] {
        assert!(
            read(&format!("{known}commands = true\n{refused}")).is_err(),
            "{refused:?} is refused, never read as no limit"
        );
    }
    // One given by its command reaches nothing where no host is named.
    let named = "program = \"acp\"\ncommand = [\"/usr/bin/w\"]\ncommands = true\n";
    let Configured::Program(config) = read(named).unwrap().config else {
        panic!("an agent program");
    };
    assert!(oath_runtime::program_agents::reaches(&config).is_empty());
}
