//! Every configuration file's reader says where: for each, a syntax error, an
//! unknown key one edit from a real one and a value of the wrong type, each
//! refusal naming the file's absolute path, its line and column, the key, and
//! for the unknown key the nearest known one, quoting no value; and the
//! effective configuration, each value with every layer that set it, a file set
//! aside with its reason, and a project's `[memory]` never read.

use std::path::{Path, PathBuf};

use oath_core::config_error::ConfigLayer;
use oath_runtime::effective::{
    FileKind, FileStatus, HostDirectories, Overrides, Sources, ValueSource, inspect,
};
use oath_runtime::instructions::{ConfigFiles, FileState};

/// A value no refusal may quote.
const CANARY: &str = "CANARY-VALUE-7f3a";

struct Lab {
    dir: crate::scratch::Scratch,
}

impl Lab {
    fn new() -> Self {
        Self {
            dir: crate::scratch::tempdir().unwrap(),
        }
    }

    fn write(&self, name: &str, text: &str) -> PathBuf {
        let path = self.dir.path().join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, text).unwrap();
        path
    }
}

/// `shown` names `path` whole, then `line:column`, and quotes no value.
fn placed(shown: &str, path: &Path, line: u32, column: u32) {
    let prefix = format!("{}:{line}:{column}: ", path.display());
    assert!(shown.starts_with(&prefix), "want {prefix:?}, got {shown:?}");
    assert!(!shown.contains(CANARY), "quotes a value: {shown}");
}

/// One reader's three cases: what each file says, and the refusal it
/// gives as a person reads it.
struct Reader {
    name: &'static str,
    read: fn(&Path) -> String,
    syntax: (&'static str, u32),
    unknown: (String, u32, &'static str),
    wrong: (String, u32, &'static str),
}

fn config_toml(path: &Path) -> String {
    let (state, notices) = oath_runtime::instructions::read_config_file(path, ConfigLayer::Person);
    match state {
        FileState::SetAside { error, .. } => error.to_string(),
        _ => notices.first().map(ToString::to_string).unwrap_or_default(),
    }
}

fn models_toml(path: &Path) -> String {
    oath_runtime::models::check_file(path, ConfigLayer::Person)
        .unwrap_err()
        .to_string()
}

fn credentials_toml(path: &Path) -> String {
    let text = std::fs::read_to_string(path).unwrap();
    match oath_extensions::credentials::read_file(path, ConfigLayer::Person, &text) {
        Err(refusal) => refusal.to_string(),
        Ok(read) => read.refused[0].1.to_string(),
    }
}

fn harness_toml(path: &Path) -> String {
    oath_runtime::harness::read_file_in(path, Some(ConfigLayer::Person))
        .unwrap_err()
        .to_string()
}

fn policy_file(path: &Path) -> String {
    let checked = oath_runtime::policy_files::check(
        &oath_runtime::policy_files::PolicyDirectories {
            system: None,
            user: Some(path.parent().unwrap().to_owned()),
            project: false,
        },
        None,
    );
    let checked = checked.into_iter().find(|c| c.path == path).unwrap();
    checked
        .refusal
        .or_else(|| checked.warnings.into_iter().next())
        .unwrap()
        .to_string()
}

fn profile_file(path: &Path) -> String {
    oath_runtime::profiles::read_file_in(path, false, Some(ConfigLayer::Person))
        .unwrap_err()
        .to_string()
}

fn eval_toml(path: &Path) -> String {
    let (_, notices) = oath_runtime::eval::mining::EvalBudget::load(
        &oath_runtime::eval::mining::EvalDirectories {
            system: None,
            user: Some(path.to_owned()),
        },
    );
    notices[0].clone()
}

fn plugins_toml(path: &Path) -> String {
    let text = std::fs::read_to_string(path).unwrap();
    match oath_extensions::destination::read_file(path, ConfigLayer::Person, &text) {
        Err(refusal) => refusal.to_string(),
        Ok(read) => read.refused[0].1.to_string(),
    }
}

fn readers() -> Vec<Reader> {
    const PROFILE: &str = "schema_version = 1\nname = \"p\"\nversion = 1\nrole = \"root\"\n\
                           epistemic_role = \"ORCHESTRATOR\"\n";
    vec![
        Reader {
            name: "config.toml",
            read: config_toml,
            syntax: ("schema_version = 1\n[undo\n", 2),
            unknown: ("schema_version = 1\n[shell]\nmouse = true\nhistroy = 9\n".into(), 4, "history"),
            wrong: (
                format!("schema_version = 1\n[shell]\nmouse = \"{CANARY}\"\n"),
                3,
                "shell.mouse",
            ),
        },
        Reader {
            name: "models.toml",
            read: models_toml,
            syntax: ("schema_version = 1\n[models.box\n", 2),
            unknown: (
                "schema_version = 1\n[models.box]\nfamily = \"f\"\nversion = \"1\"\n\
                 contxt_limit = 5\n"
                    .into(),
                5,
                "context_limit",
            ),
            wrong: (
                format!(
                    "schema_version = 1\n[models.box]\nfamily = \"f\"\nversion = \"1\"\n\
                     context_limit = \"{CANARY}\"\noutput_limit = 2\n"
                ),
                5,
                "models.box.context_limit",
            ),
        },
        Reader {
            name: "credentials.toml",
            read: credentials_toml,
            syntax: ("schema_version = 1\n[credentials.a\n", 2),
            unknown: (
                "schema_version = 1\n[credentials.a]\ndeployment = \"box\"\nenviroment = \"X\"\n"
                    .into(),
                4,
                "environment",
            ),
            wrong: (
                format!(
                    "schema_version = 1\n[credentials.a]\ndeployment = \"box\"\n\
                     process = \"{CANARY}\"\n"
                ),
                4,
                "credentials.a.process",
            ),
        },
        Reader {
            name: "harness.toml",
            read: harness_toml,
            syntax: ("schema_version = 1\n[context\n", 2),
            unknown: ("schema_version = 1\nversion = 2\nversoin = 3\n".into(), 3, "version"),
            wrong: (
                format!("schema_version = 1\nversion = \"{CANARY}\"\n"),
                2,
                "version",
            ),
        },
        Reader {
            name: "policies/p.toml",
            read: policy_file,
            syntax: ("schema_version = 1\n[[rule]\n", 2),
            unknown: (
                "schema_version = 1\n[[rule]]\neffect = \"deny\"\ncapability = \"network.connect\"\n\
                 priorty = 1\n"
                    .into(),
                5,
                "priority",
            ),
            wrong: (
                format!(
                    "schema_version = 1\n[[rule]]\neffect = \"deny\"\ncapability = \
                     \"network.connect\"\npriority = \"{CANARY}\"\n"
                ),
                5,
                "rule[1].priority",
            ),
        },
        Reader {
            name: "profiles/p.toml",
            read: profile_file,
            syntax: ("schema_version = 1\nname = \n", 2),
            unknown: (format!("{PROFILE}instructoins = \"x\"\n"), 6, "instructions"),
            wrong: (
                format!(
                    "schema_version = 1\nname = \"p\"\nversion = \"{CANARY}\"\nrole = \"root\"\n\
                     epistemic_role = \"ORCHESTRATOR\"\n"
                ),
                3,
                "version",
            ),
        },
        Reader {
            name: "eval.toml",
            read: eval_toml,
            syntax: ("schema_version = 1\n[budget\n", 2),
            unknown: (
                "schema_version = 1\n[budget]\nmonthly_micro = 5\n".into(),
                3,
                "monthly_micros",
            ),
            wrong: (
                format!("schema_version = 1\n[budget]\nmonthly_micros = \"{CANARY}\"\n"),
                3,
                "budget.monthly_micros",
            ),
        },
        Reader {
            name: "plugins.toml",
            read: plugins_toml,
            syntax: ("schema_version = 1\n[exporters.otel\n", 2),
            unknown: (
                "schema_version = 1\n[exporters.otel]\nurl = \"https://c.example/v1\"\nheadr = \"X\"\n"
                    .into(),
                4,
                "header",
            ),
            wrong: (
                format!("schema_version = 1\n[exporters.otel]\nurl = 7\ncredential = \"{CANARY}\"\n"),
                3,
                "exporters.otel.url",
            ),
        },
    ]
}

// Each reader's refusal names the absolute path, the line and column, the key's
// path, and for an unknown key the nearest known one, quoting no value.
#[test]
fn every_readers_refusal_names_its_file_line_column_and_key_and_never_a_value() {
    for reader in readers() {
        let lab = Lab::new();
        let path = lab.write(reader.name, reader.syntax.0);
        let shown = (reader.read)(&path);
        placed(&shown, &path, reader.syntax.1, 1.max(column_of(&shown)));

        let path = lab.write(reader.name, &reader.unknown.0);
        let shown = (reader.read)(&path);
        placed(&shown, &path, reader.unknown.1, 1);
        assert!(
            shown.contains(&format!("; did you mean \"{}\"?", reader.unknown.2)),
            "{}: {shown}",
            reader.name
        );

        let path = lab.write(reader.name, &reader.wrong.0);
        let shown = (reader.read)(&path);
        let (line, key) = (reader.wrong.1, reader.wrong.2);
        assert!(
            shown.starts_with(&format!("{}:{line}:", path.display())),
            "{}: {shown}",
            reader.name
        );
        assert!(
            shown.contains(&format!(": {key}: ")),
            "{}: {shown}",
            reader.name
        );
        assert!(!shown.contains(CANARY), "{}: {shown}", reader.name);
    }
}

/// The column `shown` gives after its path's line, for a syntax error,
/// whose column is wherever the parser stopped.
fn column_of(shown: &str) -> u32 {
    shown
        .split(": ")
        .next()
        .and_then(|placed| placed.rsplit(':').next())
        .and_then(|c| c.parse().ok())
        .unwrap_or(0)
}

// A project's file, a repository's text, is refused without quoting anything it
// holds, and its long path is shortened as a policy file's always was, its name
// kept.
#[test]
fn a_projects_file_is_refused_quoting_nothing_it_holds() {
    let lab = Lab::new();
    let folder = lab.dir.path().join("project");
    std::fs::create_dir_all(folder.join(".oath/policies")).unwrap();
    std::fs::write(
        folder.join(".oath/policies/p.toml"),
        format!("schema_version = 1\n[[rule]]\neffect = \"{CANARY}\"\ncapability = \"network.connect\"\n"),
    )
    .unwrap();
    let checked = oath_runtime::policy_files::check(
        &oath_runtime::policy_files::PolicyDirectories {
            system: None,
            user: None,
            project: true,
        },
        Some(&folder),
    );
    let refusal = checked[0].refusal.as_ref().unwrap();
    assert_eq!(refusal.layer, Some(ConfigLayer::Project));
    assert_eq!((refusal.line, refusal.column), (Some(3), Some(1)));
    assert_eq!(refusal.key.as_deref(), Some("rule[1].effect"));
    assert!(!refusal.to_string().contains(CANARY), "{refusal}");
    assert!(!format!("{refusal:?}").contains(CANARY), "{refusal:?}");
}

fn sources(lab: &Lab) -> Sources {
    Sources {
        config: ConfigFiles {
            system: Some(lab.dir.path().join("system/config.toml")),
            user: Some(lab.dir.path().join("person/config.toml")),
        },
        ..Sources::default()
    }
}

// A value the system's and the person's file both set is shown with each, in
// order, after its compiled default, the person's in effect; a flag over both
// is the last word.
#[test]
fn a_value_set_by_both_files_is_shown_with_each_layer_in_order() {
    let lab = Lab::new();
    lab.write(
        "system/config.toml",
        "schema_version = 1\n[shell]\nhistory = 10\n[memory]\nidle_consolidation_minutes = 5\n",
    );
    lab.write(
        "person/config.toml",
        "schema_version = 1\n[shell]\nhistory = 20\n",
    );
    let inspection = inspect(
        &sources(&lab),
        &Overrides(vec![(
            "memory.idle_consolidation_minutes".to_owned(),
            0.into(),
        )]),
        HostDirectories::default(),
    );
    let value = |key: &str| {
        inspection
            .values
            .iter()
            .find(|v| v.key == key)
            .unwrap_or_else(|| panic!("{key}"))
            .clone()
    };
    let history = value("shell.history");
    assert_eq!(
        history.layers,
        [
            (ValueSource::Default, 1000.into()),
            (ValueSource::System, 10.into()),
            (ValueSource::Person, 20.into())
        ]
    );
    assert_eq!(history.effective, serde_json::json!(20));
    let idle = value("memory.idle_consolidation_minutes");
    assert_eq!(
        idle.layers.iter().map(|(s, _)| *s).collect::<Vec<_>>(),
        [ValueSource::Default, ValueSource::System, ValueSource::Flag]
    );
    assert_eq!(idle.effective, serde_json::json!(0));
}

// A file set aside is listed so, with its reason placed in it; one with an
// unknown key is found, the key's notice beside it; one not there is absent.
#[test]
fn a_file_set_aside_is_shown_with_its_reason() {
    let lab = Lab::new();
    let person = lab.write(
        "person/config.toml",
        "schema_version = 1\n[shell]\nmouse = 3\n",
    );
    let inspection = inspect(
        &sources(&lab),
        &Overrides::default(),
        HostDirectories::default(),
    );
    let config: Vec<_> = inspection
        .files
        .iter()
        .filter(|f| f.kind == FileKind::Config)
        .collect();
    assert_eq!(config[0].status, FileStatus::Absent);
    assert_eq!(config[1].status, FileStatus::SetAside);
    assert_eq!(config[1].path, person);
    let reason = config[1].reasons[0].to_string();
    assert!(
        reason.starts_with(&format!("{}:3:1: shell.mouse: ", person.display())),
        "{reason}"
    );
    assert!(
        !config[1].refuses_start,
        "only a file naming [grants] refuses"
    );
    // Its value is not in effect: the default is.
    let mouse = inspection
        .values
        .iter()
        .find(|v| v.key == "shell.mouse")
        .unwrap();
    assert_eq!(mouse.layers, [(ValueSource::Default, true.into())]);
}

// A file naming `[grants]` that is set aside refuses a start, since setting it
// aside would drop the narrowing it holds; an absent `grants.default` keeps the
// built-in tool set and `default = []` is no tool at all.
#[test]
fn a_grants_narrowing_is_never_dropped_and_an_empty_list_grants_nothing() {
    let lab = Lab::new();
    let files = sources(&lab).config;
    assert_eq!(
        oath_runtime::instructions::load(&files).settings.grants,
        None
    );
    lab.write(
        "person/config.toml",
        "schema_version = 1\n[grants]\ndefault = []\n",
    );
    assert_eq!(
        oath_runtime::instructions::load(&files).settings.grants,
        Some(Vec::new())
    );
    lab.write(
        "person/config.toml",
        "schema_version = 1\n[grants]\ndefault = [\"filesystem.read\"]\n",
    );
    let loaded = oath_runtime::instructions::load(&files);
    assert_eq!(
        loaded.settings.grants,
        Some(vec!["filesystem.read".to_owned()])
    );
    assert!(loaded.refusal.is_none());
    for refused in [
        "schema_version = 1\n[grants]\ndefault = [\"git.commit\"]\n",
        "schema_version = 1\n[grants]\ndefault = \"filesystem.read\"\n",
        "schema_version = 1\n[grants]\ndefault = [\"history.mine\"]\n",
        "schema_version = 1\n[grants]\ndefault = [\"filesystem.read\"]\n[shell]\nmouse = 3\n",
        "schema_version = 1\n[grants\ndefault = [\"filesystem.read\"]\n",
    ] {
        lab.write("person/config.toml", refused);
        let loaded = oath_runtime::instructions::load(&files);
        assert!(loaded.refusal.is_some(), "{refused:?}");
        assert_eq!(loaded.settings.grants, None, "{refused:?}");
        let inspection = inspect(
            &sources(&lab),
            &Overrides::default(),
            HostDirectories::default(),
        );
        assert!(inspection.refuses_start(), "{refused:?}");
    }
    // A file set aside that names no `[grants]` refuses nothing.
    lab.write(
        "person/config.toml",
        "schema_version = 1\n[shell]\nmouse = 3\n",
    );
    assert!(oath_runtime::instructions::load(&files).refusal.is_none());
}

// A turn has no call limit unless `[turn]` sets one, so a file setting one that
// is set aside would let the person's turns spend without the bound they wrote.
// It refuses a start, as a file naming `[grants]` does, and says which table
// and why; read, its keys are the turn's limits, the person's over the system's
// key by key.
#[test]
fn a_turns_bounds_are_never_dropped_and_are_the_persons_over_the_systems() {
    let lab = Lab::new();
    let files = sources(&lab).config;
    let loaded = oath_runtime::instructions::load(&files);
    assert_eq!(
        loaded.settings.turn.limits(),
        oath_runtime::budget::TurnLimits::default()
    );
    lab.write(
        "system/config.toml",
        "schema_version = 1\n[turn]\nmax_model_calls = 40\nmax_tool_calls = 100\n",
    );
    lab.write(
        "person/config.toml",
        "schema_version = 1\n[turn]\nmax_model_calls = 200\nmax_iterations_without_progress = 12\n",
    );
    let loaded = oath_runtime::instructions::load(&files);
    assert!(loaded.refusal.is_none(), "{:?}", loaded.refusal);
    let limits = loaded.settings.turn.limits();
    assert_eq!(limits.resources.max_calls, Some(200), "the person's");
    assert_eq!(
        limits.max_tool_calls,
        Some(100),
        "the system's, which the person's leaves"
    );
    assert_eq!(limits.max_no_progress_iterations, Some(12));
    std::fs::remove_file(lab.dir.path().join("system/config.toml")).unwrap();
    for refused in [
        "schema_version = 1\n[turn]\nmax_model_calls = 0\n",
        "schema_version = 1\n[turn]\nmax_model_calls = \"many\"\n",
        "schema_version = 1\n[turn]\nmax_tool_calls = 1000001\n",
        "schema_version = 1\n[turn]\nmax_iterations_without_progress = 1001\n",
        "schema_version = 1\n[turn]\nmax_model_calls = 50\n[shell]\nmouse = 3\n",
        "schema_version = 1\n[turn\nmax_model_calls = 50\n",
    ] {
        lab.write("person/config.toml", refused);
        let loaded = oath_runtime::instructions::load(&files);
        let refusal = loaded
            .refusal
            .as_ref()
            .unwrap_or_else(|| panic!("{refused:?}"));
        assert!(
            refusal.message.contains("it names [turn]")
                && refusal.message.contains("would drop the bounds it holds"),
            "{refused:?}: {}",
            refusal.message
        );
        let inspection = inspect(
            &sources(&lab),
            &Overrides::default(),
            HostDirectories::default(),
        );
        assert!(inspection.refuses_start(), "{refused:?}");
    }
    // A file naming both says `[grants]`, the one it would widen authority by.
    lab.write(
        "person/config.toml",
        "schema_version = 1\n[grants]\ndefault = []\n[turn]\nmax_model_calls = 50\n[shell]\nmouse = 3\n",
    );
    let loaded = oath_runtime::instructions::load(&files);
    assert!(
        loaded
            .refusal
            .as_ref()
            .is_some_and(|r| r.message.contains("it names [grants]")),
        "{:?}",
        loaded.refusal
    );
}

// A turn no person is known to watch runs within `[turn.unattended]`, sixteen
// model calls, sixty-four tool calls, eight iterations without progress and an
// hour of running time unless it says otherwise, and within `[turn]` too, the
// tighter of each winning; its keys are the person's over the system's, key by
// key; and a file naming it that is set aside refuses a start, as one naming
// `[turn]` does.
#[test]
fn an_unattended_turns_bounds_are_turn_unattended_within_turn_and_never_dropped() {
    let lab = Lab::new();
    let files = sources(&lab).config;
    let loaded = oath_runtime::instructions::load(&files);
    let limits = loaded.settings.turn.unattended_limits();
    assert_eq!(limits.resources.max_calls, Some(16));
    assert_eq!(limits.max_tool_calls, Some(64));
    assert_eq!(limits.max_no_progress_iterations, Some(8));
    assert_eq!(limits.resources.max_wall_time_ms, Some(60 * 60 * 1000));
    assert_eq!(
        loaded.settings.turn.limits(),
        oath_runtime::budget::TurnLimits::default(),
        "a watched turn's are unchanged"
    );
    lab.write(
        "system/config.toml",
        "schema_version = 1\n[turn.unattended]\nmax_model_calls = 40\nmax_running_minutes = 90\n",
    );
    lab.write(
        "person/config.toml",
        "schema_version = 1\n[turn]\nmax_tool_calls = 20\nmax_running_minutes = 30\n\
         [turn.unattended]\nmax_model_calls = 100\nmax_iterations_without_progress = 12\n",
    );
    let loaded = oath_runtime::instructions::load(&files);
    assert!(loaded.refusal.is_none(), "{:?}", loaded.refusal);
    let limits = loaded.settings.turn.unattended_limits();
    assert_eq!(limits.resources.max_calls, Some(100), "the person's");
    assert_eq!(
        limits.max_tool_calls,
        Some(20),
        "[turn]'s twenty within the table's 64"
    );
    assert_eq!(limits.max_no_progress_iterations, Some(12));
    assert_eq!(
        limits.resources.max_wall_time_ms,
        Some(30 * 60 * 1000),
        "[turn]'s thirty minutes within the system's ninety"
    );
    let watched = loaded.settings.turn.limits();
    assert_eq!(watched.resources.max_wall_time_ms, Some(30 * 60 * 1000));
    assert_eq!(
        watched.resources.max_calls, None,
        "the table bounds no watched turn"
    );
    // `[turn]`'s no-progress bound is eight by default, which bounds no
    // unattended turn; one a file names does.
    lab.write(
        "person/config.toml",
        "schema_version = 1\n[turn]\nmax_iterations_without_progress = 4\n\
         [turn.unattended]\nmax_iterations_without_progress = 12\n",
    );
    let loaded = oath_runtime::instructions::load(&files);
    assert_eq!(
        loaded
            .settings
            .turn
            .unattended_limits()
            .max_no_progress_iterations,
        Some(4),
        "the person's [turn] bounds every turn of theirs"
    );
    std::fs::remove_file(lab.dir.path().join("system/config.toml")).unwrap();
    for refused in [
        "schema_version = 1\n[turn.unattended]\nmax_model_calls = 0\n",
        "schema_version = 1\n[turn.unattended]\nmax_running_minutes = 10081\n",
        "schema_version = 1\n[turn]\nmax_running_minutes = 0\n",
        "schema_version = 1\n[turn]\nunattended = 3\n",
        "schema_version = 1\n[turn.unattended\nmax_model_calls = 50\n",
    ] {
        lab.write("person/config.toml", refused);
        let loaded = oath_runtime::instructions::load(&files);
        let refusal = loaded
            .refusal
            .as_ref()
            .unwrap_or_else(|| panic!("{refused:?}"));
        assert!(
            refusal.message.contains("it names [turn]"),
            "{refused:?}: {}",
            refusal.message
        );
    }
}

// A turn prefers `MEDIUM` unless `[turn] reasoning` names another level, by its
// word in either case, the person's over the system's; a word naming no level
// sets the file aside, as `[turn]`'s other faults do.
#[test]
fn a_turns_reasoning_is_medium_unless_turn_names_a_level_by_its_word() {
    use oath_core::inference::ReasoningIntensity;
    let lab = Lab::new();
    let files = sources(&lab).config;
    assert_eq!(
        oath_runtime::instructions::load(&files)
            .settings
            .turn
            .reasoning,
        ReasoningIntensity::Medium,
        "the default, with no file"
    );
    lab.write(
        "system/config.toml",
        "schema_version = 1\n[turn]\nreasoning = \"low\"\n",
    );
    assert_eq!(
        oath_runtime::instructions::load(&files)
            .settings
            .turn
            .reasoning,
        ReasoningIntensity::Low,
        "the system's"
    );
    for (written, level) in [
        ("off", ReasoningIntensity::Off),
        ("HIGH", ReasoningIntensity::High),
        ("Xhigh", ReasoningIntensity::Xhigh),
        ("max", ReasoningIntensity::Max),
    ] {
        lab.write(
            "person/config.toml",
            &format!("schema_version = 1\n[turn]\nreasoning = \"{written}\"\n"),
        );
        let loaded = oath_runtime::instructions::load(&files);
        assert!(loaded.refusal.is_none(), "{written}: {:?}", loaded.refusal);
        assert_eq!(
            loaded.settings.turn.reasoning, level,
            "the person's: {written}"
        );
    }
    for refused in [
        "schema_version = 1\n[turn]\nreasoning = \"default\"\n",
        "schema_version = 1\n[turn]\nreasoning = \"med\"\n",
        "schema_version = 1\n[turn]\nreasoning = 3\n",
        "schema_version = 1\n[turn]\nreasoning = [\"high\"]\n",
    ] {
        lab.write("person/config.toml", refused);
        let loaded = oath_runtime::instructions::load(&files);
        let refusal = loaded
            .refusal
            .as_ref()
            .unwrap_or_else(|| panic!("{refused:?}"));
        assert!(
            refusal.message.contains("it names [turn]"),
            "{refused:?}: {}",
            refusal.message
        );
    }
}

// The daily settings come from the system's and the person's `config.toml`,
// never a project's: a folder's `.oath/config.toml` naming a curator, an
// embedding source and grants is not read.
#[test]
fn a_projects_memory_and_grants_are_never_read() {
    let lab = Lab::new();
    let folder = lab.dir.path().join("project");
    lab.write(
        "project/.oath/config.toml",
        "schema_version = 1\n[memory]\ncurator = \"theirs\"\n\
         embedding = { endpoint = \"https://theirs.example/v1\", model = \"m\", dimensions = 4 }\n\
         [grants]\ndefault = [\"network.connect\"]\n",
    );
    let inspection = inspect(
        &Sources {
            folder: Some(folder),
            ..sources(&lab)
        },
        &Overrides::default(),
        HostDirectories::default(),
    );
    assert!(
        inspection
            .values
            .iter()
            .all(|v| !matches!(v.key.as_str(), "memory.curator" | "memory.embedding")),
        "{:?}",
        inspection.values
    );
    let grants = inspection
        .values
        .iter()
        .find(|v| v.key == "grants.default")
        .unwrap();
    assert_eq!(grants.layers.len(), 1, "the default alone: {grants:?}");
    assert!(
        inspection
            .files
            .iter()
            .all(|f| !f.path.starts_with(lab.dir.path().join("project"))),
        "no project file is looked for"
    );
    let loaded = oath_runtime::instructions::load(&sources(&lab).config);
    assert_eq!(loaded.settings.memory.curator, None);
    assert_eq!(loaded.settings.grants, None);
}

// Each daily key is read, its type checked, an unknown one named with the
// nearest, and a value of the wrong type sets its file aside.
#[test]
fn the_daily_settings_are_read_and_a_wrong_value_sets_the_file_aside() {
    let (values, notices) = oath_runtime::instructions::parse_config_values(
        "schema_version = 1\n[memory]\ncurator = \"local-qwen\"\nidle_consolidation_minutes = 0\n\
         embedding = { local = true }\n[shell]\nhistory = 0\nmouse = false\ncolor = false\n\
         title = false\nprint_on_exit = false\nopen = [\"nvim\", \"+{line}\", \"{path}\"]\n\
         open_wait = false\n",
    )
    .unwrap();
    assert!(notices.is_empty(), "{notices:?}");
    assert_eq!(values.memory.curator.as_deref(), Some("local-qwen"));
    assert_eq!(values.memory.idle_consolidation_minutes, Some(0));
    assert_eq!(
        values.memory.embedding,
        Some(oath_runtime::settings::EmbeddingKey::Local { local: true })
    );
    let settings = oath_runtime::settings::DailySettings::default().with(
        &values.memory,
        &values.grants,
        &values.shell,
    );
    assert_eq!(
        settings.shell,
        oath_runtime::settings::ShellSettings {
            history: 0,
            mouse: false,
            color: false,
            title: false,
            print_on_exit: false,
            open: Some(vec!["nvim".into(), "+{line}".into(), "{path}".into()]),
            open_wait: false,
            ..oath_runtime::settings::ShellSettings::default()
        }
    );
    let (values, _) = oath_runtime::instructions::parse_config_values(
        "schema_version = 1\n[memory]\nembedding = { endpoint = \"http://127.0.0.1:8081/v1/embeddings\", \
         model = \"nomic-embed-text\", dimensions = 768, credential = \"embedder\" }\n",
    )
    .unwrap();
    assert_eq!(
        values.memory.embedding,
        Some(oath_runtime::settings::EmbeddingKey::Endpoint {
            local_network: false,
            endpoint: "http://127.0.0.1:8081/v1/embeddings".into(),
            model: "nomic-embed-text".into(),
            dimensions: 768,
            credential: Some("embedder".into()),
        })
    );
    for refused in [
        "schema_version = 1\nmemory = 3\n",
        "schema_version = 1\n[memory]\ncurator = 3\n",
        "schema_version = 1\n[memory]\ncurator = \"Not A Name\"\n",
        "schema_version = 1\n[memory]\nidle_consolidation_minutes = -1\n",
        "schema_version = 1\n[memory]\nidle_consolidation_minutes = 999999\n",
        "schema_version = 1\n[memory]\nembedding = { local = false }\n",
        "schema_version = 1\n[memory]\nembedding = { local = true, model = \"m\" }\n",
        "schema_version = 1\n[memory]\nembedding = { endpoint = \"ftp://x\", model = \"m\", dimensions = 4 }\n",
        "schema_version = 1\n[memory]\nembedding = { endpoint = \"https://x\", model = \"m\" }\n",
        "schema_version = 1\n[memory]\nembedding = { endpoint = \"https://x\", model = \"m\", dimensions = 0 }\n",
        "schema_version = 1\n[memory]\nembedding = { endpoint = \"https://x\", model = \"m\", dimensions = 4, credential = \"Bad Name\" }\n",
        "schema_version = 1\n[shell]\nhistory = 100001\n",
        "schema_version = 1\n[shell]\nopen = []\n",
        "schema_version = 1\n[shell]\nopen = \"nvim\"\n",
        "schema_version = 1\n[shell]\nopen = [\"\"]\n",
        "schema_version = 1\n[shell]\ntitle = \"yes\"\n",
    ] {
        assert!(
            oath_runtime::instructions::parse_config_values(refused).is_err(),
            "{refused:?}"
        );
    }
    let (_, notices) = oath_runtime::instructions::parse_config_values(
        "schema_version = 1\n[memory]\ncurater = \"x\"\n[shell]\nhistroy = 1\n",
    )
    .unwrap();
    let shown: Vec<String> = notices.iter().map(ToString::to_string).collect();
    assert_eq!(
        shown,
        [
            "memory: unknown key \"curater\"; did you mean \"curator\"?",
            "shell: unknown key \"histroy\"; did you mean \"history\"?"
        ]
    );
}

// A compatible name that is not one is refused at its place, quoting nothing of
// it.
#[test]
fn a_compatible_name_that_is_not_one_is_refused_without_quoting_it() {
    let fault = oath_runtime::instructions::parse_config_values(&format!(
        "schema_version = 1\n[instructions]\ncompatible = [\"AGENTS.md\", \"a/{CANARY}\"]\n"
    ))
    .unwrap_err();
    assert_eq!(fault.key.to_string(), "instructions.compatible[2]");
    assert!(!fault.to_string().contains(CANARY), "{fault}");
}

// `validate`'s refusals are a start's: a policy file that does not read, and
// two `models.toml` that each read and do not read together, a deployment of a
// model neither declares.
#[test]
fn what_a_start_would_refuse_the_inspection_refuses() {
    let lab = Lab::new();
    let config = lab.dir.path().join("config");
    std::fs::create_dir_all(config.join("policies")).unwrap();
    let directories = oath_extensions::ExtensionDirectories {
        system: None,
        user: Some(config.clone()),
        project: false,
    };
    let sources = Sources {
        extensions: directories,
        policy: oath_runtime::policy_files::PolicyDirectories {
            system: None,
            user: Some(config.join("policies")),
            project: false,
        },
        ..Sources::default()
    };
    let clean = inspect(&sources, &Overrides::default(), HostDirectories::default());
    assert!(!clean.refuses_start());

    lab.write(
        "config/models.toml",
        "schema_version = 1\n[deployments.box]\nmodel = \"nowhere\"\nprovider = \"openai_compatible\"\n\
         endpoint = \"http://127.0.0.1:9/v1/chat/completions\"\nprovider_model = \"m\"\n",
    );
    let merged = inspect(&sources, &Overrides::default(), HostDirectories::default());
    assert!(merged.refuses_start(), "{:?}", merged.files);
    std::fs::remove_file(config.join("models.toml")).unwrap();

    lab.write(
        "config/policies/p.toml",
        "schema_version = 1\n[[rule]]\neffect = \"maybe\"\ncapability = \"network.connect\"\n",
    );
    let policy = inspect(&sources, &Overrides::default(), HostDirectories::default());
    let file = policy
        .files
        .iter()
        .find(|f| f.kind == FileKind::Policy)
        .unwrap();
    assert!(file.refuses_start);
    assert_eq!(file.reasons[0].line, Some(3));
}

// `[shell]`'s theme keys are read, the person's folders over the system's
// folder by folder, and a value they cannot take sets the file aside; `[theme]`
// is the client's, taken and read nothing of here.
#[test]
fn the_shells_theme_keys_are_read_and_a_value_they_cannot_take_sets_the_file_aside() {
    use oath_runtime::settings::{ColorDepth, DailySettings, GrantKeys, MemoryKeys};
    let (system, _) = oath_runtime::instructions::parse_config_values(
        "schema_version = 1\n[shell]\ntheme = \"nord\"\n[shell.folder_themes]\n\"/srv\" = \"light\"\n\"~/a\" = \"dracula\"\n",
    )
    .unwrap();
    let (person, notices) = oath_runtime::instructions::parse_config_values(
        "schema_version = 1\n[shell]\ntheme = \"dusk\"\ncolor_depth = \"256\"\nbanner = false\n\
         animate = false\n[shell.folder_themes]\n\"~/a\" = \"warm\"\n\
         [theme.marks]\nborder = \"rounded\"\n",
    )
    .unwrap();
    assert!(notices.is_empty(), "{notices:?}");
    let settings = DailySettings::default()
        .with(&MemoryKeys::default(), &GrantKeys::default(), &system.shell)
        .with(&MemoryKeys::default(), &GrantKeys::default(), &person.shell);
    let shell = settings.shell;
    assert_eq!(shell.theme.as_deref(), Some("dusk"));
    assert_eq!(shell.color_depth, ColorDepth::TwoFiftySix);
    assert!(!shell.banner && !shell.animate);
    assert_eq!(shell.folder_themes["/srv"], "light");
    assert_eq!(shell.folder_themes["~/a"], "warm");
    for (text, key) in [
        ("[shell]\ntheme = \"Nord\"\n", "shell.theme"),
        ("[shell]\ncolor_depth = \"lots\"\n", "shell.color_depth"),
        ("[shell]\nbanner = \"yes\"\n", "shell.banner"),
        (
            "[shell.folder_themes]\n\"relative\" = \"nord\"\n",
            "shell.folder_themes.relative",
        ),
        (
            "[shell.folder_themes]\n\"/srv\" = \"Nord\"\n",
            "shell.folder_themes",
        ),
        (
            "[shell.folder_themes]\n\"/srv\" = \"nord\"\n\"/srv/\" = \"light\"\n",
            "shell.folder_themes",
        ),
    ] {
        let fault =
            oath_runtime::instructions::parse_config_values(&format!("schema_version = 1\n{text}"))
                .expect_err(text);
        assert!(fault.key.to_string().starts_with(key), "{text}: {fault}");
        assert!(
            !fault.to_string().contains("Nord") && !fault.to_string().contains("lots"),
            "{fault}"
        );
    }
}

// The system's and the person's `[[verify.required]]` entries both apply, and
// for one folder their checks are joined, since a required check only narrows;
// the inspection shows all of them in effect. A file naming `[verify]` that
// cannot be read, or naming an entry that is not valid (a relative folder, an
// empty `checks`, a blank check, an unknown key, a missing key), stops the host
// from starting, since setting it aside would publish what the person said must
// not be, and no refusal quotes a value.
#[test]
fn required_checks_join_across_both_files_and_an_entry_not_valid_stops_the_host() {
    let lab = Lab::new();
    let files = sources(&lab).config;
    let folder = lab.dir.path().join("project");
    std::fs::create_dir_all(&folder).unwrap();
    let entry = |checks: &str| {
        format!(
            "schema_version = 1\n[[verify.required]]\nfolder = \"{}\"\nchecks = {checks}\n",
            folder.display()
        )
    };
    lab.write("system/config.toml", &entry("[\"cargo test --workspace\"]"));
    lab.write(
        "person/config.toml",
        &entry("[\"cargo clippy -- -D warnings\", \"cargo test --workspace\"]"),
    );
    let loaded = oath_runtime::instructions::load(&files);
    assert!(loaded.refusal.is_none(), "{:?}", loaded.refusal);
    let root = std::fs::canonicalize(&folder).unwrap();
    assert_eq!(
        loaded.settings.verify.for_folder(&root),
        ["cargo test --workspace", "cargo clippy -- -D warnings"],
        "the system's and the person's, each once"
    );
    assert!(
        loaded
            .settings
            .verify
            .for_folder(&lab.dir.path().join("elsewhere"))
            .is_empty()
    );
    let inspection = inspect(
        &sources(&lab),
        &Overrides::default(),
        HostDirectories::default(),
    );
    let shown = inspection
        .values
        .iter()
        .find(|v| v.key == "verify.required")
        .expect("the inspection shows them");
    assert_eq!(
        shown.layers.iter().map(|(s, _)| *s).collect::<Vec<_>>(),
        [ValueSource::System, ValueSource::Person]
    );
    assert_eq!(
        shown.effective.as_array().map(Vec::len),
        Some(2),
        "both in effect: {:?}",
        shown.effective
    );
    // A file naming no `[verify]` takes nothing away.
    lab.write(
        "person/config.toml",
        "schema_version = 1\n[shell]\nmouse = false\n",
    );
    assert_eq!(
        oath_runtime::instructions::load(&files)
            .settings
            .verify
            .for_folder(&root),
        ["cargo test --workspace"]
    );
    let canary_folder = format!("{CANARY}/project");
    for (refused, why) in [
        (
            format!(
                "schema_version = 1\n[[verify.required]]\nfolder = \"{canary_folder}\"\nchecks = [\"make\"]\n"
            ),
            "a relative folder",
        ),
        (entry("[]"), "an empty checks"),
        (entry("[\"   \"]"), "a blank check"),
        (entry("[\"make\", 3]"), "a check that is not text"),
        (entry("\"make\""), "checks that are not a list"),
        (
            format!("{}chekcs = [\"make\"]\n", entry("[\"make\"]")),
            "an unknown key in an entry",
        ),
        (
            format!(
                "schema_version = 1\n[[verify.requried]]\nfolder = \"{}\"\nchecks = [\"make\"]\n",
                folder.display()
            ),
            "an unknown key in [verify]",
        ),
        (
            "schema_version = 1\n[[verify.required]]\nchecks = [\"make\"]\n".to_owned(),
            "an entry naming no folder",
        ),
        (
            format!(
                "schema_version = 1\n[[verify.required]]\nfolder = \"{}\"\n",
                folder.display()
            ),
            "an entry naming no checks",
        ),
        (
            "schema_version = 1\n[verify]\nrequired = \"make\"\n".to_owned(),
            "a required that is no list of entries",
        ),
        (
            format!("{}[shell]\nmouse = 3\n", entry("[\"make\"]")),
            "a fault elsewhere in a file naming [verify]",
        ),
        (
            format!(
                "schema_version = 1\n[[verify.required]\nfolder = \"{}\"\n",
                folder.display()
            ),
            "a file naming [verify] that is not TOML",
        ),
    ] {
        lab.write("person/config.toml", &refused);
        let loaded = oath_runtime::instructions::load(&files);
        let refusal = loaded
            .refusal
            .as_ref()
            .unwrap_or_else(|| panic!("{why}: {refused:?} is refused"));
        assert!(
            refusal.message.contains("it names [verify]")
                && refusal
                    .message
                    .contains("would drop the required checks it holds"),
            "{why}: {}",
            refusal.message
        );
        assert!(!refusal.to_string().contains(CANARY), "{why}: {refusal}");
        let inspection = inspect(
            &sources(&lab),
            &Overrides::default(),
            HostDirectories::default(),
        );
        assert!(inspection.refuses_start(), "{why}");
    }
    // An unknown key names the nearest one it may mean.
    lab.write(
        "person/config.toml",
        &format!("{}chekcs = [\"make\"]\n", entry("[\"make\"]")),
    );
    let refusal = oath_runtime::instructions::load(&files).refusal.unwrap();
    assert_eq!(refusal.nearest.as_deref(), Some("checks"), "{refusal}");
}

// Failing closed: a file naming a table that only narrows, `[grants]`, `[turn]`
// or `[verify]`, never drops it for how it fails to read. One that is not
// UTF-8, one past the read bound, and one whose broken header is quoted each
// refuse a start naming the table; one that is there and cannot be read at all,
// or whose folder cannot be searched, refuses whatever it holds, since what it
// names cannot be told. A file past the bound that names none is still set
// aside alone.
#[test]
fn a_narrowing_file_that_cannot_be_read_as_written_still_refuses_a_start() {
    use std::os::unix::fs::PermissionsExt as _;
    let lab = Lab::new();
    let files = sources(&lab).config;
    let person = lab.dir.path().join("person/config.toml");
    let folder = lab.dir.path().join("project");
    let refusal_of = |bytes: &[u8]| {
        std::fs::create_dir_all(person.parent().unwrap()).unwrap();
        std::fs::write(&person, bytes).unwrap();
        oath_runtime::instructions::load(&files).refusal
    };
    let bound = usize::try_from(oath_runtime::instructions::MAX_CONFIG_FILE_BYTES).unwrap();
    for (table, body, quoted) in [
        (
            "grants",
            "[grants]\ndefault = [\"filesystem.read\"]\n".to_owned(),
            "[\"grants\".x]\nbroken =\n",
        ),
        (
            "turn",
            "[turn]\nmax_model_calls = 5\n".to_owned(),
            "['turn']\nbroken =\n",
        ),
        (
            "verify",
            format!(
                "[[verify.required]]\nfolder = \"{}\"\nchecks = [\"make\"]\n",
                folder.display()
            ),
            "[\"verify\".required]\nbroken =\n",
        ),
    ] {
        let valid = format!("schema_version = 1\n{body}");
        let names = format!("it names [{table}]");
        let mut latin = valid.clone().into_bytes();
        latin.extend(b"# caf\xe9\n");
        let big = format!("{valid}# {}\n", "x".repeat(bound));
        let quoted = format!("schema_version = 1\n{quoted}");
        for (why, bytes) in [
            ("not UTF-8", latin),
            ("past the read bound", big.into_bytes()),
            (
                "a quoted header in a file that is not TOML",
                quoted.into_bytes(),
            ),
        ] {
            let refusal = refusal_of(&bytes).unwrap_or_else(|| panic!("{table}, {why}: refused"));
            assert!(
                refusal.message.contains(&names),
                "{table}, {why}: {}",
                refusal.message
            );
        }
        // There, and unreadable: whatever it holds cannot be told.
        refusal_of(valid.as_bytes());
        std::fs::set_permissions(&person, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::read(&person).is_err() {
            let refusal = oath_runtime::instructions::load(&files)
                .refusal
                .unwrap_or_else(|| panic!("{table}, unreadable: refused"));
            assert!(
                refusal
                    .message
                    .contains("cannot tell whether it names [grants], [turn] or [verify]"),
                "{table}, unreadable: {}",
                refusal.message
            );
            assert!(
                inspect(
                    &sources(&lab),
                    &Overrides::default(),
                    HostDirectories::default()
                )
                .refuses_start(),
                "{table}, unreadable"
            );
        }
        std::fs::set_permissions(&person, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    // A folder that cannot be searched hides whether the file is there.
    let dir = person.parent().unwrap().to_owned();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::metadata(&person).is_err() {
        let refusal = oath_runtime::instructions::load(&files).refusal;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            refusal.is_some_and(|r| r.message.contains("cannot tell whether it names")),
            "an unsearchable folder refuses"
        );
    }
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    // Past the bound and naming none: set aside alone, as before.
    let plain = format!(
        "schema_version = 1\n[shell]\nmouse = false\n# {}\n",
        "x".repeat(bound)
    );
    assert!(refusal_of(plain.as_bytes()).is_none());
    // Past what the scan reads: what it names cannot be told.
    let huge = format!(
        "schema_version = 1\n# {}\n",
        "x".repeat(usize::try_from(oath_runtime::instructions::MAX_NARROWING_SCAN_BYTES).unwrap())
    );
    assert!(
        refusal_of(huge.as_bytes()).is_some_and(|r| r.message.contains("cannot tell")),
        "a file too large to scan refuses"
    );
}
