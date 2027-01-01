//! What a person's files say is held as the host starts, and again at their word alone.
//!
//! An edit beside a running host changes nothing in it, whichever file it is of and whatever
//! folder is opened next; told to read the files again it holds all of them at once, or, where
//! one would refuse a start, none.

use std::path::PathBuf;
use std::sync::Arc;

use oath_core::ids::SessionId;
use oath_core::session::LoopOutcome;
use oath_core::time::{FixedClock, Timestamp};
use oath_runtime::extensions::ExtensionDirectories;
use oath_runtime::instructions::ConfigFiles;
use oath_runtime::policy_files::PolicyDirectories;
use oath_runtime::profiles::ProfileDirectories;
use oath_runtime::session::InitialTask;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, RuntimeError,
    SessionRuntime, ToolchainConfig,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::policy;
use oath_store::{Database, DatabaseConfig, EventWriter};
use serde_json::json;

struct Lab {
    dir: crate::scratch::Scratch,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    clock: Arc<FixedClock>,
}

impl Lab {
    fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        for sub in [
            "one",
            "two",
            "config/policies",
            "config/profiles",
            "tools/bin",
        ] {
            std::fs::create_dir_all(dir.path().join(sub)).unwrap();
        }
        let db =
            Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = Arc::new(EventWriter::new(Arc::clone(&db), clock.clone(), 64));
        let lab = Self {
            dir,
            db,
            writer,
            clock,
        };
        lab.write("config/config.toml", "schema_version = 1\n");
        lab.serve(&["first"]);
        lab
    }

    fn path(&self, sub: &str) -> PathBuf {
        self.dir.path().join(sub)
    }

    fn write(&self, sub: &str, text: &str) {
        std::fs::write(self.path(sub), text).unwrap();
    }

    /// Have `models.toml` declare a deployment for each of `names`, which answers with its name;
    /// the last is preferred.
    fn serve(&self, names: &[&str]) {
        let mut text = String::from("schema_version = 1\n");
        for (at, name) in names.iter().enumerate() {
            let script = self.path(&format!("{name}.json"));
            let turn = json!({ "kind": "RESPOND", "finish_reason": "STOP",
                               "items": [{ "kind": "ASSISTANT_TEXT", "text": name }] });
            std::fs::write(&script, json!({ "turns": vec![turn; 8] }).to_string()).unwrap();
            text.push_str(&format!(
                "\n[models.{name}]\nfamily = \"scripted\"\nversion = \"1\"\n\
                 context_limit = 128000\noutput_limit = 8192\ntools = true\n\
                 quality = {{ AGENT_FOREGROUND = {} }}\n\n[deployments.{name}]\n\
                 model = \"{name}\"\nprovider = \"scripted\"\nscript = \"{}\"\n",
                10 + at * 80,
                script.display()
            ));
        }
        self.write("config/models.toml", &text);
    }

    fn host(&self) -> InProcessSessionRuntime {
        let files = ConfigFiles {
            system: None,
            user: Some(self.path("config/config.toml")),
        };
        let loaded = oath_runtime::instructions::load(&files);
        let config = RuntimeConfig::new(self.path("one"), ModelSource::Configured)
            .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
            .with_state_dir(self.path("data"))
            .with_extension_directories(ExtensionDirectories {
                system: None,
                user: Some(self.path("config")),
                project: false,
            })
            .with_policy_directories(PolicyDirectories {
                system: None,
                user: Some(self.path("config/policies")),
                project: true,
            })
            .with_profile_directories(ProfileDirectories {
                system: None,
                user: Some(self.path("config/profiles")),
                project: false,
            })
            .with_toolchain(ToolchainConfig {
                home: Some(self.dir.path().to_path_buf()),
                ..Default::default()
            })
            .with_harness_files(
                oath_runtime::harness::HarnessDirectories {
                    system: None,
                    user: Some(self.path("config/harness.toml")),
                },
                oath_core::harness::HarnessPolicy::BUILTIN,
            )
            .with_config_files(files, &loaded)
            .unwrap();
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(
                self.path("artifacts"),
                Arc::clone(&self.db),
                self.clock.clone(),
            )
            .unwrap(),
        );
        InProcessSessionRuntime::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            artifacts,
            self.clock.clone(),
            config,
        )
        .unwrap()
    }

    /// The capabilities the person's own rules in force speak of.
    fn rules(&self) -> Vec<String> {
        policy::list_file_rules_in_force(&self.db.reader().unwrap())
            .unwrap()
            .into_iter()
            .map(|rule| format!("{:?} {:?}", rule.effect, rule.matcher))
            .collect()
    }
}

async fn in_folder(host: &InProcessSessionRuntime, folder: PathBuf) -> SessionId {
    host.create_session_in(None, InitialTask::new("work"), Some(folder))
        .await
        .unwrap()
}

async fn answer(host: &InProcessSessionRuntime, session: SessionId) -> String {
    let turn = host
        .prompt(session, "who are you?", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        turn.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        turn.failure
    );
    turn.assistant_message.unwrap()
}

const RULE: &str = "schema_version = 1\n[[rule]]\neffect = \"allow\"\n\
                    capability = \"process.exec\"\n";

// A rule, a profile and a server written beside a running host are nobody's until its person
// says so: opening another folder reads that folder's own files, and none of theirs.
#[tokio::test]
async fn opening_another_folder_takes_up_nothing_of_the_persons_own() {
    let lab = Lab::new();
    let host = lab.host();
    let session = in_folder(&host, lab.path("one")).await;
    assert_eq!(answer(&host, session).await, "first");
    assert!(lab.rules().is_empty());

    lab.write("config/policies/mine.toml", RULE);
    lab.write(
        "config/profiles/critic.toml",
        "schema_version = 1\nname = \"critic\"\nversion = 1\ndescription = \"finds fault\"\n\
         epistemic_role = \"VERIFIER\"\n",
    );
    lab.serve(&["first", "second"]);
    std::fs::create_dir_all(lab.path("two/.oath/policies")).unwrap();
    lab.write(
        "two/.oath/policies/theirs.toml",
        "schema_version = 1\n[[rule]]\neffect = \"deny\"\ncapability = \"network.connect\"\n",
    );
    let other = in_folder(&host, lab.path("two")).await;
    assert_eq!(answer(&host, other).await, "first", "and no other model");
    let rules = lab.rules();
    assert_eq!(rules.len(), 1, "the folder's own is read: {rules:?}");
    assert!(rules[0].contains("network.connect"), "{rules:?}");

    // Told to, it holds them all, in the folders it had opened too.
    host.take_files().unwrap();
    let rules = lab.rules().join("\n");
    assert!(
        rules.contains("process.exec") && rules.contains("network.connect"),
        "{rules}"
    );
    assert_eq!(answer(&host, session).await, "second");
    // And a rule taken out of its file is out of force by the same word, and no sooner.
    std::fs::remove_file(lab.path("config/policies/mine.toml")).unwrap();
    in_folder(&host, lab.path("two")).await;
    assert!(lab.rules().join("\n").contains("process.exec"));
    host.take_files().unwrap();
    assert!(!lab.rules().join("\n").contains("process.exec"));
}

// Every setting of `config.toml` that a host acts by is held in one place, and holds from the
// next thing it does.
#[tokio::test]
async fn each_setting_is_held_as_the_files_say_once_they_are_read_again() {
    let lab = Lab::new();
    let host = lab.host();
    let before = host.held().now();
    assert_eq!(before.limits.max_tool_calls, None);
    lab.write(
        "config/config.toml",
        &format!(
            "schema_version = 1\n[instructions]\ncompatible = [\"CLAUDE.md\"]\n\
             [undo]\nkeep_turns = 7\n[memory]\nidle_consolidation_minutes = 0\n\
             [grants]\ndefault = [\"filesystem.read\"]\n\
             [shell]\nopen = [\"{0}/open-it\", \"{{path}}\"]\n\
             [sandbox]\ntoolchains = [\"{0}/tools\"]\n[python]\nmax_kernels = 9\n\
             [notify]\nbell = true\ncommand = [\"{0}/ring/ring\"]\n[search]\nsearches = 5\n\
             [browser]\nmax = 2\nidle_minutes = 3\n\
             [turn]\nmax_tool_calls = 11\nmax_waiting_minutes = 4\nreasoning = \"high\"\n\
             [turn.unattended]\nmax_tool_calls = 5\n\
             [[verify.required]]\nfolder = \"{0}/one\"\nchecks = [\"make check\"]\n",
            lab.dir.path().display()
        ),
    );
    assert_eq!(host.held().now().kernels, before.kernels, "not by itself");
    assert_eq!(host.take_files().unwrap(), Vec::<String>::new());

    let now = host.held().now();
    assert_eq!(now.limits.max_tool_calls, Some(11));
    assert!(now.limits_from_settings);
    assert_eq!(now.unattended_limits.max_tool_calls, Some(5));
    assert_eq!(
        now.retry_timing.patience,
        Some(std::time::Duration::from_secs(240))
    );
    assert_eq!(
        now.reasoning,
        Some(oath_core::inference::ReasoningIntensity::High)
    );
    assert_eq!(now.kernels.max_live, 9);
    assert_eq!(now.idle_consolidation, None);
    assert_eq!(now.undo.as_ref().unwrap().keep_turns, 7);
    assert_eq!(now.search.searches, 5);
    assert_eq!((now.browser.max, now.browser.idle.as_secs()), (2, 180));
    assert!(now.notify.bell);
    assert_eq!(now.granted.len(), 1);
    assert_eq!(now.instruction_names.compatible(), ["CLAUDE.md"]);
    let checked = now
        .required_checks
        .for_folder(&std::fs::canonicalize(lab.path("one")).unwrap());
    assert_eq!(checked, ["make check"]);
    // Another file beside it, held the same way.
    assert_eq!(now.harness, before.harness);
    lab.write(
        "config/harness.toml",
        "schema_version = 1\nversion = 2\n[tools]\nmax_selected_tools = 7\nsearch_results = 6\n\
         selected_order = \"FIRST_SELECTED_FIRST\"\n",
    );
    assert_eq!(host.take_files().unwrap(), Vec::<String>::new());
    assert_eq!(host.held().now().harness.tools.max_selected_tools, 7);
    // No session works beside what is run for its person, from now on.
    std::fs::create_dir_all(lab.path("ring")).unwrap();
    let refused = host.roots().refusal(&lab.path("ring")).unwrap();
    assert!(refused.contains("[notify] command"), "{refused}");
    // What one part read before stands for it.
    assert_eq!(before.limits.max_tool_calls, None);
    // Back to nothing said, it is as it began.
    lab.write("config/config.toml", "schema_version = 1\n");
    host.take_files().unwrap();
    let again = host.held().now();
    assert_eq!(again.limits, before.limits);
    assert_eq!(again.kernels, before.kernels);
    assert_eq!(again.retry_timing.patience, before.retry_timing.patience);
    assert_eq!(again.granted, before.granted);
    assert_eq!(host.roots().refusal(&lab.path("ring")), None);
}

// A file that would refuse a start changes nothing, of itself or of any other, and says its line.
#[tokio::test]
async fn a_file_that_is_not_read_leaves_everything_as_it_was() {
    let lab = Lab::new();
    let host = lab.host();
    let session = in_folder(&host, lab.path("one")).await;
    for (file, broken, says) in [
        (
            "config/config.toml",
            "schema_version = 1\n[turn]\nmax_tool_calls = 0\n",
            "max_tool_calls",
        ),
        (
            "config/models.toml",
            "schema_version = 1\n[models.x]\n",
            "models.x",
        ),
        (
            "config/policies/mine.toml",
            "schema_version = 1\nrule = 3\n",
            "rule",
        ),
        // Two a start would go on without, by the defaults.
        (
            "config/config.toml",
            "schema_version = 1\n[python]\nmax_kernels = \"9\"\n",
            "max_kernels",
        ),
        (
            "config/harness.toml",
            "schema_version = 1\n[tools]\n",
            "tools",
        ),
    ] {
        let was = std::fs::read_to_string(lab.path(file)).ok();
        let settings = "schema_version = 1\n[python]\nmax_kernels = 9\n";
        if file != "config/config.toml" {
            lab.write("config/config.toml", settings);
        }
        lab.write(file, broken);
        let RuntimeError::Configuration(why) = host.take_files().unwrap_err() else {
            panic!("{file}");
        };
        assert!(why.contains(says), "{file}: {why}");
        assert_ne!(host.held().now().kernels.max_live, 9, "{file}");
        assert_eq!(answer(&host, session).await, "first");
        match was {
            Some(text) => lab.write(file, &text),
            None => std::fs::remove_file(lab.path(file)).unwrap(),
        }
        lab.write("config/config.toml", "schema_version = 1\n");
    }
    host.take_files().unwrap();
    // One found wrong only as it is built puts back what was taken up before it.
    lab.write("config/policies/mine.toml", RULE);
    std::fs::remove_file(lab.path("first.json")).unwrap();
    let why = host.take_files().unwrap_err().to_string();
    assert!(why.contains("first"), "{why}");
    assert!(lab.rules().is_empty(), "{:?}", lab.rules());
    // A host of no files has none to read.
    let config = RuntimeConfig::new(
        lab.path("one"),
        ModelSource::Scripted {
            script: "{\"turns\": []}".to_owned(),
        },
    );
    assert!(config.config_files.is_none());
}

// A file of the configuration kept in a folder an agent works in, a link leading to it, is kept
// from every agent there as the host knows its own folders; the folder is opened as any other,
// and one the configuration is wholly linked to is not.
#[tokio::test]
async fn a_configuration_kept_in_a_folder_worked_in_is_kept_from_its_agents() {
    let lab = Lab::new();
    std::fs::create_dir_all(lab.path("two/profiles")).unwrap();
    std::fs::rename(lab.path("config/config.toml"), lab.path("two/mine.toml")).unwrap();
    std::os::unix::fs::symlink(lab.path("two/mine.toml"), lab.path("config/config.toml")).unwrap();
    let host = lab.host();
    let (root, _) = host.roots().open(&lab.path("two"), None).unwrap();
    let kept = |path: &str| {
        host.roots()
            .directories()
            .classified(root.workspace.id)
            .is_configuration(path)
    };
    assert!(kept("mine.toml") && !kept("notes.md") && !kept("profiles/x.toml"));
    // One linked while the host runs is kept at once.
    std::fs::remove_dir(lab.path("config/profiles")).unwrap();
    std::os::unix::fs::symlink(lab.path("two/profiles"), lab.path("config/profiles")).unwrap();
    assert!(kept("profiles/x.toml"));
    let refused = host.roots().refusal(&lab.path("two/profiles")).unwrap();
    assert!(
        refused.contains("profile") || refused.contains("configuration"),
        "{refused}"
    );
    // It is read through its link, and stays one.
    lab.write(
        "two/mine.toml",
        "schema_version = 1\n[python]\nmax_kernels = 9\n",
    );
    host.take_files().unwrap();
    assert_eq!(host.held().now().kernels.max_live, 9);
    assert!(lab.path("config/config.toml").is_symlink());
}

// The whole configuration kept in a folder of dotfiles, a link leading to it: a session opens in
// the folder that holds it, which is kept from its agents whole, and in it none does.
#[tokio::test]
async fn a_session_opens_in_the_folder_that_holds_a_wholly_linked_configuration() {
    let lab = Lab::new();
    std::fs::rename(lab.path("config"), lab.path("two/oath")).unwrap();
    std::os::unix::fs::symlink(lab.path("two/oath"), lab.path("config")).unwrap();
    let host = lab.host();
    let session = in_folder(&host, lab.path("two")).await;
    assert_eq!(answer(&host, session).await, "first");
    let (root, _) = host.roots().open(&lab.path("two"), None).unwrap();
    let kept = host.roots().directories().classified(root.workspace.id);
    assert!(kept.is_configuration("oath/policies/any.toml") && !kept.is_configuration("vimrc"));
    for within in ["two/oath", "two/oath/profiles"] {
        assert!(
            host.roots().refusal(&lab.path(within)).is_some(),
            "{within}"
        );
    }
    lab.write(
        "config/config.toml",
        "schema_version = 1\n[python]\nmax_kernels = 9\n",
    );
    host.take_files().unwrap();
    assert_eq!(host.held().now().kernels.max_live, 9);
}
