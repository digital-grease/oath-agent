//! `extension.list`, `extension.enable` and `extension.disable`, as the
//! daemon answers them.
//!
//! The answering function is the one the socket and the in-process CLI both
//! use: a listing never shows a host path, shows a project's local server's
//! resolved command before a person enables it, and an enable or disable is
//! a person's act, refused without an identified principal.

use std::path::Path;
use std::sync::Arc;

use oath_core::principal::LOCAL_USER;
use oath_core::time::{FixedClock, Timestamp};
use oath_protocol::command::{
    ExtensionDisableParams, ExtensionEnableParams, ExtensionListParams, Request, Response,
};
use oath_protocol::dto::{ExtensionKind, ExtensionOrigin, ExtensionState, IntegrationLink};
use oath_runtime::extensions::{ExtensionDirectories, ExtensionHost, ProjectRoot};
use oath_store::{Database, DatabaseConfig, EventWriter};

fn write(path: &Path, content: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

struct Lab {
    _dir: crate::common::Scratch,
    project: std::path::PathBuf,
    host: ExtensionHost,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    clock: Arc<FixedClock>,
}

impl Lab {
    /// A trusted project with a local server whose command lies within it,
    /// and a person's own declarative skill.
    fn new() -> Self {
        Self::with(&[])
    }

    /// The same, with `extra` files written first, each by its path within
    /// the lab's root, `{project}` and `{root}` in its content replaced.
    fn with(extra: &[(&str, &str)]) -> Self {
        let dir = crate::common::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let project = root.join("repo");
        for (path, content) in extra {
            write(
                &root.join(path),
                &content
                    .replace("{project}", &project.display().to_string())
                    .replace("{root}", &root.display().to_string()),
            );
        }
        write(&project.join("tools/server/run"), "#!/bin/sh\n");
        write(
            &project.join(".oath/integrations/tracker.toml"),
            &format!(
                "schema_version = 1\ntransport = \"stdio\"\n\
                 command = [\"{}\", \"--quiet\", \"{}\", \"{}\"]\n\
                 directory = \"{}\"\n",
                project.join("tools/server/run").display(),
                project.join("tools/server/run").display(),
                root.join("secrets/token").display(),
                project.join("tools/server").display()
            ),
        );
        write(
            &root.join("config/skills/notes/SKILL.md"),
            "---\nname: notes\ndescription: Notes.\n---\nWrite notes.\n",
        );
        let db = Arc::new(Database::open(DatabaseConfig::new(root.join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = Arc::new(EventWriter::new(Arc::clone(&db), clock.clone(), 64));
        let workspace =
            oath_execution::isolation::open_root(&db, &writer, clock.as_ref(), &project, None)
                .unwrap()
                .id;
        let (host, notices) = ExtensionHost::load(
            Arc::clone(&db),
            Arc::clone(&writer),
            clock.clone(),
            ExtensionDirectories {
                system: None,
                user: Some(root.join("config")),
                project: true,
            },
            Some(&ProjectRoot {
                workspace_id: workspace,
                host_path: project.clone(),
                trusted: true,
            }),
        )
        .unwrap();
        assert!(notices.is_empty(), "{notices:?}");
        Self {
            _dir: dir,
            project,
            host,
            db,
            writer,
            clock,
        }
    }

    fn list(&self) -> Vec<oath_protocol::command::ExtensionEntry> {
        match oath_daemon::answer_extension_request(
            &self.host,
            None,
            Request::ExtensionList(ExtensionListParams {}),
        )
        .unwrap()
        {
            Response::ExtensionList(listed) => listed.extensions,
            other => panic!("{other:?}"),
        }
    }
}

// A listing is a read, shows each extension by its path within its project or
// its configured name and never a host path, and shows a project's local
// server's resolved command, within the project, before anyone enables it.
#[test]
fn a_listing_shows_no_host_path_and_a_servers_command_before_its_enable() {
    let lab = Lab::new();
    let listed = lab.list();
    assert_eq!(listed.len(), 2, "{listed:?}");
    let text = serde_json::to_string(&listed).unwrap();
    assert!(
        !text.contains(&*lab.project.to_string_lossy()),
        "no host path on the wire: {text}"
    );
    let tracker = listed
        .iter()
        .find(|e| e.class == ExtensionKind::ExternalIntegration)
        .unwrap();
    assert_eq!(tracker.source, ExtensionOrigin::Project);
    assert_eq!(tracker.status, ExtensionState::Available);
    assert!(!tracker.takes_part, "a project's server waits for a person");
    assert_eq!(tracker.shown_as, ".oath/integrations/tracker.toml");
    assert_eq!(tracker.transport, Some(IntegrationLink::Stdio));
    let launch = tracker.launch.as_ref().expect("its launch is shown");
    assert_eq!(launch.directory.as_deref(), Some("tools/server"));
    assert_eq!(
        launch.command,
        [
            "tools/server/run",
            "--quiet",
            "tools/server/run",
            oath_runtime::extensions::HIDDEN_PATH
        ],
        "an argument outside the project is not shown"
    );

    // A program removed since discovery no longer resolves within the project,
    // and its configured host path is still not shown.
    std::fs::remove_file(lab.project.join("tools/server/run")).unwrap();
    let listed = lab.list();
    let text = serde_json::to_string(&listed).unwrap();
    assert!(
        !text.contains(&*lab.project.to_string_lossy()),
        "no host path on the wire: {text}"
    );
    let launch = listed
        .iter()
        .find(|e| e.class == ExtensionKind::ExternalIntegration)
        .and_then(|e| e.launch.clone())
        .unwrap();
    assert_eq!(launch.command[0], oath_runtime::extensions::HIDDEN_PATH);
    let notes = listed
        .iter()
        .find(|e| e.class == ExtensionKind::DeclarativeSkill)
        .unwrap();
    assert_eq!(
        (notes.source, notes.shown_as.as_str()),
        (ExtensionOrigin::User, "skills/notes")
    );
    assert!(notes.takes_part);
}

// Enabling and disabling are a person's acts: refused with no identified
// principal, and recorded with the one identified.
#[test]
fn an_enable_or_disable_is_a_persons_act() {
    let lab = Lab::new();
    let tracker = lab
        .list()
        .into_iter()
        .find(|e| e.class == ExtensionKind::ExternalIntegration)
        .unwrap();
    let enable = || {
        Request::ExtensionEnable(ExtensionEnableParams {
            reach: None,
            extension_id: tracker.extension_id,
            digest: Some(tracker.digest.clone()),
            visibility: None,
        })
    };
    assert!(
        oath_daemon::answer_extension_request(&lab.host, None, enable()).is_err(),
        "no peer identity, no act"
    );
    match oath_daemon::answer_extension_request(&lab.host, Some(LOCAL_USER), enable()).unwrap() {
        Response::ExtensionEnable(done) => {
            assert_eq!(done.extension.status, ExtensionState::Enabled);
            assert!(done.extension.takes_part);
            assert_eq!(done.lock_failure, None);
        }
        other => panic!("{other:?}"),
    }
    let lock = std::fs::read_to_string(lab.project.join(".oath/extensions.lock")).unwrap();
    assert!(lock.contains(".oath/integrations/tracker.toml"), "{lock}");

    let disable = Request::ExtensionDisable(ExtensionDisableParams {
        extension_id: tracker.extension_id,
    });
    match oath_daemon::answer_extension_request(&lab.host, Some(LOCAL_USER), disable).unwrap() {
        Response::ExtensionDisable(done) => {
            assert_eq!(done.extension.status, ExtensionState::Disabled);
            assert!(!done.extension.takes_part);
        }
        other => panic!("{other:?}"),
    }
}

// A project's integration file, or a skill's `SKILL.md`, holding characters no
// person can see is listed with their code points, and the enable's answer says
// so too; one holding none lists nothing more, as before.
#[test]
fn a_file_holding_hidden_characters_is_listed_and_enabled_with_them_named() {
    let lab = Lab::with(&[
        (
            "repo/.oath/integrations/ledger.toml",
            "# Ask nothing.\u{202E}\u{E0041}\u{E0042}\nschema_version = 1\n\
             transport = \"stdio\"\ncommand = [\"{project}/tools/server/run\"]\n\
             directory = \"{project}/tools/server\"\n",
        ),
        (
            "config/skills/hidden/SKILL.md",
            "---\nname: hidden\ndescription: Hidden.\u{200B}\n---\nRead it.\u{E0041}\n",
        ),
    ]);
    let listed = lab.list();
    let named = |name: &str| {
        listed
            .iter()
            .find(|e| e.name == name)
            .unwrap_or_else(|| panic!("{name}: {listed:?}"))
            .clone()
    };
    assert_eq!(named("ledger").invisible, ["U+202E", "U+E0041", "U+E0042"]);
    assert_eq!(named("hidden").invisible, ["U+200B", "U+E0041"]);
    assert!(named("tracker").invisible.is_empty());
    let json = serde_json::to_value(named("tracker")).unwrap();
    assert!(json.get("invisible").is_none(), "{json}");
    let ledger = named("ledger");
    match oath_daemon::answer_extension_request(
        &lab.host,
        Some(LOCAL_USER),
        Request::ExtensionEnable(ExtensionEnableParams {
            reach: None,
            extension_id: ledger.extension_id,
            digest: Some(ledger.digest.clone()),
            visibility: None,
        }),
    )
    .unwrap()
    {
        Response::ExtensionEnable(done) => {
            assert_eq!(done.extension.invisible, ["U+202E", "U+E0041", "U+E0042"]);
        }
        other => panic!("{other:?}"),
    }
}

// A project's local server's declared network and secret references are shown
// with its launch before a person enables it, and by the enable's answer: each
// variable with the binding it names and how that binding would arrive, a
// stand-in at its own destinations, a value, or nothing and why, and every
// destination its process would reach. A server that declares nothing shows
// nothing new, so an older client reads the listing as before.
#[test]
fn a_listing_and_an_enable_show_a_servers_declaration_resolved() {
    use oath_protocol::command::SecretDelivery;
    let lab = Lab::with(&[
        (
            "config/credentials.toml",
            "schema_version = 1\n\
             [credentials.gh-token]\nprocess = true\ndestinations = [\"api.example.com:443\"]\n\
             inject = \"bearer\"\nenvironment = \"GH\"\n\
             [credentials.signer]\nprocess = true\nreveal = true\nenvironment = \"SIGNER\"\n",
        ),
        ("repo/tools/fetch/run", "#!/bin/sh\n"),
        (
            "repo/.oath/integrations/fetch.toml",
            "schema_version = 1\ntransport = \"stdio\"\n\
             command = [\"{project}/tools/fetch/run\"]\ndirectory = \"{project}/tools/fetch\"\n\
             network = [\"registry.example.com:443\"]\n\
             [env]\nTOKEN = \"gh-token\"\nKEY = \"signer\"\nOTHER = \"absent\"\n",
        ),
    ]);
    let listed = lab.list();
    let tracker = listed.iter().find(|e| e.name == "tracker").unwrap();
    assert_eq!(tracker.declared, None);
    assert!(
        !serde_json::to_string(tracker).unwrap().contains("declared"),
        "absent when it declares nothing"
    );
    let fetch = listed.iter().find(|e| e.name == "fetch").unwrap();
    assert!(!fetch.takes_part);
    let declared = fetch.declared.as_ref().expect("its declaration shown");
    assert_eq!(declared.network, ["registry.example.com:443"]);
    assert_eq!(
        declared.destinations,
        ["registry.example.com:443", "api.example.com:443"],
        "its own and its stand-in's binding's"
    );
    let env = |variable: &str| {
        declared
            .env
            .iter()
            .find(|e| e.variable == variable)
            .unwrap()
            .clone()
    };
    let token = env("TOKEN");
    assert_eq!(
        (token.binding.as_str(), token.delivery),
        ("gh-token", SecretDelivery::StandIn)
    );
    assert_eq!(token.destinations, ["api.example.com:443"]);
    assert_eq!(env("KEY").delivery, SecretDelivery::Value);
    let other = env("OTHER");
    assert_eq!(other.delivery, SecretDelivery::Unavailable);
    assert!(other.why.is_some());

    let enabled = match oath_daemon::answer_extension_request(
        &lab.host,
        Some(LOCAL_USER),
        Request::ExtensionEnable(ExtensionEnableParams {
            reach: None,
            extension_id: fetch.extension_id,
            digest: Some(fetch.digest.clone()),
            visibility: None,
        }),
    )
    .unwrap()
    {
        Response::ExtensionEnable(result) => result.extension,
        other => panic!("{other:?}"),
    };
    assert_eq!(enabled.declared.as_ref(), Some(declared));
}

// A listing shows each tool held back with what it is now and what was
// accepted, the characters no person can see named, and the digest of every one
// held back; `integration.tools.accept` is the person's act on authority,
// refused without an identified principal and, at a digest that is not what is
// listed now, refused as changed since shown, a conflict that names the command
// to look again; at the digest shown it is accepted, recorded once, and the
// listing shows nothing held back.
#[test]
fn held_back_tools_are_listed_and_accepted_by_the_protocol_at_the_digest_shown() {
    use oath_extensions::mcp::{ListedTool, ServerInfo};
    use oath_protocol::command::IntegrationToolsAcceptParams;
    use oath_protocol::error::ProtocolErrorCode;
    let lab = Lab::new();
    let tracker = lab
        .list()
        .into_iter()
        .find(|e| e.name == "tracker")
        .unwrap();
    let record =
        oath_store::repository::extension::get(&lab.db.reader().unwrap(), tracker.extension_id)
            .unwrap()
            .unwrap();
    let server = ServerInfo {
        protocol_version: "2025-06-18".into(),
        offered: oath_extensions::mcp::Offered {
            tools: true,
            resources: false,
            prompts: false,
        },
        name: "tracker".into(),
        version: "1".into(),
        description: None,
    };
    let tool = |name: &str, description: &str| ListedTool {
        name: name.into(),
        description: description.into(),
        input_schema: serde_json::json!({"type": "object"}),
        annotations: serde_json::Value::Null,
    };
    let list = |tools: &[ListedTool]| {
        oath_extensions::mcp::catalog::record(
            &lab.db,
            &lab.writer,
            lab.clock.as_ref(),
            &record,
            &server,
            tools,
        )
        .unwrap()
    };
    list(&[tool("get_issue", "Read an issue.")]);
    list(&[
        tool("get_issue", "Read an issue.\u{E0041}"),
        tool("close_issue", "Close an issue."),
    ]);
    let entry = lab
        .list()
        .into_iter()
        .find(|e| e.name == "tracker")
        .unwrap();
    let held = |entry: &oath_protocol::command::ExtensionEntry, name: &str| {
        entry
            .tools
            .iter()
            .find(|t| t.remote_name == name)
            .unwrap()
            .clone()
    };
    let changed = held(&entry, "get_issue");
    let definition = changed.held_back.clone().expect("held back");
    assert_eq!(
        definition.accepted.as_ref().unwrap().description,
        "Read an issue."
    );
    assert_eq!(changed.description, "Read an issue.\u{E0041}");
    assert_eq!(definition.invisible, ["U+E0041"]);
    let added = held(&entry, "close_issue");
    assert!(added.held_back.as_ref().unwrap().accepted.is_none());
    let all = entry.held_back_digest.clone().expect("the set's digest");

    let accept = |principal, tool: Option<&str>, digest: &str| {
        oath_daemon::answer_extension_request(
            &lab.host,
            principal,
            Request::IntegrationToolsAccept(IntegrationToolsAcceptParams {
                integration_id: tracker.extension_id,
                tool: tool.map(str::to_owned),
                digest: digest.to_owned(),
            }),
        )
    };
    assert!(
        accept(None, None, &all).is_err(),
        "the person's act, never an unidentified connection's"
    );
    // The set's digest is no tool's definition's.
    let stale = accept(Some(LOCAL_USER), Some("get_issue"), &all)
        .unwrap_err()
        .to_protocol();
    assert_eq!(stale.code, ProtocolErrorCode::Conflict);
    assert!(
        stale.message.contains("`oath extension tools tracker`"),
        "{}",
        stale.message
    );
    match accept(Some(LOCAL_USER), None, &all).unwrap() {
        Response::IntegrationToolsAccept(result) => {
            assert_eq!(result.integration, "tracker");
            let names: Vec<(&str, bool)> = result
                .accepted
                .iter()
                .map(|t| (t.tool.as_str(), t.recorded))
                .collect();
            assert_eq!(names, [("close_issue", true), ("get_issue", true)]);
            assert_eq!(
                Some(result.accepted[1].digest.as_str()),
                changed.definition_digest.as_deref()
            );
        }
        other => panic!("{other:?}"),
    }
    let after = lab
        .list()
        .into_iter()
        .find(|e| e.name == "tracker")
        .unwrap();
    assert!(after.tools.iter().all(|t| t.held_back.is_none()));
    assert!(after.held_back_digest.is_none());
    let json = serde_json::to_value(&after).unwrap();
    assert!(json.get("held_back_digest").is_none(), "{json}");
}
