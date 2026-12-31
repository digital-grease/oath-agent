//! Policy rules read from files.
//!
//! The acceptance criterion first: a project's policy file can deny but not
//! allow until its root is trusted. Around it, what makes stored file rules
//! trustworthy as citations: an unchanged file records nothing, a removed rule
//! is withdrawn and stops deciding, a trust change re-records, and another
//! root's rules are not this load's to withdraw. And the refusals: a broken
//! file stops the host rather than half-loading, and says where without
//! quoting a repository's text.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use oath_core::capability::{PolicyEffect, PolicyLayer, PolicyScope, PolicySubject, PolicyTarget};
use oath_core::event::{DomainEvent, NewEvent, StreamRef, WorkspaceTrustGranted};
use oath_core::principal::{LOCAL_USER, Principal, PrincipalKind, PrincipalStatus};
use oath_core::time::{Clock, FixedClock, Timestamp};
use oath_core::workspace::{Workspace, WorkspaceTrust, WorkspaceTrustSubject};
use oath_execution::{PolicyVerdict, evaluate};
use oath_runtime::RuntimeError;
use oath_runtime::policy_files::{PolicyDirectories, PolicyLoadReport, load};
use oath_store::repository::policy;
use oath_store::{Database, DatabaseConfig, EventWriter, StateMutation};

struct Lab {
    dir: crate::scratch::Scratch,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    clock: Arc<FixedClock>,
}

impl Lab {
    fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        let db =
            Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = Arc::new(EventWriter::new(Arc::clone(&db), clock.clone(), 64));
        for sub in [
            "system",
            "user",
            "project/.oath/policies",
            "other/.oath/policies",
            &format!("{DEEP_PROJECT}/.oath/policies"),
        ] {
            std::fs::create_dir_all(dir.path().join(sub)).unwrap();
        }
        Self {
            dir,
            db,
            writer,
            clock,
        }
    }

    fn path(&self, sub: &str) -> PathBuf {
        self.dir.path().join(sub)
    }

    fn write(&self, sub: &str, text: &str) {
        std::fs::write(self.path(sub), text).unwrap();
    }

    fn root(&self, sub: &str) -> Workspace {
        oath_execution::isolation::open_root(
            &self.db,
            &self.writer,
            self.clock.as_ref(),
            &self.path(sub),
            None,
        )
        .unwrap()
    }

    fn directories(&self) -> PolicyDirectories {
        PolicyDirectories {
            system: Some(self.path("system")),
            user: Some(self.path("user")),
            project: true,
        }
    }

    fn load(&self, root: &Workspace) -> Result<PolicyLoadReport, RuntimeError> {
        load(
            &self.db,
            &self.writer,
            self.clock.as_ref(),
            root,
            &self.directories(),
            None,
        )
    }

    fn trust(&self, root: &Workspace) {
        let principal = Principal {
            id: LOCAL_USER,
            kind: PrincipalKind::User,
            display_name: None,
            tenant_scope: None,
            status: PrincipalStatus::Active,
            created_at: self.clock.now(),
        };
        let record = WorkspaceTrust {
            id: self.writer.ids().next(),
            subject: WorkspaceTrustSubject::repository_path(root.host_path.clone().unwrap())
                .unwrap(),
            granted_by: LOCAL_USER,
            granted_at: self.clock.now(),
            revoked_at: None,
        };
        self.writer
            .commit(
                NewEvent::builder(
                    StreamRef::system(),
                    self.clock.now(),
                    DomainEvent::WorkspaceTrustGranted(WorkspaceTrustGranted::from(&record)),
                )
                .build(),
                vec![
                    StateMutation::InsertPrincipal(Box::new(principal)),
                    StateMutation::InsertWorkspaceTrust(Box::new(record)),
                ],
            )
            .unwrap();
    }

    /// The merge's verdict on `capability` in `root`, over every stored rule.
    fn verdict(&self, root: &Workspace, capability: &str) -> PolicyVerdict {
        let capability = capability.parse().unwrap();
        let rules = policy::list_for_capability(&self.db.reader().unwrap(), &capability).unwrap();
        evaluate(
            &rules,
            &PolicySubject {
                principal_id: LOCAL_USER,
                session_id: None,
                task_id: None,
                workspace_id: Some(root.id),
                target: PolicyTarget::Capability {
                    capability: &capability,
                    resource_scope: &oath_core::capability::ResourceScope::Workspace {
                        workspace_id: root.id,
                    },
                },
            },
        )
        .verdict
    }

    fn in_force(&self) -> Vec<oath_core::capability::PolicyRule> {
        policy::list_file_rules_in_force(&self.db.reader().unwrap()).unwrap()
    }
}

const DENY_NETWORK_ALLOW_EXEC: &str = r#"
schema_version = 1

[[rule]]
effect = "deny"
capability = "network.connect"

[[rule]]
effect = "allow"
capability = "process.exec"
"#;

#[test]
fn a_project_file_can_deny_but_not_allow_until_its_root_is_trusted() {
    // A project's policy file can deny but not allow until its root is
    // trusted.
    let lab = Lab::new();
    lab.write(
        "project/.oath/policies/project.toml",
        DENY_NETWORK_ALLOW_EXEC,
    );
    let root = lab.root("project");
    lab.load(&root).unwrap();
    assert!(matches!(
        lab.verdict(&root, "network.connect"),
        PolicyVerdict::Deny { .. }
    ));
    assert!(
        !matches!(
            lab.verdict(&root, "process.exec"),
            PolicyVerdict::Allow { .. }
        ),
        "an untrusted project allowed itself something"
    );

    lab.trust(&root);
    let report = lab.load(&root).unwrap();
    assert_eq!(
        report.recorded.len(),
        2,
        "trusted now, so recorded again as trusted"
    );
    assert_eq!(
        report.withdrawn.len(),
        2,
        "and the untrusted records withdrawn"
    );
    assert!(matches!(
        lab.verdict(&root, "process.exec"),
        PolicyVerdict::Allow { .. }
    ));
    assert!(matches!(
        lab.verdict(&root, "network.connect"),
        PolicyVerdict::Deny { .. }
    ));
}

#[test]
fn trusting_the_runtimes_root_honours_its_rules_without_a_restart() {
    // Trust is a person's act and takes effect from the next decision. The host
    // re-reads the root's policy files when its trust changes, in both
    // directions.
    let lab = Lab::new();
    lab.write(
        "project/.oath/policies/project.toml",
        DENY_NETWORK_ALLOW_EXEC,
    );
    let root = lab.root("project");
    lab.load(&root).unwrap();
    let authority = oath_runtime::host_commands::HostAuthority::new(
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        lab.clock.clone() as Arc<dyn Clock>,
    )
    .reloading(lab.path("project"), lab.directories());
    assert!(!matches!(
        lab.verdict(&root, "process.exec"),
        PolicyVerdict::Allow { .. }
    ));

    authority
        .trust_workspace(LOCAL_USER, &lab.path("project"))
        .unwrap();
    assert!(matches!(
        lab.verdict(&root, "process.exec"),
        PolicyVerdict::Allow { .. }
    ));

    authority
        .untrust_workspace(LOCAL_USER, &lab.path("project"))
        .unwrap();
    assert!(!matches!(
        lab.verdict(&root, "process.exec"),
        PolicyVerdict::Allow { .. }
    ));
    assert!(matches!(
        lab.verdict(&root, "network.connect"),
        PolicyVerdict::Deny { .. }
    ));
}

#[test]
fn a_project_cannot_be_trusted_by_naming_a_trusted_identity() {
    // Identity and revision are read from the repository's own `.git`, which it
    // controls, so only the path trusts.
    let lab = Lab::new();
    lab.write(
        "project/.oath/policies/project.toml",
        DENY_NETWORK_ALLOW_EXEC,
    );
    let root = lab.root("project");
    for subject in [
        WorkspaceTrustSubject::repository_identity("https://example.invalid/project.git").unwrap(),
        WorkspaceTrustSubject::repository_revision("0123456789abcdef0123456789abcdef01234567")
            .unwrap(),
    ] {
        let record = WorkspaceTrust {
            id: lab.writer.ids().next(),
            subject,
            granted_by: LOCAL_USER,
            granted_at: lab.clock.now(),
            revoked_at: None,
        };
        let principal = Principal {
            id: LOCAL_USER,
            kind: PrincipalKind::User,
            display_name: None,
            tenant_scope: None,
            status: PrincipalStatus::Active,
            created_at: lab.clock.now(),
        };
        let mut mutations = vec![StateMutation::InsertWorkspaceTrust(Box::new(
            record.clone(),
        ))];
        if oath_store::repository::principal::get(&lab.db.reader().unwrap(), LOCAL_USER)
            .unwrap()
            .is_none()
        {
            mutations.insert(0, StateMutation::InsertPrincipal(Box::new(principal)));
        }
        lab.writer
            .commit(
                NewEvent::builder(
                    StreamRef::system(),
                    lab.clock.now(),
                    DomainEvent::WorkspaceTrustGranted(WorkspaceTrustGranted::from(&record)),
                )
                .build(),
                mutations,
            )
            .unwrap();
    }
    lab.load(&root).unwrap();
    assert!(lab.in_force().iter().all(|rule| !rule.trusted));
    assert!(!matches!(
        lab.verdict(&root, "process.exec"),
        PolicyVerdict::Allow { .. }
    ));
}

#[test]
fn each_directory_speaks_with_its_own_layer_and_scope() {
    // The layer and the scope come from where a file is.
    let lab = Lab::new();
    let rule =
        "schema_version = 1\n[[rule]]\neffect = \"deny\"\ncapability = \"network.connect\"\n";
    lab.write("system/a.toml", rule);
    lab.write("user/a.toml", rule);
    lab.write("project/.oath/policies/a.toml", rule);
    let root = lab.root("project");
    lab.load(&root).unwrap();
    let mut seen: Vec<(PolicyLayer, PolicyScope, bool)> = lab
        .in_force()
        .iter()
        .map(|r| (r.source, r.scope, r.trusted))
        .collect();
    seen.sort_by_key(|(layer, _, _)| format!("{layer:?}"));
    assert_eq!(
        seen,
        [
            (PolicyLayer::System, PolicyScope::Global, true),
            (PolicyLayer::User, PolicyScope::Global, true),
            (
                PolicyLayer::Workspace,
                PolicyScope::Workspace {
                    workspace_id: root.id
                },
                false
            ),
        ]
    );
    for rule in lab.in_force() {
        let provenance = PathBuf::from(rule.provenance.unwrap());
        assert!(provenance.is_absolute() && provenance.ends_with("a.toml"));
    }
}

#[test]
fn an_unchanged_file_loaded_again_records_nothing() {
    // Every decision citing a rule resolves to one stored record, not one per
    // start.
    let lab = Lab::new();
    lab.write("user/net.toml", DENY_NETWORK_ALLOW_EXEC);
    let root = lab.root("project");
    let first = lab.load(&root).unwrap();
    assert_eq!(first.recorded.len(), 2);
    let again = lab.load(&root).unwrap();
    assert!(again.recorded.is_empty() && again.withdrawn.is_empty());
    assert_eq!(again.kept, 2);
    assert_eq!(lab.in_force().len(), 2);
}

#[test]
fn a_rule_removed_from_its_file_is_withdrawn_and_stops_deciding() {
    let lab = Lab::new();
    lab.write("user/net.toml", DENY_NETWORK_ALLOW_EXEC);
    let root = lab.root("project");
    lab.load(&root).unwrap();
    assert!(matches!(
        lab.verdict(&root, "network.connect"),
        PolicyVerdict::Deny { .. }
    ));

    lab.write(
        "user/net.toml",
        "schema_version = 1\n[[rule]]\neffect = \"allow\"\ncapability = \"process.exec\"\n",
    );
    let report = lab.load(&root).unwrap();
    assert_eq!(report.withdrawn.len(), 1);
    assert_eq!(report.kept, 1);
    assert!(!matches!(
        lab.verdict(&root, "network.connect"),
        PolicyVerdict::Deny { .. }
    ));
    let withdrawn = policy::get(&lab.db.reader().unwrap(), report.withdrawn[0])
        .unwrap()
        .unwrap();
    assert!(
        withdrawn.revoked_at.is_some(),
        "kept, so a decision citing it resolves"
    );

    std::fs::remove_file(lab.path("user/net.toml")).unwrap();
    assert_eq!(
        lab.load(&root).unwrap().withdrawn.len(),
        1,
        "a deleted file holds no rules"
    );
    assert!(lab.in_force().is_empty());
}

#[test]
fn another_roots_project_rules_are_not_this_loads_to_withdraw() {
    let lab = Lab::new();
    lab.write("other/.oath/policies/p.toml", DENY_NETWORK_ALLOW_EXEC);
    let other = lab.root("other");
    lab.load(&other).unwrap();
    let project = lab.root("project");
    let report = lab.load(&project).unwrap();
    assert!(report.withdrawn.is_empty());
    assert_eq!(lab.in_force().len(), 2);
}

#[test]
fn constraints_narrow_what_an_allow_mints() {
    let lab = Lab::new();
    lab.write(
        "user/c.toml",
        "schema_version = 1\n[[rule]]\neffect = \"allow\"\ncapability = \"filesystem.write\"\n\
         priority = 5\n[rule.constraints]\nmax_operations = 100\nread_only = true\n",
    );
    let root = lab.root("project");
    lab.load(&root).unwrap();
    let rule = &lab.in_force()[0];
    assert_eq!(rule.effect, PolicyEffect::Allow);
    assert_eq!(rule.priority, 5);
    assert_eq!(rule.constraints.max_operations, Some(100));
    assert!(rule.constraints.read_only);
}

/// A project whose policy file's path is longer than a refusal shows one,
/// so a refusal shortens it.
const DEEP_PROJECT: &str = "deep/a-directory-whose-name-is-long-enough-to-matter/\
                            another-directory-that-is-also-long/project";

/// The refusal of a project's `bad.toml` holding `text`: read in a project
/// at a short path and in one at a path a refusal shortens, each refused,
/// so what a caller asserts of the message, its file's name first, holds at
/// any path length. The longer's message.
fn refusal(lab: &Lab, text: &str) -> String {
    let mut messages = Vec::new();
    for project in ["project", DEEP_PROJECT] {
        lab.write(&format!("{project}/.oath/policies/bad.toml"), text);
        let root = lab.root(project);
        match lab.load(&root) {
            Err(RuntimeError::Configuration(message)) => messages.push(message),
            other => panic!("{text:?} was not refused in {project}: {other:?}"),
        }
        std::fs::remove_file(lab.path(&format!("{project}/.oath/policies/bad.toml"))).unwrap();
    }
    assert!(messages[0].contains("bad.toml"), "{}", messages[0]);
    messages.pop().unwrap()
}

// A refusal that shortens a long path does so from its middle, its file's name
// whole and the bound unchanged, where it once cut the end and lost the name.
#[test]
fn a_refusal_shortens_a_long_path_from_its_middle_and_keeps_the_files_name() {
    let lab = Lab::new();
    let whole = lab
        .path(&format!("{DEEP_PROJECT}/.oath/policies/bad.toml"))
        .display()
        .to_string();
    assert!(whole.chars().count() > 80, "{whole}");
    let message = refusal(&lab, "schema_version = 2\n");
    // The path first, then its place.
    let shown = message
        .split(": ")
        .next()
        .and_then(|placed| placed.split(':').next())
        .unwrap_or_else(|| panic!("{message}"));
    assert!(shown.ends_with("/policies/bad.toml"), "{message}");
    assert!(shown.contains('…'), "{message}");
    assert!(shown.chars().count() <= 80, "{message}");
    assert!(!message.contains(&whole), "{message}");
}

#[test]
fn a_broken_file_refuses_to_start_rather_than_half_load() {
    // A policy that half-loaded could drop a deny unnoticed.
    let lab = Lab::new();
    for text in [
        "schema_version = 2\n",
        "[[rule]]\neffect = \"deny\"\ncapability = \"network.connect\"\n",
        "schema_version = 1\n[[rule]]\neffect = \"maybe\"\ncapability = \"network.connect\"\n",
        "schema_version = 1\n[[rule]]\neffect = \"deny\"\ncapability = \"git.commit\"\n",
        "schema_version = 1\n[[rule]]\neffect = \"deny\"\n",
        "schema_version = 1\n[[rule]]\neffect = \"deny\"\ncapability = \"network.connect\"\nsetting = \"inference.structured_output.fallback_parsing\"\n",
        "schema_version = 1\n[[rule]]\neffect = \"deny\"\nsetting = \"made.up\"\n",
        "schema_version = 1\n[[rule]]\neffect = \"deny\"\ncapability = \"network.connect\"\n[rule.constraints]\nmax_bytes = 1\n",
        "schema_version = 1\n[[rule]]\neffect = \"allow\"\ncapability = \"network.connect\"\n[rule.constraints]\nmax_bytes = -1\n",
        "schema_version = 1\n[[rule]]\neffect = \"allow\"\ncapability = \"network.connect\"\npriority = 99999999999\n",
        "schema_version = 1\nrule = 3\n",
    ] {
        let message = refusal(&lab, text);
        assert!(message.contains("bad.toml"), "{message}");
    }
    assert!(
        lab.in_force().is_empty(),
        "nothing from a refused load was recorded"
    );
}

#[test]
fn a_refusal_names_the_line_and_never_quotes_the_file() {
    // A project's policy file is a repository's text; an error that echoed it
    // would put whatever it holds into the host's output.
    let lab = Lab::new();
    let message = refusal(
        &lab,
        "schema_version = 1\n# a comment\nSECRET-CANARY-VALUE = = broken\n",
    );
    assert!(message.contains("bad.toml:3:"), "{message}");
    assert!(!message.contains("SECRET-CANARY-VALUE"), "{message}");
}

#[test]
fn an_unknown_key_warns_and_the_rule_still_loads() {
    let lab = Lab::new();
    lab.write(
        "user/w.toml",
        "schema_version = 1\ncolour = \"blue\"\n[[rule]]\neffect = \"deny\"\ncapability = \"network.connect\"\nnote = \"why\"\n",
    );
    let root = lab.root("project");
    let report = lab.load(&root).unwrap();
    assert_eq!(report.warnings.len(), 2, "{:?}", report.warnings);
    assert_eq!(report.recorded.len(), 1);
}

#[test]
fn a_project_policy_link_is_refused() {
    // A link in a repository's policy directory could name any file on the
    // host; reading it as policy is a refusal, not a guess.
    let lab = Lab::new();
    lab.write("user/real.toml", DENY_NETWORK_ALLOW_EXEC);
    std::os::unix::fs::symlink(
        lab.path("user/real.toml"),
        lab.path("project/.oath/policies/l.toml"),
    )
    .unwrap();
    let root = lab.root("project");
    assert!(matches!(
        lab.load(&root),
        Err(RuntimeError::Configuration(_))
    ));
}

#[test]
fn no_directories_reads_nothing() {
    // The default: a runtime built for a test reads nothing from its host.
    assert_eq!(PolicyDirectories::default(), PolicyDirectories::none());
    let dirs = PolicyDirectories::host();
    assert_eq!(
        dirs.system.as_deref(),
        Some(Path::new("/etc/oath/policies"))
    );
    assert!(dirs.project);
}

#[test]
fn an_unknown_constraint_refuses_the_file_rather_than_widening_the_allow() {
    // Before this was fixed, `readonly` for `read_only` was ignored, and
    // the allow minted a writable, unbounded grant.
    let lab = Lab::new();
    let message = refusal(
        &lab,
        "schema_version = 1\n[[rule]]\neffect = \"allow\"\ncapability = \"filesystem.write\"\n\
         [rule.constraints]\nreadonly = true\n",
    );
    assert!(message.contains("unknown constraint"), "{message}");
    assert!(lab.in_force().is_empty());
}

#[test]
fn a_warning_or_refusal_cannot_carry_control_characters_from_a_file() {
    // Keys and values were echoed verbatim, so a repository's file could put
    // escape sequences on a terminal or forge a log line.
    let lab = Lab::new();
    lab.write(
        "project/.oath/policies/w.toml",
        "schema_version = 1\n\"\\u001b[2Jforged\\nline\" = 1\n[[rule]]\neffect = \"deny\"\ncapability = \"network.connect\"\n",
    );
    let root = lab.root("project");
    let report = lab.load(&root).unwrap();
    assert_eq!(report.warnings.len(), 1);
    for warning in &report.warnings {
        assert!(!warning.chars().any(char::is_control), "{warning:?}");
    }

    let message = refusal(
        &lab,
        "schema_version = 1\n[[rule]]\neffect = \"deny\"\ncapability = \"\\u001b[31mSECRET-CANARY\"\n",
    );
    assert!(!message.chars().any(char::is_control), "{message:?}");
    assert!(!message.contains("SECRET-CANARY"), "{message}");
}

#[test]
fn a_linked_project_configuration_directory_is_refused() {
    // With `.oath` a link, the rules loaded under a path that never matched the
    // directory configured, so none of them could ever be withdrawn.
    let lab = Lab::new();
    std::fs::create_dir_all(lab.path("elsewhere/policies")).unwrap();
    lab.write("elsewhere/policies/p.toml", DENY_NETWORK_ALLOW_EXEC);
    std::fs::create_dir_all(lab.path("linked")).unwrap();
    std::os::unix::fs::symlink(lab.path("elsewhere"), lab.path("linked/.oath")).unwrap();
    let root = lab.root("linked");
    assert!(matches!(
        lab.load(&root),
        Err(RuntimeError::Configuration(_))
    ));
    assert!(lab.in_force().is_empty());
}

// A project's policy files are read through no-follow handles from its folder:
// a link at `.oath/policies` is refused as a link at `.oath` is, and a FIFO
// named as a policy file is refused at once, never waited on.
#[test]
fn a_linked_project_policy_directory_or_a_fifo_among_its_files_is_refused() {
    let lab = Lab::new();
    std::fs::create_dir_all(lab.path("elsewhere")).unwrap();
    lab.write("elsewhere/p.toml", DENY_NETWORK_ALLOW_EXEC);
    std::fs::create_dir_all(lab.path("linked/.oath")).unwrap();
    std::os::unix::fs::symlink(lab.path("elsewhere"), lab.path("linked/.oath/policies")).unwrap();
    let root = lab.root("linked");
    let Err(RuntimeError::Configuration(message)) = lab.load(&root) else {
        panic!("a linked policy directory is refused");
    };
    assert!(message.contains("not a link"), "{message}");
    assert!(lab.in_force().is_empty());

    std::fs::create_dir_all(lab.path("piped/.oath/policies")).unwrap();
    let made = std::process::Command::new("mkfifo")
        .arg(lab.path("piped/.oath/policies/p.toml"))
        .status()
        .unwrap();
    assert!(made.success());
    let root = lab.root("piped");
    let Err(RuntimeError::Configuration(message)) = lab.load(&root) else {
        panic!("a FIFO among the policy files is refused");
    };
    assert!(message.contains("regular files"), "{message}");
}

#[test]
fn rules_read_through_a_linked_directory_are_still_withdrawn() {
    // A user directory reached through a link (stow-style dotfiles) stored
    // canonical paths that never began with the configured directory, so
    // removing an allow never took effect.
    let lab = Lab::new();
    std::fs::create_dir_all(lab.path("dotfiles/policies")).unwrap();
    lab.write("dotfiles/policies/u.toml", DENY_NETWORK_ALLOW_EXEC);
    std::fs::remove_dir(lab.path("user")).unwrap();
    std::os::unix::fs::symlink(lab.path("dotfiles/policies"), lab.path("user")).unwrap();
    let root = lab.root("project");
    lab.load(&root).unwrap();
    assert!(matches!(
        lab.verdict(&root, "process.exec"),
        PolicyVerdict::Allow { .. }
    ));

    std::fs::remove_file(lab.path("dotfiles/policies/u.toml")).unwrap();
    let report = lab.load(&root).unwrap();
    assert_eq!(report.withdrawn.len(), 2, "{report:?}");
    assert!(!matches!(
        lab.verdict(&root, "process.exec"),
        PolicyVerdict::Allow { .. }
    ));
}

#[test]
fn untrusting_withdraws_the_roots_allows_even_when_the_reload_fails() {
    // Untrust committed, then a broken file made the reload fail, and the
    // trusted allow stayed in force while a retry reported nothing trusted.
    let lab = Lab::new();
    lab.write(
        "project/.oath/policies/project.toml",
        DENY_NETWORK_ALLOW_EXEC,
    );
    let root = lab.root("project");
    let authority = oath_runtime::host_commands::HostAuthority::new(
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        lab.clock.clone() as Arc<dyn Clock>,
    )
    .reloading(lab.path("project"), lab.directories());
    authority
        .trust_workspace(LOCAL_USER, &lab.path("project"))
        .unwrap();
    assert!(matches!(
        lab.verdict(&root, "process.exec"),
        PolicyVerdict::Allow { .. }
    ));

    lab.write("project/.oath/policies/broken.toml", "schema_version = 7\n");
    assert!(
        authority
            .untrust_workspace(LOCAL_USER, &lab.path("project"))
            .is_err(),
        "the reload is refused"
    );
    assert!(
        !matches!(
            lab.verdict(&root, "process.exec"),
            PolicyVerdict::Allow { .. }
        ),
        "an untrusted root's allow stayed in force"
    );
    assert!(lab.in_force().iter().all(|rule| !rule.trusted));
}

#[test]
fn a_runtime_hands_its_policy_warnings_to_the_host() {
    // A warning reaches the person running the host, not only its log. End to
    // end through the runtime a host builds.
    let lab = Lab::new();
    lab.write(
        "project/.oath/policies/w.toml",
        "schema_version = 1\ncolour = \"blue\"\n[[rule]]\neffect = \"deny\"\ncapability = \"network.connect\"\n",
    );
    let artifacts: Arc<dyn oath_store::artifact::ArtifactStore> = Arc::new(
        oath_store::artifact::LocalCasArtifactStore::open(
            lab.path("artifacts"),
            Arc::clone(&lab.db),
            lab.clock.clone(),
        )
        .unwrap(),
    );
    let config = oath_runtime::RuntimeConfig::new(
        lab.path("project"),
        oath_runtime::ModelSource::Scripted {
            script: "{\"turns\":[]}".to_owned(),
        },
    )
    .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
    .with_policy_directories(lab.directories());
    let runtime = oath_runtime::InProcessSessionRuntime::new(
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        artifacts,
        lab.clock.clone(),
        config,
    )
    .unwrap();
    assert_eq!(runtime.policy_warnings().len(), 1);
    assert!(runtime.policy_warnings()[0].contains("w.toml"));
    let root = lab.root("project");
    assert!(matches!(
        lab.verdict(&root, "network.connect"),
        PolicyVerdict::Deny { .. }
    ));
}

/// A user integration named `name`, recorded as discovery records one.
fn recorded_integration(lab: &Lab, name: &str) -> oath_core::ids::ExtensionId {
    use oath_core::extension::{
        Extension, ExtensionClass, ExtensionIdentity, ExtensionSource, ExtensionStatus,
        Integration, IntegrationConfig, IntegrationTransport, WorkspaceRequest,
    };
    let extension = Extension {
        id: lab.writer.ids().next(),
        identity: ExtensionIdentity {
            class: ExtensionClass::ExternalIntegration,
            publisher: "user".into(),
            name: name.into(),
            version: "0.0.0".into(),
            digest: oath_core::artifact::ContentDigest::new(
                oath_core::artifact::DigestAlgorithm::Blake3,
                vec![1; 32],
            )
            .unwrap(),
        },
        source: ExtensionSource::User,
        location: format!("/config/{name}.toml"),
        workspace_id: None,
        status: ExtensionStatus::Available,
        session_id: None,
        enabled_digest: None,
        installed_identity: None,
        created_at: lab.clock.now(),
        updated_at: lab.clock.now(),
    };
    lab.writer
        .commit(
            NewEvent::builder(
                StreamRef::extension(extension.id),
                lab.clock.now(),
                DomainEvent::ExtensionInstalled(oath_core::event::ExtensionInstalled {
                    extension_id: extension.id,
                    identity: extension.identity.clone(),
                    source: extension.source,
                    cause: oath_core::event::InstallCause::Discovered,
                }),
            )
            .build(),
            vec![
                StateMutation::RecordExtension(Box::new(extension.clone())),
                StateMutation::RecordIntegration(Box::new(Integration {
                    extension_id: extension.id,
                    name: name.into(),
                    config: IntegrationConfig {
                        transport: IntegrationTransport::Stdio,
                        command: vec!["/usr/bin/true".into()],
                        directory: None,
                        url: None,
                        credential: None,
                        header: None,
                        description: None,
                        workspace: WorkspaceRequest::None,
                        read: Vec::new(),
                        include: vec!["*".into()],
                        exclude: Vec::new(),
                        resources: true,
                        prompts: true,
                        data: None,
                        declared: oath_core::extension::LaunchDeclaration::default(),
                        pin: Vec::new(),
                    },
                    catalog_version: 0,
                    protocol_version: None,
                    server_description: None,
                    program: Vec::new(),
                })),
            ],
        )
        .unwrap();
    extension.id
}

// A rule names an integration by its configured name, and a tool by the
// server's name; each is resolved to the integration recorded when the rules
// are loaded.
#[test]
fn a_rule_naming_an_integration_is_scoped_to_it() {
    use oath_core::capability::{PolicyMatcher, ResourceMatch, ResourceScope};
    let lab = Lab::new();
    let github = recorded_integration(&lab, "github");
    lab.write(
        "user/mcp.toml",
        "schema_version = 1\n\
         [[rule]]\neffect = \"deny\"\ncapability = \"integration.mcp.write\"\nintegration = \"github\"\n\
         [[rule]]\neffect = \"deny\"\ncapability = \"integration.mcp.read\"\nintegration = \"github\"\ntool = \"search\"\n",
    );
    let root = lab.root("project");
    let report = lab.load(&root).unwrap();
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    let scopes: Vec<ResourceScope> = lab
        .in_force()
        .into_iter()
        .filter_map(|rule| match rule.matcher {
            PolicyMatcher::Capability {
                resource: ResourceMatch::Scope { resource_scope },
                ..
            } => Some(resource_scope),
            _ => None,
        })
        .collect();
    assert_eq!(
        scopes,
        [
            ResourceScope::integration(github),
            ResourceScope::integration_item(
                github,
                oath_core::capability::IntegrationItem::Tool("search".into())
            ),
        ]
    );
}

// A rule about searching the web may name who answers, a service or a deployment, and nothing
// else may.
#[test]
fn a_rule_about_searching_names_who_answers() {
    use oath_core::capability::{PolicyMatcher, ResourceMatch, ResourceScope};
    let lab = Lab::new();
    let rule = |capability: &str, by: &str| {
        format!(
            "schema_version = 1\n[[rule]]\neffect = \"allow\"\ncapability = \"{capability}\"\n\
             search = \"{by}\"\n"
        )
    };
    for by in ["tavily", "deployment:haiku"] {
        lab.write("user/web.toml", &rule("web.search", by));
        let root = lab.root("project");
        lab.load(&root).unwrap();
        let scoped = lab.in_force().into_iter().any(|rule| {
            matches!(rule.matcher, PolicyMatcher::Capability {
                resource: ResourceMatch::Scope { resource_scope: ResourceScope::Search { by: named } },
                ..
            } if named == by)
        });
        assert!(scoped, "{by}");
    }
    for (capability, by) in [("web.search", "bing"), ("network.connect", "tavily")] {
        assert!(!refusal(&lab, &rule(capability, by)).is_empty());
    }
}

// A name may be held by more than one record, and a rule means the integration
// the host found, even when a stale record of the name was recorded after it.
#[test]
fn a_rule_naming_an_integration_means_the_one_the_host_found() {
    use oath_core::capability::{PolicyMatcher, ResourceMatch, ResourceScope};
    let lab = Lab::new();
    std::fs::create_dir_all(lab.path("extensions/integrations")).unwrap();
    lab.write(
        "extensions/integrations/github.toml",
        "schema_version = 1\ntransport = \"stdio\"\ncommand = [\"/usr/bin/true\"]\n",
    );
    let (host, notices) = oath_runtime::extensions::ExtensionHost::load(
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        lab.clock.clone(),
        oath_extensions::ExtensionDirectories {
            system: None,
            user: Some(lab.path("extensions")),
            project: false,
        },
        None,
    )
    .unwrap();
    assert!(notices.is_empty(), "{notices:?}");
    let found = host.found_integration("github").unwrap();
    // A record of the same name, found nowhere now and recorded later, which
    // the store alone would choose.
    let stale = recorded_integration(&lab, "github");
    assert_eq!(
        oath_store::repository::extension::find_integration(&lab.db.reader().unwrap(), "github")
            .unwrap()
            .map(|i| i.extension_id),
        Some(stale)
    );
    lab.write(
        "user/mcp.toml",
        "schema_version = 1\n[[rule]]\neffect = \"deny\"\ncapability = \"integration.mcp.write\"\nintegration = \"github\"\n",
    );
    let root = lab.root("project");
    let report = load(
        &lab.db,
        &lab.writer,
        lab.clock.as_ref(),
        &root,
        &lab.directories(),
        Some(&host),
    )
    .unwrap();
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    let scopes: Vec<ResourceScope> = lab
        .in_force()
        .into_iter()
        .filter_map(|rule| match rule.matcher {
            PolicyMatcher::Capability {
                resource: ResourceMatch::Scope { resource_scope },
                ..
            } => Some(resource_scope),
            _ => None,
        })
        .collect();
    assert_eq!(scopes, [ResourceScope::integration(found)]);
}

// A rule naming an integration no record has is not loaded, and the host is
// told; the file's other rules still load.
#[test]
fn a_rule_naming_an_unknown_integration_warns_and_is_not_loaded() {
    let lab = Lab::new();
    lab.write(
        "user/mcp.toml",
        "schema_version = 1\n\
         [[rule]]\neffect = \"deny\"\ncapability = \"integration.mcp.write\"\nintegration = \"nowhere\"\n\
         [[rule]]\neffect = \"deny\"\ncapability = \"network.connect\"\n",
    );
    let root = lab.root("project");
    let report = lab.load(&root).unwrap();
    assert_eq!(report.recorded.len(), 1);
    assert_eq!(report.warnings.len(), 1, "{:?}", report.warnings);
    assert!(report.warnings[0].contains("no integration of that name"));
}

// Only an MCP capability names an integration, a tool needs its integration,
// and a setting names neither.
#[test]
fn an_integration_on_the_wrong_rule_refuses_the_file() {
    let lab = Lab::new();
    recorded_integration(&lab, "github");
    for text in [
        "schema_version = 1\n[[rule]]\neffect = \"deny\"\ncapability = \"filesystem.read\"\nintegration = \"github\"\n",
        "schema_version = 1\n[[rule]]\neffect = \"deny\"\ncapability = \"integration.mcp.read\"\ntool = \"search\"\n",
        "schema_version = 1\n[[rule]]\neffect = \"deny\"\nsetting = \"runtime.python.auto_install\"\nintegration = \"github\"\n",
        "schema_version = 1\n[[rule]]\neffect = \"deny\"\ncapability = \"integration.mcp.read\"\nintegration = 3\n",
    ] {
        let message = refusal(&lab, text);
        assert!(message.contains("bad.toml"), "{message}");
    }
}

// A rule for `integration.a2a.delegate` names a remote agent by its configured
// name, scoped to it as a whole, and a rule naming a tool of one is refused,
// since a remote agent has none.
#[test]
fn a_rule_naming_a_remote_agent_is_scoped_to_it() {
    use oath_core::capability::{PolicyMatcher, ResourceMatch, ResourceScope};
    let lab = Lab::new();
    std::fs::create_dir_all(lab.path("extensions/integrations")).unwrap();
    lab.write(
        "extensions/integrations/reviewer.toml",
        "schema_version = 1\nprotocol = \"a2a\"\n\
         card = \"https://agent.example/.well-known/agent-card.json\"\n",
    );
    let (host, notices) = oath_runtime::extensions::ExtensionHost::load(
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        lab.clock.clone(),
        oath_extensions::ExtensionDirectories {
            system: None,
            user: Some(lab.path("extensions")),
            project: false,
        },
        None,
    )
    .unwrap();
    assert!(notices.is_empty(), "{notices:?}");
    let reviewer = host.found_remote_agent("reviewer").unwrap();
    assert_eq!(
        host.found_integration("reviewer"),
        None,
        "not an MCP server"
    );
    lab.write(
        "user/remote.toml",
        "schema_version = 1\n\
         [[rule]]\neffect = \"deny\"\ncapability = \"integration.a2a.delegate\"\nintegration = \"reviewer\"\n",
    );
    let root = lab.root("project");
    let report = lab.load(&root).unwrap();
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    let scopes: Vec<ResourceScope> = lab
        .in_force()
        .into_iter()
        .filter_map(|rule| match rule.matcher {
            PolicyMatcher::Capability {
                resource: ResourceMatch::Scope { resource_scope },
                ..
            } => Some(resource_scope),
            _ => None,
        })
        .collect();
    assert_eq!(scopes, [ResourceScope::integration(reviewer)]);

    lab.write(
        "user/remote.toml",
        "schema_version = 1\n\
         [[rule]]\neffect = \"deny\"\ncapability = \"integration.a2a.delegate\"\nintegration = \"reviewer\"\ntool = \"review\"\n",
    );
    let refused = lab.load(&root).unwrap_err().to_string();
    assert!(refused.contains("no tools"), "{refused}");
}

// A rule for `integration.program.delegate` names an agent program the same way,
// and never a remote agent of that name.
#[test]
fn a_rule_naming_an_agent_program_is_scoped_to_it() {
    use oath_core::capability::{PolicyMatcher, ResourceMatch, ResourceScope};
    let lab = Lab::new();
    std::fs::create_dir_all(lab.path("extensions/integrations")).unwrap();
    lab.write(
        "extensions/integrations/worker.toml",
        "schema_version = 1\nprotocol = \"program\"\nprogram = \"antigravity\"\n\
         commands = true\n",
    );
    let (host, notices) = oath_runtime::extensions::ExtensionHost::load(
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        lab.clock.clone(),
        oath_extensions::ExtensionDirectories {
            system: None,
            user: Some(lab.path("extensions")),
            project: false,
        },
        None,
    )
    .unwrap();
    assert!(notices.is_empty(), "{notices:?}");
    let worker = host.found_program_agent("worker").unwrap();
    assert_eq!(host.found_integration("worker"), None);
    assert_eq!(host.found_remote_agent("worker"), None);
    let rule = |capability: &str, more: &str| {
        lab.write(
            "user/program.toml",
            &format!(
                "schema_version = 1\n[[rule]]\neffect = \"deny\"\ncapability = \
                 \"{capability}\"\nintegration = \"worker\"\n{more}"
            ),
        );
    };
    rule("integration.program.delegate", "");
    let root = lab.root("project");
    let report = lab.load(&root).unwrap();
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    let scopes: Vec<ResourceScope> = lab
        .in_force()
        .into_iter()
        .filter_map(|rule| match rule.matcher {
            PolicyMatcher::Capability {
                resource: ResourceMatch::Scope { resource_scope },
                ..
            } => Some(resource_scope),
            _ => None,
        })
        .collect();
    assert_eq!(scopes, [ResourceScope::integration(worker)]);

    rule("integration.program.delegate", "tool = \"edit\"\n");
    let refused = lab.load(&root).unwrap_err().to_string();
    assert!(refused.contains("no tools"), "{refused}");
    rule("integration.a2a.delegate", "");
    assert_eq!(lab.load(&root).unwrap().warnings.len(), 1, "no such agent");
}

// `protected_paths` classifies paths at every layer, a project's honoured
// before its root is trusted, since a protected path only restricts; and it is
// no unknown key.
#[test]
fn protected_paths_are_read_at_every_layer_and_a_projects_before_trust() {
    let lab = Lab::new();
    lab.write(
        "system/a.toml",
        "schema_version = 1\nprotected_paths = [\"release/*.toml\"]\n",
    );
    lab.write(
        "user/b.toml",
        "schema_version = 1\nprotected_paths = [\"**/*.pem\"]\n",
    );
    lab.write(
        "project/.oath/policies/c.toml",
        "schema_version = 1\nprotected_paths = [\".github/workflows\"]\n",
    );
    let root = lab.root("project");
    let report = lab.load(&root).unwrap();
    let mut protected = report.protected_paths.clone();
    protected.sort();
    assert_eq!(
        protected,
        ["**/*.pem", ".github/workflows", "release/*.toml"]
    );
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
}

// A malformed protected path refuses the file, as any error does, since one
// dropped would leave writable a path the file meant to protect; the error
// quotes nothing of the file.
#[test]
fn a_malformed_protected_path_refuses_the_file_without_quoting_it() {
    for (text, why) in [
        ("protected_paths = \"deploy\"", "array of strings"),
        ("protected_paths = [1]", "must be a string"),
        ("protected_paths = [\"/etc/secret-name\"]", "relative"),
        ("protected_paths = [\"a/../secret-name\"]", "`..`"),
    ] {
        let lab = Lab::new();
        lab.write(
            "project/.oath/policies/bad.toml",
            &format!("schema_version = 1\n{text}\n"),
        );
        let root = lab.root("project");
        let refused = lab.load(&root).unwrap_err().to_string();
        assert!(refused.contains(why), "{text}: {refused}");
        assert!(!refused.contains("secret-name"), "{refused}");
    }
}

// `secret_paths` adds to the built-in secret paths from every layer, a
// project's honoured before its root is trusted, since a secret path only
// restricts; a person's `secret_paths_exempt` takes a built-in entry away;
// neither is an unknown key.
#[test]
fn secret_paths_are_read_at_every_layer_and_a_persons_exemption_is_honoured() {
    let lab = Lab::new();
    lab.write(
        "system/a.toml",
        "schema_version = 1\nsecret_paths = [\"release/*.sig\"]\n",
    );
    lab.write(
        "user/b.toml",
        "schema_version = 1\nsecret_paths_exempt = [\"fixtures/**\"]\n",
    );
    lab.write(
        "project/.oath/policies/c.toml",
        "schema_version = 1\nsecret_paths = [\"config/master.key.enc\"]\n",
    );
    let root = lab.root("project");
    let report = lab.load(&root).unwrap();
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    let mut added = report.secret_paths.clone();
    added.sort();
    assert_eq!(added, ["config/master.key.enc", "release/*.sig"]);
    assert_eq!(report.secret_paths_exempt, ["fixtures/**"]);
    let rules = oath_execution::secret_paths::SecretRules::of(
        report.secret_paths,
        report.secret_paths_exempt,
    );
    assert!(rules.is_secret("config/master.key.enc"));
    assert!(rules.is_secret("release/v1.sig"));
    assert!(!rules.is_secret("fixtures/test.pem"));
    assert!(rules.is_secret("test.pem"));
}

// A project's file naming `secret_paths_exempt` is refused, trusted or not,
// since an exemption widens what is read; a malformed secret path refuses the
// file, quoting nothing of it.
#[test]
fn a_projects_secret_exemption_and_a_malformed_secret_path_refuse_the_file() {
    let lab = Lab::new();
    lab.write(
        "project/.oath/policies/c.toml",
        "schema_version = 1\nsecret_paths_exempt = [\"secret-name/**\"]\n",
    );
    let root = lab.root("project");
    lab.trust(&root);
    let refused = lab.load(&root).unwrap_err().to_string();
    assert!(refused.contains("secret_paths_exempt"), "{refused}");
    assert!(!refused.contains("secret-name"), "{refused}");
    for (text, why) in [
        ("secret_paths = \".env\"", "array of strings"),
        ("secret_paths = [1]", "must be a string"),
        ("secret_paths = [\"/etc/secret-name\"]", "relative"),
        ("secret_paths_exempt = [\"a/../secret-name\"]", "`..`"),
    ] {
        let lab = Lab::new();
        lab.write("user/bad.toml", &format!("schema_version = 1\n{text}\n"));
        let root = lab.root("project");
        let refused = lab.load(&root).unwrap_err().to_string();
        assert!(refused.contains(why), "{text}: {refused}");
        assert!(!refused.contains("secret-name"), "{refused}");
    }
}
