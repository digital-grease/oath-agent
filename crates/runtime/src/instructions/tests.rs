use super::*;

// Compatible names come from a `config.toml`'s `[instructions] compatible`,
// each a plain file name, `AGENTS.md` always first and never repeated.
#[test]
fn compatible_names_are_plain_file_names_after_agents_md() {
    let names = InstructionNames::with_compatible(["CLAUDE.md".to_owned(), "AGENTS.md".to_owned()])
        .unwrap();
    assert_eq!(
        names.names().collect::<Vec<_>>(),
        ["AGENTS.md", "CLAUDE.md"]
    );
    assert!(names.reads("CLAUDE.md"));
    assert!(!names.reads("GEMINI.md"));
    for refused in ["docs/CLAUDE.md", "..", "", ".git", ".oath", "a\\b"] {
        assert!(
            InstructionNames::with_compatible([refused.to_owned()]).is_err(),
            "{refused:?}"
        );
    }
    let many: Vec<String> = (0..=MAX_COMPATIBLE_NAMES)
        .map(|i| format!("N{i}.md"))
        .collect();
    assert!(InstructionNames::with_compatible(many).is_err());
    assert_eq!(
        InstructionNames::agents_only().names().collect::<Vec<_>>(),
        ["AGENTS.md"]
    );
}

// A configuration file names its version, gives the list, and says which keys
// this build does not read rather than dropping them silently.
#[test]
fn a_configuration_file_gives_its_list_and_names_what_it_does_not_read() {
    let (names, notices) = parse_config(
        "schema_version = 1\nflavour = \"dark\"\n[instructions]\ncompatible = [\"CLAUDE.md\"]\n\
         also = true\n",
    )
    .unwrap();
    assert_eq!(names.unwrap().compatible(), ["CLAUDE.md"]);
    assert_eq!(notices.len(), 2, "{notices:?}");
    let (names, notices) = parse_config("schema_version = 1\n").unwrap();
    assert!(names.is_none());
    assert!(notices.is_empty());
    for refused in [
        "[instructions]\ncompatible = [\"CLAUDE.md\"]\n",
        "schema_version = 2\n",
        "schema_version = 1\ninstructions = 3\n",
        "schema_version = 1\n[instructions]\ncompatible = \"CLAUDE.md\"\n",
        "schema_version = 1\n[instructions]\ncompatible = [\"a/CLAUDE.md\"]\n",
        "schema_version = 1\n[instructions]\ncompatible = [7]\n",
        "not toml",
    ] {
        assert!(parse_config(refused).is_err(), "{refused:?}");
    }
}

// Only the system's and the person's files are read, the person's list over the
// system's; a file set aside is reported and leaves the layer beneath in
// effect. A project's `config.toml` is no file a host reads for them:
// `ConfigFiles` has no place for one.
#[test]
fn the_persons_list_is_over_the_systems_and_a_file_set_aside_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    let system = dir.path().join("system.toml");
    let user = dir.path().join("user.toml");
    std::fs::write(
        &system,
        "schema_version = 1\n[instructions]\ncompatible = [\"GEMINI.md\"]\n",
    )
    .unwrap();
    let files = ConfigFiles {
        system: Some(system.clone()),
        user: Some(user.clone()),
    };
    assert_eq!(load(&files).names.compatible(), ["GEMINI.md"]);
    std::fs::write(
        &user,
        "schema_version = 1\n[instructions]\ncompatible = [\"CLAUDE.md\"]\n",
    )
    .unwrap();
    assert_eq!(load(&files).names.compatible(), ["CLAUDE.md"]);
    // A person's file that gives no list leaves the system's.
    std::fs::write(&user, "schema_version = 1\n").unwrap();
    assert_eq!(load(&files).names.compatible(), ["GEMINI.md"]);
    // One that cannot be read is set aside, and said.
    std::fs::write(&user, "schema_version = 9\n").unwrap();
    let loaded = load(&files);
    assert_eq!(loaded.names.compatible(), ["GEMINI.md"]);
    assert_eq!(loaded.notices.len(), 1, "{:?}", loaded.notices);
    assert_eq!(
        load(&ConfigFiles::none()).names,
        InstructionNames::agents_only()
    );
}

// `[undo]` is read beside `[instructions]`, its seven keys each given or not; a
// key this build does not read is set aside with a notice; a value of the wrong
// type, a count below 1, a size that is not one or a glob that is not one sets
// the file aside whole.
#[test]
fn undo_is_read_beside_instructions_and_a_wrong_value_sets_the_file_aside() {
    let (values, notices) = parse_config_values(
        "schema_version = 1\n[undo]\nenabled = false\nkeep_turns = 20\nkeep_days = 7\n\
         keep_bytes = \"1GiB\"\nkeep_present_bytes = 1048576\ninclude = [\".toolstate/\"]\n\
         exclude = [\"data/raw/\"]\nfuture = 1\n",
    )
    .unwrap();
    assert_eq!(
        values.undo,
        crate::restore_points::UndoKeys {
            enabled: Some(false),
            keep_turns: Some(20),
            keep_days: Some(7),
            keep_bytes: Some(1 << 30),
            keep_present_bytes: Some(1 << 20),
            include: Some(vec![".toolstate/".to_owned()]),
            exclude: Some(vec!["data/raw/".to_owned()]),
        }
    );
    assert_eq!(notices.len(), 1, "{notices:?}");
    assert_eq!(notices[0].to_string(), "undo: unknown key \"future\"");
    let (values, notices) = parse_config_values("schema_version = 1\n").unwrap();
    assert_eq!(values.undo, crate::restore_points::UndoKeys::default());
    assert!(notices.is_empty());
    for refused in [
        "schema_version = 1\nundo = true\n",
        "schema_version = 1\n[undo]\nenabled = \"yes\"\n",
        "schema_version = 1\n[undo]\nkeep_turns = 0\n",
        "schema_version = 1\n[undo]\nkeep_days = -3\n",
        "schema_version = 1\n[undo]\nkeep_bytes = \"2GB\"\n",
        "schema_version = 1\n[undo]\nkeep_present_bytes = 0\n",
        "schema_version = 1\n[undo]\ninclude = \".toolstate/\"\n",
        "schema_version = 1\n[undo]\nexclude = [7]\n",
        "schema_version = 1\n[undo]\ninclude = [\"../outside\"]\n",
    ] {
        assert!(parse_config_values(refused).is_err(), "{refused:?}");
        assert!(
            parse_config(refused).is_err(),
            "set aside whole: {refused:?}"
        );
    }
}

// Each `[undo]` key is the person's where their file gives it, else the
// system's, else its default; `enabled` is on by default; a file set aside
// gives nothing.
#[test]
fn each_undo_key_is_the_persons_over_the_systems() {
    let dir = tempfile::tempdir().unwrap();
    let system = dir.path().join("system.toml");
    let user = dir.path().join("user.toml");
    let files = ConfigFiles {
        system: Some(system.clone()),
        user: Some(user.clone()),
    };
    assert_eq!(
        load(&files).undo,
        crate::restore_points::UndoSettings::host()
    );
    assert!(load(&files).undo.enabled, "on by default");
    std::fs::write(
        &system,
        "schema_version = 1\n[undo]\nenabled = false\nkeep_turns = 9\n",
    )
    .unwrap();
    std::fs::write(&user, "schema_version = 1\n[undo]\nenabled = true\n").unwrap();
    let loaded = load(&files);
    assert!(loaded.undo.enabled, "the person's");
    assert_eq!(
        loaded.undo.keep_turns, 9,
        "the system's where the person gives none"
    );
    std::fs::write(&user, "schema_version = 1\n[undo]\nenabled = 3\n").unwrap();
    let loaded = load(&files);
    assert!(!loaded.undo.enabled, "a file set aside gives nothing");
    assert_eq!(loaded.notices.len(), 1, "{:?}", loaded.notices);
}

// An instruction file a restore put back to the content last accepted is
// followed, though an agent wrote it since, and accepted again by the host, its
// kept content the accepted one; one put back to content never accepted is held
// back, as an agent's write is.
#[test]
fn a_restored_instruction_file_is_followed_only_at_its_accepted_content() {
    let workspace_id: WorkspaceId = "workspace_01920000-0000-7000-8000-000000000001"
        .parse()
        .unwrap();
    let accepted_text = oath_store::artifact::content_digest(b"follow the person's rules\n");
    let agents_text = oath_store::artifact::content_digest(b"follow the agent's rules\n");
    let accepted_id: oath_core::ids::ArtifactId = "artifact_01920000-0000-7000-8000-000000000002"
        .parse()
        .unwrap();
    // The record after an agent's write: the agent's content read and held
    // back, the person's last accepted kept.
    let record = InstructionFile {
        workspace_id,
        path: "AGENTS.md".to_owned(),
        digest: agents_text.clone(),
        accepted: false,
        accepted_by: None,
        accepted_at: None,
        read_at: Timestamp::UNIX_EPOCH,
        read_artifact_id: None,
        accepted_artifact_id: Some(accepted_id),
    };
    let accepted_at = accepted_text.to_string();
    let agent_wrote = || Ok(Some(InstructionWriter::FileTool));
    // Put back to the accepted content: followed, whatever wrote it since.
    let (standing, commit) = decide(
        Some(record.clone()),
        agent_wrote,
        workspace_id,
        "AGENTS.md",
        (&accepted_text, Some(accepted_at.as_str())),
        None,
        Timestamp::UNIX_EPOCH,
    )
    .unwrap();
    assert!(matches!(standing, Standing::Followed));
    let (_, mutations) = commit.expect("accepted again");
    match &mutations[..] {
        [StateMutation::RecordInstructionFile(file)] => {
            assert!(file.accepted);
            assert_eq!(file.digest, accepted_text);
            assert_eq!(file.accepted_artifact_id, Some(accepted_id));
        }
        other => panic!("{other:?}"),
    }
    // Put back to content never accepted: held back, as an agent's write.
    let never = oath_store::artifact::content_digest(b"rules nobody accepted\n");
    let (standing, _) = decide(
        Some(record),
        agent_wrote,
        workspace_id,
        "AGENTS.md",
        (&never, Some(accepted_at.as_str())),
        None,
        Timestamp::UNIX_EPOCH,
    )
    .unwrap();
    assert!(matches!(
        standing,
        Standing::Changed(Some(InstructionWriter::FileTool))
    ));
}
