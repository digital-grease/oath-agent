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
        "schema_version = 1\ntheme = \"dark\"\n[instructions]\ncompatible = [\"CLAUDE.md\"]\n\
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
