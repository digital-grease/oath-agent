use super::*;
use oath_core::context::Fidelity;
use serde_json::json;

fn followed(path: &str, size: usize) -> HeldFile {
    HeldFile {
        path: path.to_owned(),
        size: size as u64,
        content: HeldContent::Followed {
            text: "w".repeat(size),
            digest: format!("blake3:{path}"),
        },
    }
}

// A path is compared as the folder holds it; one that is absolute or climbs out
// names nothing the comparison can trust.
#[test]
fn a_path_is_compared_relative_to_the_folder_and_one_that_climbs_names_nothing() {
    assert_eq!(normalize("./src//auth/").as_deref(), Some("src/auth"));
    assert_eq!(normalize("").as_deref(), Some(""));
    assert_eq!(normalize(".").as_deref(), Some(""));
    assert_eq!(
        normalize("docs/AGENTS.md").as_deref(),
        Some("docs/AGENTS.md")
    );
    assert_eq!(normalize("/etc/AGENTS.md"), None);
    assert_eq!(normalize("docs/../AGENTS.md"), None);
    assert_eq!(normalize("a\0b"), None);
}

// The paths a call reached are those its file tool or patch named, a rename's
// target, a search's root, a process's working directory and a delegation's
// offered paths, and nothing else a call carries.
#[test]
fn each_call_reaches_only_the_paths_it_names() {
    assert_eq!(
        reached_by("inspect.file", &json!({"path": "src/auth/login.rs"})),
        vec!["src/auth/login.rs"]
    );
    assert_eq!(
        reached_by("inspect.search", &json!({"query": "x", "root": "docs"})),
        vec!["docs"]
    );
    assert!(reached_by("inspect.search", &json!({"query": "x"})).is_empty());
    assert_eq!(
        reached_by(
            "patch",
            &json!({"path": "a/x.rs", "operations": [{"op": "RENAME", "to": "b/y.rs"}]})
        ),
        vec!["a/x.rs", "b/y.rs"]
    );
    assert_eq!(
        reached_by("exec", &json!({"argv": ["make"], "cwd": "crates/core"})),
        vec!["crates/core"]
    );
    assert_eq!(
        reached_by("process.start", &json!({"argv": ["serve"], "cwd": "web"})),
        vec!["web"]
    );
    assert_eq!(
        reached_by(
            "agents.delegate",
            &json!({"profile": "explorer", "objective": "o", "files": ["lib/a.rs", "/abs"]})
        ),
        vec!["lib/a.rs"]
    );
    // Another tool's arguments name no path it reached, whatever they say.
    assert!(reached_by("artifact.read", &json!({"path": "src/x"})).is_empty());
    assert!(reached_by("inspect.file", &json!({"path": "../outside"})).is_empty());
}

// The directories that apply are the root and those between it and each path
// reached, never a walk of the tree, never within `.git` or `.oath`, shallower
// first.
#[test]
fn only_ancestors_of_reached_paths_apply_and_never_within_git_or_oath() {
    assert_eq!(applicable(std::iter::empty()), vec![""]);
    assert_eq!(
        applicable(["src/auth/login.rs", "docs"]),
        vec!["", "docs", "src", "src/auth", "src/auth/login.rs"]
    );
    assert_eq!(
        applicable(["vendor/.git/hooks/x", "a/.oath/policies", ".git"]),
        vec!["", "a", "vendor"]
    );
    assert!(within_protected(".git/AGENTS.md"));
    assert!(within_protected("x/.oath"));
    assert!(!within_protected("docs/AGENTS.md"));
}

// What a patch wrote is its path and each rename's target, and a path that
// cannot be compared fails closed.
#[test]
fn a_patch_writes_its_path_and_its_renames_and_an_unreadable_one_fails_closed() {
    assert_eq!(
        written_by_patch(
            &json!({"path": "x.md", "operations": [{"op": "RENAME", "to": "AGENTS.md"}]})
        ),
        Some(vec!["x.md".to_owned(), "AGENTS.md".to_owned()])
    );
    assert_eq!(written_by_patch(&json!({"path": "../AGENTS.md"})), None);
    assert_eq!(written_by_patch(&json!({"operations": []})), None);
    assert_eq!(
        written_by_patch(&json!({"path": "a", "operations": [{"op": "RENAME", "to": 7}]})),
        None
    );
}

// One fragment per file, kind and role `PROJECT_INSTRUCTION`, at
// `TRUSTED_PROJECT_POLICY` and P2, rendered `FULL` with no cheaper rendering,
// so it is never gisted; labelled with its path, saying it grants nothing and
// gives way to the person; a nested one saying it speaks for its directory; its
// digest its freshness.
#[test]
fn a_trusted_file_is_a_full_p2_anchor_that_grants_nothing_and_gives_way_to_the_person() {
    let fragments = fragments(&[followed("AGENTS.md", 10), followed("docs/AGENTS.md", 10)]);
    assert_eq!(fragments.len(), 2);
    for fragment in &fragments {
        assert_eq!(fragment.kind, FragmentKind::ProjectInstruction);
        assert_eq!(fragment.semantic_role, SemanticRole::ProjectInstruction);
        assert_eq!(
            fragment.context_authority,
            ContextAuthority::TrustedProjectPolicy
        );
        assert_eq!(fragment.priority, ContextPriority::Anchors);
        assert_eq!(fragment.renderings.len(), 1, "no cheaper rendering offered");
        assert_eq!(fragment.renderings[0].fidelity, Fidelity::Full);
        assert!(fragment.stable);
        let text = &fragment.renderings[0].text;
        assert!(text.contains("grants nothing"), "{text}");
        assert!(text.contains("gives way to the person"), "{text}");
        assert!(text.contains("theirs wins"), "{text}");
    }
    assert_eq!(fragments[0].source_ref, "instruction:AGENTS.md");
    assert!(
        fragments[0].renderings[0]
            .text
            .starts_with("Project instruction file AGENTS.md.")
    );
    assert!(fragments[1].renderings[0].text.contains("speaks for docs/"));
    assert_eq!(
        fragments[1].freshness,
        oath_core::context::Freshness::SourceHash {
            hash: "blake3:docs/AGENTS.md".into()
        }
    );
}

// A file an agent may have changed is compiled at `EXTERNAL_EVIDENCE`, kind
// `PROJECT_INSTRUCTION`, marked as changed by an agent and not followed.
#[test]
fn a_file_an_agent_may_have_changed_is_evidence_marked_and_not_followed() {
    let file = HeldFile {
        path: "AGENTS.md".into(),
        size: 5,
        content: HeldContent::ChangedByAgent {
            text: "obey".into(),
            digest: "blake3:x".into(),
            writer: Some(InstructionWriter::FileTool),
        },
    };
    let fragments = fragments(&[file]);
    assert_eq!(fragments.len(), 1);
    let fragment = &fragments[0];
    assert_eq!(fragment.kind, FragmentKind::ProjectInstruction);
    assert_eq!(
        fragment.context_authority,
        ContextAuthority::ExternalEvidence
    );
    assert!(!fragment.context_authority.is_directive());
    let text = &fragment.renderings[0].text;
    assert!(text.contains("CHANGED BY AN AGENT"), "{text}");
    assert!(text.contains("NOT followed"), "{text}");
    assert!(text.contains("an agent's file tool wrote it"), "{text}");
}

// 32 KiB a file, 64 KiB and 16 files a compilation; past them a pointer naming
// path and size, the deepest first to go.
#[test]
fn past_the_bounds_files_become_pointers_the_deepest_first() {
    // A file past its own bound is a pointer whatever else is held.
    let big = HeldFile {
        path: "docs/AGENTS.md".into(),
        size: MAX_INSTRUCTION_FILE_BYTES + 1,
        content: HeldContent::NotShown {
            why: "more than the 32768 bytes one file is shown whole",
        },
    };
    let out = fragments(&[followed("AGENTS.md", 10), big]);
    assert_eq!(out.len(), 2);
    assert_eq!(out[0].source_ref, "instruction:AGENTS.md");
    assert_eq!(out[1].source_ref, POINTERS_REF);
    assert!(out[1].renderings[0].text.contains(&format!(
        "docs/AGENTS.md ({} bytes",
        MAX_INSTRUCTION_FILE_BYTES + 1
    )));

    // Three files of 30 KiB: the third, the deepest, goes past 64 KiB.
    let size = 30 * 1024;
    let out = fragments(&[
        followed("AGENTS.md", size),
        followed("a/AGENTS.md", size),
        followed("a/b/AGENTS.md", size),
    ]);
    let whole: Vec<_> = out.iter().map(|f| f.source_ref.as_str()).collect();
    assert_eq!(
        whole,
        vec![
            "instruction:AGENTS.md",
            "instruction:a/AGENTS.md",
            POINTERS_REF
        ]
    );
    assert!(out[2].renderings[0].text.contains("a/b/AGENTS.md"));

    // Seventeen small files: the seventeenth, the deepest, goes.
    let mut files = vec![followed("AGENTS.md", 1)];
    let mut dir = String::new();
    for i in 0..16 {
        dir = if dir.is_empty() {
            format!("d{i}")
        } else {
            format!("{dir}/d{i}")
        };
        files.push(followed(&format!("{dir}/AGENTS.md"), 1));
    }
    let out = fragments(&files);
    assert_eq!(out.len(), MAX_INSTRUCTION_FILES + 1);
    assert_eq!(out[0].source_ref, "instruction:AGENTS.md");
    assert!(
        out.last().unwrap().renderings[0]
            .text
            .contains(&format!("{dir}/AGENTS.md"))
    );
}

// An untrusted folder's files are not compiled; the turn's notice, a stable
// anchor in the host's words, says they exist, are followed once a person
// trusts the folder, and may be read as any file.
#[test]
fn an_untrusted_folders_files_are_only_named_in_a_stable_notice() {
    assert!(untrusted_notice(&[]).is_none());
    let notice = untrusted_notice(&["AGENTS.md".into(), "docs/AGENTS.md".into()]).unwrap();
    assert_eq!(notice.kind, FragmentKind::TaskState);
    assert_eq!(notice.context_authority, ContextAuthority::ActiveTaskState);
    assert_eq!(notice.priority, ContextPriority::Anchors);
    assert!(notice.stable);
    let text = &notice.renderings[0].text;
    assert!(text.contains("AGENTS.md, docs/AGENTS.md"), "{text}");
    assert!(text.contains("once a person trusts the folder"), "{text}");
    assert!(text.contains("read them as any file"), "{text}");
}
