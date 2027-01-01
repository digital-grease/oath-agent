//! The person's toolchain in `config.toml`, `[sandbox]`: read from the system's
//! and the person's file alone, key by key, each value's form checked as it is
//! read; shown by the inspection with each layer; and never read from a
//! project's.

use std::path::PathBuf;

use oath_core::config_error::ConfigLayer;
use oath_runtime::effective::{HostDirectories, Overrides, Sources, ValueSource, inspect};
use oath_runtime::instructions::{ConfigFiles, FileState};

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

    fn files(&self) -> ConfigFiles {
        ConfigFiles {
            system: Some(self.dir.path().join("system/config.toml")),
            user: Some(self.dir.path().join("person/config.toml")),
        }
    }
}

// Each of `[sandbox]`'s keys is the person's over the system's over its
// default, a list replacing the one beneath it whole; `cache = true` with no
// variables named sets six.
#[test]
fn the_toolchain_is_read_from_the_systems_and_the_persons_file_key_by_key() {
    let lab = Lab::new();
    lab.write(
        "system/config.toml",
        "schema_version = 1\n[sandbox]\ntoolchains = [\"/opt/rust\"]\ncache = true\n",
    );
    lab.write(
        "person/config.toml",
        "schema_version = 1\n[sandbox]\ntoolchains = [\"~/.rustup\", \"~/.cargo\"]\n\
         path = [\"~/.cargo/bin\"]\n",
    );
    let loaded = oath_runtime::instructions::load(&lab.files());
    assert_eq!(loaded.notices, Vec::new());
    let sandbox = &loaded.settings.sandbox;
    assert_eq!(sandbox.toolchains, ["~/.rustup", "~/.cargo"]);
    assert_eq!(sandbox.path, ["~/.cargo/bin"]);
    assert!(sandbox.cache);
    let declared = sandbox.declaration();
    assert_eq!(declared.cache_environment.len(), 6);
    assert!(
        declared
            .cache_environment
            .contains(&("CARGO_HOME".to_owned(), "cargo".to_owned()))
    );
    let inspection = inspect(
        &Sources {
            config: lab.files(),
            ..Sources::default()
        },
        &Overrides::default(),
        HostDirectories::default(),
    );
    let toolchains = inspection
        .values
        .iter()
        .find(|v| v.key == "sandbox.toolchains")
        .unwrap();
    assert_eq!(
        toolchains
            .layers
            .iter()
            .map(|(s, _)| *s)
            .collect::<Vec<_>>(),
        [
            ValueSource::Default,
            ValueSource::System,
            ValueSource::Person
        ]
    );
    assert_eq!(
        toolchains.effective,
        serde_json::json!(["~/.rustup", "~/.cargo"])
    );
    for key in ["sandbox.path", "sandbox.cache", "sandbox.cache_environment"] {
        assert!(inspection.values.iter().any(|v| v.key == key), "{key}");
    }
}

// Adversarial list: `cache_environment` naming `LD_PRELOAD` or `PATH` is
// refused, and so is a folder or a `PATH` entry not in a folder's form or
// outside every folder its file declares; each sets its file aside whole,
// placed at its key, and the toolchain is then none, which shows a sandbox
// less.
#[test]
fn a_cache_variable_the_sandbox_sets_or_a_path_outside_every_folder_sets_the_file_aside() {
    let many_folders = format!(
        "[sandbox]\ntoolchains = [{}]\n",
        vec!["\"~/a\""; 17].join(", ")
    );
    let many_variables = format!(
        "[sandbox]\ncache_environment = {{ {} }}\n",
        (0..33)
            .map(|n| format!("V{n} = \"d\""))
            .collect::<Vec<_>>()
            .join(", ")
    );
    for (text, key) in [
        (many_folders.as_str(), "sandbox.toolchains"),
        (many_variables.as_str(), "sandbox.cache_environment"),
        ("[sandbox]\npath = [\"~/a:b\"]\n", "sandbox.path[1]"),
        (
            "[sandbox]\ncache = true\ncache_environment = { LD_PRELOAD = \"x\" }\n",
            "sandbox.cache_environment",
        ),
        (
            "[sandbox]\ncache = true\ncache_environment = { PATH = \"bin\" }\n",
            "sandbox.cache_environment",
        ),
        (
            "[sandbox]\ncache_environment = { CARGO_HOME = \"../cargo\" }\n",
            "sandbox.cache_environment.CARGO_HOME",
        ),
        (
            "[sandbox]\ntoolchains = [\"~/.cargo\"]\npath = [\"~/.local/bin\"]\n",
            "sandbox.path[1]",
        ),
        (
            "[sandbox]\ntoolchains = [\"~/../etc\"]\n",
            "sandbox.toolchains[1]",
        ),
        (
            "[sandbox]\ntoolchains = [\"relative\"]\n",
            "sandbox.toolchains[1]",
        ),
        ("[sandbox]\ncache = \"yes\"\n", "sandbox.cache"),
    ] {
        let lab = Lab::new();
        let path = lab.write("person/config.toml", &format!("schema_version = 1\n{text}"));
        let (state, _) = oath_runtime::instructions::read_config_file(&path, ConfigLayer::Person);
        let FileState::SetAside { error, .. } = state else {
            panic!("{text:?} was read");
        };
        assert_eq!(error.key.as_deref(), Some(key), "{text:?}: {error}");
        assert!(!error.to_string().contains("../cargo"), "{error}");
        let loaded = oath_runtime::instructions::load(&lab.files());
        assert_eq!(loaded.settings.sandbox, Default::default());
        assert!(loaded.settings.sandbox.declaration().is_empty());
        assert!(
            loaded.refusal.is_none(),
            "a toolchain set aside refuses no host"
        );
    }
}

// Adversarial list: a project's `.oath/config.toml` naming `[sandbox]` is not
// read; no repository declares a toolchain.
#[test]
fn a_projects_sandbox_is_never_read() {
    let lab = Lab::new();
    let folder = lab.dir.path().join("project");
    lab.write(
        "project/.oath/config.toml",
        "schema_version = 1\n[sandbox]\ntoolchains = [\"/\"]\ncache = true\n",
    );
    let inspection = inspect(
        &Sources {
            folder: Some(folder),
            config: lab.files(),
            ..Sources::default()
        },
        &Overrides::default(),
        HostDirectories::default(),
    );
    let toolchains = inspection
        .values
        .iter()
        .find(|v| v.key == "sandbox.toolchains")
        .unwrap();
    assert_eq!(
        toolchains.layers.len(),
        1,
        "the default alone: {toolchains:?}"
    );
    assert_eq!(toolchains.effective, serde_json::json!([]));
    let loaded = oath_runtime::instructions::load(&lab.files());
    assert_eq!(loaded.settings.sandbox, Default::default());
}

// The build cache is no workspace, so it is among the directories no session's
// folder is, holds or lies within.
#[test]
fn the_build_cache_is_among_the_directories_no_session_works_in() {
    let lab = Lab::new();
    let cache = lab.dir.path().join("cache/oath/build-cache");
    std::fs::create_dir_all(cache.join("cargo")).unwrap();
    let config = oath_runtime::RuntimeConfig::new(
        lab.dir.path().join("work"),
        oath_runtime::ModelSource::Scripted {
            script: "[]".to_owned(),
        },
    )
    .with_toolchain(oath_runtime::ToolchainConfig {
        declaration: oath_runtime::settings::SandboxSettings {
            cache: true,
            ..Default::default()
        }
        .declaration(),
        home: None,
        cache: Some(cache.clone()),
    });
    let reserved = oath_runtime::roots::reserved_for(&config);
    for folder in [
        cache.clone(),
        cache.join("cargo"),
        lab.dir.path().join("cache"),
    ] {
        let refused = reserved.check_root(&folder).unwrap_err();
        assert!(refused.to_string().contains("build cache"), "{refused}");
    }
}

// What is run for a person outside every sandbox is no agent's to write: their notifier and the
// script it is given, their browser, and what opens a file for them.
#[test]
fn no_session_works_in_a_folder_that_holds_what_is_run_for_its_person() {
    let dir = tempfile::tempdir().unwrap();
    let folder = |name: &str| {
        let folder = dir.path().join(name);
        std::fs::create_dir_all(&folder).unwrap();
        folder
    };
    let (told, script, browser, editor, other) = (
        folder("told"),
        folder("script"),
        folder("browser"),
        folder("editor"),
        folder("other"),
    );
    let within = |folder: &std::path::Path, name: &str| folder.join(name).display().to_string();
    let config = |notify: Vec<String>| {
        oath_runtime::RuntimeConfig::new(
            dir.path().join("work"),
            oath_runtime::ModelSource::Scripted {
                script: "[]".to_owned(),
            },
        )
        .with_notify(oath_runtime::settings::NotifySettings {
            command: Some(notify),
            ..Default::default()
        })
        .with_browser(oath_runtime::browsers::BrowserSettings {
            executable: Some(browser.join("chromium")),
            ..Default::default()
        })
        .reserving_command(
            vec![within(&editor, "open"), "{path}".to_owned()],
            "what the shell runs for `[shell] open`",
        )
    };
    let refused = |notify: Vec<String>, folder: &std::path::Path| {
        oath_runtime::roots::reserved_for(&config(notify))
            .check_root(folder)
            .err()
            .map(|refused| refused.to_string())
    };
    // There yet or not.
    let own = || vec![within(&told, "ring")];
    for (folder, what) in [
        (&told, "[notify] command"),
        (&browser, "[browser] executable"),
        (&editor, "[shell] open"),
    ] {
        let why = refused(own(), folder).unwrap();
        assert!(why.contains(what), "{why}");
    }
    let why = refused(
        vec!["python3".to_owned(), within(&script, "ring.py")],
        &script,
    )
    .unwrap();
    assert!(why.contains("[notify] command"), "{why}");
    assert_eq!(refused(own(), &other), None);
    assert_eq!(refused(own(), &script), None, "it runs nothing there");
}
