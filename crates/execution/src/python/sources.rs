//! The Python the host ships, embedded in the binary.
//!
//! The `oath` SDK and the kernel are written out of the binary at
//! provisioning, so the Python a kernel runs is the Python its host was built
//! with: a host and its kernel cannot drift apart. The locked package list is
//! embedded the same way.

/// The CPython version every runtime provisions.
///
/// **Provisional**: the newest 3.13 patch `uv` offered when this was written, a
/// minor behind the newest release so the locked packages' wheels are mature.
pub const PYTHON_VERSION: &str = "3.13.15";

/// The kernel's packages, every one pinned and hashed (`python/kernel/requirements.lock`).
pub const REQUIREMENTS_LOCK: &str = include_str!("../../../../python/kernel/requirements.lock");

/// Each source file, by its path under the runtime's `site` directory.
pub const SOURCES: &[(&str, &str)] = &[
    (
        "oath/__init__.py",
        include_str!("../../../../python/runtime-sdk/src/oath/__init__.py"),
    ),
    (
        "oath/_channel.py",
        include_str!("../../../../python/runtime-sdk/src/oath/_channel.py"),
    ),
    (
        "oath/_records.py",
        include_str!("../../../../python/runtime-sdk/src/oath/_records.py"),
    ),
    (
        "oath/agents.py",
        include_str!("../../../../python/runtime-sdk/src/oath/agents.py"),
    ),
    (
        "oath/artifacts.py",
        include_str!("../../../../python/runtime-sdk/src/oath/artifacts.py"),
    ),
    (
        "oath/browser.py",
        include_str!("../../../../python/runtime-sdk/src/oath/browser.py"),
    ),
    (
        "oath/errors.py",
        include_str!("../../../../python/runtime-sdk/src/oath/errors.py"),
    ),
    (
        "oath/fs.py",
        include_str!("../../../../python/runtime-sdk/src/oath/fs.py"),
    ),
    (
        "oath/handles.py",
        include_str!("../../../../python/runtime-sdk/src/oath/handles.py"),
    ),
    (
        "oath/history.py",
        include_str!("../../../../python/runtime-sdk/src/oath/history.py"),
    ),
    (
        "oath/integrations.py",
        include_str!("../../../../python/runtime-sdk/src/oath/integrations.py"),
    ),
    (
        "oath/memory.py",
        include_str!("../../../../python/runtime-sdk/src/oath/memory.py"),
    ),
    (
        "oath/plugin.py",
        include_str!("../../../../python/runtime-sdk/src/oath/plugin.py"),
    ),
    (
        "oath/proc.py",
        include_str!("../../../../python/runtime-sdk/src/oath/proc.py"),
    ),
    (
        "oath/skill_runner.py",
        include_str!("../../../../python/runtime-sdk/src/oath/skill_runner.py"),
    ),
    (
        "oath/skills.py",
        include_str!("../../../../python/runtime-sdk/src/oath/skills.py"),
    ),
    (
        "oath/task.py",
        include_str!("../../../../python/runtime-sdk/src/oath/task.py"),
    ),
    (
        "oath/web.py",
        include_str!("../../../../python/runtime-sdk/src/oath/web.py"),
    ),
    (
        "oath/workspace.py",
        include_str!("../../../../python/runtime-sdk/src/oath/workspace.py"),
    ),
    (
        "oath_kernel/__init__.py",
        include_str!("../../../../python/kernel/src/oath_kernel/__init__.py"),
    ),
    (
        "oath_kernel/__main__.py",
        include_str!("../../../../python/kernel/src/oath_kernel/__main__.py"),
    ),
    (
        "oath_kernel/catalog.py",
        include_str!("../../../../python/kernel/src/oath_kernel/catalog.py"),
    ),
    (
        "oath_kernel/display.py",
        include_str!("../../../../python/kernel/src/oath_kernel/display.py"),
    ),
    (
        "oath_kernel/snapshot.py",
        include_str!("../../../../python/kernel/src/oath_kernel/snapshot.py"),
    ),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_python_source_on_disk_is_embedded() {
        // A file added to `python/` and not listed here would be missing from
        // every provisioned runtime, and nothing else would notice.
        let repository = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut on_disk = Vec::new();
        for base in ["python/runtime-sdk/src", "python/kernel/src"] {
            let base = repository.join(base);
            let mut stack = vec![base.clone()];
            while let Some(dir) = stack.pop() {
                for entry in std::fs::read_dir(&dir).unwrap() {
                    let path = entry.unwrap().path();
                    if path.is_dir() {
                        stack.push(path);
                    } else if path.extension().is_some_and(|e| e == "py") {
                        on_disk.push(
                            path.strip_prefix(&base)
                                .unwrap()
                                .to_string_lossy()
                                .into_owned(),
                        );
                    }
                }
            }
        }
        on_disk.sort();
        let embedded: Vec<String> = SOURCES.iter().map(|(p, _)| (*p).to_owned()).collect();
        assert_eq!(embedded, on_disk);
    }
}
