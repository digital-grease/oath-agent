//! The diff artifact a change set carries.
//!
//! **Provisional.** Each changed file is written as one whole-file hunk in the
//! unified format: every old line removed and every new line added. That is a
//! valid patch any reader or `git apply` accepts, and it is honest about what
//! changed; it is not the minimal diff a person would want to review. A
//! minimal diff is presentation, which the parent-review flow owns; the change
//! set's file contents, not this text, are what a publish writes.

use oath_core::workspace::{FileChange, FileChangeKind};

/// One change to describe: the change, and the content on each side.
#[derive(Debug)]
pub struct DiffInput<'a> {
    /// The change.
    pub change: &'a FileChange,
    /// The content it was made against, absent for an addition.
    pub before: Option<&'a [u8]>,
    /// The content after it, absent for a deletion.
    pub after: Option<&'a [u8]>,
}

/// The unified diff of `inputs`, in their order.
#[must_use]
pub fn unified(inputs: &[DiffInput<'_>]) -> String {
    let mut out = String::new();
    for input in inputs {
        let path = &input.change.path;
        let (from, to) = match input.change.kind {
            FileChangeKind::Added => ("/dev/null".to_owned(), format!("b/{path}")),
            FileChangeKind::Deleted => (format!("a/{path}"), "/dev/null".to_owned()),
            FileChangeKind::Modified => (format!("a/{path}"), format!("b/{path}")),
        };
        out.push_str(&format!("diff --oath a/{path} b/{path}\n"));
        let before = input.before.unwrap_or_default();
        let after = input.after.unwrap_or_default();
        match (text(before), text(after)) {
            (Some(before), Some(after)) => {
                out.push_str(&format!("--- {from}\n+++ {to}\n"));
                let old: Vec<&str> = lines(before);
                let new: Vec<&str> = lines(after);
                if old.is_empty() && new.is_empty() {
                    continue;
                }
                out.push_str(&format!(
                    "@@ -{} +{} @@\n",
                    range(old.len()),
                    range(new.len())
                ));
                for line in &old {
                    push_line(&mut out, '-', line);
                }
                for line in &new {
                    push_line(&mut out, '+', line);
                }
            }
            _ => out.push_str(&format!("Binary files {from} and {to} differ\n")),
        }
    }
    out
}

/// `bytes` as text, or `None` for content a diff should call binary.
fn text(bytes: &[u8]) -> Option<&str> {
    if bytes.contains(&0) {
        return None;
    }
    std::str::from_utf8(bytes).ok()
}

/// Lines with their terminators kept, so a missing final newline survives.
fn lines(text: &str) -> Vec<&str> {
    text.split_inclusive('\n').collect()
}

fn range(count: usize) -> String {
    match count {
        0 => "0,0".to_owned(),
        1 => "1".to_owned(),
        n => format!("1,{n}"),
    }
}

fn push_line(out: &mut String, sign: char, line: &str) {
    out.push(sign);
    out.push_str(line);
    if !line.ends_with('\n') {
        out.push_str("\n\\ No newline at end of file\n");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn change(path: &str, kind: FileChangeKind) -> FileChange {
        FileChange {
            path: path.into(),
            kind,
            base_hash: None,
            target_hash: None,
            executable: None,
            content_artifact_id: None,
        }
    }

    #[test]
    fn a_modification_is_one_whole_file_hunk() {
        let modified = change("src/a.rs", FileChangeKind::Modified);
        let diff = unified(&[DiffInput {
            change: &modified,
            before: Some(b"one\ntwo\n"),
            after: Some(b"one\nthree"),
        }]);
        assert_eq!(
            diff,
            "diff --oath a/src/a.rs b/src/a.rs\n--- a/src/a.rs\n+++ b/src/a.rs\n\
             @@ -1,2 +1,2 @@\n-one\n-two\n+one\n+three\n\\ No newline at end of file\n"
        );
    }

    #[test]
    fn additions_deletions_and_binary_content_say_what_they_are() {
        let added = change("new", FileChangeKind::Added);
        let deleted = change("old", FileChangeKind::Deleted);
        let binary = change("img", FileChangeKind::Modified);
        let diff = unified(&[
            DiffInput {
                change: &added,
                before: None,
                after: Some(b"x\n"),
            },
            DiffInput {
                change: &deleted,
                before: Some(b"y\n"),
                after: None,
            },
            DiffInput {
                change: &binary,
                before: Some(b"\0a"),
                after: Some(b"\0b"),
            },
        ]);
        assert!(diff.contains("--- /dev/null\n+++ b/new\n@@ -0,0 +1 @@\n+x\n"));
        assert!(diff.contains("--- a/old\n+++ /dev/null\n@@ -1 +0,0 @@\n-y\n"));
        assert!(diff.contains("Binary files a/img and b/img differ\n"));
    }
}
