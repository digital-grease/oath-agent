//! A reader that stops reading ends oath quietly, with the code a shell
//! gives a program `SIGPIPE` stopped (`apps/cli/src/closed_output.rs`).

use std::io::Read as _;
use std::process::Stdio;

/// Run `oath` with `arguments`, its standard output a pipe whose reader is
/// already gone, and return its exit code and what it wrote to standard
/// error.
fn into_a_closed_pipe(arguments: &[&str]) -> (Option<i32>, String) {
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let mut child = crate::scratch::oath_command()
        .args(arguments)
        .stdout(writer)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut said = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut said)
        .unwrap();
    (child.wait().unwrap().code(), said)
}

// `oath version | head -2` panicking: a command whose output's reader is gone
// ends with 141 and says nothing, no panic's words on standard error.
#[test]
fn a_command_whose_reader_is_gone_ends_with_141_and_says_nothing() {
    for arguments in [&["version"][..], &["theme", "list"][..]] {
        let (code, said) = into_a_closed_pipe(arguments);
        assert_eq!(code, Some(141), "{arguments:?}: {said}");
        assert!(said.is_empty(), "{arguments:?} said: {said}");
    }
}
