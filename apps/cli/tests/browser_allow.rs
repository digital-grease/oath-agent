//! `oath browser allow`: what its person is given to run, and only where there is something to run.

use std::process::Command;

use oath_execution::browser::allow;
use oath_execution::sandbox::environment::{BrowserStanding, browser_standing};

// What is printed is piped to a shell of root's, so it is the script or it is nothing: a system that
// holds no browser, or lets one already, is told so on standard error alone.
#[test]
fn what_is_printed_to_be_run_as_root_is_the_script_or_nothing() {
    let stands = tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(browser_standing())
        .unwrap();
    let home = tempfile::tempdir().unwrap();
    let said = |arguments: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_oath"))
            .args(["browser", "allow"])
            .args(arguments)
            .env("HOME", home.path())
            .env_remove("XDG_STATE_HOME")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        (
            String::from_utf8(output.stdout).unwrap(),
            String::from_utf8(output.stderr).unwrap(),
        )
    };
    let (script, why) = said(&[]);
    if stands == BrowserStanding::Held {
        assert_eq!(script, allow::script(false));
    } else {
        assert_eq!(script, "");
        assert!(why.starts_with("nothing to let: "), "{why}");
    }
    let (script, why) = said(&["--remove"]);
    if stands == BrowserStanding::Let {
        assert_eq!(script, allow::script(true));
    } else if script.is_empty() {
        assert!(why.starts_with("nothing to take back: "), "{why}");
    }
}
