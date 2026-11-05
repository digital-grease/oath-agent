//! A wildcard destination on a public suffix, end to end.
//!
//! `*.github.io:443` would reach every site anyone may register beneath
//! `github.io`. Wherever the host reads a destination from what a model, a
//! configuration or a person wrote, it refuses one, naming the suffix and
//! why: a process's own `network.connect`, a local server's declared
//! network and a binding for processes' destinations. The pure rule and the
//! broker's judgement of one stored before are `oath-core`'s and
//! `oath-execution`'s tests; doctor's naming of one is `oath-store`'s.
//!
//! These use `extension_network`'s lab, and need what it needs.

use oath_core::capability::ApprovalResolution;
use oath_runtime::SessionRuntime;
use serde_json::json;

use crate::extension_network::{Lab, answering, asked_for, call, text};

/// What the refusal of a wildcard on `suffix` says, whoever wrote it.
fn refusal_of(suffix: &str) -> String {
    format!(
        "*.{suffix} would reach any site anyone can register beneath {suffix}, which is a public suffix"
    )
}

// A model's `exec` asking for its process's own `network.connect` on a wildcard
// on a public suffix fails, the model told the suffix and why, and its person
// is asked nothing; a wildcard one label further down is asked about as any
// destination is.
#[tokio::test(flavor = "multi_thread")]
async fn a_processs_wildcard_on_a_public_suffix_fails_the_call_naming_it_and_asks_nothing() {
    let lab = Lab::new(&[]);
    let exec = |destination: &str| {
        call(
            "exec",
            json!({
                "argv": ["true"],
                "grants": [{
                    "capability": "network.connect",
                    "destinations": [destination],
                }],
            }),
        )
    };
    let rt = lab.runtime(&[
        exec("*.github.io:443"),
        exec("*.co.uk:443"),
        exec("*.example.co.uk:443"),
        text("done"),
    ]);
    let session_id = rt.create_session("public suffixes").await.unwrap();
    let asked = lab
        .drive(&rt, session_id, answering(ApprovalResolution::Denied))
        .await;
    let network = asked_for(&asked, "network.connect");
    let [network] = network[..] else {
        panic!("only the wildcard one label further down is asked about: {asked:?}");
    };
    assert!(
        network.reason.contains("*.example.co.uk:443"),
        "{}",
        network.reason
    );
    let observed = lab.observed(lab.root_agent(session_id), "exec");
    assert_eq!(observed.len(), 3, "{observed:?}");
    for ((ok, said), suffix) in observed.iter().zip(["github.io", "co.uk"]) {
        assert!(!ok, "{said}");
        assert!(said.contains(&refusal_of(suffix)), "{said}");
    }
    assert!(lab.process_grants().is_empty());
    rt.shutdown().await;
}

// A local server whose configuration declares a wildcard on a public suffix is
// not loaded, and a binding for processes whose destinations name one is not
// either; each notice names the suffix and why. `githubusercontent.com` is one,
// from the list's private section.
#[tokio::test(flavor = "multi_thread")]
async fn a_declared_wildcard_on_a_public_suffix_is_not_loaded_and_the_notice_names_it() {
    let lab = Lab::new(&[("pages", "network = [\"*.s3.amazonaws.com:443\"]\n")]);
    let credentials = lab.root.join("config/credentials.toml");
    let mut declared = std::fs::read_to_string(&credentials).unwrap();
    declared.push_str(
        "[credentials.raw-token]\nprocess = true\n\
         destinations = [\"*.githubusercontent.com:443\"]\ninject = \"bearer\"\n\
         environment = \"NOT_READ_BY_THE_TEST_RESOLVER\"\n",
    );
    std::fs::write(&credentials, declared).unwrap();
    let rt = lab.runtime_with(lab.config(&[text("done")], false));
    let notices = rt.extension_notices();
    assert!(
        notices.iter().any(|n| n.contains("pages")
            && n.contains("was not loaded")
            && n.contains(&refusal_of("s3.amazonaws.com"))),
        "{notices:?}"
    );
    assert!(
        notices.iter().any(
            |n| n.starts_with("credential binding raw-token was not loaded")
                && n.contains(&refusal_of("githubusercontent.com"))
        ),
        "{notices:?}"
    );
    assert_eq!(notices.len(), 2, "{notices:?}");
    rt.shutdown().await;
}
