//! A cloud identity's access against a token endpoint that, as Anthropic's
//! does, exchanges a token naming itself once and says nothing of a refusal.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};

use http::{HeaderName, HeaderValue};
use oath_core::time::FixedClock;
use oath_execution::credential::Keyring;
use oath_inference::http::{HttpResponse, Reach, TransportError};

use super::*;

/// A keyring held in memory.
#[derive(Debug, Default)]
struct MemoryKeyring(Mutex<std::collections::BTreeMap<(String, String), String>>);

impl Keyring for MemoryKeyring {
    fn get(&self, service: &str, account: &str) -> Result<Option<Secret>, String> {
        let key = (service.to_owned(), account.to_owned());
        Ok(self.0.lock().unwrap().get(&key).cloned().map(Secret::new))
    }
}

impl AccountKeyring for MemoryKeyring {
    fn set(&self, service: &str, account: &str, material: &Secret) -> Result<(), String> {
        self.0.lock().unwrap().insert(
            (service.to_owned(), account.to_owned()),
            material.expose_to_send().to_owned(),
        );
        Ok(())
    }

    fn delete(&self, service: &str, account: &str) -> Result<(), String> {
        let key = (service.to_owned(), account.to_owned());
        self.0.lock().unwrap().remove(&key);
        Ok(())
    }
}

/// How the endpoint answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mood {
    /// It gives access that lives this many seconds, to a token it has not
    /// seen.
    Gives(u64),
    /// It refuses every token.
    Refuses,
    /// It answers nothing.
    Down,
}

/// Anthropic's token endpoint, as far as an exchange can tell.
#[derive(Debug)]
struct Endpoint {
    mood: Mutex<Mood>,
    /// The identity tokens it has exchanged, each once.
    seen: Mutex<BTreeSet<String>>,
    asked: AtomicU32,
    /// How long it takes to answer.
    takes: Duration,
}

#[async_trait::async_trait]
impl HttpTransport for Endpoint {
    async fn post(
        &self,
        url: &str,
        _headers: Vec<(HeaderName, HeaderValue)>,
        body: Vec<u8>,
        _timeout: Duration,
        _reach: Reach,
    ) -> Result<HttpResponse, TransportError> {
        assert_eq!(url, "http://issuer.test/v1/oauth/token");
        let asked = self.asked.fetch_add(1, Ordering::SeqCst) + 1;
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let token = body["assertion"].as_str().unwrap().to_owned();
        let mood = *self.mood.lock().unwrap();
        let fresh = mood != Mood::Down && self.seen.lock().unwrap().insert(token);
        tokio::time::sleep(self.takes).await;
        let answer = |status, body: serde_json::Value| {
            Ok(HttpResponse {
                status,
                headers: Vec::new(),
                body: body.to_string().into_bytes(),
                peer: None,
            })
        };
        match mood {
            Mood::Gives(seconds) if fresh => answer(
                200,
                serde_json::json!({
                    "access_token": format!("sk-ant-oat01-{asked}"),
                    "token_type": "Bearer",
                    "expires_in": seconds,
                }),
            ),
            Mood::Gives(_) | Mood::Refuses => answer(
                401,
                serde_json::json!({
                    "type": "error",
                    "error": {"type": "authentication_error", "message": "Authentication failed"},
                }),
            ),
            Mood::Down => Err(TransportError::Connect("no route".into())),
        }
    }
}

/// A host with one identity token in a file, and a clock a test moves.
struct Lab {
    dir: tempfile::TempDir,
    endpoint: Arc<Endpoint>,
    keyring: Arc<MemoryKeyring>,
    clock: Arc<FixedClock>,
}

impl Lab {
    fn giving(seconds: u64) -> Self {
        Self::taking(seconds, Duration::ZERO)
    }

    fn taking(seconds: u64, takes: Duration) -> Self {
        let lab = Self {
            dir: tempfile::tempdir().unwrap(),
            endpoint: Arc::new(Endpoint {
                mood: Mutex::new(Mood::Gives(seconds)),
                seen: Mutex::default(),
                asked: AtomicU32::new(0),
                takes,
            }),
            keyring: Arc::default(),
            clock: Arc::new(FixedClock::frozen(
                Timestamp::parse_rfc3339("2001-02-03T12:00:00Z").unwrap(),
            )),
        };
        lab.rotate("one");
        lab
    }

    /// Give the identity token's file the token `name`s.
    fn rotate(&self, name: &str) {
        std::fs::write(self.file(), format!("{}\n", jwt(name))).unwrap();
    }

    fn file(&self) -> PathBuf {
        self.dir.path().join("token")
    }

    fn mood(&self, mood: Mood) {
        *self.endpoint.mood.lock().unwrap() = mood;
    }

    fn asked(&self) -> u32 {
        self.endpoint.asked.load(Ordering::SeqCst)
    }

    /// A host of this lab's: another process's, each one made.
    fn host(&self) -> CloudIdentities {
        CloudIdentities::new(
            StateDirectory::at(self.dir.path().join("state")),
            Arc::clone(&self.keyring) as Arc<dyn AccountKeyring>,
            Arc::clone(&self.endpoint) as Arc<dyn HttpTransport>,
            Arc::clone(&self.clock) as Arc<dyn Clock>,
            Endpoints::under("http://issuer.test"),
        )
        .telling(
            vec![("AWS_PROFILE".into(), "work".into())],
            Duration::from_secs(10),
        )
    }

    fn source(&self, workspace: Option<&str>) -> CredentialSource {
        CredentialSource::AnthropicFederation {
            organization: "01234567-89ab-cdef-0123-456789abcdef".into(),
            rule: "fdrl_01".into(),
            service_account: None,
            workspace: workspace.map(str::to_owned),
            identity: IdentityTokenSource::File {
                path: self.file().display().to_string(),
            },
        }
    }

    fn identity(&self) -> CloudIdentity {
        self.host()
            .of("workload", &self.source(Some("wrkspc_01")))
            .unwrap()
    }

    /// Move the clock on by `seconds`.
    fn wait(&self, seconds: u64) {
        self.clock.advance(Duration::from_secs(seconds));
    }
}

fn jwt(name: &str) -> String {
    format!("eyJhbGciOiJSUzI1NiJ9.{name}.c2ln")
}

async fn given(identity: &CloudIdentity) -> String {
    identity.access().await.unwrap().expose_to_send().to_owned()
}

fn command(words: &[&str], kept: &[&str]) -> TokenCommand {
    TokenCommand {
        command: words.iter().map(|&w| w.to_owned()).collect(),
        environment_kept: kept.iter().map(|&w| w.to_owned()).collect(),
    }
}

// An identity token is exchanged once: the next call, a host started again,
// and another deployment naming the same identity all use what it bought.
#[tokio::test]
async fn an_identity_token_is_exchanged_once_for_every_call_and_host() {
    let lab = Lab::giving(3_600);
    let first = lab.identity();
    assert_eq!(given(&first).await, "sk-ant-oat01-1");
    assert_eq!(given(&first).await, "sk-ant-oat01-1");
    assert_eq!(given(&lab.identity()).await, "sk-ant-oat01-1", "a restart");
    let other = lab
        .host()
        .of("another-deployment", &lab.source(Some("wrkspc_01")))
        .unwrap();
    assert_eq!(given(&other).await, "sk-ant-oat01-1");
    assert_eq!(lab.asked(), 1);
}

// Two hosts that ask at once make one exchange between them: the second waits
// for the first's and reads it, rather than sending the token it spent.
#[tokio::test(flavor = "multi_thread")]
async fn hosts_that_ask_at_once_make_one_exchange() {
    let lab = Lab::taking(3_600, Duration::from_millis(100));
    let asking: Vec<_> = (0..6)
        .map(|_| {
            let identity = lab.identity();
            tokio::spawn(async move { given(&identity).await })
        })
        .collect();
    for asked in asking {
        assert_eq!(asked.await.unwrap(), "sk-ant-oat01-1");
    }
    assert_eq!(lab.asked(), 1);
}

// A call that stops being waited for, as a cancelled turn's is, leaves its
// exchange running to its end, so what the token bought is kept.
#[tokio::test(flavor = "multi_thread")]
async fn an_exchange_whose_turn_is_cancelled_is_kept() {
    let lab = Lab::taking(3_600, Duration::from_millis(200));
    let identity = lab.identity();
    let waited = tokio::time::timeout(Duration::from_millis(50), identity.access()).await;
    assert!(waited.is_err(), "the call was dropped mid-exchange");
    assert_eq!(given(&lab.identity()).await, "sk-ant-oat01-1");
    assert_eq!(lab.asked(), 1);
}

// Access is asked for again before it runs out, from the file as it is then.
// Where that cannot be had, the endpoint down or refusing, what is held serves
// until its last moments and no longer, and the calls made meanwhile do not
// each ask again.
#[tokio::test]
async fn access_is_renewed_ahead_and_what_is_held_serves_while_it_cannot_be() {
    for trouble in [Mood::Down, Mood::Refuses] {
        let lab = Lab::giving(3_600);
        let identity = lab.identity();
        given(&identity).await;
        lab.wait(3_479);
        given(&identity).await;
        assert_eq!(lab.asked(), 1, "not yet due");
        lab.wait(1);
        lab.rotate("two");
        lab.mood(trouble);
        for _ in 0..4 {
            assert_eq!(given(&identity).await, "sk-ant-oat01-1", "{trouble:?}");
        }
        assert_eq!(lab.asked(), 2, "one failure is enough for a while");
        lab.wait(30);
        given(&identity).await;
        assert_eq!(lab.asked(), 3, "and no longer");
        lab.wait(59);
        assert_eq!(given(&identity).await, "sk-ant-oat01-1");
        lab.wait(1);
        let error = identity.access().await.unwrap_err();
        assert_eq!(
            matches!(error, TokenError::Unavailable(_)),
            trouble == Mood::Down,
            "an outage is tried again and a refusal is not: {error:?}"
        );
        lab.rotate("three");
        lab.mood(Mood::Gives(3_600));
        assert_ne!(given(&identity).await, "sk-ant-oat01-1");
    }
}

// A call that holds access still good waits moments for other and goes on with
// what it has, the exchange finishing beside it; one that waits on another
// holder of the lock does not wait at all; and access that ran out during the
// wait is not sent.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_with_access_still_good_never_waits_long_for_other() {
    let lab = Lab::taking(3_600, Duration::from_millis(400));
    let quick = lab.host().waiting_ahead(Duration::from_millis(50));
    let source = lab.source(Some("wrkspc_01"));
    let identity = quick.of("workload", &source).unwrap();
    given(&identity).await;
    lab.wait(3_500);
    lab.rotate("two");
    let began = std::time::Instant::now();
    assert_eq!(given(&identity).await, "sk-ant-oat01-1");
    // Another host's, while the first's exchange holds the lock.
    assert_eq!(given(&lab.identity()).await, "sk-ant-oat01-1");
    assert!(
        began.elapsed() < Duration::from_millis(350),
        "{:?}",
        began.elapsed()
    );
    for _ in 0..100 {
        if given(&identity).await == "sk-ant-oat01-2" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(given(&identity).await, "sk-ant-oat01-2");
    assert_eq!(lab.asked(), 2);

    let lab = Lab::taking(3_600, Duration::from_millis(200));
    let identity = lab.identity();
    given(&identity).await;
    lab.wait(3_560);
    lab.rotate("two");
    lab.mood(Mood::Down);
    let asking = tokio::spawn({
        let identity = identity.clone();
        async move { identity.access().await }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    lab.wait(20);
    let error = asking.await.unwrap().unwrap_err();
    assert!(matches!(error, TokenError::Unavailable(_)), "{error:?}");
}

// A file that still holds the token already exchanged is not sent again while
// the access it bought serves; once that has run out it is, since a token that
// does not name itself may be, and its refusal says what was wrong.
#[tokio::test]
async fn a_token_already_exchanged_is_not_sent_again_while_its_access_serves() {
    let lab = Lab::giving(600);
    let identity = lab.identity();
    given(&identity).await;
    lab.wait(500);
    assert_eq!(given(&identity).await, "sk-ant-oat01-1");
    assert_eq!(lab.asked(), 1, "due, and nothing sent");
    lab.wait(100);
    let error = identity.access().await.unwrap_err();
    assert_eq!(lab.asked(), 2);
    let TokenError::SignedOut(why) = error else {
        panic!("{error:?}")
    };
    assert!(
        why.starts_with("credential binding workload: ")
            && why.contains(federation::HISTORY_PAGE)
            && why.contains("already exchanged")
            && !why.contains("needs `workspace`"),
        "{why}"
    );
    lab.rotate("two");
    assert_eq!(given(&identity).await, "sk-ant-oat01-3");
}

// Access that lives a minute is used before it is asked for again: an
// exchange a call would spend a token on each.
#[tokio::test]
async fn access_that_lives_a_minute_serves_more_than_one_call() {
    let lab = Lab::giving(60);
    let identity = lab.identity();
    given(&identity).await;
    lab.rotate("two");
    lab.wait(30);
    assert_eq!(given(&identity).await, "sk-ant-oat01-1");
    lab.wait(20);
    assert_eq!(given(&identity).await, "sk-ant-oat01-2");
}

// Access the API refused is not sent again: the next call exchanges first.
// Access since replaced is left alone.
#[tokio::test]
async fn refused_access_is_replaced_before_the_next_call() {
    let lab = Lab::giving(3_600);
    let identity = lab.identity();
    let refused = identity.access().await.unwrap();
    lab.rotate("two");
    identity.refused(&refused).await;
    assert_eq!(given(&lab.identity()).await, "sk-ant-oat01-2");
    identity.refused(&refused).await;
    assert_eq!(given(&identity).await, "sk-ant-oat01-2");
    assert_eq!(lab.asked(), 2);
}

// A refusal where the rule may cover more than one workspace says so, since
// the endpoint does not.
#[tokio::test]
async fn a_refusal_with_no_workspace_named_says_one_may_be_needed() {
    let lab = Lab::giving(3_600);
    lab.mood(Mood::Refuses);
    let bare = lab.host().of("workload", &lab.source(None)).unwrap();
    let why = bare.access().await.unwrap_err().to_string();
    assert!(why.contains("needs `workspace` named"), "{why}");
    assert!(!why.contains("already exchanged"), "{why}");
}

// What gives no identity token sends nothing: a file that is not there or
// holds something else, a command that fails or prints an access token. Each is
// a person's to put right, and none is quoted.
#[tokio::test]
async fn what_is_no_identity_token_is_never_sent() {
    let lab = Lab::giving(3_600);
    let with = |identity: IdentityTokenSource| {
        let CredentialSource::AnthropicFederation {
            organization, rule, ..
        } = lab.source(None)
        else {
            unreachable!()
        };
        lab.host()
            .of(
                "workload",
                &CredentialSource::AnthropicFederation {
                    organization,
                    rule,
                    service_account: None,
                    workspace: None,
                    identity,
                },
            )
            .unwrap()
    };
    let file = |name: &str, text: &str| {
        let path = lab.dir.path().join(name);
        std::fs::write(&path, text).unwrap();
        IdentityTokenSource::File {
            path: path.display().to_string(),
        }
    };
    for source in [
        IdentityTokenSource::File {
            path: "/nowhere/token".into(),
        },
        file("json", "{\"value\": \"SEEKRET\"}"),
        file("key", "sk-ant-api03-SEEKRET"),
        file("parts", "SEEKRET..x"),
        IdentityTokenSource::Command(command(&["false"], &[])),
        IdentityTokenSource::Command(command(&["echo", "SEEKRET"], &[])),
        IdentityTokenSource::Command(command(&["oath-no-such-program"], &[])),
    ] {
        let error = with(source.clone()).access().await.unwrap_err();
        assert!(
            matches!(error, TokenError::SignedOut(_)),
            "{source:?}: {error:?}"
        );
        assert!(!error.to_string().contains("SEEKRET"), "{error}");
    }
    assert_eq!(lab.asked(), 0);
    let printed = with(IdentityTokenSource::Command(command(
        &["sh", "-c", "echo eyJ9.$AWS_PROFILE.c2ln"],
        &["AWS_PROFILE"],
    )));
    given(&printed).await;
    assert!(lab.endpoint.seen.lock().unwrap().contains("eyJ9.work.c2ln"));
}

// Access is in the keyring, or, where none takes it, in a file that is the
// person's alone; its record holds neither token, nor does anything shown of
// it.
#[tokio::test]
async fn access_is_kept_where_a_sign_ins_tokens_are_and_shown_nowhere() {
    use std::os::unix::fs::PermissionsExt as _;
    let lab = Lab::giving(3_600);
    let identity = lab.identity();
    given(&identity).await;
    let name = name_of(&lab.source(Some("wrkspc_01"))).unwrap();
    let kept = lab
        .keyring
        .get("oath", &format!("workload:{name}"))
        .unwrap()
        .unwrap();
    assert_eq!(kept.expose_to_send(), "sk-ant-oat01-1");
    let record =
        std::fs::read_to_string(lab.dir.path().join(format!("state/workload/{name}.json")))
            .unwrap();
    for hidden in ["sk-ant-oat01", "eyJ"] {
        assert!(!record.contains(hidden), "{record}");
        assert!(!format!("{identity:?} {:?}", lab.host()).contains(hidden));
    }
    let state = lab.host().state(&lab.source(Some("wrkspc_01")));
    assert_eq!(
        state,
        "workload identity, rule fdrl_01, access held until 2001-02-03 13:00 UTC"
    );

    let unkept = Lab::giving(3_600);
    let host = CloudIdentities::new(
        StateDirectory::at(unkept.dir.path().join("state")),
        Arc::new(NoKeyring),
        Arc::clone(&unkept.endpoint) as Arc<dyn HttpTransport>,
        Arc::clone(&unkept.clock) as Arc<dyn Clock>,
        Endpoints::under("http://issuer.test"),
    );
    let identity = host.of("workload", &unkept.source(None)).unwrap();
    assert_eq!(given(&identity).await, "sk-ant-oat01-1");
    assert_eq!(given(&identity).await, "sk-ant-oat01-1");
    let name = name_of(&unkept.source(None)).unwrap();
    let file = unkept
        .dir
        .path()
        .join(format!("state/workload/{name}.tokens.json"));
    let mode = std::fs::metadata(&file).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

/// A keyring that cannot be reached.
#[derive(Debug)]
struct NoKeyring;

impl Keyring for NoKeyring {
    fn get(&self, _: &str, _: &str) -> Result<Option<Secret>, String> {
        Err("no session bus".into())
    }
}

impl AccountKeyring for NoKeyring {
    fn set(&self, _: &str, _: &str, _: &Secret) -> Result<(), String> {
        Err("no session bus".into())
    }

    fn delete(&self, _: &str, _: &str) -> Result<(), String> {
        Err("no session bus".into())
    }
}

// Access nothing asks for any more is forgotten a day after it ran out, by
// the next exchange; access that may still serve is not.
#[tokio::test]
async fn access_that_ran_out_a_day_ago_is_forgotten() {
    let lab = Lab::giving(3_600);
    let host = lab.host();
    let old = host.of("old", &lab.source(Some("wrkspc_old"))).unwrap();
    given(&old).await;
    lab.rotate("two");
    given(&lab.identity()).await;
    let kept = || {
        host.store()
            .list::<CloudAccessRecord>()
            .unwrap()
            .into_iter()
            .map(|record| record.name)
            .collect::<BTreeSet<_>>()
    };
    assert_eq!(kept().len(), 2);
    lab.wait(3_600 + 24 * 60 * 60 + 1);
    lab.rotate("three");
    given(&lab.identity()).await;
    assert_eq!(
        kept(),
        BTreeSet::from([name_of(&lab.source(Some("wrkspc_01"))).unwrap()])
    );
    let gone = name_of(&lab.source(Some("wrkspc_old"))).unwrap();
    assert!(
        lab.keyring
            .get("oath", &format!("workload:{gone}"))
            .unwrap()
            .is_none()
    );
}

// Access a program prints is sent as printed, never exchanged or written; a
// run serves the calls of the next moments, and one the API refused, or an
// earlier one's, is not sent again.
#[tokio::test]
async fn access_a_program_prints_is_kept_in_memory_for_moments() {
    let lab = Lab::giving(3_600);
    let runs = lab.dir.path().join("runs");
    let script = format!(
        "echo x >> {0}; echo \"access-$(wc -l < {0} | tr -d ' ')\"",
        runs.display()
    );
    let source = CredentialSource::AccessCommand(command(&["sh", "-c", &script], &[]));
    let identity = lab.host().of("console", &source).unwrap();
    assert_eq!(given(&identity).await, "access-1");
    lab.wait(19);
    assert_eq!(given(&identity).await, "access-1");
    lab.wait(1);
    assert_eq!(given(&identity).await, "access-2");
    let refused = identity.access().await.unwrap();
    identity.refused(&refused).await;
    assert_eq!(given(&identity).await, "access-3");
    identity.refused(&refused).await;
    assert_eq!(given(&identity).await, "access-3", "one since replaced");
    assert_eq!(lab.asked(), 0);
    assert!(!lab.dir.path().join("state").exists(), "nothing is written");
    assert_eq!(
        lab.host().state(&source),
        "access printed by `sh`".to_owned()
    );
}

// Neither token is left in a line of the host's log, whatever wrote it there.
#[tokio::test]
async fn both_tokens_are_scrubbed_from_the_hosts_log() {
    let lab = Lab::giving(3_600);
    lab.rotate("scrubbed-from-the-log");
    let access = given(&lab.identity()).await;
    let line = format!("{access} {}", jwt("scrubbed-from-the-log"));
    let scrubbed = oath_execution::credential::scrub_handed_out(&line);
    assert!(
        !scrubbed.contains(&access) && !scrubbed.contains("scrubbed-from"),
        "{scrubbed}"
    );
}

/// A provider's exchanges, each answering what a test says, and a clock it moves.
#[derive(Debug, Default)]
struct Cloud {
    /// What each address answers.
    answers: Mutex<std::collections::BTreeMap<String, serde_json::Value>>,
    asked: Mutex<Vec<(String, String)>>,
}

impl Cloud {
    fn answer(&self, url: &str, body: serde_json::Value) {
        self.answers.lock().unwrap().insert(url.to_owned(), body);
    }

    fn asked(&self) -> Vec<(String, String)> {
        std::mem::take(&mut *self.asked.lock().unwrap())
    }
}

#[async_trait::async_trait]
impl HttpTransport for Cloud {
    async fn post(
        &self,
        url: &str,
        _: Vec<(HeaderName, HeaderValue)>,
        body: Vec<u8>,
        _: Duration,
        _: Reach,
    ) -> Result<HttpResponse, TransportError> {
        self.asked
            .lock()
            .unwrap()
            .push((url.to_owned(), String::from_utf8(body).unwrap()));
        let answer = self.answers.lock().unwrap().get(url).cloned();
        answer.map_or_else(
            || Err(TransportError::Connect("no route".into())),
            |body| {
                Ok(HttpResponse {
                    status: 200,
                    headers: Vec::new(),
                    body: body.to_string().into_bytes(),
                    peer: None,
                })
            },
        )
    }
}

/// `lab`'s host, its exchanges `cloud`'s.
fn clouded(lab: &Lab, cloud: &Arc<Cloud>) -> CloudIdentities {
    CloudIdentities::new(
        StateDirectory::at(lab.dir.path().join("state")),
        Arc::clone(&lab.keyring) as Arc<dyn AccountKeyring>,
        Arc::clone(cloud) as Arc<dyn HttpTransport>,
        Arc::clone(&lab.clock) as Arc<dyn Clock>,
        Endpoints::anthropic(),
    )
    .telling(Vec::new(), Duration::from_secs(10))
}

// OpenAI is asked in its own words for the same exchange, and what it gives is kept and shared
// as Anthropic's is.
#[tokio::test]
async fn openais_exchange_is_kept_as_anthropics_is() {
    let (lab, cloud) = (Lab::giving(1), Arc::new(Cloud::default()));
    cloud.answer(
        "https://auth.openai.com/oauth/token",
        serde_json::json!({ "access_token": "oai-1", "token_type": "Bearer", "expires_in": 3600 }),
    );
    let source = CredentialSource::OpenaiFederation {
        identity_provider: "idp_1".into(),
        service_account: "sa_1".into(),
        identity: IdentityTokenSource::File {
            path: lab.file().display().to_string(),
        },
    };
    for _ in 0..2 {
        let identity = clouded(&lab, &cloud).of("openai", &source).unwrap();
        assert_eq!(given(&identity).await, "oai-1");
    }
    let asked = cloud.asked();
    assert_eq!(asked.len(), 1);
    let body: serde_json::Value = serde_json::from_str(&asked[0].1).unwrap();
    assert_eq!(body["identity_provider_id"], "idp_1");
    assert_eq!(body["service_account_id"], "sa_1");
    assert_eq!(body["subject_token"], jwt("one"));
}

// Who Google's file is, is what it says at each call: signed in to as somebody else, the access
// held for the first is not sent, and going back uses it again.
#[tokio::test]
async fn a_file_of_googles_is_whoever_it_says_now() {
    const TOKENS: &str = "https://oauth2.googleapis.com/token";
    let (lab, cloud) = (Lab::giving(1), Arc::new(Cloud::default()));
    let path = lab.dir.path().join("adc.json");
    let write = |who: &str| {
        let file = serde_json::json!({
            "type": "authorized_user", "client_id": "c", "client_secret": "s",
            "refresh_token": who, "quota_project_id": format!("{who}-project"),
        });
        std::fs::write(&path, file.to_string()).unwrap();
    };
    let gives = |access: &str| {
        cloud.answer(
            TOKENS,
            serde_json::json!({ "access_token": access, "expires_in": 3600 }),
        );
    };
    let source = CredentialSource::GoogleCredentials {
        from: GoogleCredentialsFrom::File {
            path: path.display().to_string(),
        },
        impersonate: None,
        identity: None,
    };
    let identity = clouded(&lab, &cloud).of("google", &source).unwrap();
    write("ada");
    gives("ya29.ada");
    assert_eq!(given(&identity).await, "ya29.ada");
    assert_eq!(identity.quota_project().as_deref(), Some("ada-project"));
    write("bob");
    gives("ya29.bob");
    assert_eq!(given(&identity).await, "ya29.bob");
    assert_eq!(identity.quota_project().as_deref(), Some("bob-project"));
    write("ada");
    assert_eq!(given(&identity).await, "ya29.ada");
    assert_eq!(cloud.asked().len(), 2, "each was asked for once");
    // Refused, it is asked for again.
    gives("ya29.ada2");
    identity.refused(&Secret::new("ya29.ada".to_owned())).await;
    assert_eq!(given(&identity).await, "ya29.ada2");
    // Standing in for a service account, it is that account's project a call counts to, which
    // need not let it use its person's.
    let account = "bot@p.iam.gserviceaccount.com";
    cloud.answer(
        &format!(
            "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/{account}:\
             generateAccessToken"
        ),
        serde_json::json!({ "accessToken": "ya29.bot", "expires_in": 3600 }),
    );
    let CredentialSource::GoogleCredentials { from, .. } = source else {
        unreachable!()
    };
    let standing_in = CredentialSource::GoogleCredentials {
        from,
        impersonate: Some(account.to_owned()),
        identity: None,
    };
    let bot = clouded(&lab, &cloud).of("bot", &standing_in).unwrap();
    assert_eq!(given(&bot).await, "ya29.bot");
    assert_eq!(bot.quota_project(), None);
    // What proves who it is, and the access on the way, are in no line of the host's log.
    gives("ya29.on-the-way");
    write("a-refresh-token-of-ada");
    given(&bot).await;
    let line = "a-refresh-token-of-ada ya29.on-the-way ya29.bot";
    let scrubbed = oath_execution::credential::scrub_handed_out(line);
    for secret in line.split(' ') {
        assert!(!scrubbed.contains(secret), "{scrubbed}");
    }
    std::fs::write(&path, "{}").unwrap();
    let why = identity.access().await.unwrap_err().to_string();
    assert!(why.contains("no `type`"), "{why}");
}

// A cloud's own tool may print its access as JSON that says when it ends, and is then used
// until near that rather than for moments.
#[tokio::test]
async fn access_printed_with_its_end_is_kept_until_near_it() {
    let lab = Lab::giving(1);
    let count = lab.dir.path().join("count");
    let program = lab.dir.path().join("prints");
    let script = format!(
        "#!/bin/sh\necho x >> {0}\nn=$(wc -l < {0})\n\
         echo \"{{\\\"accessToken\\\": \\\"entra-$n\\\", \\\"expires_in\\\": 3600}}\"\n",
        count.display()
    );
    std::fs::write(&program, script).unwrap();
    std::fs::set_permissions(
        &program,
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    )
    .unwrap();
    let source = CredentialSource::AccessCommand(command(&[&program.display().to_string()], &[]));
    let identity = lab.host().of("foundry", &source).unwrap();
    assert_eq!(given(&identity).await, "entra-1");
    lab.wait(3_400);
    assert_eq!(given(&identity).await, "entra-1");
    lab.wait(100);
    assert_eq!(
        given(&identity).await,
        "entra-2",
        "two minutes before its end"
    );
}

#[test]
fn what_a_program_prints_of_access_is_read_in_every_clouds_words() {
    let read = |text: &str| access_in(&Secret::new(text.to_owned()), 1_000);
    for (text, ends) in [
        ("token", None),
        (r#"{"access_token":"token","expires_in":60}"#, Some(1_060)),
        (
            r#"{"access_token":"token","expires_on":"5000"}"#,
            Some(5_000),
        ),
        (
            r#"{"token":"token","expiry":"1970-01-01T02:00:00Z"}"#,
            Some(7_200),
        ),
        (r#"{"accessToken":"token"}"#, None),
    ] {
        let (token, said) = read(text).unwrap();
        assert_eq!((token.expose_to_send(), said), ("token", ends), "{text}");
    }
    for wrong in ["two words", "{", r#"{"id":"x"}"#, "[]"] {
        assert!(read(wrong).is_err(), "{wrong}");
    }
}

// A turn stopped while the program that renews a sign-in runs does not stop the program, which
// would leave the sign-in spent and what replaces it unsaved: it ends, and what it printed is
// there for the next call.
#[tokio::test]
async fn a_program_that_renews_a_sign_in_runs_to_its_end_though_its_turn_is_stopped() {
    use oath_inference::aws::SessionSource as _;
    let lab = Lab::giving(1);
    let (began, may, saved) = (
        lab.dir.path().join("began"),
        lab.dir.path().join("may"),
        lab.dir.path().join("saved"),
    );
    let script = format!(
        "echo x >> {}; while [ ! -e {} ]; do sleep 0.02; done; echo x > {}; \
         echo '{{\"Version\": 1, \"AccessKeyId\": \"KEY\", \"SecretAccessKey\": \"hidden\"}}'",
        began.display(),
        may.display(),
        saved.display()
    );
    let source = CredentialSource::AwsCommand(command(&["sh", "-c", &script], &[]));
    let sessions = lab.host().sessions("amazon", &source).unwrap();
    let there = async |path: &std::path::Path| {
        while !path.exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::select! {
        _ = sessions.session() => panic!("it was not let end"),
        () = there(&began) => {}
    }
    std::fs::write(&may, "").unwrap();
    tokio::time::timeout(Duration::from_secs(20), there(&saved))
        .await
        .expect("the program ran to its end");
    assert_eq!(sessions.session().await.unwrap().access_key_id, "KEY");
    assert_eq!(
        std::fs::read_to_string(&began).unwrap().lines().count(),
        1,
        "it was run once"
    );
}

// Amazon's session is had by its person's program, used until near its end, and had again once
// Amazon says it is good no more; nothing of it is written anywhere.
#[tokio::test]
async fn a_session_of_amazons_is_kept_in_memory_until_it_is_refused_or_near_its_end() {
    use oath_inference::aws::SessionSource as _;
    let lab = Lab::giving(1);
    let count = lab.dir.path().join("count");
    let program = lab.dir.path().join("prints");
    let script = format!(
        "#!/bin/sh\necho x >> {0}\nn=$(wc -l < {0})\n\
         echo \"{{\\\"Version\\\": 1, \\\"AccessKeyId\\\": \\\"KEY$n\\\", \
         \\\"SecretAccessKey\\\": \\\"hidden\\\", \\\"SessionToken\\\": \\\"session\\\", \
         \\\"Expiration\\\": \\\"2001-02-03T13:00:00Z\\\"}}\"\n",
        count.display()
    );
    std::fs::write(&program, script).unwrap();
    std::fs::set_permissions(
        &program,
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    )
    .unwrap();
    let source = CredentialSource::AwsCommand(command(&[&program.display().to_string()], &[]));
    let sessions = lab.host().sessions("amazon", &source).unwrap();
    let name = async || sessions.session().await.unwrap().access_key_id.clone();
    assert_eq!(name().await, "KEY1");
    lab.wait(54 * 60);
    assert_eq!(name().await, "KEY1");
    let held = sessions.session().await.unwrap();
    sessions.refused(&held).await;
    assert_eq!(name().await, "KEY2");
    lab.wait(7 * 60);
    let ended = sessions.session().await.unwrap_err().to_string();
    assert!(ended.contains("has ended"), "{ended}");
    assert!(
        !lab.dir.path().join("state").exists(),
        "kept in memory alone"
    );
    let wrong = CredentialSource::AwsCommand(command(&["echo", "{}"], &[]));
    let sessions = lab.host().sessions("amazon", &wrong).unwrap();
    let why = sessions.session().await.unwrap_err().to_string();
    assert!(why.contains("`Version`"), "{why}");
}
