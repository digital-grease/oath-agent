//! Signing in, renewing and signing out against the fake issuer, the browser
//! played over a real loopback socket.

use std::collections::HashMap;
use std::sync::Mutex;

use oath_core::time::FixedClock;
use oath_execution::account::{AccountKeyring, StateDirectory};
use oath_execution::credential::Keyring;
use oath_inference::chatgpt::testing::{self, FakeIssuer, Renewal};

use super::*;

#[derive(Debug, Default)]
struct MemoryKeyring(Mutex<HashMap<String, String>>);

impl Keyring for MemoryKeyring {
    fn get(&self, _service: &str, account: &str) -> Result<Option<Secret>, String> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .get(account)
            .cloned()
            .map(Secret::new))
    }
}

impl AccountKeyring for MemoryKeyring {
    fn set(&self, _service: &str, account: &str, material: &Secret) -> Result<(), String> {
        self.0
            .lock()
            .unwrap()
            .insert(account.to_owned(), material.expose_to_send().to_owned());
        Ok(())
    }

    fn delete(&self, _service: &str, account: &str) -> Result<(), String> {
        self.0.lock().unwrap().remove(account);
        Ok(())
    }
}

const NOW: i64 = 1_800_000_000;

struct World {
    _dir: tempfile::TempDir,
    store: AccountStore,
    issuer: Arc<FakeIssuer>,
    clock: Arc<FixedClock>,
}

impl World {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = AccountStore::new(
            StateDirectory::at(dir.path().join("state")),
            Arc::new(MemoryKeyring::default()),
        );
        Self {
            _dir: dir,
            store,
            issuer: Arc::new(FakeIssuer::default()),
            clock: Arc::new(FixedClock::frozen(
                Timestamp::from_unix_nanos(i128::from(NOW) * 1_000_000_000).unwrap(),
            )),
        }
    }

    /// Sign `account` in, the browser played by a task that first asks the
    /// listener for something else, then follows the issuer's redirect.
    async fn sign_in(&self, account: &str) -> Result<SignedIn, SignInFailure> {
        let (signed, urls) = self.sign_in_seeing(account).await;
        assert_eq!(urls.len(), 1);
        signed
    }

    /// As [`World::sign_in`], with every address the person was shown.
    async fn sign_in_seeing(
        &self,
        account: &str,
    ) -> (Result<SignedIn, SignInFailure>, Vec<String>) {
        let issuer = Arc::clone(&self.issuer);
        let opened: Arc<Mutex<Vec<String>>> = Arc::default();
        let seen = Arc::clone(&opened);
        let open = move |url: &Secret, page: Option<&str>| {
            let url = url.expose_to_send().to_owned();
            let page = page.map(str::to_owned);
            seen.lock().unwrap().push(url.clone());
            let target = issuer.authorize(&url);
            let port: u16 = url
                .split("redirect_uri=http%3A%2F%2F127.0.0.1%3A")
                .nth(1)
                .and_then(|r| r.split("%2F").next())
                .and_then(|p| p.parse().ok())
                .expect("the redirect names a loopback port");
            tokio::spawn(async move {
                assert!(get(port, "/favicon.ico").await.starts_with("HTTP/1.1 404"));
                // One signed in before is sent on as who they were, by a page of this
                // machine's and by no address anyone is shown.
                if let Some(page) = page {
                    assert!(!page.contains("hint"), "{page}");
                    let path = page.split_once(&format!(":{port}")).unwrap().1;
                    let sent = get(port, path).await;
                    assert!(sent.starts_with("HTTP/1.1 302"), "{sent}");
                    assert!(sent.contains("id_token_hint="), "{sent}");
                }
                let answer = get(port, &target).await;
                assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
                assert!(
                    !answer.contains("code-"),
                    "the page shows nothing of the code"
                );
            });
        };
        let signed = sign_in(
            &self.store,
            &testing::issuer(),
            self.issuer.as_ref(),
            self.clock.as_ref(),
            "urn:uuid:00000000-0000-4000-8000-000000000001",
            &SignInRequest {
                account: account.to_owned(),
                place: TokenPlace::Keyring,
            },
            &open,
        )
        .await;
        let urls = opened.lock().unwrap().clone();
        assert!(
            urls.iter()
                .all(|u| !u.contains("id_token_hint") && !u.contains("login_hint")),
            "no hint is handed to the browser as an argument"
        );
        (signed, urls)
    }

    fn plan(&self, account: &str) -> PlanAccount {
        PlanAccount::new(
            self.store.clone(),
            account,
            testing::issuer(),
            Arc::clone(&self.issuer) as Arc<dyn HttpTransport>,
            Arc::clone(&self.clock) as Arc<dyn Clock>,
        )
    }

    fn renewals(&self) -> usize {
        self.issuer
            .sent()
            .iter()
            .filter(|s| s.body.contains("grant_type=refresh_token"))
            .count()
    }
}

async fn get(port: u16, target: &str) -> String {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    stream
        .write_all(format!("GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut out = String::new();
    stream.read_to_string(&mut out).await.unwrap();
    out
}

// A first sign-in registers, checks every step, and keeps the account, its
// tokens in the keyring and its record holding none.
#[tokio::test]
async fn a_first_sign_in_keeps_the_account_once_every_check_holds() {
    let world = World::new();
    let signed = world.sign_in("chatgpt").await.unwrap();
    assert!(signed.first && signed.plan);
    let record = world.store.read("chatgpt").unwrap().unwrap();
    assert_eq!(record.client_id, "oaiapp_test");
    assert_eq!(record.subject, "user-test");
    assert_eq!(record.email.as_deref(), Some("person@example.com"));
    assert_eq!(record.tokens, Some(TokenPlace::Keyring));
    assert_eq!(record.access_expires_at, Some(NOW + 3600));
    assert_eq!(
        record.ext_agent_host_id,
        "urn:uuid:00000000-0000-4000-8000-000000000001"
    );
    let tokens = world.store.tokens(&record).unwrap();
    assert_eq!(tokens.refresh.unwrap().expose_to_send(), "refresh-2");
    // Fresh access is served without asking the issuer.
    let before = world.issuer.sent().len();
    assert_eq!(
        world
            .plan("chatgpt")
            .access()
            .await
            .unwrap()
            .expose_to_send(),
        "access-2"
    );
    assert_eq!(world.issuer.sent().len(), before);
}

// A returning sign-in uses the account's issued client, and a browser signed in
// as someone else keeps nothing.
#[tokio::test]
async fn a_returning_sign_in_uses_its_client_and_refuses_another_person() {
    let world = World::new();
    world.sign_in("chatgpt").await.unwrap();
    world.issuer.state.lock().unwrap().issued_client = "oaiapp_would_be_new".into();
    let again = world.sign_in("chatgpt").await.unwrap();
    assert!(!again.first);
    assert_eq!(again.record.client_id, "oaiapp_test");

    let kept = world.store.read("chatgpt").unwrap().unwrap();
    world.issuer.state.lock().unwrap().subject = "someone-else".into();
    assert!(matches!(
        world.sign_in("chatgpt").await,
        Err(SignInFailure::AnotherPerson(_))
    ));
    assert_eq!(world.store.read("chatgpt").unwrap().unwrap(), kept);
}

// OpenAI's "plan use isn't enabled": a person who declines the plan is
// signed in, and no call uses the plan.
#[tokio::test]
async fn a_sign_in_that_declines_the_plan_never_serves_a_call() {
    let world = World::new();
    world.issuer.state.lock().unwrap().plan = false;
    let signed = world.sign_in("chatgpt").await.unwrap();
    assert!(!signed.plan);
    let refused = world.plan("chatgpt").access().await.unwrap_err();
    assert!(
        matches!(&refused, TokenError::SignedOut(why) if why.contains("allow")),
        "{refused}"
    );
}

// Access about to expire is renewed under the account's lock, the rotated
// tokens kept together; two holders renewing at once spend the refresh token
// once, the second finding the first's renewal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn access_is_renewed_once_under_the_lock_however_many_ask() {
    let world = World::new();
    world.sign_in("chatgpt").await.unwrap();
    world.clock.advance(Duration::from_secs(3600 - 60));
    let (a, b) = (world.plan("chatgpt"), world.plan("chatgpt"));
    let (first, second) = tokio::join!(a.access(), b.access());
    let (first, second) = (first.unwrap(), second.unwrap());
    assert_eq!(first.expose_to_send(), second.expose_to_send());
    assert_eq!(world.renewals(), 1, "one renewal spent the refresh token");
    let record = world.store.read("chatgpt").unwrap().unwrap();
    assert_eq!(record.access_expires_at, Some(NOW + 3600 - 60 + 3600));
    let tokens = world.store.tokens(&record).unwrap();
    assert_eq!(tokens.access.expose_to_send(), first.expose_to_send());
    assert_eq!(
        tokens.refresh.unwrap().expose_to_send(),
        world
            .issuer
            .state
            .lock()
            .unwrap()
            .current_refresh
            .clone()
            .unwrap()
    );
    // The ID token kept is the sign-in's, the renewal issuing none.
    assert!(tokens.id_token.is_some());
}

/// A transport whose answers are slow to arrive, given once `inner` has made
/// them: what the issuer did is done while its caller still waits.
#[derive(Debug)]
struct Slow(Arc<dyn HttpTransport>, Duration);

#[async_trait::async_trait]
impl HttpTransport for Slow {
    async fn post(
        &self,
        url: &str,
        headers: Vec<(http::HeaderName, http::HeaderValue)>,
        body: Vec<u8>,
        timeout: Duration,
        reach: oath_inference::http::Reach,
    ) -> Result<oath_inference::http::HttpResponse, oath_inference::http::TransportError> {
        let answer = self.0.post(url, headers, body, timeout, reach).await;
        tokio::time::sleep(self.1).await;
        answer
    }
}

// A turn cancelled while its account's access is renewed stops waiting and
// loses nothing: the issuer has rotated the refresh token by then, so the
// renewal is kept, and the next call uses it rather than spend a token already
// spent, which would end the session.
#[tokio::test(flavor = "multi_thread")]
async fn a_renewal_whose_turn_is_cancelled_is_kept() {
    let world = World::new();
    world.sign_in("chatgpt").await.unwrap();
    world.clock.advance(Duration::from_secs(3600 - 60));
    let slow = PlanAccount::new(
        world.store.clone(),
        "chatgpt",
        testing::issuer(),
        Arc::new(Slow(
            Arc::clone(&world.issuer) as Arc<dyn HttpTransport>,
            Duration::from_millis(200),
        )),
        Arc::clone(&world.clock) as Arc<dyn Clock>,
    );
    let waited = tokio::time::timeout(Duration::from_millis(50), slow.access()).await;
    assert!(
        waited.is_err(),
        "dropped while the issuer's answer was on its way"
    );
    world.plan("chatgpt").access().await.unwrap();
    assert_eq!(world.renewals(), 1, "the renewal it left was kept");
}

// OpenAI's refresh errors: a session the issuer ended is forgotten and the
// person told to sign in; an unreachable issuer keeps it, and a token not
// yet expired still serves.
#[tokio::test]
async fn an_ended_session_is_forgotten_and_an_outage_keeps_it() {
    let world = World::new();
    world.sign_in("chatgpt").await.unwrap();
    world.clock.advance(Duration::from_secs(3600 - 60));
    world.issuer.state.lock().unwrap().renewal = Renewal::Unavailable;
    let served = world.plan("chatgpt").access().await.unwrap();
    assert_eq!(
        served.expose_to_send(),
        "access-2",
        "still valid, still served"
    );
    world.clock.advance(Duration::from_secs(120));
    assert!(matches!(
        world.plan("chatgpt").access().await,
        Err(TokenError::Unavailable(_))
    ));
    assert!(
        world
            .store
            .read("chatgpt")
            .unwrap()
            .unwrap()
            .tokens
            .is_some()
    );

    world.issuer.state.lock().unwrap().renewal = Renewal::Refuse("invalid_grant".into());
    let ended = world.plan("chatgpt").access().await.unwrap_err();
    assert!(
        matches!(&ended, TokenError::SignedOut(why) if why.contains("oath model login --account chatgpt")),
        "{ended}"
    );
    assert!(
        world
            .store
            .read("chatgpt")
            .unwrap()
            .unwrap()
            .tokens
            .is_none()
    );
}

// A renewal that names another person is refused, never kept: its session is
// ended at the issuer and the account signed out.
#[tokio::test]
async fn a_renewal_naming_another_person_is_not_kept() {
    let world = World::new();
    world.sign_in("chatgpt").await.unwrap();
    world.clock.advance(Duration::from_secs(3600 - 60));
    {
        let mut state = world.issuer.state.lock().unwrap();
        state.id_token_on_renewal = true;
        state.subject = "someone-else".into();
        state.now_unix = NOW + 3600 - 60;
    }
    assert!(matches!(
        world.plan("chatgpt").access().await,
        Err(TokenError::SignedOut(why)) if why.contains("another person")
    ));
    let record = world.store.read("chatgpt").unwrap().unwrap();
    assert_eq!(record.subject, "user-test", "nothing of theirs was kept");
    assert!(record.tokens.is_none(), "signed out");
    assert!(
        world
            .issuer
            .state
            .lock()
            .unwrap()
            .revoked
            .contains(&"refresh-3".to_owned()),
        "the renewal's session was ended"
    );
}

// OpenAI's "replace them together": a renewal whose new ID token cannot be
// checked now, the issuer's keys being down, keeps the rotated tokens, so the
// spent refresh token is never sent again.
#[tokio::test]
async fn a_renewal_whose_id_token_cannot_be_checked_keeps_its_rotated_tokens() {
    let world = World::new();
    world.sign_in("chatgpt").await.unwrap();
    world.clock.advance(Duration::from_secs(3600 - 60));
    {
        let mut state = world.issuer.state.lock().unwrap();
        state.id_token_on_renewal = true;
        state.keys_down = true;
        state.now_unix = NOW + 3600 - 60;
    }
    let renewed = world.plan("chatgpt").access().await.unwrap();
    assert_eq!(renewed.expose_to_send(), "access-3");
    let record = world.store.read("chatgpt").unwrap().unwrap();
    let tokens = world.store.tokens(&record).unwrap();
    assert_eq!(tokens.refresh.unwrap().expose_to_send(), "refresh-3");
    // Past the next expiry it renews again with the rotated token.
    world.issuer.state.lock().unwrap().keys_down = false;
    world.clock.advance(Duration::from_secs(3600));
    world.issuer.state.lock().unwrap().now_unix = NOW + 2 * 3600;
    assert_eq!(
        world
            .plan("chatgpt")
            .access()
            .await
            .unwrap()
            .expose_to_send(),
        "access-4"
    );
}

// An access token the API refused is renewed before the next call sends
// anything, though it has not expired; one already replaced is left alone.
#[tokio::test]
async fn a_refused_access_token_is_renewed_before_the_next_call() {
    let world = World::new();
    world.sign_in("chatgpt").await.unwrap();
    let plan = world.plan("chatgpt");
    let first = plan.access().await.unwrap();
    assert_eq!(world.renewals(), 0);
    TokenSource::refused(&plan, &first).await;
    let next = plan.access().await.unwrap();
    assert_ne!(next.expose_to_send(), first.expose_to_send());
    assert_eq!(world.renewals(), 1);
    // The old token reported again changes nothing.
    TokenSource::refused(&plan, &first).await;
    assert_eq!(
        plan.access().await.unwrap().expose_to_send(),
        next.expose_to_send()
    );
    assert_eq!(world.renewals(), 1);
}

// OpenAI's errors page: a client the issuer no longer knows is forgotten
// with the account, so the next sign-in registers a new one rather than
// offering the dead client again.
#[tokio::test]
async fn a_client_the_issuer_no_longer_knows_is_forgotten() {
    let world = World::new();
    world.sign_in("chatgpt").await.unwrap();
    world.clock.advance(Duration::from_secs(3600 - 60));
    world.issuer.state.lock().unwrap().renewal = Renewal::Refuse("invalid_client".into());
    assert!(matches!(
        world.plan("chatgpt").access().await,
        Err(TokenError::SignedOut(_))
    ));
    assert!(world.store.read("chatgpt").unwrap().is_none());
    world.issuer.state.lock().unwrap().renewal = Renewal::Rotate;
    let (again, urls) = world.sign_in_seeing("chatgpt").await;
    assert!(again.unwrap().first);
    assert!(urls[0].contains("client_id=dynamic_agent_client"));
}

// OpenAI's sign-in step 4: a code the issuer refuses is discarded and the
// person authorizes once more with the client just issued, never
// registering a second app.
#[tokio::test]
async fn a_refused_code_is_tried_again_with_the_client_just_issued() {
    let world = World::new();
    world.issuer.state.lock().unwrap().refuse_codes = 1;
    let (signed, urls) = world.sign_in_seeing("chatgpt").await;
    signed.unwrap();
    assert_eq!(urls.len(), 2);
    assert!(urls[0].contains("client_id=dynamic_agent_client"));
    assert!(urls[1].contains("client_id=oaiapp_test") && !urls[1].contains("agent_name_hint"));
}

// OpenAI's errors page: an account whose plan use was declined is asked to
// consent again when signed in again, and only then.
#[tokio::test]
async fn signing_in_again_after_declining_the_plan_asks_consent() {
    let world = World::new();
    world.issuer.state.lock().unwrap().plan = false;
    world.sign_in("chatgpt").await.unwrap();
    world.issuer.state.lock().unwrap().plan = true;
    let (again, urls) = world.sign_in_seeing("chatgpt").await;
    assert!(again.unwrap().plan);
    assert!(urls[0].contains("prompt=consent"));
    let (_, urls) = world.sign_in_seeing("chatgpt").await;
    assert!(!urls[0].contains("prompt="), "never on an ordinary sign-in");
}

// Signing out waits for a renewal holding the account's lock, so the renewal
// cannot write back a session the sign-out ended; a sign-in that replaces a
// session ends the old one at the issuer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signing_out_and_in_take_the_accounts_lock_and_end_what_they_replace() {
    let world = World::new();
    world.sign_in("chatgpt").await.unwrap();
    let held = world.store.lock("chatgpt", Duration::from_secs(1)).unwrap();
    let store = world.store.clone();
    let issuer = Arc::clone(&world.issuer);
    let out = tokio::spawn(async move {
        sign_out(&store, &testing::issuer(), issuer.as_ref(), "chatgpt").await
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!out.is_finished(), "it waits for the lock");
    drop(held);
    assert_eq!(out.await.unwrap().unwrap(), SignedOut::Revoked);

    world.sign_in("chatgpt").await.unwrap();
    let replaced = world
        .issuer
        .state
        .lock()
        .unwrap()
        .current_refresh
        .clone()
        .unwrap();
    world.sign_in("chatgpt").await.unwrap();
    let state = world.issuer.state.lock().unwrap();
    let kept = state.current_refresh.clone().unwrap();
    assert!(
        state.revoked.contains(&replaced) && !state.revoked.contains(&kept),
        "the replaced session was ended, the new one kept: {:?}",
        state.revoked
    );
}

// Signing out ends the session at the issuer and forgets the tokens here,
// keeping the client.
#[tokio::test]
async fn signing_out_revokes_at_the_issuer_and_forgets_here() {
    let world = World::new();
    world.sign_in("chatgpt").await.unwrap();
    let out = sign_out(
        &world.store,
        &testing::issuer(),
        world.issuer.as_ref(),
        "chatgpt",
    )
    .await
    .unwrap();
    assert_eq!(out, SignedOut::Revoked);
    assert_eq!(world.issuer.state.lock().unwrap().revoked, ["refresh-2"]);
    let record = world.store.read("chatgpt").unwrap().unwrap();
    assert!(record.tokens.is_none());
    assert_eq!(record.client_id, "oaiapp_test");
    assert_eq!(
        sign_out(
            &world.store,
            &testing::issuer(),
            world.issuer.as_ref(),
            "chatgpt"
        )
        .await
        .unwrap(),
        SignedOut::AlreadySignedOut
    );
    assert!(matches!(
        world.plan("chatgpt").access().await,
        Err(TokenError::SignedOut(_))
    ));
}

// OpenAI's self-hosted VM procedure: a moved credential record is kept with
// this host's identity, never the copied one's.
#[test]
fn an_imported_record_keeps_this_hosts_identity() {
    let world = World::new();
    let moved = serde_json::json!({
        "email": "person@example.com", "issuer": "https://auth.test", "subject": "user-test",
        "client_id": "oaiapp_test", "ext_agent_host_id": "urn:uuid:the-laptops",
        "id_token": "id", "access_token": "access-moved", "refresh_token": "refresh-moved",
        "token_type": "Bearer", "expires_in": 3600,
        "scopes": ["chatgpt.tokens.use.direct", "offline_access", "openid"],
        "saved_at": "2027-01-15T08:00:00Z"
    });
    let here = "urn:uuid:00000000-0000-4000-8000-0000000000aa";
    let record = import(
        &world.store,
        &testing::issuer(),
        world.clock.as_ref(),
        here,
        "moved",
        &moved.to_string(),
        TokenPlace::Keyring,
    )
    .unwrap();
    assert_eq!(record.ext_agent_host_id, here);
    assert_eq!(
        world
            .store
            .tokens(&record)
            .unwrap()
            .refresh
            .unwrap()
            .expose_to_send(),
        "refresh-moved"
    );
    for (field, value) in [
        ("issuer", serde_json::json!("https://evil.example")),
        ("scopes", serde_json::json!(["openid"])),
        ("client_id", serde_json::json!("dynamic_agent_client")),
    ] {
        let mut bad = moved.clone();
        bad[field] = value;
        assert!(
            import(
                &world.store,
                &testing::issuer(),
                world.clock.as_ref(),
                here,
                "bad",
                &bad.to_string(),
                TokenPlace::Keyring
            )
            .is_err(),
            "{field}"
        );
    }
    // OpenAI's "Accounts": never over another person's registration, nor
    // over a session still signed in here.
    let again = |text: &serde_json::Value| {
        import(
            &world.store,
            &testing::issuer(),
            world.clock.as_ref(),
            here,
            "moved",
            &text.to_string(),
            TokenPlace::Keyring,
        )
    };
    assert!(matches!(
        again(&moved),
        Err(SignInFailure::SignedIn(name)) if name == "moved"
    ));
    let mut someone = moved.clone();
    someone["subject"] = "someone-else".into();
    assert!(matches!(
        again(&someone),
        Err(SignInFailure::AnotherPerson(_))
    ));
    world.store.sign_out("moved").unwrap();
    assert!(again(&someone).is_err(), "signed out, still theirs");
    again(&moved).expect("signed out, the same person's");
}

// An account's models, asked for with its access.
#[tokio::test]
async fn an_accounts_models_are_listed_with_its_access() {
    let world = World::new();
    world.sign_in("chatgpt").await.unwrap();
    let models = catalog(&world.plan("chatgpt")).await.unwrap();
    assert_eq!(models[0].slug, "model-plan");
    let asked = world.issuer.sent().into_iter().last().unwrap();
    assert_eq!(asked.authorization.as_deref(), Some("Bearer access-2"));
}

// A request to the callback's path without this attempt's state, or with
// another, is answered as not this sign-in's and the wait goes on, through the
// loop every sign-in shares; the browser's own callback then completes the
// sign-in. It never ends the sign-in or closes the listener, as the first such
// request once did.
#[tokio::test]
async fn a_stray_callback_is_told_it_is_not_this_sign_in_and_the_wait_goes_on() {
    let world = World::new();
    let issuer = Arc::clone(&world.issuer);
    let open = move |url: &Secret, page: Option<&str>| {
        assert_eq!(page, None, "nobody signed in before");
        let url = url.expose_to_send().to_owned();
        let target = issuer.authorize(&url);
        let port: u16 = url
            .split("redirect_uri=http%3A%2F%2F127.0.0.1%3A")
            .nth(1)
            .and_then(|r| r.split("%2F").next())
            .and_then(|p| p.parse().ok())
            .expect("the redirect names a loopback port");
        let path = target.split('?').next().unwrap_or_default().to_owned();
        tokio::spawn(async move {
            for stray in [
                path.clone(),
                format!("{path}?code=stolen"),
                format!("{path}?state=forged&code=stolen&client_id=oaiapp_test"),
            ] {
                let answer = get(port, &stray).await;
                assert!(answer.starts_with("HTTP/1.1 400"), "{stray}: {answer}");
                assert!(answer.contains("not the sign-in"), "{answer}");
            }
            let answer = get(port, &target).await;
            assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        });
    };
    let signed = sign_in(
        &world.store,
        &testing::issuer(),
        world.issuer.as_ref(),
        world.clock.as_ref(),
        "urn:uuid:00000000-0000-4000-8000-000000000001",
        &SignInRequest {
            account: "chatgpt".to_owned(),
            place: TokenPlace::Keyring,
        },
        &open,
    )
    .await
    .unwrap();
    assert!(signed.first);
    assert!(world.store.read("chatgpt").unwrap().is_some());
    // The stolen code was never exchanged.
    assert!(
        world
            .issuer
            .sent()
            .iter()
            .all(|s| !s.body.contains("stolen"))
    );
}
