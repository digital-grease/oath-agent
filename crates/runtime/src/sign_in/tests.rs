//! What every sign-in shares, over a kind that is not ChatGPT's: its own
//! record, its own tokens, its own callback path. The browser is played over
//! a real loopback socket; the store is a temporary state directory and a
//! keyring in memory.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use oath_execution::account::{AccountKeyring, SignInKind, StateDirectory, TokenPlace};
use oath_execution::credential::Keyring;
use oath_inference::oauth::Callback;
use serde::{Deserialize, Serialize};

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

/// A sign-in of another kind than ChatGPT's, as a remote MCP server's is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Other {
    name: String,
    expires_at: Option<i64>,
    tokens: Option<TokenPlace>,
}

impl SignInRecord for Other {
    fn name(&self) -> &str {
        &self.name
    }

    fn check(&self, name: &str) -> Result<(), String> {
        (self.name == name)
            .then_some(())
            .ok_or_else(|| "another's".to_owned())
    }

    fn tokens(&self) -> Option<TokenPlace> {
        self.tokens
    }

    fn set_tokens(&mut self, place: Option<TokenPlace>) {
        self.tokens = place;
    }

    fn access_expires_at(&self) -> Option<i64> {
        self.expires_at
    }

    fn set_access_expires_at(&mut self, at: Option<i64>) {
        self.expires_at = at;
    }

    fn sign_out(&mut self) {
        self.tokens = None;
        self.expires_at = None;
    }
}

#[derive(Debug)]
struct OtherTokens {
    access: Secret,
    refresh: Secret,
}

impl SignInTokens for OtherTokens {
    fn to_secret(&self) -> Secret {
        Secret::new(format!(
            "{}\n{}",
            self.access.expose_to_send(),
            self.refresh.expose_to_send()
        ))
    }

    fn from_secret(material: &Secret) -> Result<Self, String> {
        let (access, refresh) = material
            .expose_to_send()
            .split_once('\n')
            .ok_or_else(|| "not two tokens".to_owned())?;
        Ok(Self {
            access: Secret::new(access.to_owned()),
            refresh: Secret::new(refresh.to_owned()),
        })
    }

    fn access(&self) -> &Secret {
        &self.access
    }
}

const OTHER: SignInKind = SignInKind {
    directory: "oauth",
    keyring_prefix: "mcp",
    valid_name: oath_core::extension::valid_skill_name,
    sealed: false,
};

const NOW: i64 = 1_800_000_000;

struct World {
    _dir: tempfile::TempDir,
    store: SignInStore,
}

impl World {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = SignInStore::new(
            StateDirectory::at(dir.path().join("state")),
            Arc::new(MemoryKeyring::default()),
            OTHER,
        );
        Self { _dir: dir, store }
    }

    fn keep(&self, name: &str, expires_at: i64, n: u8) {
        let mut record = Other {
            name: name.to_owned(),
            expires_at: Some(expires_at),
            tokens: None,
        };
        let tokens = OtherTokens {
            access: Secret::new(format!("access-{n}")),
            refresh: Secret::new(format!("refresh-{n}")),
        };
        self.store
            .save_anywhere(&mut record, &tokens.to_secret(), TokenPlace::Keyring)
            .unwrap();
    }

    fn record(&self, name: &str) -> Other {
        self.store.read(name).unwrap().unwrap()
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

// The loopback listener is shared, and general over the callback it waits for:
// a request for another path, ChatGPT's included, is answered with nothing and
// the listener goes on until its own callback comes, whose page shows nothing
// of the code.
#[tokio::test]
async fn the_listener_waits_for_its_own_callback_and_answers_anything_else_with_nothing() {
    let listener = listen(None).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let browser = tokio::spawn(async move {
        assert!(get(port, "/favicon.ico").await.starts_with("HTTP/1.1 404"));
        assert!(
            get(port, "/auth/callback?state=s&code=c")
                .await
                .starts_with("HTTP/1.1 404")
        );
        // A request to the callback's path without this sign-in's state, or
        // with another, is told it is not this sign-in's, and the wait goes on.
        for stray in [
            "/callback",
            "/callback?code=x",
            "/callback?state=other&code=x",
        ] {
            let answer = get(port, stray).await;
            assert!(answer.starts_with("HTTP/1.1 400"), "{stray}: {answer}");
            assert!(answer.contains("not the sign-in"), "{stray}: {answer}");
        }
        let answer = get(port, "/callback?state=s&code=code-material").await;
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        assert!(!answer.contains("code-material"), "{answer}");
    });
    let callback = tokio::time::timeout(
        Duration::from_secs(30),
        wait_for_callback(
            &listener,
            |t| Callback::read(t, "/callback"),
            |c| c.state.as_deref() == Some("s"),
        ),
    )
    .await
    .unwrap()
    .unwrap();
    browser.await.unwrap();
    assert_eq!(callback.state.as_deref(), Some("s"));
    assert_eq!(callback.code().unwrap().expose_to_send(), "code-material");

    // A port that is taken is not shared: another is listened on.
    let again = listen(Some(port)).await.unwrap();
    assert_ne!(again.local_addr().unwrap().port(), port);
}

// The page a sign-in begins at sends this person's own browser on with who they are, and says
// nothing of it to a request the kernel lists as somebody else's or does not list; no other
// path of its is one.
#[tokio::test]
async fn a_sign_in_begins_by_saying_who_to_its_own_person_alone() {
    let secret = |text: &str| Secret::new(text.to_owned());
    let start = Start::new(
        secret("https://issuer/?a=1"),
        secret("https://issuer/?a=1&who=ada"),
    )
    .unwrap();
    let listener = listen(None).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let page = start.address(port);
    let path = page.split_once(&format!(":{port}")).unwrap().1.to_owned();
    assert!(path.starts_with("/start/") && path.len() == "/start/".len() + 32);
    let browser = tokio::spawn(async move {
        let mine = get(port, &path).await;
        assert!(mine.starts_with("HTTP/1.1 302"), "{mine}");
        assert!(
            mine.contains("Location: https://issuer/?a=1&who=ada\r\n"),
            "{mine}"
        );
        assert!(mine.contains("no-referrer"), "{mine}");
        let other = get(port, "/start/").await;
        assert!(other.starts_with("HTTP/1.1 404"), "{other}");
        get(port, "/callback?state=s&code=c").await
    });
    wait_from(
        &listener,
        Some(&start),
        |t| Callback::read(t, "/callback"),
        |c| c.state.as_deref() == Some("s"),
    )
    .await
    .unwrap();
    browser.await.unwrap();

    let at = |text: &str| text.parse::<std::net::SocketAddr>().unwrap();
    let (theirs, ours) = (at("127.0.0.1:40000"), at("127.0.0.1:1455"));
    let table = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid\n\
                 0: 0100007F:05AF 0100007F:9C40 01 00000000:00000000 00:00000000 00000000  1000 0 1\n\
                 1: 0100007F:9C40 0100007F:05AF 01 00000000:00000000 00:00000000 00000000  1001 0 2\n";
    assert_eq!(
        oath_core::address::owner_in(table, theirs, ours),
        Some(1001),
        "their end, never ours"
    );
    assert_eq!(
        oath_core::address::owner_in(table, at("127.0.0.1:40001"), ours),
        None
    );
}

// Renewal is due five minutes before expiry, or with no expiry known.
#[test]
fn renewal_is_due_five_minutes_before_expiry_or_with_none_known() {
    assert!(!renewal_due(Some(NOW + RENEW_BEFORE_SECONDS + 1), NOW));
    assert!(renewal_due(Some(NOW + RENEW_BEFORE_SECONDS), NOW));
    assert!(renewal_due(Some(NOW - 1), NOW));
    assert!(renewal_due(None, NOW));
}

// Renewal holds the sign-in's lock and reads it again once held, so a holder
// that waited finds another's renewal rather than spending its rotated refresh
// token; one still due is handed over with the lock held until it is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn renewal_reads_again_under_the_lock_and_finds_anothers_renewal() {
    let world = World::new();
    world.keep("server", NOW + 60, 1);
    let held = world.store.lock("server", Duration::from_secs(1)).unwrap();
    let store = world.store.clone();
    let waiting = tokio::spawn(async move {
        read_again_under_lock::<Other, OtherTokens>(&store, "server", |r| {
            renewal_due(r.access_expires_at(), NOW)
        })
        .await
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!waiting.is_finished(), "it waits for the lock");
    // Another holder renews while this one waits.
    world.keep("server", NOW + 3600, 2);
    drop(held);
    match waiting.await.unwrap().unwrap() {
        ReadAgain::Current(tokens) => assert_eq!(tokens.access.expose_to_send(), "access-2"),
        ReadAgain::Due { .. } => panic!("another's renewal was not found"),
    }

    world.keep("server", NOW + 60, 3);
    let ReadAgain::Due {
        record,
        tokens,
        lock,
    } = read_again_under_lock::<Other, OtherTokens>(&world.store, "server", |r| {
        renewal_due(r.access_expires_at(), NOW)
    })
    .await
    .unwrap()
    else {
        panic!("a sign-in still due was not handed over");
    };
    assert_eq!(
        (record.expires_at, tokens.refresh.expose_to_send()),
        (Some(NOW + 60), "refresh-3")
    );
    assert!(matches!(
        world.store.lock("server", Duration::from_millis(100)),
        Err(StoreError::Busy(_))
    ));
    drop(lock);
    assert!(matches!(
        read::<Other, OtherTokens>(&world.store, "nobody").await,
        Err(StoreError::Unknown(_))
    ));
}

// A token the server refused is marked expired under the lock, so the next use
// renews first; one another call has already replaced is left alone.
#[tokio::test]
async fn a_refused_token_is_marked_expired_and_one_already_replaced_left_alone() {
    let world = World::new();
    world.keep("server", NOW + 3600, 1);
    mark_refused::<Other, OtherTokens>(&world.store, "server", Secret::new("access-0".into()), NOW)
        .await
        .unwrap();
    assert_eq!(world.record("server").expires_at, Some(NOW + 3600));
    mark_refused::<Other, OtherTokens>(&world.store, "server", Secret::new("access-1".into()), NOW)
        .await
        .unwrap();
    assert_eq!(world.record("server").expires_at, Some(NOW));
    let (_, tokens) = read::<Other, OtherTokens>(&world.store, "server")
        .await
        .unwrap();
    assert_eq!(
        tokens.refresh.expose_to_send(),
        "refresh-1",
        "the tokens are kept"
    );
}

// Signing out waits for the sign-in's lock, asks the issuer to end the session
// with what was read under it, forgets the tokens whether or not the issuer was
// told, and keeps the record as the kind leaves it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signing_out_waits_for_the_lock_and_forgets_the_tokens_however_revocation_went() {
    let world = World::new();
    world.keep("server", NOW + 3600, 1);
    let held = world.store.lock("server", Duration::from_secs(1)).unwrap();
    let store = world.store.clone();
    let asked: Arc<Mutex<Vec<String>>> = Arc::default();
    let seen = Arc::clone(&asked);
    let out = tokio::spawn(async move {
        sign_out(
            &store,
            "server",
            |record: Other, tokens: OtherTokens| async move {
                seen.lock().unwrap().push(format!(
                    "{}:{}",
                    record.name,
                    tokens.refresh.expose_to_send()
                ));
                true
            },
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!out.is_finished(), "it waits for the lock");
    drop(held);
    assert_eq!(out.await.unwrap().unwrap(), SignedOut::Revoked);
    assert_eq!(*asked.lock().unwrap(), ["server:refresh-1"]);
    let record = world.record("server");
    assert_eq!((record.tokens, record.expires_at), (None, None));
    assert_eq!(
        sign_out(&world.store, "server", |_: Other, _: OtherTokens| async {
            true
        })
        .await
        .unwrap(),
        SignedOut::AlreadySignedOut
    );

    world.keep("server", NOW + 3600, 2);
    assert_eq!(
        sign_out(&world.store, "server", |_: Other, _: OtherTokens| async {
            false
        })
        .await
        .unwrap(),
        SignedOut::ForgottenOnly
    );
    assert!(world.record("server").tokens.is_none());
    assert!(matches!(
        sign_out(&world.store, "nobody", |_: Other, _: OtherTokens| async {
            true
        })
        .await,
        Err(StoreError::Unknown(_))
    ));
}
