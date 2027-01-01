//! A person's ChatGPT accounts: `oath model login`, `logout`, `accounts`,
//! `catalog` and `import`.
//!
//! Signing in is a person's act at their own terminal: the host listens on
//! `127.0.0.1`, the person signs in in their browser, and the account is
//! kept in the host's state directory, its tokens in the keyring or a
//! protected file. Nothing here prints a token.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::ValueEnum;

use oath_runtime::PlanIssuer;
use oath_runtime::accounts::{
    self, Issuer, PLAN_SCOPE, Place as TokenPlace, PlanAccount, SignInRequest, SignedOut,
    Store as AccountStore, USAGE_PAGE,
};

use crate::CliError;

/// Where an account's tokens are kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum Store {
    /// The Secret Service keyring, or a protected file where none can be
    /// reached.
    Keyring,
    /// A protected file in the host's state directory.
    File,
}

impl Store {
    pub(crate) const fn place(self) -> TokenPlace {
        match self {
            Self::Keyring => TokenPlace::Keyring,
            Self::File => TokenPlace::File,
        }
    }
}

/// The account a command names when it names none.
pub(crate) const DEFAULT_ACCOUNT: &str = "chatgpt";

/// Where a plan's accounts are renewed: OpenAI's issuer. A build with the
/// `test-issuer` feature, which no build serving a person has, reads a fake
/// one's base from `OATH_TEST_ISSUER`.
pub(crate) fn plan_issuer() -> PlanIssuer {
    #[cfg(feature = "test-issuer")]
    if let Ok(base) = std::env::var("OATH_TEST_ISSUER") {
        return PlanIssuer {
            issuer: Issuer {
                issuer: base.clone(),
                authorization: format!("{base}/authorize"),
                token: format!("{base}/token"),
                revocation: format!("{base}/revoke"),
                jwks: format!("{base}/jwks"),
                api: format!("{base}/v1"),
            },
            transport: None,
            clock: None,
        };
    }
    PlanIssuer::default()
}

fn store() -> Result<AccountStore, CliError> {
    AccountStore::host().map_err(account_error)
}

fn account_error(error: impl std::fmt::Display) -> CliError {
    CliError::Account(error.to_string())
}

fn transport() -> Result<Arc<dyn oath_runtime::accounts::HttpTransport>, CliError> {
    accounts::host_transport().map_err(account_error)
}

fn issuer() -> Issuer {
    plan_issuer().issuer
}

/// Hand `url` to the person: print it, and open it in their browser unless
/// they asked not to. The browser is given it as an argument, which is why
/// it carries no hint of the account.
/// The address shown says nobody's name, and opens anywhere; `page`, for a browser on this
/// machine, says who signed in before to it alone.
fn show(url: &oath_core::secret::Secret, page: Option<&str>, open: bool) {
    use std::io::Write as _;
    println!("Sign in to ChatGPT in your browser. If it does not open, open this address:");
    println!("{}", url.expose_to_send());
    let _ = std::io::stdout().flush();
    if open && !opens(page.unwrap_or_else(|| url.expose_to_send())) {
        println!("(no browser could be opened here)");
    }
    println!(
        "On a machine without a browser, forward the callback's port first, for example \
         `ssh -L 1455:127.0.0.1:1455 <this host>`, or sign in elsewhere and use \
         `oath model import`."
    );
    let _ = std::io::stdout().flush();
}

/// How long what opens a browser is given to say that there is none. **Provisional**: it tries a few programs in turn.
const NO_BROWSER_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// Open `address` in the person's browser; whether one was there to, as far as what opens it says so soon.
pub(crate) fn opens(address: &str) -> bool {
    let Ok(mut opening) = std::process::Command::new("xdg-open")
        .arg(address)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    else {
        return false;
    };
    let began = std::time::Instant::now();
    while began.elapsed() < NO_BROWSER_WAIT {
        match opening.try_wait() {
            Ok(Some(ended)) => return ended.success(),
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(20)),
            Err(_) => break,
        }
    }
    // It stays with the browser it opened.
    true
}

/// Sign `account` in, its tokens kept as `store_in` says, `open` being given the address to open.
pub(crate) async fn signs_in(
    account: &str,
    store_in: Store,
    open: &(dyn Fn(&oath_core::secret::Secret, Option<&str>) + Send + Sync),
) -> Result<accounts::SignedIn, CliError> {
    let accounts = store()?;
    let host_id = accounts
        .state()
        .host_id(accounts::new_host_id)
        .map_err(account_error)?;
    let issuer = issuer();
    let transport = transport()?;
    let request = SignInRequest {
        account: account.to_owned(),
        place: store_in.place(),
    };
    accounts::sign_in(
        &accounts,
        &issuer,
        transport.as_ref(),
        &oath_core::time::SystemClock,
        &host_id,
        &request,
        open,
    )
    .await
    .map_err(account_error)
}

/// `oath model login`.
pub(crate) fn login(account: &str, no_browser: bool, store_in: Store) -> Result<(), CliError> {
    let open = move |url: &oath_core::secret::Secret, page: Option<&str>| {
        show(url, page, !no_browser);
    };
    let signed = crate::block_on_multi(async move { signs_in(account, store_in, &open).await })?;
    let who = signed.record.email.as_deref().unwrap_or("your account");
    println!(
        "Signed in to ChatGPT as {who}, as account {}.",
        signed.record.account
    );
    match signed.record.tokens {
        Some(TokenPlace::File) => {
            println!("Its tokens are in a protected file in the host's state directory.");
        }
        _ => println!("Its tokens are in your keyring."),
    }
    if !signed.plan {
        println!(
            "ChatGPT plan use was not allowed, so no deployment will use it. To use your plan, \
             run `oath model login --account {}` again and allow it; or bind the deployment to \
             an API key instead.",
            signed.record.account
        );
    } else if signed.first {
        println!(
            "You're using your ChatGPT plan: requests on deployments bound to this account \
             use it. Manage usage at {}",
            USAGE_PAGE
        );
    }
    Ok(())
}

/// `oath model logout`.
pub(crate) fn logout(account: &str) -> Result<(), CliError> {
    let accounts = store()?;
    let issuer = issuer();
    let transport = transport()?;
    let account = account.to_owned();
    let out = crate::block_on_multi(async move {
        accounts::sign_out(&accounts, &issuer, transport.as_ref(), &account)
            .await
            .map_err(account_error)
    })?;
    match out {
        SignedOut::Revoked => println!("Signed out: the session was ended and forgotten here."),
        SignedOut::ForgottenOnly => println!(
            "Signed out here, but ChatGPT could not be told: disconnect oath-agent in \
             ChatGPT's settings to end the session there."
        ),
        SignedOut::AlreadySignedOut => println!("It was already signed out."),
    }
    Ok(())
}

/// `oath model accounts`.
pub(crate) fn list() -> Result<(), CliError> {
    let records = store()?.list().map_err(account_error)?;
    if records.is_empty() {
        println!("No ChatGPT account is signed in here. Sign in with `oath model login`.");
        return Ok(());
    }
    for record in records {
        let plan = if record.scopes.iter().any(|s| s == PLAN_SCOPE) {
            "plan allowed"
        } else {
            "plan not allowed"
        };
        let state = match (record.tokens, record.access_expires_at) {
            (None, _) => "signed out".to_owned(),
            (Some(place), Some(at)) => format!(
                "signed in, access until {}, tokens in {}",
                oath_core::time::Timestamp::from_unix_nanos(i128::from(at) * 1_000_000_000)
                    .map_or_else(|_| at.to_string(), |t| t.to_rfc3339()),
                match place {
                    TokenPlace::Keyring => "the keyring",
                    TokenPlace::File => "a protected file",
                }
            ),
            (Some(_), None) => "signed in".to_owned(),
        };
        println!(
            "{}  {}  {plan}  {state}",
            record.account,
            record.email.as_deref().unwrap_or("-")
        );
    }
    Ok(())
}

/// The models `account`'s plan may use, as its plan lists them.
pub(crate) fn plan_models(
    account: &str,
) -> Result<Vec<oath_runtime::accounts::PlanModel>, CliError> {
    let plan = PlanAccount::new(
        store()?,
        account,
        issuer(),
        transport()?,
        Arc::new(oath_core::time::SystemClock),
    );
    crate::block_on_multi(async move { accounts::catalog(&plan).await.map_err(account_error) })
}

/// The name of every account signed in here.
pub(crate) fn kept() -> Vec<String> {
    store()
        .ok()
        .and_then(|accounts| accounts.list().ok())
        .unwrap_or_default()
        .into_iter()
        .filter(|record| record.tokens.is_some())
        .map(|record| record.account)
        .collect()
}

/// Whether `account` is kept here and signed in.
pub(crate) fn signed_in(account: &str) -> bool {
    store()
        .ok()
        .and_then(|accounts| accounts.read(account).ok().flatten())
        .is_some_and(|record| record.tokens.is_some())
}

/// `oath model catalog`.
pub(crate) fn catalog(account: &str) -> Result<(), CliError> {
    let models = plan_models(account)?;
    if models.is_empty() {
        println!("The account's plan lists no models.");
    }
    for model in models {
        println!("{}  {}", model.slug, model.display_name);
    }
    Ok(())
}

/// `oath model import`.
pub(crate) fn import(file: &Path, account: &str, store_in: Store) -> Result<(), CliError> {
    let text = read_moved(file)?;
    let accounts = store()?;
    let host_id = accounts
        .state()
        .host_id(accounts::new_host_id)
        .map_err(account_error)?;
    let record = accounts::import(
        &accounts,
        &issuer(),
        &oath_core::time::SystemClock,
        &host_id,
        account,
        &text,
        store_in.place(),
    )
    .map_err(account_error)?;
    println!(
        "Imported account {} ({}), with this host's own identity.",
        record.account,
        record.email.as_deref().unwrap_or("no email")
    );
    println!(
        "Delete {} now: it holds the account's tokens, and the account is kept here.",
        file.display()
    );
    Ok(())
}

/// A moved credential record: a file, not a link, at most 64 KiB.
fn read_moved(file: &Path) -> Result<String, CliError> {
    let refuse = |why: &str| CliError::Account(format!("{}: {why}", file.display()));
    let meta = std::fs::symlink_metadata(file).map_err(|e| refuse(&e.to_string()))?;
    if !meta.is_file() {
        return Err(refuse("not a file"));
    }
    if meta.len() > accounts::MAX_FILE_BYTES {
        return Err(refuse("too large to be a credential record"));
    }
    std::fs::read_to_string(file).map_err(|e| refuse(&e.to_string()))
}

/// The state directory's line for `oath status`, and each account's.
pub(crate) fn status_lines() -> Vec<String> {
    let Ok(accounts) = AccountStore::host() else {
        return vec!["accounts  no state directory".to_owned()];
    };
    match accounts.list() {
        Ok(records) if records.is_empty() => vec!["accounts  none signed in".to_owned()],
        Ok(records) => records
            .into_iter()
            .map(|r| {
                format!(
                    "accounts  {} ({}), {}",
                    r.account,
                    r.email.as_deref().unwrap_or("-"),
                    if r.tokens.is_none() {
                        "signed out"
                    } else if r.scopes.iter().any(|s| s == PLAN_SCOPE) {
                        "using its ChatGPT plan"
                    } else {
                        "plan not allowed"
                    }
                )
            })
            .collect(),
        Err(error) => vec![format!("accounts  {error}")],
    }
}

/// The host's state directory, to keep every session out.
pub(crate) fn state_root() -> Option<PathBuf> {
    accounts::StateDirectory::host()
        .ok()
        .map(|state| state.root().to_owned())
}
