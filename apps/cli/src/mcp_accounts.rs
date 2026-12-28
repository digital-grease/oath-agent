//! A person's sign-in to a remote MCP server: `oath extension login` and
//! `logout`.
//!
//! A person's act at their own terminal, run in this process as the local
//! user by being it; a client signs in through the daemon with
//! `integration.sign_in` instead. The host discovers the server's authorization
//! server, shows the person what they are about to allow, listens on
//! `127.0.0.1` for the browser, and keeps the session in the host's state
//! directory, its tokens in the keyring or a protected file. Nothing here
//! prints a token.
//!
//! A call that waited for the sign-in goes on: a daemon serving the data
//! directory finds the sign-in within its poll and resumes it, and with none
//! serving the person is told which sessions to resume. `--decline` signs in to
//! nothing and fails each waiting call instead, through the daemon when one
//! serves, so its writer stays the one that moves its sessions' turns.

use oath_core::principal::LOCAL_USER;
use oath_core::secret::Secret;
use oath_runtime::mcp_sign_in::{Consent, McpSignedOut, SignInRequest};

use crate::accounts::Store;
use crate::{Cli, CliError};

/// Tell the person what the sign-in of `extension_id` lets go on: with a
/// daemon serving, that it goes on there; with none, each session to
/// resume. Nothing is said when nothing waited.
fn report_waiting(cli: &Cli, extension_id: oath_core::ids::ExtensionId) {
    if crate::serving_daemon(cli).is_some() {
        println!(
            "A daemon is serving: any call that waited for this sign-in goes on there within \
             a few seconds."
        );
        return;
    }
    let Ok(db) = crate::open_database(cli) else {
        return;
    };
    let db = std::sync::Arc::new(db);
    let writer = oath_store::EventWriter::new(
        std::sync::Arc::clone(&db),
        std::sync::Arc::new(oath_core::time::SystemClock),
        16,
    );
    let store = oath_store::SqliteEventStore::from_writer(&writer);
    for session in
        oath_runtime::session::signed_in_sessions_in(&db, &store, extension_id).unwrap_or_default()
    {
        println!(
            "Session {session} has a call that waited for this sign-in: run `oath session \
             resume {session}` to let it go on."
        );
    }
}

/// `oath extension login <integration> --decline`: every call of the local
/// user's that waits for the integration's sign-in, in `session` alone when
/// named, fails definitely and its agent is told.
pub(crate) fn decline(
    cli: &Cli,
    integration: &str,
    session: Option<oath_core::ids::SessionId>,
) -> Result<(), CliError> {
    let host = crate::local_extensions(cli)?;
    let (extension, _) = host.oauth_target(integration).map_err(CliError::Runtime)?;
    let (operations, sessions, served) = match crate::serving_daemon(cli) {
        Some(endpoint) => {
            let answered = crate::call_daemon(
                &endpoint,
                oath_protocol::command::Request::IntegrationSignInDecline(
                    oath_protocol::command::IntegrationSignInDeclineParams {
                        integration_id: extension.id,
                        session_id: session,
                    },
                ),
            )?;
            let oath_protocol::command::Response::IntegrationSignInDecline(declined) = answered
            else {
                return Err(CliError::UnexpectedResponse {
                    method: answered.method().as_str(),
                });
            };
            (declined.operations, declined.sessions, true)
        }
        None => {
            // In this process, as the local user, through the store alone,
            // as an approval is answered here.
            let db = std::sync::Arc::new(crate::open_database(cli)?);
            let clock = oath_core::time::SystemClock;
            let writer = oath_store::EventWriter::new(
                std::sync::Arc::clone(&db),
                std::sync::Arc::new(oath_core::time::SystemClock),
                16,
            );
            let store = oath_store::SqliteEventStore::from_writer(&writer);
            let declined = oath_runtime::session::decline_in(
                &db,
                &store,
                &writer,
                &clock,
                LOCAL_USER,
                extension.id,
                integration,
                session,
            )
            .map_err(CliError::Runtime)?;
            (declined.operations, declined.sessions, false)
        }
    };
    println!(
        "Declined: {} call(s) waiting for integration {integration} will not be sent, and their \
         agents are told.",
        operations.len()
    );
    for session in sessions {
        if served {
            println!("Session {session} goes on.");
        } else {
            println!("Run `oath session resume {session}` to let its turn go on.");
        }
    }
    Ok(())
}

/// Hand `url` to the person: print it, and open it in their browser unless
/// they asked not to.
fn show(url: &Secret, open: bool) {
    use std::io::Write as _;
    println!("Sign in in your browser. If it does not open, open this address:");
    println!("{}", url.expose_to_send());
    let _ = std::io::stdout().flush();
    if open {
        open_in_browser(url.expose_to_send());
    }
    let _ = std::io::stdout().flush();
}

/// Open `url` in the person's browser, or say none could be.
pub(crate) fn open_in_browser(url: &str) {
    let opened = std::process::Command::new("xdg-open")
        .arg(url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
    if opened.is_err() {
        println!("(no browser could be opened here)");
    }
}

/// `oath extension login`.
pub(crate) fn login(
    cli: &Cli,
    integration: &str,
    no_browser: bool,
    store_in: Store,
) -> Result<(), CliError> {
    let host = crate::local_extensions(cli)?;
    let present = |consent: &Consent| {
        for line in consent.lines() {
            println!("{line}");
        }
    };
    let open = move |url: &Secret| show(url, !no_browser);
    let request = SignInRequest::at(store_in.place());
    let name = integration.to_owned();
    let extension_id = host
        .oauth_target(integration)
        .map_err(CliError::Runtime)?
        .0
        .id;
    let signed = crate::block_on_multi(async move {
        host.sign_in_integration(&name, LOCAL_USER, &request, &present, &open)
            .await
            .map_err(CliError::Runtime)
    })?;
    let record = &signed.record;
    println!(
        "Signed in to integration {} at {}.",
        record.integration, record.issuer
    );
    if !record.scopes.is_empty() {
        println!("Granted: {}.", record.scopes.join(" "));
    }
    match record.tokens {
        Some(oath_runtime::accounts::Place::File) => {
            println!("Its tokens are in a protected file in the host's state directory.");
        }
        _ => println!("Its tokens are in your keyring."),
    }
    // Another account, or one the server does not name: what was withdrawn,
    // and which of the person's policy files still allow it.
    if let Some(withdrawn) = &signed.withdrawn {
        for line in withdrawn.lines(&record.integration) {
            println!("{line}");
        }
    }
    report_waiting(cli, extension_id);
    Ok(())
}

/// `oath extension logout`.
pub(crate) fn logout(cli: &Cli, integration: &str) -> Result<(), CliError> {
    let host = crate::local_extensions(cli)?;
    let name = integration.to_owned();
    let out = crate::block_on_multi(async move {
        host.sign_out_integration(&name, LOCAL_USER)
            .await
            .map_err(CliError::Runtime)
    })?;
    match out {
        McpSignedOut::Revoked => {
            println!("Signed out: the server ended the session, and it was forgotten here.");
        }
        McpSignedOut::ForgottenOnly => println!(
            "Signed out here, but the server offers no revocation or could not be told: revoke \
             oath-agent's access in the server's own settings to end the session there."
        ),
        McpSignedOut::AlreadySignedOut => println!("It was already signed out."),
    }
    Ok(())
}
