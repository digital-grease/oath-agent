//! A person's sign-in to a remote MCP server: `oath extension login` and
//! `logout`.
//!
//! A person's act at their own terminal, run in this process as the local
//! user by being it: signing in through a client is the next unit's, and
//! `--daemon` changes nothing here. The host discovers the server's
//! authorization server, shows the person what they are about to allow, listens
//! on `127.0.0.1` for the browser, and keeps the session in the host's state
//! directory, its tokens in the keyring or a protected file. Nothing here
//! prints a token.

use oath_core::principal::LOCAL_USER;
use oath_core::secret::Secret;
use oath_runtime::mcp_sign_in::{Consent, McpSignedOut, SignInRequest};

use crate::accounts::Store;
use crate::{Cli, CliError};

/// Hand `url` to the person: print it, and open it in their browser unless
/// they asked not to.
fn show(url: &Secret, open: bool) {
    use std::io::Write as _;
    println!("Sign in in your browser. If it does not open, open this address:");
    println!("{}", url.expose_to_send());
    let _ = std::io::stdout().flush();
    if open {
        let opened = std::process::Command::new("xdg-open")
            .arg(url.expose_to_send())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
        if opened.is_err() {
            println!("(no browser could be opened here)");
        }
    }
    let _ = std::io::stdout().flush();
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
