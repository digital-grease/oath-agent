//! A person's API keys: `oath model key set`, `remove` and `status`.
//!
//! A key is read with the terminal's echo off, or from standard input with
//! `--stdin`, and never from an argument, so it is in no process listing
//! and no shell's history. It is kept in the keyring entry its binding
//! names where the Secret Service is judged reachable, and otherwise in the
//! binding's protected file, `$XDG_STATE_HOME/oath/keys/<binding>.key`;
//! which is said. Status names where each binding's material is found and
//! never a value, a prefix or a length.

use std::io::{BufRead as _, Read as _, Write as _};

use clap::Subcommand;

use oath_runtime::first_run::{self, FoundIn, KeyEntry, KeyPlace, KeySource};

use crate::CliError;

/// The longest key read. **Provisional**: a provider's key is under 200
/// characters; a cloud identity's token a few kilobytes.
pub(crate) const MAX_KEY_BYTES: usize = 16 * 1024;

#[derive(Debug, Subcommand)]
pub(crate) enum KeyCommand {
    /// Store a binding's API key: in your keyring, or in a protected file
    /// where no keyring can be reached.
    ///
    /// The key is typed with the echo off, or read from standard input with
    /// --stdin; it is never an argument. A binding credentials.toml declares
    /// keeps it in the keyring entry it names; one not yet declared, in
    /// service `oath` and account its name, as `oath setup` declares it.
    Set {
        /// The binding, as credentials.toml names it.
        binding: String,
        /// Read the key from standard input rather than the terminal.
        #[arg(long)]
        stdin: bool,
    },
    /// Remove a binding's key from your keyring and its protected file.
    Remove {
        /// The binding.
        binding: String,
    },
    /// Where each binding's material is found: the keyring, its protected
    /// file, the environment or nowhere, or for a plan its account. Never a
    /// key, a part of one or its length.
    Status,
}

/// Run `oath model key`.
pub(crate) fn run(command: &KeyCommand) -> Result<(), CliError> {
    match command {
        KeyCommand::Set { binding, stdin } => set(binding, *stdin),
        KeyCommand::Remove { binding } => remove(binding),
        KeyCommand::Status => {
            status();
            Ok(())
        }
    }
}

/// The keyring entry `binding`'s key goes in, or why it takes none.
pub(crate) fn entry_of(binding: &str) -> Result<(String, String, bool), CliError> {
    let directories = oath_runtime::extensions::ExtensionDirectories::host();
    match first_run::key_entry(&directories, binding) {
        KeyEntry::Undeclared => Ok((
            first_run::KEYRING_SERVICE.to_owned(),
            binding.to_owned(),
            false,
        )),
        KeyEntry::Keyring { service, account } => Ok((service, account, true)),
        KeyEntry::NoKeyring => Err(CliError::Usage(format!(
            "binding `{binding}` names no keyring entry, so a key kept for it would never be \
             read: give it `keyring = {{ service = \"oath\", account = \"{binding}\" }}` in \
             credentials.toml"
        ))),
        KeyEntry::SignedIn => Err(CliError::Usage(format!(
            "binding `{binding}` is a signed-in account's or session's, not a key's: sign in \
             with `oath model login` or `oath extension login`"
        ))),
        KeyEntry::Workload => Err(CliError::Usage(format!(
            "binding `{binding}` is a cloud identity, which has no key: `oath model key status` \
             says how its access is got"
        ))),
    }
}

fn set(binding: &str, from_stdin: bool) -> Result<(), CliError> {
    let (service, account, declared) = entry_of(binding)?;
    let key = if from_stdin {
        key_from_stdin()?
    } else {
        read_secret(&format!("API key for {binding} (not shown): "))?
    };
    let material = oath_runtime::first_run::Secret::new(key);
    if keep(binding, &service, &account, &material)? == KeyPlace::Keyring {
        sharing(binding, &service, &account, "read this key now too");
    }
    if !declared {
        println!(
            "No credentials.toml declares a binding `{binding}` yet; `oath setup` declares one, \
             reading keyring service `{service}`, account `{account}`, then its protected file."
        );
    }
    Ok(())
}

/// Keep `material` for `binding` and say where it went.
pub(crate) fn keep(
    binding: &str,
    service: &str,
    account: &str,
    material: &oath_runtime::first_run::Secret,
) -> Result<KeyPlace, CliError> {
    let stored = first_run::store_key(binding, service, account, material)
        .map_err(|e| CliError::Usage(format!("the key could not be kept: {e}")))?;
    match (stored.place, &stored.path) {
        (KeyPlace::Keyring, _) => println!(
            "The key for {binding} is in your keyring (service {service}, account {account})."
        ),
        (KeyPlace::File, Some(path)) => {
            println!(
                "The key for {binding} is in a protected file, {}, readable by you alone.",
                path.display()
            );
            if let Some(why) = &stored.keyring {
                println!("Not your keyring: {why}.");
            }
            println!(
                "An entry your keyring may still hold for {binding} is read before the file; \
                 `oath model key remove {binding}` removes both."
            );
        }
        (KeyPlace::File, None) => println!("The key for {binding} is in a protected file."),
    }
    Ok(stored.place)
}

fn remove(binding: &str) -> Result<(), CliError> {
    let (service, account, _) = entry_of(binding).or_else(|e| match e {
        // A binding that names no keyring entry may still have a file left.
        CliError::Usage(_) => Ok((
            first_run::KEYRING_SERVICE.to_owned(),
            binding.to_owned(),
            false,
        )),
        other => Err(other),
    })?;
    let removed = first_run::remove_key(binding, &service, &account)
        .map_err(|e| CliError::Usage(format!("the key could not be removed: {e}")))?;
    match &removed.keyring {
        Ok(()) => {
            println!("Removed from your keyring (service {service}, account {account}).");
            sharing(binding, &service, &account, "read no key from it now");
        }
        Err(why) => println!("Your keyring was not changed: {why}."),
    }
    if removed.file {
        println!("Removed its protected file.");
    } else {
        println!("It had no protected file.");
    }
    Ok(())
}

/// Say which other bindings read the keyring entry `service`, `account`
/// that `binding` just changed, as `oath model add` declares a deployment
/// reusing a key kept already: what they `now`.
fn sharing(binding: &str, service: &str, account: &str, now: &str) {
    let directories = oath_runtime::extensions::ExtensionDirectories::host();
    let others: Vec<String> = first_run::keyring_readers(&directories, service, account)
        .into_iter()
        .filter(|other| other != binding)
        .map(|other| format!("`{other}`"))
        .collect();
    if !others.is_empty() {
        println!(
            "The same keyring entry is read by {}, which {now}.",
            others.join(", ")
        );
    }
}

fn status() {
    let directories = oath_runtime::extensions::ExtensionDirectories::host();
    let (statuses, refused) = first_run::key_status(&directories);
    if statuses.is_empty() && refused.is_empty() {
        println!("No credentials.toml declares a binding. `oath setup` declares one.");
    }
    for status in statuses {
        let source = match status.source {
            KeySource::Found(FoundIn::Keyring) => "keyring".to_owned(),
            KeySource::Found(FoundIn::File) => "file".to_owned(),
            KeySource::Found(FoundIn::Environment) => "environment".to_owned(),
            KeySource::Nowhere(reasons) => format!("none: {}", reasons.join("; ")),
            KeySource::Refused(why) => format!("refused: {why}"),
            KeySource::Account { account, state } => format!("plan account {account}, {state}"),
            KeySource::Session => "an MCP sign-in, `oath extension login`".to_owned(),
            KeySource::Workload(state) => state,
        };
        println!("{}  {}  {source}", status.binding, status.target);
    }
    for (name, why) in refused {
        println!("{name}  refused: {why}");
    }
}

/// A key from standard input, whole, its trailing line ending dropped.
pub(crate) fn key_from_stdin() -> Result<String, CliError> {
    let mut text = String::new();
    std::io::stdin()
        .take(MAX_KEY_BYTES as u64 + 1)
        .read_to_string(&mut text)
        .map_err(|e| CliError::Usage(format!("the key could not be read: {e}")))?;
    checked_key(text.trim_end_matches(['\n', '\r']).to_owned())
}

/// A key is one line of visible characters, not empty and not too long.
pub(crate) fn checked_key(key: String) -> Result<String, CliError> {
    if key.trim().is_empty() {
        return Err(CliError::Usage("no key was given".to_owned()));
    }
    if key.len() > MAX_KEY_BYTES {
        return Err(CliError::Usage(format!(
            "a key is at most {MAX_KEY_BYTES} bytes"
        )));
    }
    if key.chars().any(char::is_control) {
        return Err(CliError::Usage(
            "a key is one line, with no control characters".to_owned(),
        ));
    }
    Ok(key.trim().to_owned())
}

/// Whether standard input is a terminal.
pub(crate) fn stdin_is_terminal() -> bool {
    rustix::termios::isatty(std::io::stdin())
}

/// A key typed at `prompt`, asked again with why while what is typed is not
/// one.
pub(crate) fn read_secret(prompt: &str) -> Result<String, CliError> {
    loop {
        let Some(line) = read_unseen(prompt)? else {
            return Err(CliError::Usage("no key was given".to_owned()));
        };
        match checked_key(line) {
            Ok(key) => return Ok(key),
            Err(why) => println!("  {why}"),
        }
    }
}

/// A line typed at `prompt`, with the terminal's echo off where standard
/// input is a terminal, restored however the read ends; read as a line
/// where it is not. None at its end.
pub(crate) fn read_unseen(prompt: &str) -> Result<Option<String>, CliError> {
    use rustix::termios::{LocalModes, OptionalActions, tcgetattr, tcsetattr};
    print!("{prompt}");
    let _ = std::io::stdout().flush();
    let stdin = std::io::stdin();
    let saved = if stdin_is_terminal() {
        tcgetattr(&stdin).ok()
    } else {
        None
    };
    if let Some(saved) = &saved {
        let mut quiet = saved.clone();
        quiet.local_modes.remove(LocalModes::ECHO);
        let _ = tcsetattr(&stdin, OptionalActions::Now, &quiet);
    }
    let mut line = String::new();
    let read = stdin
        .lock()
        .take(MAX_KEY_BYTES as u64 + 2)
        .read_line(&mut line);
    if let Some(saved) = &saved {
        let _ = tcsetattr(&stdin, OptionalActions::Now, saved);
        println!();
    }
    let read = read.map_err(|e| CliError::Usage(format!("the key could not be read: {e}")))?;
    Ok((read > 0).then(|| line.trim_end_matches(['\n', '\r']).to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    // A key is one line of visible characters, never empty, within its bound; a
    // line ending typed or piped after it is dropped.
    #[test]
    fn a_key_is_one_visible_line_within_its_bound() {
        assert_eq!(checked_key("sk-test ".to_owned()).unwrap(), "sk-test");
        assert!(checked_key("   ".to_owned()).is_err());
        assert!(checked_key("sk-a\u{1b}[2Jb".to_owned()).is_err());
        assert!(checked_key("sk-a\nb".to_owned()).is_err());
        assert!(checked_key("k".repeat(MAX_KEY_BYTES + 1)).is_err());
        assert!(checked_key("k".repeat(MAX_KEY_BYTES)).is_ok());
    }
}
