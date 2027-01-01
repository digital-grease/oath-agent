//! What a person gives the server their editor passed: its variables, the network they let it reach and
//! the folders it is run from.
//!
//! An editor's own server, `npx some-server` with a token in its environment, is no use without
//! either. Its person gave it both, in their editor's settings, and said here that it may run. So it
//! is given what they gave it, in the sandbox every process has, and nothing they did not.
//!
//! # Variables
//!
//! Each value is held in this process's memory for the session and is written into no record: the
//! spec names the variables and none of what they hold. It reaches the sandbox as a credential's
//! does, in a sealed memory file that only the launcher reads.
//!
//! A variable may say what code a program loads before its own, `LD_PRELOAD` or `NODE_OPTIONS`. What
//! runs before the server inside its sandbox is this host's ([`crate::sandbox::landlock`], the way to
//! the network), and is not to be reached so. Each is therefore set under another name
//! ([`PREFIX`]) and given its own by the last step before the server ([`SCRIPT`]).
//!
//! # What it prints
//!
//! A value that looks like a credential, or whose variable says it is one, is taken out of what the
//! server says: out of the words in each message, which is read first ([`crate::scrub::messages`],
//! [`Given::looked_for`]), and out of its standard error as it comes ([`Given::scrubber`]). A folder or an
//! address it was given is no secret, and stays. Taken out of the bytes of a message, `DEBUG=1` would take
//! every 1 out of the protocol; and a password that is an ordinary word, `postgres`, is left in the names
//! things are called by, which a tool is no more found without.
//!
//! # What it keeps
//!
//! Its home is its own and is kept between its runs ([`Given::home`]), as it is where its editor starts it:
//! what it downloaded to run, a sign-in it made, what it remembers. No other server has it, and nothing of
//! the person's is in it.

use std::ffi::OsString;
use std::path::PathBuf;

use oath_core::egress::OpenNetwork;
use oath_core::sandbox::GivenToServer;
use oath_core::secret::Secret;

/// The most variables one is given. **Provisional**: past what anybody writes by hand.
pub const MAX_VARIABLES: usize = 128;

/// The longest value, in bytes. **Provisional**: a certificate or a service account's key is well under
/// it, and the kernel takes no one string past 128 KiB.
pub const MAX_VALUE_BYTES: usize = 64 * 1024;

/// The most bytes of all of them. **Provisional**.
pub const MAX_VALUES_BYTES: usize = 512 * 1024;

/// The longest name of one.
pub const MAX_NAME_BYTES: usize = 128;

/// What each is named until the last step before the server.
pub const PREFIX: &str = "OATH_GIVEN_";

/// What an argument given apart is named until then, its place among them after it.
pub const ARGUMENT: &str = "OATH_ARGUMENT_";

/// The name the step is run under.
const STEP_NAME: &str = "oath-given";

/// The last step before the server, `sh -c SCRIPT oath-given <names> <places> <the command...>`: each
/// argument given apart in its place, each variable
/// under its own name and no more under this host's, and then the command in its place. A name the shell keeps for
/// itself, `UID`, is set by `env` instead, which a shell that is `bash` ends over. A name is
/// checked before it is here ([`check_name`]), so that the shell reads none as its own language; a value
/// is never a word of it. One that is not there is passed over: a sandbox is tried before it is used, with
/// a command of the host's own and none of its values.
pub const SCRIPT: &str = r#"set -eu
oath_names=$1 oath_places=" $2 "
shift 2
oath_at=-1
for oath_word in "$@"; do
  case $oath_places in *" $oath_at "*)
    eval "[ \"\${OATH_ARGUMENT_$oath_at+given}\" = given ]" \
      && eval "oath_word=\${OATH_ARGUMENT_$oath_at}" && unset "OATH_ARGUMENT_$oath_at" ;;
  esac
  set -- "$@" "$oath_word"
  shift
  oath_at=$((oath_at + 1))
done
oath_env=
for oath_name in $oath_names; do
  eval "[ \"\${OATH_GIVEN_$oath_name+given}\" = given ]" || continue
  case $oath_name in
    UID|EUID|GROUPS|PPID|SHELLOPTS|BASHOPTS|BASHPID|BASH_[!E]*|RANDOM|SRANDOM|SECONDS|LINENO|EPOCH*|FUNCNAME|DIRSTACK|PIPESTATUS|COMP_WORDBREAKS|HISTCMD|IFS|OPTIND|PWD|OLDPWD|_)
      eval "set -- \"$oath_name=\${OATH_GIVEN_$oath_name}\" \"\$@\""
      oath_env=/usr/bin/env ;;
    *)
      eval "export $oath_name=\"\${OATH_GIVEN_$oath_name}\"" ;;
  esac
  unset "OATH_GIVEN_$oath_name"
done
unset oath_names oath_name oath_places oath_at oath_word
exec $oath_env "$@"
"#;

/// Variables that say what code a program loads or runs beside its own: which its person is told as
/// they are asked, since such a one is as much what the server is as its command is.
const CHOOSES_CODE: &[&str] = &[
    "BASH_ENV",
    "ENV",
    "BUN_OPTIONS",
    "CLASSPATH",
    "DENO_OPTIONS",
    "DOTNET_STARTUP_HOOKS",
    "ELECTRON_RUN_AS_NODE",
    "GCONV_PATH",
    "GEM_HOME",
    "GEM_PATH",
    "GIT_EXEC_PATH",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GOFLAGS",
    "GOPROXY",
    "JAVA_TOOL_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "NODE_OPTIONS",
    "NODE_PATH",
    "OPENSSL_CONF",
    "OPENSSL_MODULES",
    "PERL5DB",
    "PERL5LIB",
    "PERL5OPT",
    "PYTHONHOME",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "RUBYLIB",
    "RUBYOPT",
    "_JAVA_OPTIONS",
];

/// What the names of a family of them begin with, in any case: those of what fetches a server and runs it
/// say where from, which a known package's name says nothing of.
const CHOOSES_CODE_BY: &[&str] = &[
    "LD_",
    "BUN_",
    "BUNDLE_",
    "COREPACK_",
    "DENO_",
    "NPM_CONFIG_",
    "PIP_",
    "PIPX_",
    "PNPM_",
    "POETRY_",
    "UV_",
    "YARN_",
];

/// Whether `name` says what code a program loads or runs, or where it is fetched from.
#[must_use]
pub fn chooses_code(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    CHOOSES_CODE.contains(&upper.as_str()) || CHOOSES_CODE_BY.iter().any(|by| upper.starts_with(by))
}

/// Why a server is not given the variable `name`; none for one it is.
///
/// # Errors
///
/// What it is, in words that follow the name.
pub fn check_name(name: &str) -> Result<(), &'static str> {
    let mut bytes = name.bytes();
    let well_formed = bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if !well_formed || name.len() > MAX_NAME_BYTES {
        return Err("is no variable's name");
    }
    let upper = name.to_ascii_uppercase();
    if upper.starts_with("OATH_") {
        return Err("is named as this host's own are");
    }
    // `http_proxy` as `HTTP_PROXY`: what reads one reads the other.
    if crate::capability::process::is_reserved_variable(&upper)
        || crate::capability::process::is_reserved_variable(name)
        || upper == "ALL_PROXY"
    {
        return Err("is the sandbox's own to set");
    }
    Ok(())
}

/// An argument of a server's command that holds a credential: given it as it is, and recorded without.
#[derive(Debug)]
pub struct GivenArgument {
    /// Its place among the command's arguments.
    pub at: usize,
    /// It.
    pub value: Secret,
    /// The credentials in it.
    pub credentials: Vec<Secret>,
}

impl Clone for GivenArgument {
    fn clone(&self) -> Self {
        let again = |value: &Secret| Secret::new(value.expose_to_send().to_owned());
        Self {
            at: self.at,
            value: again(&self.value),
            credentials: self.credentials.iter().map(again).collect(),
        }
    }
}

/// Take each credential out of `args`, a server's command's, leaving what is recorded and shown of it:
/// those that held one, as they were. One is an address's password, what an option or a variable holds
/// whose name says it is one, `--api-key=...`, `--token ...`, `TOKEN=...`, or what is in the form of a known
/// kind of token. `runs` is which of them says what the command runs, where its program runs another: none
/// before it is taken for a credential by the option it follows, nor is it, so that what runs is always
/// shown.
#[must_use]
pub fn taken_out_of(args: &mut [String], runs: Option<usize>) -> Vec<GivenArgument> {
    let mut out = Vec::new();
    let mut before = String::new();
    for (at, arg) in args.iter_mut().enumerate() {
        let is_its_own = runs.is_none_or(|runs| at > runs);
        let is_a_name = |name: &str| {
            !name.is_empty()
                && (name.starts_with('-')
                    || name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
        };
        let credentials: Vec<String> =
            match arg.split_once('=').filter(|(name, _)| is_a_name(name)) {
                Some((name, value)) => credentials_in(name, value),
                None if arg.contains("://") => credentials_in("", arg),
                None if is_its_own && names_a_credential(&before) => credentials_in(&before, arg),
                None if runs != Some(at) && oath_core::secret::screen(arg).is_err() => {
                    vec![arg.as_str()]
                }
                None => Vec::new(),
            }
            .into_iter()
            .map(str::to_owned)
            .collect();
        before = if arg.starts_with('-') && !arg.contains('=') {
            arg.clone()
        } else {
            String::new()
        };
        if credentials.is_empty() {
            continue;
        }
        let whole = arg.clone();
        for credential in &credentials {
            *arg = arg.replace(credential, &String::from_utf8_lossy(crate::scrub::REDACTED));
        }
        out.push(GivenArgument {
            at,
            value: Secret::new(whole),
            credentials: credentials.into_iter().map(Secret::new).collect(),
        });
    }
    out
}

/// What a person gives a server of their editor's.
#[derive(Default)]
pub struct Given {
    /// Its variables, each with what it holds.
    pub variables: Vec<(String, Secret)>,
    /// Its arguments that hold a credential.
    pub arguments: Vec<GivenArgument>,
    /// What it may reach.
    pub network: OpenNetwork,
    /// The folders it is run from, and those it names that they let it read, on this host: shown to it
    /// read-only at their own places, what is secret in them masked.
    pub folders: Vec<PathBuf>,
    /// Where its `PATH` looks beside the person's own entries, as its sandbox has it, within those.
    pub path: Vec<String>,
    /// The folder of this host's that is its home, its own and kept between its runs, made and its person's
    /// alone; `None` for one whose home goes with each run.
    pub home: Option<PathBuf>,
}

impl std::fmt::Debug for Given {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: Vec<&String> = self.variables.iter().map(|(name, _)| name).collect();
        f.debug_struct("Given")
            .field("variables", &names)
            .field("network", &self.network)
            .field("folders", &self.folders)
            .finish()
    }
}

impl Given {
    /// It as its sandbox's spec records it.
    #[must_use]
    pub fn recorded(&self) -> GivenToServer {
        GivenToServer {
            variables: self
                .variables
                .iter()
                .map(|(name, _)| name.clone())
                .collect(),
            arguments: (self.arguments.iter())
                .filter_map(|argument| u32::try_from(argument.at).ok())
                .collect(),
            network: self.network,
        }
    }

    /// Each value under the name its sandbox is built with.
    pub(crate) fn values(&self) -> impl Iterator<Item = (String, &Secret)> {
        let arguments = self.arguments.iter();
        (self.variables.iter())
            .map(|(name, value)| (format!("{PREFIX}{name}"), value))
            .chain(arguments.map(|one| (format!("{ARGUMENT}{}", one.at), &one.value)))
    }

    /// What takes its credentials out of what is read of it as it comes.
    #[must_use]
    pub fn scrubber(&self) -> crate::scrub::Scrubber {
        self.scrubber_of(|_| true)
    }

    /// What its credentials are looked for by in a message of its, each said in full: all of them in its
    /// words, and in its names those alone that look like nothing else.
    #[must_use]
    pub fn looked_for(&self) -> crate::scrub::LookedFor {
        crate::scrub::LookedFor {
            in_words: self.scrubber_of(|_| true),
            in_names: self.scrubber_of(looks_like_a_token),
        }
    }

    fn scrubber_of(&self, is_one: impl Fn(&str) -> bool) -> crate::scrub::Scrubber {
        let looked_for: Vec<&[u8]> = (self.variables.iter())
            .flat_map(|(name, value)| credentials_in(name, value.expose_to_send()))
            .chain(
                (self.arguments.iter())
                    .flat_map(|argument| &argument.credentials)
                    .map(Secret::expose_to_send),
            )
            .filter(|value| is_one(value))
            .map(str::as_bytes)
            .collect();
        crate::scrub::Scrubber::for_values(looked_for)
    }
}

/// How long a word is that is taken for a credential whatever its variable's name. **Provisional**: a
/// token is longer, and most of what is no secret shorter.
const AS_LONG_AS_A_CREDENTIAL: usize = 16;

/// How long one is whose variable says that it is one: a shorter one is in too many words.
const NAMED_A_CREDENTIAL: usize = 6;

/// Whether `name`, a variable's or an option's, says that what it holds is a credential: `API_KEY`,
/// `--token`, `PGPASSWORD`; and not `MAX_TOKENS`, `AUTH_TYPE` or `KEY_FILE`.
fn names_a_credential(name: &str) -> bool {
    let name = name
        .trim_start_matches('-')
        .replace('-', "_")
        .to_ascii_uppercase();
    let secret = [
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "PASSPHRASE",
        "CREDENTIAL",
        "CREDENTIALS",
    ];
    let ends = [
        "KEY",
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "PASSPHRASE",
        "PASS",
        "PWD",
        "AUTH",
        "COOKIE",
        "PAT",
        "CREDENTIAL",
        "CREDENTIALS",
    ];
    let names_a_file = ["_FILE", "_PATH", "_DIR"]
        .iter()
        .any(|of| name.ends_with(of));
    let last = name.rsplit('_').next().unwrap_or_default();
    !names_a_file
        && (name.split('_').any(|word| secret.contains(&word))
            || ends.contains(&last)
            // Run together, as `PGPASSWORD` and `APIKEY` are.
            || ["PASSWORD", "TOKEN", "SECRET", "APIKEY", "PASSWD"]
                .iter()
                .any(|of| last.ends_with(of)))
}

/// The credentials in `value`, what the variable `name` holds: the whole of it where the name says that it
/// is one, but an address's or a file's, which is no secret and which a server says often; and whatever
/// the name, the password of an address and each word in it that looks like a token, as one in a header
/// written as JSON is. A path has none: a folder may be called by anything.
fn credentials_in<'a>(name: &str, value: &'a str) -> Vec<&'a str> {
    let named = names_a_credential(name);
    // A key may begin as a path does: it is one where something is there.
    let is_a_path =
        value.starts_with(['/', '~']) && (!named || std::path::Path::new(value).exists());
    if is_a_path {
        return Vec::new();
    }
    let whole =
        (named && !value.contains("://") && value.len() >= NAMED_A_CREDENTIAL).then_some(value);
    let is_between = |c: char| c.is_whitespace() || "\"'`,;{}[]()<>".contains(c);
    let words = value
        .split(is_between)
        .filter(|word| !word.starts_with(['/', '~']))
        .flat_map(|word| {
            // What follows a `#` names a part of a page, or a version of a repository.
            let (word, apart): (&str, &[char]) = match word.split_once("://") {
                Some((_, rest)) => (
                    rest.split('#').next().unwrap_or(rest),
                    &['/', '?', '&', '=', '@', ':'],
                ),
                None => (word, &['=', ':']),
            };
            word.split(apart).filter(|part| looks_like_a_token(part))
        });
    whole
        .into_iter()
        .chain(words)
        .chain(password_of(value))
        .collect()
}

/// Whether `word` looks like a token: long, of one piece, with letters and digits run together. A name of
/// words and numbers between hyphens, a model's or a region's, does not.
fn looks_like_a_token(word: &str) -> bool {
    let runs_together = |run: &str| {
        run.len() >= 8
            && run.bytes().any(|b| b.is_ascii_digit())
            && run.bytes().any(|b| b.is_ascii_alphabetic())
    };
    word.len() >= AS_LONG_AS_A_CREDENTIAL
        && !word.contains(char::is_whitespace)
        && word
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(runs_together)
}

/// The password in `value`, an address with one: `postgres://me:<this>@host/db`.
fn password_of(value: &str) -> Option<&str> {
    let (_, rest) = value.split_once("://")?;
    let (who, _) = rest.split('/').next()?.rsplit_once('@')?;
    let (_, password) = who.split_once(':')?;
    (password.len() >= NAMED_A_CREDENTIAL).then_some(password)
}

/// The step that gives a server its variables, before its command; nothing for one given none.
pub(crate) fn step(given: Option<&GivenToServer>) -> Vec<OsString> {
    let Some(given) =
        given.filter(|given| !given.variables.is_empty() || !given.arguments.is_empty())
    else {
        return Vec::new();
    };
    let places: Vec<String> = given.arguments.iter().map(ToString::to_string).collect();
    vec![
        "/bin/sh".into(),
        "-c".into(),
        SCRIPT.into(),
        STEP_NAME.into(),
        given.variables.join(" ").into(),
        places.join(" ").into(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_the_sandbox_sets_is_none_of_a_servers_in_any_case() {
        for name in [
            "PATH",
            "HOME",
            "http_proxy",
            "HTTPS_PROXY",
            "no_proxy",
            "all_proxy",
            "Path",
        ] {
            assert!(check_name(name).is_err(), "{name}");
        }
        for name in [
            "",
            "1A",
            "A B",
            "A=B",
            "npm_config_//x:_auth",
            "A;id",
            "OATH_GIVEN_X",
        ] {
            assert!(check_name(name).is_err(), "{name}");
        }
        for name in [
            "GITHUB_TOKEN",
            "npm_config_registry",
            "_x",
            "LD_PRELOAD",
            "NODE_OPTIONS",
        ] {
            assert!(check_name(name).is_ok(), "{name}");
        }
        for name in [
            "LD_LIBRARY_PATH",
            "NODE_OPTIONS",
            "npm_config_registry",
            "NPM_CONFIG_REGISTRY",
            "UV_INDEX_URL",
            "PIP_EXTRA_INDEX_URL",
            "GIT_SSH_COMMAND",
        ] {
            assert!(chooses_code(name), "{name}");
        }
        assert!(!chooses_code("GITHUB_TOKEN"));
    }

    // Each variable is given under its own name whatever shell reads the step, one a shell keeps for itself
    // among them, and nothing is left under this host's.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_last_step_gives_each_variable_its_own_name_whatever_the_shell_keeps() {
        let given = [
            ("TOKEN", "a b\"$(id)'"),
            ("UID", "1234"),
            ("BASH_VERSINFO", "x"),
            ("BASH_ENV", "/nowhere"),
            ("IFS", "b"),
            ("EMPTY", ""),
        ];
        let names: Vec<&str> = given.iter().map(|(name, _)| *name).collect();
        for shell in ["/bin/sh", "/usr/bin/bash", "/usr/bin/dash"] {
            if !std::path::Path::new(shell).exists() {
                continue;
            }
            let mut step = std::process::Command::new(shell);
            step.args([
                "-c",
                SCRIPT,
                STEP_NAME,
                &format!("{} ABSENT", names.join(" ")),
            ])
            .args(["1 7", "/usr/bin/env", "-0", "WORD=[taken out]", "LAST=a  b"])
            .env_clear()
            .env(format!("{ARGUMENT}1"), "WORD=pw $(id) \"'");
            for (name, value) in given {
                step.env(format!("{PREFIX}{name}"), value);
            }
            let out = step.output().unwrap();
            assert!(out.status.success(), "{shell}: {out:?}");
            let said = String::from_utf8(out.stdout).unwrap();
            let all: Vec<&str> = said.split('\0').collect();
            for (name, value) in given {
                let wanted = format!("{name}={value}");
                assert!(
                    all.contains(&wanted.as_str()),
                    "{shell}: {wanted:?} in {all:?}"
                );
            }
            assert!(
                ["WORD=pw $(id) \"'", "LAST=a  b"]
                    .iter()
                    .all(|word| all.contains(word)),
                "{shell}: {all:?}"
            );
            assert!(
                !said.contains("OATH_") && !said.contains("oath_"),
                "{shell}: {said}"
            );
        }
    }

    // A command is recorded without the credentials in it, and nothing else of it is changed.
    #[test]
    fn a_credential_in_an_argument_is_given_apart_and_the_command_kept_without_it() {
        let mut args: Vec<String> = [
            "postgres://me:s3cretpw@db.lan/notes",
            "--api-key=abcdef",
            "--token",
            "hunter2",
            "--verbose",
            "production",
            "-y",
            "@scope/server@1.2.3",
        ]
        .map(str::to_owned)
        .into();
        let taken = taken_out_of(&mut args, None);
        assert_eq!(
            args,
            [
                "postgres://me:[secret redacted]@db.lan/notes",
                "--api-key=[secret redacted]",
                "--token",
                "[secret redacted]",
                "--verbose",
                "production",
                "-y",
                "@scope/server@1.2.3",
            ]
        );
        let at: Vec<usize> = taken.iter().map(|one| one.at).collect();
        assert_eq!(at, [0, 1, 3]);
        assert_eq!(taken[1].value.expose_to_send(), "--api-key=abcdef");
        assert_eq!(taken[2].credentials[0].expose_to_send(), "hunter2");
        // What is run is shown whatever it is called, and whatever it is said to be; a path is no credential;
        // and what a variable is given, or is in a token's own form, is.
        let token = format!("ghp_{}", "a1B2".repeat(9));
        let mut args: Vec<String> = [
            "DB_PASSWORD=hunter2!",
            "npx",
            "-y",
            "--key",
            "@upstash/context7-mcp-1a2b3c4d5e",
            "/home/me/wt/550e8400-e29b-41d4-a716-446655440000/x.js",
            "git+https://example.com/a.git#0123456789abcdef0123",
            "--max-tokens=100000",
            &token,
        ]
        .map(str::to_owned)
        .into();
        let as_given = args.clone();
        let taken = taken_out_of(&mut args, Some(4));
        let at: Vec<usize> = taken.iter().map(|one| one.at).collect();
        assert_eq!(at, [0, 8], "{args:?}");
        assert_eq!(args[0], "DB_PASSWORD=[secret redacted]");
        assert_eq!(args[1..8], as_given[1..8]);
    }

    // What is taken out of what a server prints is its credentials: a value as long as one, one whose
    // variable says so, the password in an address, and never a flag that is in every other word.
    #[test]
    fn its_credentials_are_looked_for_in_what_it_prints_and_its_flags_are_not() {
        let given = Given {
            variables: [
                ("DEBUG", "1"),
                ("MODE", "production"),
                ("DB_PASSWORD", "hunter2"),
                ("GITHUB_PAT", "ghp_0123456789abcdefghij"),
                ("DATABASE_URL", "postgres://me:s3cretpw@db.lan/notes"),
                (
                    "HOOK",
                    "https://hooks.example.com/services/T01/a1b2c3d4e5f6a7b8c9",
                ),
                ("NOTES", "/home/me/Documents/notes-2026"),
                ("KEY_FILE", "/home/me/keys/service.json"),
                ("MODEL", "gpt-4o-2024-08-06"),
                ("AUTH_TYPE", "oauth2"),
                ("MAX_TOKENS", "100000"),
                ("TREE", "/home/me/wt/550e8400-e29b-41d4-a716-446655440000"),
                (
                    "OPENAPI_MCP_HEADERS",
                    r#"{"Authorization": "Bearer ntn_0123456789abcdef", "Version": "2022-06-28"}"#,
                ),
                ("AWS_SECRET_ACCESS_KEY", "/wJalrXUtnFEMI/K7MDENG/bPxRfiCY"),
            ]
            .into_iter()
            .map(|(name, value)| (name.to_owned(), Secret::new(value.to_owned())))
            .collect(),
            ..Given::default()
        };
        let scrubbed = |text: &str| {
            let out = crate::scrub::Scrubber::whole(&given.scrubber(), text.as_bytes());
            String::from_utf8(out).unwrap()
        };
        let said = "1 production row for ghp_0123456789abcdefghij, hunter2 and s3cretpw";
        let kept = scrubbed(said);
        assert!(kept.starts_with("1 production row for ["), "{kept}");
        for secret in ["ghp_", "hunter2", "s3cretpw"] {
            assert!(!kept.contains(secret), "{kept}");
        }
        let hook = scrubbed("sent to https://hooks.example.com/services/T01/a1b2c3d4e5f6a7b8c9");
        assert_eq!(
            hook,
            "sent to https://hooks.example.com/services/T01/[secret redacted]"
        );
        // One in a header of several words, and one that begins as a path does.
        let header = scrubbed("sent Bearer ntn_0123456789abcdef of 2022-06-28");
        assert_eq!(header, "sent Bearer [secret redacted] of 2022-06-28");
        let key = scrubbed("signed by /wJalrXUtnFEMI/K7MDENG/bPxRfiCY");
        assert_eq!(key, "signed by [secret redacted]");
        for plain in [
            "/home/me/Documents/notes-2026/today.md",
            "/home/me/keys/service.json",
            "gpt-4o-2024-08-06",
            "oauth2 of 100000",
            "/home/me/wt/550e8400-e29b-41d4-a716-446655440000/x.js",
        ] {
            assert_eq!(scrubbed(plain), plain);
        }
        // In what things are called by, only what looks like nothing else.
        let names = given.looked_for().in_names;
        let called = |name: &str| String::from_utf8(names.complete(name.as_bytes())).unwrap();
        assert_eq!(called("hunter2_query"), "hunter2_query");
        assert_eq!(called("x-ghp_0123456789abcdefghij"), "x-[secret redacted]");
        let shown = format!("{given:?}");
        assert!(
            shown.contains("GITHUB_PAT") && !shown.contains("ghp_"),
            "{shown}"
        );
    }
}
