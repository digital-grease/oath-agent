//! Where the program of a server a person's editor passed is, and what its sandbox shows of this host.
//!
//! An editor says `npx some-server` or `node /home/me/tools/server/index.js`, for a program it would
//! start itself with all that is its person's. Here it runs in a sandbox, so what it is run from has to
//! be found and shown to it, and nothing else:
//!
//! - its program is looked for where a person's are: their declared toolchain, where its editor says, the
//!   system's places, and the places their own programs are kept; and never in the folder its session
//!   works in, where anything that writes there could leave one;
//! - the folder it is installed in is shown read-only at its own place, what is secret in it masked, and
//!   so is the folder of the script its command has it run. One that is a
//!   home, or holds what every program of theirs keeps, is refused, and the server with it;
//! - another file or folder its command names is theirs, and not what it runs: it sees it only once they
//!   let it read;
//! - what it names in its session's folder is given to it where the sandbox has that. What it runs of that
//!   folder is run as it was when its person let it ([`RunFrom::of_project`]): a file there is changed by
//!   whatever works in it, their agent first;
//! - a folder or a file reached by a link is shown where it is, and named there to the server, so that what
//!   a link leads to later is another server's business.

use std::path::{Path, PathBuf};

use oath_core::secret::Secret;
use oath_execution::reserved::ReservedDirectories;
use oath_execution::sandbox::WORKSPACE_TARGET;
use oath_execution::sandbox::toolchain::{Toolchain, judge_file, judge_shown};
use oath_execution::secret_paths::SecretRules;

/// Where the system keeps its programs, all of it under what every sandbox shows.
const SYSTEM: [&str; 3] = ["/usr/local/bin", "/usr/bin", "/bin"];

/// Where a person's own are, below their home, beside what they declared.
const OWN: [&str; 2] = [".local/bin", "bin"];

/// What says that a folder is where one thing is installed.
const INSTALLED: [&str; 6] = [
    "package.json",
    "pyvenv.cfg",
    "pyproject.toml",
    "conda-meta",
    "Gemfile",
    "deno.json",
];

/// How far up from a file such a folder is looked for. **Provisional**: a package's build is a folder or
/// two down.
const INSTALLED_ABOVE: usize = 4;

/// What a program does with the command it is given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// Run the command after it.
    Wrapper,
    /// Run the words it is given.
    Shell,
    /// Run a script, or a module by its name.
    Language,
    /// Run a script, or what the folder it is started in calls by a name.
    Runner,
    /// Fetch a package by its name and run it.
    Fetcher,
    /// Be the server: what follows is its own.
    Itself,
}

impl Kind {
    /// Of the program called `name`, without its version.
    fn of(name: &str) -> Self {
        match name {
            "env" | "ionice" | "nice" | "nohup" | "setsid" | "stdbuf" | "time" | "timeout" => {
                Self::Wrapper
            }
            "ash" | "bash" | "dash" | "fish" | "ksh" | "sh" | "zsh" => Self::Shell,
            "java" | "lua" | "node" | "nodejs" | "perl" | "php" | "pypy" | "python" | "ruby"
            | "ts-node" | "tsx" => Self::Language,
            "bun" | "bundle" | "cargo" | "deno" | "go" | "hatch" | "just" | "make" | "mise"
            | "npm" | "pdm" | "pipenv" | "pnpm" | "poetry" | "uv" | "yarn" => Self::Runner,
            "bunx" | "npx" | "pipx" | "pnpx" | "uvx" => Self::Fetcher,
            _ => Self::Itself,
        }
    }
}

/// The options that say what an interpreter loads besides what it runs.
const LOADS: [&str; 7] = [
    "--experimental-loader",
    "--import",
    "--loader",
    "--preload",
    "--require",
    "-jar",
    "-r",
];

/// Those by which a language is given the program itself.
const EVALUATES: [&str; 5] = ["--eval", "--print", "-c", "-e", "-p"];

/// Those by which what fetches a package is told which, before the command it is to start of it.
const NAMES_A_PACKAGE: [&str; 3] = ["--from", "--package", "-p"];

/// Other options of theirs whose word is the next one.
const TAKES: [&str; 17] = [
    "--chdir",
    "--conditions",
    "--cwd",
    "--directory",
    "--env-file",
    "--filter",
    "--index",
    "--index-url",
    "--prefix",
    "--project",
    "--python",
    "--with",
    "-C",
    "-W",
    "-X",
    "-cp",
    "-p",
];

/// What a runner is told to do before what it is to run.
const DOES: [&str; 8] = ["dlx", "exec", "run", "task", "tool", "x", "start", "--"];

/// Those that run what the folder they are started in says, or are set by it, and the files that say it: a
/// change of one is another server. What they say of is the folder's own code, which they run as it is.
const BY_THE_FOLDER: [(&str, &[&str]); 21] = [
    ("bun", &["package.json", "bunfig.toml"]),
    ("bundle", &["Gemfile", "Gemfile.lock"]),
    ("cargo", &["Cargo.toml", ".cargo/config.toml", "build.rs"]),
    ("deno", &["deno.json", "deno.jsonc", "package.json"]),
    ("go", &["go.mod", "go.work"]),
    ("hatch", &["pyproject.toml", "hatch.toml"]),
    ("just", &["justfile", "Justfile", ".justfile"]),
    ("make", &["GNUmakefile", "makefile", "Makefile"]),
    ("mise", &["mise.toml", ".mise.toml", ".tool-versions"]),
    ("npm", &["package.json"]),
    ("pdm", &["pyproject.toml", "pdm.toml"]),
    ("pipenv", &["Pipfile", "Pipfile.lock"]),
    (
        "pnpm",
        &["package.json", "pnpm-workspace.yaml", ".pnpmfile.cjs"],
    ),
    ("poetry", &["pyproject.toml", "poetry.toml"]),
    ("uv", &["pyproject.toml", "uv.toml", "uv.lock"]),
    ("yarn", &["package.json", ".yarnrc.yml", ".yarnrc"]),
    // These are only set by it, and run nothing of it by that.
    ("bunx", &["bunfig.toml"]),
    ("pnpx", &["pnpm-workspace.yaml", ".pnpmfile.cjs"]),
    ("ts-node", &["tsconfig.json"]),
    ("tsx", &["tsconfig.json"]),
    ("nodejs", &[]),
];

/// Where a server is run from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunFrom {
    /// Its program, on this host.
    pub program: PathBuf,
    /// Its arguments, as its editor gave them.
    pub args: Vec<String>,
    /// The folders it is run from, shown to it whatever it is let do.
    pub folders: Vec<PathBuf>,
    /// What its command and its variables name besides, on this host, which it sees once it may read.
    pub names: Vec<PathBuf>,
    /// Which of those look like a secret's.
    pub secret: Vec<PathBuf>,
    /// What they name of the session's folder that looks like a secret's, by its path there, which it sees
    /// once it may read, and nothing else that works there does.
    pub secret_of_project: Vec<String>,
    /// What they name and it cannot be shown, and why.
    pub hidden: Vec<(PathBuf, String)>,
    /// The files of the session's folder it runs, or that say what it runs, by their paths in it.
    pub of_project: Vec<String>,
    /// Those that would, were they there: one that comes to be is another server's.
    may_be_of_project: Vec<String>,
    /// The folders in the session's folder that it is told to load code from, by their paths there: what is
    /// in them is run as it is.
    pub loads_of_project: Vec<String>,
    /// Each word of its command that names something elsewhere, by a link, or from the session's folder, and
    /// where that is.
    places: Vec<(PathBuf, PathBuf)>,
    /// What its command comes to run.
    ran: Ran,
}

/// What a command comes to run, through each program that runs another.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Ran {
    /// Each of those programs, by its name without its version.
    by: Vec<String>,
    /// The files it runs and loads.
    files: Vec<PathBuf>,
    /// Which of its arguments are those.
    at: Vec<usize>,
    /// The packages it fetches by their names.
    packages: Vec<String>,
    /// The module it runs by its name.
    module: Option<String>,
    /// Which argument says what it runs, where one does.
    what: Option<usize>,
}

/// The file `word` of a command names, whole or from the session's `folder`.
fn file_of(word: &str, folder: &Path) -> Option<PathBuf> {
    let file = match named(word) {
        Some(file) => file,
        None if word.is_empty() || word.contains("://") || word.starts_with(['-', '~']) => {
            return None;
        }
        None => folder.join(word),
    };
    file.is_file().then_some(file)
}

impl Ran {
    /// What `program` runs, given `args`, for a session in `folder`.
    fn of(program: &str, args: &[String], folder: &Path) -> Self {
        let mut ran = Self::default();
        let mut by = plain_name(Path::new(program));
        ran.by.push(by.clone());
        let mut at = 0;
        while let Some(arg) = args.get(at) {
            let kind = Kind::of(&by);
            if kind == Kind::Itself {
                break;
            }
            let next = at + 1;
            if arg.starts_with('-') && !DOES.contains(&arg.as_str()) {
                let (option, value) = match arg.split_once('=') {
                    Some((option, value)) => (option, Some(value)),
                    None => (arg.as_str(), None),
                };
                let of_next = value.is_none();
                let word = value.or_else(|| args.get(next).map(String::as_str));
                if LOADS.contains(&option) {
                    if let Some(file) = word.and_then(|word| file_of(word, folder)) {
                        ran.files.push(file);
                        ran.at.push(if of_next { next } else { at });
                    }
                    at += usize::from(of_next);
                } else if kind == Kind::Language && option == "-m" {
                    ran.module = word.map(str::to_owned);
                    ran.what = Some(next);
                    break;
                } else if kind == Kind::Wrapper && matches!(option, "-S" | "--split-string") {
                    ran.what = Some(next);
                    ran.said(word.unwrap_or_default(), folder);
                    break;
                } else if kind == Kind::Wrapper && of_next && matches!(option, "-u" | "--unset") {
                    at += 1;
                } else if kind == Kind::Language && EVALUATES.contains(&option) {
                    ran.what = Some(next);
                    break;
                } else if kind == Kind::Fetcher && NAMES_A_PACKAGE.contains(&option) {
                    ran.packages.extend(word.map(str::to_owned));
                    at += usize::from(of_next);
                } else if kind == Kind::Shell && !option.starts_with("--") && option.ends_with('c')
                {
                    ran.what = Some(next);
                    ran.said(word.unwrap_or_default(), folder);
                    break;
                } else if of_next && TAKES.contains(&option) {
                    at += 1;
                }
                at += 1;
                continue;
            }
            let file = file_of(arg, folder);
            match kind {
                Kind::Shell | Kind::Language => {
                    if let Some(file) = file {
                        ran.files.push(file);
                        ran.at.push(at);
                        ran.what = Some(at);
                        break;
                    }
                }
                Kind::Fetcher if arg != "run" => {
                    ran.packages.push(arg.clone());
                    ran.what = Some(at);
                    by = called_by(arg).to_owned();
                    ran.by.push(by.clone());
                }
                Kind::Wrapper | Kind::Runner => {
                    let is_said = match kind {
                        Kind::Wrapper => {
                            is_an_assignment(arg) || arg.bytes().all(|b| b.is_ascii_digit())
                        }
                        _ => DOES.contains(&arg.as_str()),
                    };
                    if !is_said {
                        ran.what = Some(at);
                        by = plain_name(Path::new(arg));
                        ran.by.push(by.clone());
                        if let Some(file) = file {
                            ran.files.push(file);
                            ran.at.push(at);
                        }
                    }
                }
                Kind::Fetcher | Kind::Itself => {}
            }
            at += 1;
        }
        ran
    }

    /// Add what each command in `words`, a shell's, runs.
    fn said(&mut self, words: &str, folder: &Path) {
        for command in words.split([';', '&', '|', '\n', '(', ')', '{', '}']) {
            let mut words = command
                .split_whitespace()
                .map(|word| word.trim_matches(['"', '\'']).to_owned())
                .skip_while(|word| is_an_assignment(word) || word == "exec");
            let Some(program) = words.next() else {
                continue;
            };
            let args: Vec<String> = words.collect();
            let one = Self::of(&program, &args, folder);
            self.files.extend(file_of(&program, folder));
            self.files.extend(one.files);
            self.by.extend(one.by);
            self.packages.extend(one.packages);
            self.module = self.module.take().or(one.module);
        }
    }

    /// The files in a session's folder a module of its name is, were it that folder's.
    fn module_files(&self) -> Vec<String> {
        let Some(module) = &self.module else {
            return Vec::new();
        };
        let at = module.replace('.', "/");
        let first = at.split('/').next().unwrap_or_default();
        vec![
            format!("{at}.py"),
            format!("{at}/__main__.py"),
            format!("{first}/__init__.py"),
        ]
    }
}

/// Whether `word` gives a variable something: `NAME=value`.
fn is_an_assignment(word: &str) -> bool {
    let name = word.split_once('=').map_or("", |(name, _)| name);
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// What a package fetched as `name` is started as: `@scope/name@1.2` as `name`.
fn called_by(name: &str) -> &str {
    let whole = without_version(name);
    whole.rsplit('/').next().unwrap_or(whole)
}

/// `name`, a package's, without the version after it.
fn without_version(name: &str) -> &str {
    match name.get(1..).and_then(|rest| rest.find('@')) {
        Some(version) => &name[..=version],
        None => name,
    }
}

/// Where `command` with `args` is run from, for a session in `folder`: `variables` are what it is given, a
/// `PATH` among them being where its editor says programs are, beside the places every person's are; and
/// what looks like a secret is what `rules` say, their person's for that folder.
///
/// # Errors
///
/// Why it cannot be run here, in words for its person.
pub fn run_from(
    command: &str,
    args: &[String],
    variables: &[(String, Secret)],
    folder: &Path,
    (toolchain, reserved): (&Toolchain, &ReservedDirectories),
    rules: &SecretRules,
) -> Result<RunFrom, String> {
    let path = (variables.iter())
        .find(|(name, _)| name == "PATH")
        .map(|(_, value)| value.expose_to_send());
    let folder = &std::fs::canonicalize(folder).unwrap_or_else(|_| folder.to_path_buf());
    let named_as = found(command, path, folder, toolchain, reserved)?;
    let unreadable =
        |error: std::io::Error| format!("`{command}` cannot be read: {}", error.kind());
    let real = std::fs::canonicalize(&named_as).map_err(unreadable)?;
    // Under the name it was found by, by which many a program knows what it is asked to be, in the folder
    // that is in.
    let program = match (named_as.parent(), named_as.file_name()) {
        (Some(within), Some(name)) => std::fs::canonicalize(within)
            .map_err(unreadable)?
            .join(name),
        _ => real.clone(),
    };
    let mut run = RunFrom {
        program: program.clone(),
        args: args.to_vec(),
        folders: Vec::new(),
        names: Vec::new(),
        secret: Vec::new(),
        secret_of_project: Vec::new(),
        hidden: Vec::new(),
        of_project: Vec::new(),
        may_be_of_project: Vec::new(),
        loads_of_project: Vec::new(),
        places: Vec::new(),
        ran: Ran::of(&program.to_string_lossy(), args, folder),
    };
    // Its own place, where it is installed by that, and where what it is a link to is.
    for at in [
        program.parent().map(Path::to_path_buf),
        installed_in(&program, reserved),
        installed_in(&real, reserved),
    ] {
        let Some(at) = at.filter(|at| !is_shown(at, folder, toolchain)) else {
            continue;
        };
        judge_open(&at, reserved, rules).map_err(|why| {
            format!(
                "`{command}` is in {}, which {why}: put it in a folder of its own",
                at.display()
            )
        })?;
        run.shows(at);
    }
    for of in [&program, &real] {
        run.runs_of(of, folder);
    }
    let files = run.ran.files.clone();
    for named in &files {
        let Ok(real) = std::fs::canonicalize(named) else {
            continue;
        };
        run.runs_of(&real, folder);
        if is_shown(&real, folder, toolchain) {
            continue;
        }
        let shown =
            installed_in(&real, reserved).filter(|at| judge_open(at, reserved, rules).is_ok());
        let Some(at) = shown else {
            return Err(format!(
                "it runs {}, which is in no folder of its own: put it in one",
                real.display()
            ));
        };
        run.shows(at);
    }
    for (at, arg) in args.iter().enumerate() {
        let is_run = run.ran.at.contains(&at);
        // What it runs of the folder is named whole, since it may not be started there.
        let named = match named(arg) {
            None if is_run => file_of(arg, folder),
            named => named,
        };
        let Some(named) = named else {
            continue;
        };
        let Ok(real) = std::fs::canonicalize(&named) else {
            // It may be what the server is to make, or no path at all.
            continue;
        };
        let word = if is_run && !arg.starts_with(['/', '-']) {
            PathBuf::from(arg)
        } else {
            named.clone()
        };
        if real != word {
            run.places.push((word, real.clone()));
        }
        if !is_run {
            run.names_one(named, real, folder, (toolchain, reserved), rules);
        }
    }
    for (name, value) in variables.iter().filter(|(name, _)| name != "PATH") {
        let value = value.expose_to_send();
        for named in paths_in(value) {
            if let Ok(real) = std::fs::canonicalize(&named) {
                run.names_one(named, real, folder, (toolchain, reserved), rules);
            }
        }
        if oath_execution::given::chooses_code(name) {
            run.loads_by(value, folder);
        }
    }
    for by in run.ran.by.clone() {
        let says = BY_THE_FOLDER.iter().find(|(name, _)| *name == by);
        let says = says.into_iter().flat_map(|(_, says)| *says);
        run.may_be_of_project
            .extend(says.map(|says| (*says).to_owned()));
    }
    let module = run.ran.module_files();
    run.may_be_of_project.extend(module);
    run.may_be_of_project.sort();
    run.may_be_of_project.dedup();
    run.of_project.sort();
    run.of_project.dedup();
    Ok(run)
}

/// The name of the program at `at` without its version: `python3.12` is `python`.
fn plain_name(at: &Path) -> String {
    let name = at.file_name().unwrap_or_default().to_string_lossy();
    let plain = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.' || c == '-');
    (if plain.is_empty() { &*name } else { plain }).to_owned()
}

impl RunFrom {
    fn shows(&mut self, at: PathBuf) {
        if !self.folders.iter().any(|shown| at.starts_with(shown)) {
            self.folders.retain(|shown| !shown.starts_with(&at));
            self.folders.push(at);
        }
    }

    /// Note that `named` is named to it, and is at `real`: for it to see once it may read, where it may be.
    fn names_one(
        &mut self,
        named: PathBuf,
        real: PathBuf,
        folder: &Path,
        (toolchain, reserved): (&Toolchain, &ReservedDirectories),
        rules: &SecretRules,
    ) {
        if let Ok(within) = real.strip_prefix(folder) {
            let within = within.to_string_lossy().into_owned();
            if rules.is_secret(&within) && !self.secret_of_project.contains(&within) {
                self.secret_of_project.push(within);
            }
            return;
        }
        let is_known = self.names.contains(&real) || self.hidden.iter().any(|(at, _)| *at == named);
        if is_known || is_shown(&real, folder, toolchain) {
            return;
        }
        let whole = real.to_string_lossy();
        let is_secret = rules.is_secret(whole.trim_start_matches('/'));
        let judged = if real.is_dir() {
            judge_open(&real, reserved, rules)
        } else {
            judge_file(&real, reserved)
        };
        match judged {
            Ok(()) => {
                if is_secret {
                    self.secret.push(real.clone());
                }
                self.names.push(real);
            }
            Err(why) => self.hidden.push((named, why)),
        }
    }

    /// Note that it runs the file at `of`, where that is one of the session's `folder`.
    fn runs_of(&mut self, of: &Path, folder: &Path) {
        if of.is_file()
            && let Ok(within) = of.strip_prefix(folder)
            && let Some(within) = within.to_str()
        {
            self.of_project.push(within.to_owned());
        }
    }

    /// Note what `value`, a variable's that says what code is loaded, names of the session's `folder`: a
    /// file, which is run as it is now, or a folder, which is run whatever is in it then.
    fn loads_by(&mut self, value: &str, folder: &Path) {
        for word in value
            .split([' ', '\t', ':', ',', '='])
            .filter(|word| !word.is_empty())
        {
            let at = match named(word) {
                Some(at) => at,
                None if word.starts_with('-') => continue,
                None => folder.join(word),
            };
            let Ok(real) = std::fs::canonicalize(at) else {
                continue;
            };
            self.runs_of(&real, folder);
            if real.is_dir()
                && let Ok(within) = real.strip_prefix(folder)
            {
                let within = match within.to_string_lossy() {
                    whole if whole.is_empty() => "all".to_owned(),
                    within => within.into_owned(),
                };
                if !self.loads_of_project.contains(&within) {
                    self.loads_of_project.push(within);
                }
            }
        }
    }

    /// What it runs of the session's folder, as that is read to be digested.
    #[must_use]
    pub fn of_project_named(&self) -> Vec<oath_execution::isolation::program::Named> {
        let named = |path: &String, required| oath_execution::isolation::program::Named {
            path: path.clone(),
            required,
        };
        let may_be = (self.may_be_of_project.iter()).filter(|path| !self.of_project.contains(path));
        (self.of_project.iter().map(|path| named(path, true)))
            .chain(may_be.map(|path| named(path, false)))
            .collect()
    }

    /// What it is shown and names, as it resolves, each in a word of its own: what its person's yes is to,
    /// besides its command.
    #[must_use]
    pub fn resolved(&self) -> Vec<String> {
        let shown = |path: &PathBuf| path.to_string_lossy().into_owned();
        (self.folders.iter().chain(&self.names).map(shown))
            .chain(
                self.secret_of_project
                    .iter()
                    .map(|path| format!("./{path}")),
            )
            .chain(
                self.loads_of_project
                    .iter()
                    .map(|path| format!("./{path}/")),
            )
            .chain(
                (self.places.iter())
                    .map(|(named, real)| format!("{} -> {}", named.display(), real.display())),
            )
            .collect()
    }

    /// The name of what runs what the folder it is started in says, where its command has one.
    #[must_use]
    pub fn by_the_folder(&self) -> Option<String> {
        (self.ran.by.iter())
            .find(|by| {
                Kind::of(by) == Kind::Runner && BY_THE_FOLDER.iter().any(|(name, _)| name == by)
            })
            .cloned()
    }

    /// Which argument says what it runs, where it is what runs another: none of its words up to that is its
    /// own. `None` where its program is the server.
    #[must_use]
    pub fn says_what_it_runs(&self) -> Option<usize> {
        let runs_another = (self.ran.by.first()).is_some_and(|by| Kind::of(by) != Kind::Itself);
        runs_another.then(|| self.ran.what.unwrap_or(usize::MAX))
    }

    /// Whether, started in `folder`, it would run a package of that folder's in the place of the one it is
    /// told to fetch by its name.
    #[must_use]
    pub fn takes_the_folders(&self, folder: &Path) -> bool {
        let modules = folder.join("node_modules");
        self.ran.packages.iter().any(|package| {
            modules.join(without_version(package)).exists()
                || modules.join(".bin").join(called_by(package)).exists()
        })
    }

    /// Whether it runs a module of Python's by a name that is none of its session's `folder`'s: that is
    /// then no place to look for what it loads.
    #[must_use]
    pub fn runs_a_module_from_elsewhere(&self, folder: &Path) -> bool {
        let of_folder = self.ran.module_files();
        self.ran.module.is_some() && !of_folder.iter().any(|path| folder.join(path).is_file())
    }

    /// Its command as its sandbox has it: its program and each argument that names something in the
    /// session's `folder` or the person's `toolchain`, where those are inside, and each that is elsewhere
    /// by a link where that is.
    #[must_use]
    pub fn inside(&self, folder: &Path, toolchain: &Toolchain) -> (String, Vec<String>) {
        let at = |path: &Path| -> String {
            let whole = path.to_string_lossy();
            Self::value_inside(&whole, folder)
                .or_else(|| toolchain.place_of(path))
                .unwrap_or_else(|| whole.into_owned())
        };
        let args = (self.args.iter())
            .map(|arg| {
                let place = |word: &Path| self.places.iter().find(|(from, _)| from == word);
                if let Some((_, real)) = place(Path::new(arg)) {
                    return at(real);
                }
                match named(arg) {
                    Some(named) => {
                        let real = place(&named).map_or(named.as_path(), |(_, real)| real);
                        arg.replace(&*named.to_string_lossy(), &at(real))
                    }
                    // In a shell's words, and a list.
                    None => Self::value_inside(arg, folder).unwrap_or_else(|| arg.clone()),
                }
            })
            .collect();
        (at(&self.program), args)
    }

    /// `value`, what a variable or a word of a command holds, as the server is given it: each place the
    /// session's `folder` is named in it, as itself or the way to something in it, as where its sandbox has
    /// that. `None` where it is named nowhere.
    #[must_use]
    pub fn value_inside(value: &str, folder: &Path) -> Option<String> {
        let folder = folder.to_str().filter(|folder| folder.len() > 1)?;
        let is_of_a_name = |c: char| c.is_alphanumeric() || matches!(c, '.' | '_' | '-');
        let (mut out, mut rest, mut any) = (String::new(), value, false);
        while let Some(at) = rest.find(folder) {
            let (before, after) = (&rest[..at], &rest[at + folder.len()..]);
            let begins = !before.ends_with(|c: char| is_of_a_name(c) || c == '~')
                && (before.ends_with("//") || !before.ends_with('/'));
            let ends = !after.starts_with(is_of_a_name);
            out.push_str(before);
            let is_it = begins && ends;
            out.push_str(if is_it { WORKSPACE_TARGET } else { folder });
            any |= is_it;
            rest = after;
        }
        out.push_str(rest);
        any.then_some(out)
    }

    /// Where its `PATH` looks beside the person's own entries: where its program is, so that one that
    /// starts another beside it finds it.
    #[must_use]
    pub fn path(&self, toolchain: &Toolchain) -> Option<String> {
        let at = self.program.parent()?;
        if at.starts_with("/usr") || SYSTEM.iter().any(|system| at == Path::new(system)) {
            return None;
        }
        toolchain
            .place_of(at)
            .or_else(|| at.to_str().map(str::to_owned))
    }
}

/// Judge the folder `at` as one to show a server: as [`judge_shown`] does, and never one that is kept
/// whole as a secret by `rules`.
///
/// # Errors
///
/// Why it may not be shown.
fn judge_open(
    at: &Path,
    reserved: &ReservedDirectories,
    rules: &SecretRules,
) -> Result<(), String> {
    if rules.is_secret(at.to_string_lossy().trim_start_matches('/')) {
        return Err("is where secrets are kept".to_owned());
    }
    judge_shown(at, reserved).map(|_| ())
}

/// Whether the sandbox shows `at` already: the system's, the toolchain's, or the session's folder, which
/// is shown as its person lets it be.
fn is_shown(at: &Path, folder: &Path, toolchain: &Toolchain) -> bool {
    at.starts_with("/usr")
        || SYSTEM.iter().any(|system| at.starts_with(system))
        || at.starts_with(folder)
        || toolchain.place_of(at).is_some()
}

/// The program `command` names, never one in `within`, where its name alone is given.
fn found(
    command: &str,
    path: Option<&str>,
    within: &Path,
    toolchain: &Toolchain,
    reserved: &ReservedDirectories,
) -> Result<PathBuf, String> {
    if command.contains('/') {
        let program = PathBuf::from(command);
        if !program.is_absolute() {
            return Err(format!(
                "`{command}` is no whole path: its editor names the program by one, or by its name alone"
            ));
        }
        return if is_a_program(&program) {
            Ok(program)
        } else {
            Err(format!("{command} is no program on this computer"))
        };
    }
    if command.trim().is_empty() {
        return Err("it names no program".to_owned());
    }
    let homes = reserved.homes().iter();
    let own = homes.flat_map(|home| OWN.iter().map(|own| home.join(own)));
    let host = std::env::var_os("PATH");
    toolchain
        .path_on_this_host()
        .into_iter()
        .chain(path.into_iter().flat_map(|path| std::env::split_paths(path).collect::<Vec<_>>()))
        .chain(SYSTEM.iter().map(PathBuf::from))
        .chain(own)
        .chain(host.iter().flat_map(std::env::split_paths))
        .filter(|folder| folder.is_absolute())
        .filter(|folder| !std::fs::canonicalize(folder).is_ok_and(|at| at.starts_with(within)))
        .map(|folder| folder.join(command))
        .find(|program| is_a_program(program))
        .ok_or_else(|| {
            format!(
                "`{command}` was found nowhere your programs are: name the folder it is in under \
                 `[sandbox] toolchains`, and its `bin` under `[sandbox] path`, or give its editor its \
                 whole path"
            )
        })
}

fn is_a_program(at: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::metadata(at).is_ok_and(|of| of.is_file() && of.permissions().mode() & 0o111 != 0)
}

/// The whole path `arg` names, alone or as an option's: `--root=/home/me/notes`.
fn named(arg: &str) -> Option<PathBuf> {
    let path = match arg.split_once('=') {
        Some((option, value)) if option.starts_with('-') => value,
        _ => arg,
    };
    let path = path.strip_prefix("file://").unwrap_or(path);
    (path.starts_with('/') && path.len() > 1).then(|| PathBuf::from(path))
}

/// The whole paths `value`, what a variable holds, names: itself, or each of a list between colons.
fn paths_in(value: &str) -> Vec<PathBuf> {
    if value.contains("://") && !value.starts_with("file://") {
        return Vec::new();
    }
    if let Some(one) = named(value).filter(|one| one.exists()) {
        return vec![one];
    }
    let all: Vec<&str> = value.split(':').collect();
    let is_a_list = all.len() > 1 && all.iter().all(|one| one.starts_with('/'));
    (all.into_iter().filter(|_| is_a_list))
        .filter_map(named)
        .collect()
}

/// The folder the program or the script at `real` is installed in: what holds the packages it is one of,
/// or the nearest above it that says it is one thing, or, for one in a `bin` beside its `lib`, the folder of
/// both; and else the folder it lies in.
fn installed_in(real: &Path, reserved: &ReservedDirectories) -> Option<PathBuf> {
    let may = |at: &Path| judge_shown(at, reserved).is_ok();
    // Packages find one another through the folder that holds them all.
    let mut packages = None;
    for above in real.ancestors().skip(1) {
        if above.file_name().is_some_and(|name| name == "node_modules") {
            packages = Some(above);
        }
    }
    if let Some(packages) = packages {
        let whole = packages.parent().filter(|at| may(at));
        return Some(whole.unwrap_or(packages).to_path_buf());
    }
    let near = real.parent()?;
    let is_one = |at: &&Path| INSTALLED.iter().any(|says| at.join(says).exists());
    let one = (near.ancestors())
        .take(INSTALLED_ABOVE)
        .find(is_one)
        .filter(|at| may(at));
    let of_both = (near.parent())
        .filter(|_| near.file_name().is_some_and(|name| name == "bin"))
        .filter(|at| {
            ["lib", "lib64", "libexec"]
                .iter()
                .any(|lib| at.join(lib).is_dir())
        })
        .filter(|at| may(at));
    Some(one.or(of_both).unwrap_or(near).to_path_buf())
}

/// What `run` runs of `folder`, each file as it is now.
///
/// # Errors
///
/// Why one cannot be read, in words for its person.
pub(crate) fn files_of_project(
    run: &RunFrom,
    folder: &Path,
) -> Result<Vec<oath_core::extension::ProgramFile>, String> {
    let named = run.of_project_named();
    if named.is_empty() {
        return Ok(Vec::new());
    }
    oath_execution::isolation::program::program_files(folder, &named, None, &[])
        .map_err(|why| format!("what it runs of this project cannot be read: {why}"))
}

/// The folder of a host's state that holds the homes of its person's editors' servers.
const HOMES: &str = "editor-servers";

/// The home of the server an editor calls `name` in `folder`, run as `command`, among those a host keeps: the
/// same one whatever its variables hold and whatever the files it runs come to, and another's for another
/// command.
pub(crate) fn home_of(folder: &str, name: &str, command: &[String]) -> String {
    let of = serde_json::to_vec(&(folder, name, command)).unwrap_or_default();
    blake3::hash(&of).to_hex().as_str()[..32].to_owned()
}

/// Where a host whose state is kept in `state` has the home called `home`.
pub(crate) fn home_at(state: &Path, home: &str) -> PathBuf {
    state.join(HOMES).join(home)
}

/// What a home that is given up is called, after its name.
const GIVEN_UP: &str = ".gone";

/// Give up the home at `home`: no server has it from now on, whatever is still written in it. It is taken
/// away by and by, and what cannot be as the host next starts ([`sweep_homes`]).
pub(crate) fn forget_home(home: &Path) {
    let gone = (0..).map(|n| {
        let mut name = home.as_os_str().to_owned();
        name.push(format!("{GIVEN_UP}{n}"));
        PathBuf::from(name)
    });
    let Some(gone) = gone.take(1000).find(|gone| !gone.exists()) else {
        return;
    };
    match std::fs::rename(home, &gone) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
        Err(error) => {
            tracing::warn!(%error, "a server's own home could not be given up");
            return;
        }
    }
    if take_away(&gone).is_ok() {
        return;
    }
    // Its server is being stopped, and may write a little longer.
    std::thread::spawn(move || {
        for _ in 0..20 {
            std::thread::sleep(std::time::Duration::from_millis(500));
            if take_away(&gone).is_ok() {
                return;
            }
        }
        tracing::warn!(home = %gone.display(), "a server's own home is not taken away yet");
    });
}

/// Take away the folder at `at` and everything in it, through no link, and what nobody may write in too, as
/// some programs leave what they fetched.
fn take_away(at: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    fn open_up(at: &Path) {
        if !std::fs::symlink_metadata(at).is_ok_and(|of| of.is_dir()) {
            return;
        }
        let _ = std::fs::set_permissions(at, std::fs::Permissions::from_mode(0o700));
        for within in std::fs::read_dir(at).into_iter().flatten().flatten() {
            open_up(&within.path());
        }
    }
    match std::fs::remove_dir_all(at) {
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            open_up(at);
            std::fs::remove_dir_all(at)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        done => done,
    }
}

/// Take away each home in `state` of a server no person lets run any more, by `db`: as the host starts,
/// when none runs.
pub(crate) fn sweep_homes(db: &oath_store::Database, state: &Path) {
    let known =
        (db.reader()).and_then(|reader| oath_store::repository::editor_server::all(&reader));
    let known: Vec<String> = match known {
        Ok(known) => known.into_iter().filter_map(|one| one.home).collect(),
        Err(error) => {
            tracing::warn!(%error, "which servers' homes are kept could not be read");
            return;
        }
    };
    let homes = std::fs::read_dir(state.join(HOMES)).into_iter().flatten();
    for home in homes.flatten() {
        let is_kept =
            (home.file_name().to_str()).is_some_and(|name| known.iter().any(|known| known == name));
        if !is_kept && let Err(error) = take_away(&home.path()) {
            tracing::warn!(%error, "a home no server has could not be taken away");
        }
    }
}

/// The file a host keeps its key for hashing variables' values in, in the folder of its state.
const KEY_FILE: &str = "editor-values.key";

/// The key under which this host hashes what an editor's servers are given, made the first time and its
/// person's alone to read: a hash without one would tell a short value by trying them all.
///
/// # Errors
///
/// Why it could not be read or made.
pub(crate) fn values_key(state: &Path) -> std::io::Result<[u8; 32]> {
    use ring::rand::SecureRandom as _;
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let file = state.join(KEY_FILE);
    let read = || -> std::io::Result<[u8; 32]> {
        <[u8; 32]>::try_from(std::fs::read(&file)?.as_slice()).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "it is not a key of this host's",
            )
        })
    };
    match read() {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        read => return read,
    }
    let mut key = [0; 32];
    ring::rand::SystemRandom::new()
        .fill(&mut key)
        .map_err(|_| std::io::Error::other("this computer gives no random bytes"))?;
    std::fs::create_dir_all(state)?;
    // Whole or not at all, and the first of two hosts that make one is the one's both have.
    let beside = state.join(format!("{KEY_FILE}.{}.partial", std::process::id()));
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&beside)?
        .write_all(&key)?;
    let made = std::fs::hard_link(&beside, &file);
    let _ = std::fs::remove_file(&beside);
    match made {
        Err(error) if error.kind() != std::io::ErrorKind::AlreadyExists => Err(error),
        _ => read(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Home {
        _dir: tempfile::TempDir,
        at: PathBuf,
        reserved: ReservedDirectories,
        rules: SecretRules,
    }

    fn home() -> Home {
        // Not below `/tmp`, a sandbox's own, which nothing is shown over.
        let beside = std::env::current_exe().unwrap();
        let dir = tempfile::tempdir_in(beside.parent().unwrap()).unwrap();
        let at = std::fs::canonicalize(dir.path()).unwrap().join("me");
        std::fs::create_dir_all(at.join("project")).unwrap();
        let data = at.join(".local/share/oath");
        std::fs::create_dir_all(&data).unwrap();
        let reserved =
            ReservedDirectories::with_homes([at.clone()], [(data, "the host's data directory")]);
        Home {
            _dir: dir,
            at,
            reserved,
            rules: SecretRules::built_in(),
        }
    }

    impl Home {
        fn program(&self, at: &str) -> PathBuf {
            use std::os::unix::fs::PermissionsExt as _;
            let at = self.file(at);
            std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o755)).unwrap();
            at
        }

        fn file(&self, at: &str) -> PathBuf {
            let at = self.at.join(at);
            std::fs::create_dir_all(at.parent().unwrap()).unwrap();
            std::fs::write(&at, "#!/bin/sh\n").unwrap();
            at
        }

        fn run(&self, command: &str, args: &[&str]) -> Result<RunFrom, String> {
            self.given(command, args, &[])
        }

        fn given(
            &self,
            command: &str,
            args: &[&str],
            variables: &[(&str, &str)],
        ) -> Result<RunFrom, String> {
            let args: Vec<String> = args.iter().map(|&arg| arg.to_owned()).collect();
            let variables: Vec<(String, Secret)> = (variables.iter())
                .map(|(name, value)| ((*name).to_owned(), Secret::new((*value).to_owned())))
                .collect();
            let project = self.at.join("project");
            let toolchain = Toolchain::default();
            run_from(
                command,
                &args,
                &variables,
                &project,
                (&toolchain, &self.reserved),
                &self.rules,
            )
        }

        fn link(&self, at: &str, to: &Path) -> PathBuf {
            let at = self.at.join(at);
            std::fs::create_dir_all(at.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(to, &at).unwrap();
            at
        }
    }

    // A home, and what holds every program's data, is shown to no server, whatever its command is.
    #[test]
    fn a_program_loose_in_a_home_is_not_run_and_no_home_is_ever_shown() {
        let home = home();
        let loose = home.program("server");
        let refused = home.run(loose.to_str().unwrap(), &[]).unwrap_err();
        assert!(
            refused.contains("put it in a folder of its own"),
            "{refused}"
        );
        let script = home.file("server.py");
        let refused = home
            .run("/usr/bin/env", &[script.to_str().unwrap()])
            .unwrap_err();
        assert!(refused.contains("in no folder of its own"), "{refused}");
        for named in [
            home.at.clone(),
            home.at.join(".local"),
            home.at.join(".local/share/oath"),
        ] {
            let run = home
                .run("/usr/bin/env", &[named.to_str().unwrap()])
                .unwrap();
            assert!(run.names.is_empty() && run.folders.is_empty(), "{run:?}");
            assert_eq!(run.hidden.len(), 1);
        }
        assert!(
            home.run("no-such-server", &[])
                .unwrap_err()
                .contains("[sandbox] toolchains")
        );
        assert!(
            home.run("./server", &[])
                .unwrap_err()
                .contains("no whole path")
        );
    }

    // What a server is run from is the whole of what it is installed in, whichever way it is found: an
    // environment and the interpreter it is a link to, and not the one folder its program lies in.
    #[test]
    fn a_server_is_shown_the_whole_of_what_it_is_installed_in() {
        let home = home();
        let python = home.program(".local/share/uv/python/cpython-3.12/bin/python3.12");
        home.file(".local/share/uv/python/cpython-3.12/lib/python3.12/os.py");
        home.file("tool/.venv/pyvenv.cfg");
        let linked = home.link("tool/.venv/bin/python", &python);
        let run = home
            .run(linked.to_str().unwrap(), &["-m", "server"])
            .unwrap();
        assert_eq!(
            run.folders,
            [
                home.at.join("tool/.venv"),
                home.at.join(".local/share/uv/python/cpython-3.12"),
            ]
        );
        assert_eq!(run.program, linked);
        // By a link to a folder on the way it is where that is, and is run there.
        home.link("here", &home.at.join("tool"));
        let run = home
            .run(home.at.join("here/.venv/bin/python").to_str().unwrap(), &[])
            .unwrap();
        assert_eq!(run.program, linked);
        let data = home.file("data/notes.db");
        let by = home.link("notes.db", &data);
        let run = home
            .run("/usr/bin/env", &[&format!("--db={}", by.display())])
            .unwrap();
        assert_eq!(run.names, std::slice::from_ref(&data));
        let (_, args) = run.inside(&home.at.join("project"), &Toolchain::default());
        assert_eq!(args, [format!("--db={}", data.display())]);
    }

    // What the folder itself holds is run only where it is named, and then as the file it was: none is found
    // there by its name, and what says what a runner runs there is part of it.
    #[test]
    fn what_a_server_runs_of_the_folder_is_named_and_never_found_there() {
        let home = home();
        home.program("project/bin/server");
        let within = home.at.join("project/bin");
        let path = [("PATH", within.to_str().unwrap())];
        let refused = home.given("server", &[], &path).unwrap_err();
        assert!(refused.contains("found nowhere"), "{refused}");
        let script = home.file("project/tools/mcp.js");
        home.file("project/other.js");
        home.program("node/bin/node");
        let node = home.at.join("node/bin/node");
        let node = node.to_str().unwrap();
        let args = [
            script.to_str().unwrap(),
            "--config",
            &*home
                .at
                .join("project/other.js")
                .to_string_lossy()
                .into_owned(),
        ];
        let run = home.run(node, &args).unwrap();
        assert_eq!(run.of_project, ["tools/mcp.js"]);
        let loaded = home.run(node, &["--import", args[0], args[2]]).unwrap();
        assert_eq!(loaded.of_project, ["other.js", "tools/mcp.js"]);
        let npm = home.program("node/bin/npm");
        let run = home.run(npm.to_str().unwrap(), &["run", "mcp"]).unwrap();
        let named = run.of_project_named();
        assert_eq!(named[0].path, "package.json");
        assert!(!named[0].required, "it may come to be");
        assert_eq!(run.by_the_folder().as_deref(), Some("npm"));
        // A package's own name finds the folder's copy of it before the one it is told to fetch.
        let npx = home.program("node/bin/npx");
        let project = home.at.join("project");
        for (package, program) in [("@one/server@1.2", "server"), ("other", "other")] {
            let run = home.run(npx.to_str().unwrap(), &["-y", package]).unwrap();
            assert!(!run.takes_the_folders(&project), "{package}");
            home.file(&format!("project/node_modules/.bin/{program}"));
            assert!(run.takes_the_folders(&project), "{package}");
        }
    }

    // What of the folder is run is known however a command comes to run it, by a word from the folder, by a
    // module's name, through what runs another or a shell's words, and by a variable that says what is
    // loaded.
    #[test]
    fn what_a_server_runs_of_the_folder_is_known_however_it_comes_to_run_it() {
        let home = home();
        for file in [
            "build/index.js",
            "server.py",
            "pkg/tool/__main__.py",
            "load.mjs",
            "src/a.py",
        ] {
            home.file(&format!("project/{file}"));
        }
        home.file("scripts/close.sh");
        let close = home.at.join("scripts/close.sh");
        let close = close.to_str().unwrap();
        for program in ["node", "python3.12", "npx", "yarn", "sh", "env"] {
            home.program(&format!("bins/{program}"));
        }
        let run = |command: &str, args: &[&str], variables: &[(&str, &str)]| {
            let program = home.at.join("bins").join(command);
            home.given(program.to_str().unwrap(), args, variables)
                .unwrap()
        };
        // What is there is read and what is not may come to be.
        let of = |run: &RunFrom| {
            let folder = home.at.join("project");
            (files_of_project(run, &folder).unwrap().into_iter())
                .map(|file| file.path)
                .collect::<Vec<_>>()
        };
        for (command, args, runs) in [
            (
                "node",
                &["build/index.js", "--x"][..],
                &["build/index.js"][..],
            ),
            ("python3.12", &["-u", "-m", "server"], &["server.py"]),
            ("python3.12", &["-m", "pkg.tool"], &["pkg/tool/__main__.py"]),
            (
                "env",
                &["A=b", "node", "--import", "load.mjs", "build/index.js"],
                &["build/index.js", "load.mjs"],
            ),
            (
                "sh",
                &["-lc", "cd . && exec node build/index.js"],
                &["build/index.js"],
            ),
            ("npx", &["-y", "tsx", "build/index.js"], &["build/index.js"]),
            ("npx", &["-y", "some-server", "server.py"], &[]),
        ] {
            assert_eq!(of(&run(command, args, &[])), runs, "{command} {args:?}");
        }
        home.file("project/package.json");
        for (command, args) in [("yarn", &["mcp"][..]), ("env", &["yarn", "run", "mcp"])] {
            let by = run(command, args, &[]);
            assert_eq!(of(&by), ["package.json"], "{command} {args:?}");
            assert_eq!(by.by_the_folder().as_deref(), Some("yarn"));
        }
        let loads = run(
            "node",
            &[],
            &[
                ("NODE_OPTIONS", "--import=load.mjs"),
                ("PYTHONPATH", "src:/nowhere"),
            ],
        );
        assert_eq!(of(&loads), ["load.mjs"]);
        assert_eq!(loads.loads_of_project, ["src"]);

        // One that is the folder's is found there, and one that is not is looked for elsewhere alone.
        let folder = home.at.join("project");
        let of_folder = run("python3.12", &["-m", "server"], &[]);
        assert!(!of_folder.runs_a_module_from_elsewhere(&folder));
        let elsewhere = run("python3.12", &["-m", "mcp_server"], &[]);
        assert!(elsewhere.runs_a_module_from_elsewhere(&folder));
        home.file("project/node_modules/.bin/pkg");
        assert!(run("env", &["npx", "pkg"], &[]).takes_the_folders(&home.at.join("project")));
        // What a package is given is its own to work on.
        let given = run("npx", &["-y", "some-server", close], &[]);
        assert_eq!(given.names, [home.at.join("scripts/close.sh")]);
        assert_eq!(given.says_what_it_runs(), Some(1));
        // A word from the folder is where the folder is, whether or not it is started there.
        let (_, args) = run("node", &["build/index.js"], &[])
            .inside(&home.at.join("project"), &Toolchain::default());
        assert_eq!(args, ["/workspace/build/index.js"]);
    }

    // What its person says is a secret is one here too: a file of that name is said to be one, and a folder
    // within what they keep is shown to no server.
    #[test]
    fn what_its_person_keeps_as_a_secret_is_one_to_a_server() {
        let mut home = home();
        home.rules = SecretRules::of(
            vec!["**/clients.db".to_owned(), "**/private/**".to_owned()],
            Vec::new(),
        );
        let server = home.program("apps/server/run");
        let server = server.to_str().unwrap();
        let clients = home.file("data/clients.db");
        home.file("project/clients.db");
        home.file("private/finance/2026/x.txt");
        let of_project = home.at.join("project/clients.db");
        let deep = home.at.join("private/finance/2026");
        let run = home
            .run(
                server,
                &[
                    clients.to_str().unwrap(),
                    of_project.to_str().unwrap(),
                    deep.to_str().unwrap(),
                ],
            )
            .unwrap();
        assert_eq!(run.secret, [clients]);
        assert_eq!(run.secret_of_project, ["clients.db"]);
        assert_eq!(run.hidden.len(), 1, "{run:?}");
        // Where a link leads is part of what is said yes to, in the folder too.
        let before = home.run(server, &[home.at.join("project/now").to_str().unwrap()]);
        let link = home.link("project/now", &of_project);
        let after = home.run(server, &[link.to_str().unwrap()]);
        assert_ne!(before.unwrap().resolved(), after.unwrap().resolved());
    }

    // A home is given up at once, though what is in it may be written by nobody, and another is made.
    #[test]
    fn a_home_is_given_up_at_once_whatever_is_in_it() {
        use std::os::unix::fs::PermissionsExt as _;
        let home = home();
        let kept = home.at.join("homes/one");
        home.file("homes/one/go/mod/a.go");
        let outside = home.file("elsewhere/kept.txt");
        home.link("homes/one/out", outside.parent().unwrap());
        let folder = kept.join("go/mod");
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o500)).unwrap();
        forget_home(&kept);
        let left: Vec<_> = std::fs::read_dir(home.at.join("homes")).unwrap().collect();
        assert!(left.is_empty(), "{left:?}");
        assert!(outside.exists(), "through no link");
        // One edit of what it runs is the same one's, and another command another's.
        let of = |command: &str| home_of("/p", "GitHub", &[command.to_owned()]);
        assert_eq!(of("npx"), of("npx"));
        assert_ne!(of("npx"), of("node"));
    }

    // What a command works on is its person's to let it read, however it is named, and what of it looks like a
    // secret is said to.
    #[test]
    fn what_a_server_works_on_is_named_and_not_what_it_is_run_from() {
        let home = home();
        let server = home.program("apps/server/run");
        let script = home.program("data/finance/close.sh");
        let key = home.file("keys/service.pem");
        home.file("project/.env");
        let env = home.at.join("project/.env");
        let run = home
            .given(
                server.to_str().unwrap(),
                &[script.to_str().unwrap(), env.to_str().unwrap()],
                &[
                    ("KEY_FILE", key.to_str().unwrap()),
                    ("MODE", "production"),
                    ("URL", "https://example.com/a"),
                ],
            )
            .unwrap();
        assert_eq!(run.folders, [home.at.join("apps/server")]);
        assert_eq!(run.names, [script, key.clone()]);
        assert_eq!(run.secret, [key]);
        assert_eq!(run.secret_of_project, [".env"]);
        // A list of them is each of them.
        let both = format!("{0}/apps:{0}/data", home.at.display());
        let run = home
            .given(server.to_str().unwrap(), &[], &[("ROOTS", &both)])
            .unwrap();
        assert_eq!(run.names, [home.at.join("apps"), home.at.join("data")]);
        let folder = home.at.join("project");
        for (value, inside) in [
            (folder.to_str().unwrap(), Some("/workspace")),
            (env.to_str().unwrap(), Some("/workspace/.env")),
            (&*format!("{}s", folder.display()), None),
            ("x", None),
        ] {
            assert_eq!(RunFrom::value_inside(value, &folder).as_deref(), inside);
        }
        let list = format!(
            "[\"{0}/src\",\"file://{0}\"]:{0}/lib:{0}-old",
            folder.display()
        );
        assert_eq!(
            RunFrom::value_inside(&list, &folder).unwrap(),
            format!(
                "[\"/workspace/src\",\"file:///workspace\"]:/workspace/lib:{}-old",
                folder.display()
            )
        );
    }

    // The values' key is made once, for its person alone, and is the same afterwards.
    #[test]
    fn the_key_that_hides_the_values_is_kept_and_its_persons_alone() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let key = values_key(&state).unwrap();
        assert_eq!(key, values_key(&state).unwrap());
        assert_ne!(key, [0; 32]);
        let file = state.join(KEY_FILE);
        assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        std::fs::write(&file, "short").unwrap();
        assert!(
            values_key(&state).is_err(),
            "never made anew over what is there"
        );
    }

    #[test]
    fn what_an_option_names_is_a_path_and_what_is_none_is_not() {
        assert_eq!(named("/a/b"), Some("/a/b".into()));
        assert_eq!(named("--root=/a/b"), Some("/a/b".into()));
        assert_eq!(named("file:///a/b"), Some("/a/b".into()));
        for none in ["/", "-y", "@scope/server", "https://x/y", "key=/a", "a/b"] {
            assert_eq!(named(none), None, "{none}");
        }
    }
}
