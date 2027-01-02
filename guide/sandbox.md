# The sandbox

Every command an agent runs, every Python kernel, every skill that runs
code and every MCP server run on this machine runs in a sandbox of its own,
built with bubblewrap. A host that cannot build one runs nothing: it never
runs a command unconfined.

## What a sandbox sees

- **The folder the session works in**, writable where the grants allow it,
  read-only where they do not. Inside it, `.git` and `.oath` are never
  writable, nor is any path a policy file protects.
- **The system's directories**, `/usr`, `/bin`, `/lib` and the like,
  read-only.
- **Not your home.** Nothing else of the machine: no `~/.ssh`, no other
  project, no oath data.
- **Secret paths masked**: `.env` files, private keys and other credential
  files in the folder are there but empty, whatever the grants. A policy
  file's `secret_paths` adds to the list. They stay so when you save one
  [while a program runs](#what-you-save-while-a-program-runs).
- **Its own `localhost` and `/tmp`**, shared by one agent's commands, the
  servers it keeps running and its Python, so a test reaches the server
  started before it. Nothing of another agent's, a worker's or this
  machine's is on either.
- **No network** unless a grant allows a destination; then only that
  destination, through an egress proxy that checks each connection, and a
  credential the agent never sees, swapped in at the proxy.
- **Your own network apart.** A site on the web never leads to a machine at
  home, whatever its name resolves to. For one of those, a NAS or a router,
  the agent asks for it by name (`network.lan`, `nas.local:5000`), and the
  question gives the address it is at. The command then reaches that address
  and no other: a name that has moved is asked about again. This machine's own
  `localhost` and a cloud's metadata addresses are never reached.
- **Its own limits**: memory, processes and CPU, in a cgroup of the host's.

## What you save while a program runs

An agent can leave a program running, a development server for one, while
you go on working in the folder. What is hidden from it, or read-only to it,
stays so:

- **A secret file you save** is hidden from it again at once, however your
  editor saves it, and so is one that comes back with a branch you switch to.
- **A `.git` you make anew** is read-only to it again. A program that had
  something of the new one open by then is ended, since it could have gone on
  changing it.
- **A password you put in a repository's settings**, or a sign-in to a tool in
  one of [your toolchain's folders](#your-toolchain), is hidden as soon as it is
  there.

For that oath pauses the program for about a hundredth of a second and then
lets it go on. If something could not be hidden again, the program is ended,
never left with it. You are told each time, by the path and the command:
"`.env` was replaced while `npm run dev` was running. It cannot read it now,
and may have before it was hidden again".

What this cannot do:

- **Your save can be read in the moment before it is hidden.** The system says
  that a file was replaced once it has been, so a program that reads it the
  instant it changes, as one that reloads its settings does, sees it now and
  then. If a program you do not trust was running when you saved a new key,
  change the key. One that still has the file open two seconds later is ended,
  since it could read whatever you save next. A few programs let nobody see
  what they have open: such a one goes on, and you are told that it may.
- **A secret file you make where there was none** stays readable to a program
  already running, until it ends: it may have made the file itself. You are told
  "`.env` was made while `npm run dev` was running, which can read it until it
  ends". The next command finds it empty. You are not told of one made in
  `node_modules`, `target` or another folder that tools fill, or deep in a
  project of more than ten thousand folders.
- **A disk or a vault you mount in the folder** is hidden from a program
  already running, and the next command sees what is in it.
- **On a network folder,** what was changed from another machine can be read
  once before it is hidden.
- **A path that was hidden or read-only when the program began stays so.** If
  you delete a secret file and the program makes it again, it cannot read it
  back; if it moves a repository away and clones another to the same place, the
  clone does not work. The next command can do both.
- **Where the system keeps oath from putting something back,** each such change
  ends the program. `oath doctor` tries it and says so beforehand
  (`cover_not_laid_again`).

## Your toolchain

A sandbox shows no home, so a toolchain installed there (`~/.rustup`,
`~/.cargo`, `~/.local/share/uv`, `~/go`) is not there unless you list it in
your `config.toml`:

```toml
[sandbox]
toolchains = ["~/.rustup", "~/.cargo"]
path = ["~/.cargo/bin"]
cache = true
```

- `toolchains` are shown read-only, never writable, each judged at the
  host's start and at each launch. One that is your home, holds it, is
  one of oath's own directories, or links out of itself is left out, and
  the daemon's log says why. A project can never declare one.
- Secret paths are masked inside a toolchain folder too:
  `~/.cargo/credentials.toml` is empty in the sandbox. A cargo
  configuration (`~/.cargo/config.toml`) is judged by its content: a
  registry's token, secret key or credential provider is taken out and
  the rest kept. Its `[env]` section is not judged: if it holds a secret,
  add the file to a policy file's `secret_paths`, and it is masked whole.
- `path` puts entries inside those folders on the sandbox's `PATH`.
- `cache = true` gives every sandbox one writable build cache,
  `~/.cache/oath/build-cache`, outside every folder, with `CARGO_HOME`,
  `UV_CACHE_DIR`, `PIP_CACHE_DIR`, `npm_config_cache`, `GOMODCACHE` and
  `GOCACHE` pointed into it, so a second build needs no download. The first
  one does, whatever `~/.cargo` holds: your agent asks you for the sites it
  needs, `index.crates.io` and `static.crates.io` for Rust. Leave `cache` out
  if what your project needs is downloaded already: cargo then reads
  `~/.cargo` itself, needs no network, and can add nothing to it.
  `cache_environment` replaces those six with the variables it names,
  each a directory inside the cache. Every session's sandboxes share it.
  `oath sandbox cache clear` empties it, and `oath doctor` says how large
  it is.

A running daemon takes a change up at `oath config reload`. `oath doctor --run cargo`
runs `cargo --version` in a sandbox with your toolchain laid over it and
says whether it ran.

`oath eval` shows the same folders and `path` to its runs, the agent's
commands and the checks it runs after each, but never the build cache:
every run starts from its case alone. A folder that holds the corpus being
run, the evaluation directory or oath's data directory is left out, so no
run sees a case's answers or a held-out case through it. A case that needs
a program, `rustc` say, says so, and a run is refused before it starts when
no sandbox here runs that program.

## Python kernels

A session's Python kernel runs in a sandbox like any command. In your
`config.toml`:

```toml
[python]
idle_minutes = 30
max_kernels = 4
```

A kernel unused for `idle_minutes` is saved and ended, and the next
execution starts a new one with its variables restored; one running an
execution or waiting on you is never ended. No more than `max_kernels` run
at once: past that, the least recently used is saved and ended to make
room. The result of the next execution says which happened, beginning
"the kernel was ended after 30 minutes idle" or "the kernel was ended to
make room for another session's, this host running at most 4 at once",
and how many variables were restored. A change applies at `oath daemon
restart`; `oath status` shows the live kernels and both bounds.

## Asking you first

What a turn is granted is printed before it runs. A call it is not
granted asks you: `deny`, `once`, `task` (for the rest of the task),
`session` (for the rest of the session), or `policy` (from now on, a rule
of yours). An answer covers the resource it was asked for and no other.

- `oath policy rules` lists every rule in effect, yours, the system's and
  a trusted project's, with the file or the answer it came from.
- `oath policy withdraw <rule>` takes back a rule an answer made; the next
  identical call asks again.
- `oath grant list` lists the live grants held with your authority, and
  `oath grant revoke <grant>` ends one.
- `oath approval show <approval>` prints everything a waiting call would
  send.

A child agent asks as the main agent does. A command of its own that
needs a site asks you for it, the question naming the child, the command
and the site; so does one that needs a credential, which it uses without
ever holding it. A child is never given a credential's value, nor shown a
file that looks like it holds a secret: the main agent does what needs
one.

A child agent's changes reach your folder only once a verifier child
has passed them and they are published, by you or by the agent with your
answer. That question names the verifier, the revision of your folder it
checked, and each of its checks, oath's words of it first: "ran it,
exit 0" for a command the verifier ran in its copy of your folder that
succeeded, "no run of it found" for a check it only says it made, then
the verifier's own words in backticks, on one line, its line breaks
shown as `\n`. A `policy` answer stops later publishes asking only when
the pass rests on a command the verifier ran: a pass resting on nothing
oath saw is published only by an answer given for it, never by one given
before, and a "no" refuses publishing there for the rest of that task, as
any "no" does. `oath changeset show <session> <change set>` shows the
same for every verdict.

A folder's required checks, `[[verify.required]]` in your `config.toml`
([Required checks](configuration.md#required-checks)), ask more of a pass
before a `policy` answer publishes it: a run of each check the folder
requires, by the command the verifier ran in its copy of your folder,
which exited 0 and which the verifier listed as a check. The question
names each one after the verifier's checks, oath's words first:
"REQUIRED, ran it, exit 0" or "REQUIRED, no run of it found", then the
check in backticks; for a check whose latest run failed, or ran clean
and was never listed, it says so: "REQUIRED, ran it, exit 101" or
"REQUIRED, ran it, exit 0, not listed as a check". The latest run of a
check decides, as it does for the verifier's own: a passed check whose
latest run failed is shown "PASSED, ran it, exit 101". A pass without a
listed clean latest run of a required check is published only by an
answer given for it, never by one given before, as a pass resting on
nothing oath saw is. A required check applies to its folder and every
folder within it, whether or not you trust the folder, and the verifier
is told which ones the folder requires.

Approval never turns the sandbox off: an allowed call runs in the same
sandbox, with what it was allowed.
