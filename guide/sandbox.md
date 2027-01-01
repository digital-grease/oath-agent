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
- **No network** unless a grant allows a destination; then only that
  destination, through an egress proxy that checks each connection, and a
  credential the agent never sees, swapped in at the proxy.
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
  `GOCACHE` pointed into it, so a second build needs no download.
  `cache_environment` replaces those six with the variables it names,
  each a directory inside the cache. Every session's sandboxes share it.
  `oath sandbox cache clear` empties it, and `oath doctor` says how large
  it is.

A change applies at `oath daemon restart`. `oath doctor --run cargo`
runs `cargo --version` in a sandbox with your toolchain laid over it and
says whether it ran.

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

Approval never turns the sandbox off: an allowed call runs in the same
sandbox, with what it was allowed.
