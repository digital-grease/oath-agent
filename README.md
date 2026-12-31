# oath-agent

An agent for long, tool-using work on your own machine: coding, research
and automation, with the model of your choice.

## How oath is different

An agent harness is usually a loop around a model's conversation. oath is
built the other way round: a runtime that owns the state, the authority,
the memory and the tools, with the model as a replaceable part that does
the reasoning. A good deal follows from that.

- **The record is the state, not the chat.** Every step is an event in a
  ledger on your machine, and the conversation you see is rebuilt from it.
  Each call's context is compiled from those records to a budget, with a
  reason for everything it keeps or leaves out. A long session is condensed
  into checkpoints assembled from its records rather than summarized by a
  model, so nothing is lost, and `oath context` shows why the model saw what
  it saw.
- **Any model, and none of them holds your session.** Nothing depends on a
  provider keeping the conversation. A task moves to another model when one
  fails, and runs on a local server as it does on a cloud one: Anthropic,
  Google, OpenAI with a key or a ChatGPT plan, or anything that speaks Chat
  Completions. The conversation can run on one and its workers on another.
- **Authority comes from grants, never from text.** A repository's files, a
  skill, an MCP server's tool descriptions and the model's own words can ask
  for anything, but none of them can grant it. What an agent may do comes
  only from grants and policy you hold, and a child agent never gets more
  than its parent. Text planted in a repository can steer what the agent
  tries, never what it is allowed to do.
- **Sandboxed always, and closed when it cannot be.** Every process the
  agent starts, its Python code and MCP servers included, runs in a sandbox
  under the same checks. Approving a call never turns the sandbox off.
  A credential stays outside it, swapped in at a gateway for the
  destinations it belongs to, unless you hand it to a process yourself. A
  machine that cannot build the sandbox runs nothing.
- **Crash-safe without guessing.** Each effect is marked just before it
  leaves the host, so after a crash oath knows what did not happen, what it
  can confirm did, and what it cannot know. It never repeats that last kind
  on a guess; it asks you. This is tested by killing the real binary at
  named points.
- **Changes you review and take back.** Agents working in parallel write
  only in overlays of their own, and their work reaches your folder as a
  change set that a verifier agent passed and you approved. The agent's own
  edits are undone together with the conversation that made them.
- **It keeps what you tell it, and marks everything else.** What you ask
  it to remember is kept as yours. What an agent infers about you or a
  project stays an unverified proposal: without a curator model it is never
  promoted, and it is recalled unprompted only within the task that made it.
  A curator you configure may promote it, still marked as the agent's
  inference unless your own words said it. oath also keeps an unverified
  record of each session's work. Every memory keeps where it came from, and
  you can correct, pin or forget it. A change oath proposes to how it runs,
  to a profile or the harness policy, is measured against a corpus of cases
  and waits for you to adopt it.

## Quick start

```sh
just install                # oath into ~/.local/bin, then a check of what this machine lacks
oath setup                  # a model (Anthropic, Gemini, a ChatGPT plan, OpenAI or a compatible server), and any setting
cd ~/some/project && oath   # the full-screen client on this folder
```

## What it does

**Works with the models you have.** oath speaks Anthropic's Messages API,
Google's Interactions API for its Gemini models, OpenAI's Responses API, on a
key or on a ChatGPT plan billed to the plan,
and the Chat Completions or Responses API that Ollama, llama.cpp, vLLM,
LM Studio, OpenRouter and many others serve. Declare several deployments and each call
is routed by the quality and cost you give each and the latency it shows,
preferring a local one, falling back when one fails, and kept on this
machine's network when your policy says so. You set how hard a turn thinks,
for the machine or for one session.

**Runs every process in a sandbox.** Each command, Python kernel, skill that
runs code and local MCP server runs in a bubblewrap sandbox of its own, with
a syscall filter and limits on memory, processes and CPU. It sees the folder
it works in, writable only where you allowed it, and the system's
directories. It does not see your home, cannot write `.git`, and finds
credential files there but empty. It has no network unless you grant it a
destination, which it then reaches through a gateway on the host that swaps
in the real credential, so the agent never holds it. A machine that cannot
build the sandbox runs nothing, rather than running it unconfined.

**Asks before what matters.** What an agent may affect comes from grants
and from policy files you write for the machine, for yourself and for a
project, and a project's own files count only once you trust its folder. A
call that needs your approval waits for you and shows exactly what it will
send. The constraints you give a task stand above anything a repository's
instruction files say.

**Searches the web when you let it.** By the model's own provider, a smaller
model, a search service you have a key for, or a server of your own. You are
shown the words before they go, nothing else of the session goes with them, and
what the agent tells you from a page links to it.

**Listens while it works.** What you type while a turn runs reaches the agent
at its next step, or at once with `:now`, and it answers you and goes on.

**Survives a crash, and never does a thing twice.** Every step is an event
in a local SQLite ledger. A host stopped at any point settles what it left
when it starts again: it never resends an effect whose outcome it cannot
confirm, names each one for you to settle, and continues the interrupted
task, asking you first after a long outage.

**Undoes its edits.** Each turn's changes to your folder get a restore
point. `oath session undo` puts the folder back, together with the
conversation that changed it, after showing you exactly what it will do,
and `oath session redo` takes the undo back.

**Keeps a Python kernel.** Code the agent runs in its session's kernel keeps
its variables across turns and restarts, reaches files, processes, memory
and child agents through the same checks as the agent's own tools, and can
show the model a plot it drew. Only you add packages to it, with
`oath python add`.

**Remembers what you tell it.** Say "remember" in chat, or use
`oath memory`, to keep something for yourself, a project, a task or a
session, and correct, pin or forget it later. What the agent concludes on
its own stays an unverified proposal unless a curator model you configure
promotes it, and is then still marked as the agent's inference unless you
said it yourself. Recall by meaning is optional, from a local model or an
embedding endpoint.

**Stays within its context.** Each call's context is compiled to a budget,
and a long session is condensed into checkpoints built from its own
records, so nothing is lost: the agent searches and reads its history back
when it needs it, and `oath context` tells you why a context held what it
did.

**Hands work to child agents.** An explorer reads. An implementer writes,
builds and tests in an overlay of its own and hands back a change set. A
verifier checks that change set in a fresh copy of the folder. A change set
reaches your folder only after a verifier has passed it and you have
approved it. Children get no more authority than their parent and a share
of its budget, and several run at once.

**Gives work to other agents you have.** Google's Antigravity, on the plan you
pay Google for, or any program that speaks the Agent Client Protocol, takes
whole tasks from your main agent, whatever model that runs on. It works in its
own copy of the project, in a sandbox that holds its sign-in and nothing else
of yours, and oath runs its commands in another. It asks when it is unsure, you can
speak to it as it works, a task that stops goes on where it was, and what it
changed is read from the files, reviewed and published like any worker's.
`oath agents add` sets one up.

**Uses your skills and MCP servers.** The agent searches a catalog of the
skills and MCP servers you configured and takes only the tools it needs. A
local server runs in a sandbox of its own; a remote one is reached over
HTTP, with an OAuth sign-in where it asks for one. Reading from a server
you mark private makes every later send outward from that task ask you
first. A task can also go to a remote agent over A2A, whose answer is kept
as that agent's claim, never as fact.

**Fits how you work.** `oath` opens a full-screen client: a transcript you
scroll and search, an input that edits several lines, a panel for the
agent's questions, and a status bar with what the turn is doing, what it
has cost and how full the context is, drawn in a built-in theme or one of
your own. Neovim runs it through ACP with `oath acp`, and Fresh runs it as
its agent. A script runs a turn with `oath session prompt`, which ends with
an exit code for each kind of ending and writes JSON lines with `--json`.
Sessions are paused, archived, forked and deleted by command, and
`oath backup` and `oath restore` keep all of it.

**Measures itself.** `oath eval` runs a corpus of cases, sealed or against
live models, and an experiment compares a change with the current harness
before you decide on it. Nothing oath learns changes how it runs until you
adopt it.

## What it needs

Linux, with:

- bubblewrap (`bwrap`), `prlimit` and unprivileged user namespaces, for
  the sandbox;
- a systemd user manager, which gives the sandboxes their cgroups;
- `uv` in `/usr/bin`, `/usr/local/bin` or `/bin`, for Python;
- a Secret Service keyring, if you have one. Without one, keys and
  sign-ins are kept in files only you can read.

Nothing else: no Node, no system Python and no system SQLite.
`oath doctor --environment` checks a machine and says, for each thing it
lacks, what that stops and how to fix it.

## Install

From a clone, with the Rust toolchain that `rust-toolchain.toml` names
(rustup installs it when you build):

```sh
git clone https://github.com/digital-grease/oath-agent
cd oath-agent
just install
```

Without `just`, that is:

```sh
cargo install --path apps/cli --locked --root ~/.local
~/.local/bin/oath doctor --environment
```

A tagged release publishes an archive for x86_64 Linux with its checksum
and a build provenance attestation; [Install](guide/install.md) says how to
check one. oath never updates itself. `oath uninstall --dry-run` lists
exactly what `oath uninstall` removes.

## Documentation

[`guide/`](guide/README.md) covers using oath, in plain words:

- [Install](guide/install.md): what the machine needs, release binaries,
  the user service and uninstalling.
- [First run](guide/first-run.md): `oath setup` for each kind of provider,
  and every setting.
- [Configuration](guide/configuration.md): every file oath reads, every
  key, its default and where it was set.
- [The shell](guide/shell.md): the full-screen client, its keys, commands
  and themes.
- [Your editor](guide/editor.md): Neovim through ACP, and Fresh.
- [Searching the web](guide/web-search.md): who searches for your agents, what
  you are asked, and what each costs.
- [A browser for your agents](guide/browser.md): what they do in it, what
  you are asked, and what a page may do.
- [Agent programs as workers](guide/agent-programs.md): giving tasks to
  Antigravity, on the plan you have, or to any other agent you run.
- [The sandbox](guide/sandbox.md): what an agent's commands can see, your
  toolchain, kernels, and answering what they ask.
- [Data](guide/data.md): every place oath writes, backup, restore and
  uninstall.
- [Headless use](guide/headless.md): exit codes, JSON lines, `--no-wait`
  and standard input.
- [Troubleshooting](guide/troubleshooting.md): where every file lives,
  what `oath doctor` finds and what each provider failure means.

[`examples/`](examples/README.md) holds a commented copy of every file oath
reads, each checked by a test against oath's own reader.

## Status

oath is before its 1.0: its files, commands and client protocol may still
change between versions. What it does not do yet:

- It runs on Linux alone, with release binaries for x86_64, on the machine
  it is installed on; there is no container or remote-host mode.
- Signing in with a Claude subscription is not supported, and signing in to
  ChatGPT is done from a terminal.
- It opens no web page of its own: what a search finds is read with a command
  that you let reach the site.
- Undo puts back the folder alone, not what went beyond it: a network
  call, an MCP call or a remote agent's task. It does not restore a file
  over 64 MiB or a credential file's content, and it undoes the latest
  turns, not an older turn on its own.
- Routing and retrieval do not learn from use yet, and an agent's profile
  changes only when you adopt a new version of it.
- A verifier's pass is publishable under a standing answer only when it
  rests on a command the verifier ran that succeeded, and on a run of each
  check you require of its folder in your own `config.toml`; beyond those,
  whether what it ran tests enough is still the verifier's judgment. Only
  your configuration names required checks, never a project's own files.
- The evaluation corpus is small, twenty-four search cases, and holds no
  held-out case: those are kept outside the repository, in a corpus of
  your own that `eval.toml` names.

## Building and contributing

```sh
cargo build --workspace
cargo nextest run --workspace   # the tests, as CI runs them
cargo test --workspace --doc    # the doctests, which nextest does not run
just check                      # everything CI runs, the feature-gated suites among them
```

The sandbox's tests need bubblewrap and the Python tests need `uv`; without
them those tests fail rather than skip.

Issues and pull requests are welcome: [CONTRIBUTING.md](CONTRIBUTING.md)
says how a change is made and tested, and the rules it keeps. A
vulnerability is reported privately, as [SECURITY.md](SECURITY.md) says.

## Licence

Licensed under either of

- the Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE)), or
- the MIT license ([LICENSE-MIT](LICENSE-MIT)),

at your option.

One file has a licence of its own. The public suffix list,
`crates/core/src/public_suffix/public_suffix_list.dat`, is vendored unchanged
from <https://publicsuffix.org/list/> and compiled into every `oath` binary. It
is under the Mozilla Public License, v. 2.0, as its header says. That file in
this repository is its source form, and `public_suffix_list.toml` beside it
records its version and where it came from.

Four of the full-screen client's built-in themes port another project's
colour palette, each under the MIT licence: Catppuccin, Dracula, Nord and
Tokyo Night. Each licence's text is kept beside the themes, in
`apps/tui/src/theme/builtin/licences/`.

A release archive also carries `THIRD-PARTY-NOTICES.txt`, the licence and
notice texts of every crate compiled into `oath` and of the four palettes,
generated from `Cargo.lock` by `scripts/third_party_notices.py` and checked
in CI.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.
