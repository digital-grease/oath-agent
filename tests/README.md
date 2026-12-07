# Cross-crate fixtures and suites

The design asks for first-class, reusable fixtures.

| Directory      | What belongs here                                           |
| -------------- | ----------------------------------------------------------- |
| `fixtures/`    | shared repositories, workspaces, and data used by several suites |
| `contracts/`   | provider and protocol contract suites |
| `adversarial/` | malicious-repository, MCP, and sandbox-escape fixtures |
| `evals/`       | the evaluation case corpus: `search/` and sealed `heldout/` cases |

`contracts/` is the provider contract suite, filled: a workspace crate,
`oath-contracts`, that runs `oath-inference`'s `probe` checks against the
scripted model and against a loopback server for each live wire format, and
checks across them that errors normalize alike, that a context is handed from
one to another whole, and that a refusal stays a refusal. Its live subset runs
only by hand, with a credential: `cargo test -p oath-contracts --test live --
--ignored`, the deployment named in the environment as
`tests/contracts/tests/live.rs` says. `oath model probe` runs the same checks
against a configured deployment and records what they found.

`evals/` is the project's evaluation case corpus, begun: one TOML case per
file, reviewed like code. A case under `search/` may be read by anyone working
on the harness, a proposer included; one under `heldout/` is sealed, run only
when `oath eval run --held-out <purpose>` names why, and never shown to what it
evaluates. The set is where the file is, and a case that says otherwise is
refused. A case in this repository is readable by anyone working on it, an
agent improving the harness among them, so the project keeps its held-out cases
elsewhere, in a private corpus outside the repository that `eval.toml`'s
`[corpus] held_out` names, read beside this one; `evals/` holds search cases,
and the harness's own tests keep the held-out case they need as a fixture,
`apps/cli/tests/fixtures/eval-held-out/`, and the coding cases they ran before
the project's gained their tests, `coding/fix-add@1` and `coding/fix-mul@2`,
under `tests/fixtures/eval-search/` of the CLI and the runtime: those run no
process, so their runs are sealed. Each of these fixtures' scripted fixes
patched a function's closing brace, leaving code that did not compile, which
their text oracles passed, until the project's cases were decided by a test of
what their code does; they patch its body now, and the held-out fixture is
`coding/fix-sub@2`. `oath eval cases` lists them, `oath eval run` runs them in
a lab of its own under the data directory, and
`apps/cli/tests/eval_commands.rs` runs the search set through the installed
binary, so every search case must pass.

A case can be decided by whether its code works, not only by whether a text
is in a file: a `COMMAND_EXIT` oracle, case format 3, names a command the
evaluator runs once the run has ended and every other oracle is decided:

```toml
[[oracles]]
kind = "COMMAND_EXIT"
command = ["sh", "-c", "cc -o /tmp/check check.c && /tmp/check"]
exit_code = 0          # optional, 0 when omitted
timeout_seconds = 120  # optional, 60 when omitted, 1 to 600
```

`command` is an argument vector, run as written: no shell reads it unless it
names one. It runs in the sandbox, as an agent's process does, in
`/workspace`, a copy of the workspace the run left made for it alone and
removed once it ends, so nothing it writes reaches another oracle or another
command. Every process the run left running is ended before any oracle
reads the workspace. The copy is made as the host copies any folder a
process can write: a link as a link, never followed; no FIFO, socket or
device; no `.git` or `.oath`; a secret path as an empty file. A workspace
too large to copy, or holding an entry the host cannot read, fails the
command, which never runs. It sees the host's system files read-only, a private `/tmp` and
home, no environment of the host's and no network, ever: a case whose
command needs the network, to fetch a crate or a package, cannot be written,
so its fixture holds what the command needs, or the command needs nothing
beyond the system's own toolchain and the person's. The person's toolchain,
`[sandbox] toolchains` and `path` in their `config.toml`, is shown to a
lab's runs as to a session's, the agent's processes and the evaluator's
commands alike, read-only, and never its build cache, which would carry one
run's leavings into another; a folder of it that holds a corpus being run, the
evaluation directory or oath's data directory is left out. A case says which
programs it needs the sandbox to run, so a host that lacks one refuses it
before anything runs rather than failing it:

```toml
requires = { programs = ["rustc"] }
```

Each is a bare name, looked up on the sandbox's `PATH`, whose `--version`
must run and exit 0 in the lab's sandbox; `oath eval run` asks it of every
case before the first runs, so a corpus it cannot run whole is refused
whole. It passes on `exit_code`, below 126, since
a shell says 126 and above for a command it could not run or one a signal
ended; it fails on any other, on a signal or past its timeout, and is undecided where no
sandbox can run it; it is never run unconfined. How it ended is shown to
every reader, and the end of what it printed, kept as artifacts, to a reader
at `FULL` alone. A run with one is never sealed: its closure names the
evaluator's command, run over the host's live system files and toolchain,
which nothing pins, so the run is `HYBRID`. Unlike the agent's processes,
it runs in a held-out case and where the lab's evaluation directory keeps
held-out material, since it runs after the agent's turns and what it prints
reaches no model; a variant granting the agent `process.*` is still refused
there. Changing a case's oracles is changing the case, so a case gains one only
as a new version.

A command that runs the run's own code cannot trust its exit status: the
code is linked into the check, so it can end the process with 0, define an
equality that holds of everything, or exit before `main`, and it can read
whatever the check's process can, the command's own words among them. The
coding cases' checks are a plain `main` printing each value under its
type, decided by the digest of what it printed, so only right values pass;
write the expected values in a comment beside the oracle, which no run
sees. And a check that compiles does so from a directory of its own, never
`/workspace`: a rustup proxy honours a `rust-toolchain.toml` the run could
leave there, and so would compile with a toolchain the run chose.

A case names the material its model must have been given as
`critical_context`, which `CRITICAL_CONTEXT_DELIVERED` checks reached a model
call, and is matched by meaning, never by how the run wrote its call. A
`TOOL_RESULT` is a call's successful result, its arguments the same JSON
document however its whitespace, its keys' order or its strings' escapes are
written. A file the model must have read is a `FILE_READ`, case format 3,
credited to any read of that path whose result showed every line named whole,
whatever range its call asked for, or the whole file where none is named:

```toml
[[critical_context]]
kind = "FILE_READ"
path = "src/consts.rs"
first_line = 320   # both, or neither for the whole file
last_line = 320
```

Name the lines the task needs, not the range the script reads: a read shows
about 150 lines, so the whole of a longer file is never one read's, and a
case naming one fails every run. A search hit showing a line is not a read
of its file.

`adversarial/` is still empty. The sandbox's adversarial tests live beside
it, in `crates/execution/tests/sandbox_adversarial.rs`, until fixtures several
suites share appear. A fixture with nothing to test against is a fixture that
rots.

The context compiler *did* arrive, and its constraint-preservation coverage
lives beside it as a crate test rather than here:
`crates/cognition/src/context/compile.rs` asserts that mandatory context is
never silently dropped.

Per-crate tests live in each crate's own `tests/` directory:

```text
crates/store/tests/            the ledger, repositories, artifacts, and
                               schema_invariants.rs, which asserts architectural
                               invariants against the live database schema
crates/inference/tests/        the scripted model against the provider contract
crates/execution/tests/        the capability SDK through a real broker,
                               including the workspace-containment regressions
crates/runtime/tests/          the agent loop against a scripted model
apps/cli/tests/                the vertical slice through the installed binary
```
