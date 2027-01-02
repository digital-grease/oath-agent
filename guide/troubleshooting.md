# Troubleshooting

## Where every file lives

| What | Where |
| --- | --- |
| your configuration | `~/.config/oath/`: `config.toml`, `models.toml`, `credentials.toml`, `harness.toml`, `eval.toml`, `policies/`, `profiles/`, `integrations/`, `plugins/`, `themes/` |
| the system's configuration | `/etc/oath/`, the same files |
| a project's | the folder's `.oath/`, read once you trust the folder |
| the store | `~/.local/share/oath/state.db`, beside `artifacts/`, `restore/`, `python/`, `eval/` and `backups/` |
| sign-ins and keys | `~/.local/state/oath/accounts/`, `oauth/`, `workload/` and `keys/`, or the keyring, service `oath` |
| the daemon's log | `~/.local/state/oath/log/daemon.log` |
| the daemon's socket | `$XDG_RUNTIME_DIR/oath/oath.sock` |
| the build cache | `~/.cache/oath/build-cache/` |

`oath config paths` prints each as this machine names them, and [Data](data.md)
says what each holds.

## First steps

```sh
oath status                  # the daemon, its log, its kernels, and what changed since it started
oath doctor                  # the machine and the store, each finding with what it stops and its fix
oath doctor --deployments    # also ask each deployment's provider for its model list
oath doctor --agents         # also start each agent program and ask if it is signed in
oath config validate         # every configuration file, the line and key of anything wrong
oath daemon log              # the end of the daemon's log; --follow to watch it
```

`oath doctor` runs beside a serving daemon: it checks the machine, and says
the store's own check needs the daemon stopped (`oath daemon stop`) rather
than refusing. It changes nothing; `oath doctor --repair` repairs what can
be repaired without inventing anything.

For a bug report, `oath doctor --json --redact` writes the report with
every folder's path a short digest, the home `~`, and no credential.

## What doctor finds about the machine

| Finding | What it stops | Fix |
| --- | --- | --- |
| `sandbox_unavailable` | bubblewrap, or the shell that launches it, is missing, or a trivial sandbox did not run: no command, kernel, skill or server runs | install bubblewrap from the system's packages |
| `user_namespaces_refused` | the kernel, or AppArmor, refuses unprivileged user namespaces: nothing runs | allow unprivileged user namespaces for bwrap; the finding names where it is set |
| `cgroup_unavailable` | no delegated cgroup with the memory, pids and cpu controllers: nothing runs | run oath where a systemd user manager answers on the session bus (`loginctl enable-linger $USER` over SSH), or install the user service: `oath daemon install-service --enable` |
| `cover_not_laid_again` | programs an agent leaves running: each is ended as you save a secret file or replace a repository in its folder, since what hides them could not be put back | allow oath to enter the user namespaces it makes, which a security module of the system may refuse |
| `prlimit_missing` | nothing runs, since prlimit applies each sandbox's limits | install util-linux |
| `uv_missing` | Python, kernels and skills that run code | install uv in `/usr/local/bin` or another system directory |
| `file_program_missing` | nothing: what an agent is not shown of a file it looks at, how an Office file's pages look or what is seen in a video | install what you want of `libreoffice`, `ffmpeg`, `tesseract` and `libheif` |
| `keyring_unreachable` | nothing: keys are kept in protected files instead | start a Secret Service in your session, with `DBUS_SESSION_BUS_ADDRESS` set, or keep the files |
| `credential_source_missing` | a deployment with no key: the file its identity token is read from, or the program that prints it, is not there | put it there, or name where it is in `credentials.toml`; then `oath model probe <deployment>` |
| `model_leaving` | with `--deployments`: the provider of a model you use says it is taking it out of service, and when | `oath model add` the one that follows it, and take the old entry out |
| `window_served_shorter` | with `--deployments`: a server of yours reads less of its model at once than your entry says, so what is past it is cut or refused | what the finding names for your server ([Models on your own machine](local-models.md)), or a smaller `context_limit` |
| `model_takes_more` | nothing: your model reads documents, sound or video that its entry in `models.toml` does not say it does, so it is shown them as pictures and words | add what the finding names to its `modalities`, then `oath model probe <deployment>` |
| `search_unanswered` | nothing else: your agents are given no search of the web, since no model you have searches and no service is named, or the one named has no key or address | `oath setup --search`; `off` there if you want none ([Searching the web](web-search.md)) |
| `settings_unread` | nothing else: your agent cannot tell you how oath is set up nor [propose a change](proposals.md), since the capabilities you list leave out `settings.read` | `also = ["settings.read"]` beneath `[grants]` in `config.toml`, or `without = ["settings.read"]` if you want it so |
| `browser_unready` | nothing else: your agents have no browser, since none is installed, the one you named is not there, or it was tried and did not start in the sandbox; your system, as Ubuntu does, keeps a browser from making the sandbox of its own it does not start without; they have Vivaldi, which gives them no downloads; or a site you signed in to for them can no longer be read. The line says which | install Chromium with your system's packages, or name yours as `[browser] executable`; `max = 0` there if you want none; on Ubuntu, `oath browser allow` ([A browser for your agents](browser.md#on-ubuntu)) |
| `socket_path_too_long` | no daemon can start | set a shorter `XDG_RUNTIME_DIR`, or name a socket with `--socket` |
| `deployment_unreachable` | a deployment whose provider did not list its model, with `--deployments` | `oath model probe <deployment>`; `oath model discover <deployment>` |
| `program_agent_unready` | giving an agent program a task: it is not installed where its file says, lacks something of the system, or nobody is signed in to it | what the finding names: install it, `oath agents sign-in <name>`, or its file |
| `executable_replaced` | nothing yet: the oath on disk is not the one the daemon runs | `oath daemon restart` |
| `configuration_changed` | nothing yet: a file changed since the daemon read it | `oath config reload` |
| `build_cache_size` | nothing: how much the build cache holds | `oath sandbox cache clear` |
| `toolchain_folder_unbound` | a build that needs a toolchain folder you declared: no sandbox binds it, for the reason given | change it in `[sandbox] toolchains` as the reason says, or declare the folders within it a build needs |

`deployment_serves_less` names a deployment whose server refused part of how
a turn is sent, so that its turns go on with less, and says what: the
reasoning a model carries from one call to the next, or its calls as calls.
`oath model probe <deployment>` checks what the server takes.

The store's findings (a turn left running, an operation whose outcome is
unknown, an artifact missing or corrupt, a gap in the history, and the
rest) are each printed with what they mean and what to do, most of them
settled by the next host's start or by `oath doctor --repair`. An
operation whose outcome is unknown is yours to settle: `oath operation
list` and `oath operation resolve`.

## When a provider fails

A failed turn names the deployment, its endpoint's host, the class of the
failure and the next step, and when it fell back, every deployment it
tried. The same words are in `oath session show`, the shell and your
editor.

| Class | Next step |
| --- | --- |
| `AUTHENTICATION` | check the credential: `oath model key status` shows its name and where it is kept, and `oath model key set <name>` gives a key anew |
| `AUTHORIZATION` | the account may not use this model |
| `BILLING` | the account is out of credit or at a limit on its spending: put it right with the provider, or add a deployment on another account |
| `NOT_FOUND` | the provider does not serve the model at that host: `oath model discover <deployment>` |
| `NETWORK` | is the server running? `oath model probe <deployment>` |
| `TIMEOUT` | the provider did not answer in time: `oath model probe <deployment>` |
| `RATE_LIMIT` | the limit outlasted the turn's wait for it: try later, or add a deployment to fall back to |
| `USAGE_LIMIT` | the plan's usage limit was reached: wait for it to reset, or add a deployment to fall back to |
| `OVERLOADED` | the provider stayed busy for as long as the turn could wait: try again shortly, or add a deployment to fall back to |
| `CONTEXT_OVERFLOW` | the context passed the model's window: check the deployment's `context_limit`, or add one with a larger window |
| `UNSUPPORTED_PARAMETER` | the deployment does not take part of the request: check what `models.toml` declares it can do, its `output_limit` among them |
| `INVALID_REQUEST` | the provider refused the request as malformed: `oath model probe <deployment>` checks what it takes |
| `INVALID_TOOL_SCHEMA` | the provider refused a tool's schema: `oath model probe <deployment>` |
| `PROVIDER_INTERNAL` | the provider failed on its side: try again |
| `CANCELLED` | the call was cancelled, and nothing is left to do |
| `SAFETY_REFUSAL` | the model declined: ask it another way, or name a model to answer instead (below) |
| `CONTENT_POLICY` | the provider's content policy blocked the request |
| `UNKNOWN` | the provider's answer was not understood: `oath model probe <deployment>` |

A `401` with no answer from the provider itself usually means a proxy
between here and the endpoint removed the credential, not that you must
sign in again. A deployment whose account cannot pay, or whose model the
provider does not serve, gives way to the next and is held out for ten
minutes, then tried once: put right, it is used again with nothing restarted.
A server that ran out of memory says so: a smaller context or batch may help.

**A limit that passes** is waited out. Where another deployment may answer,
a limited one gives way to it at once. Where none may, the turn waits as long
as its provider says, within its own time limit; a provider that names no
wait is asked again after longer and longer pauses, for a quarter of an hour
at most. `[turn] max_waiting_minutes` sets another bound. The status bar, your editor and
`oath run` say what is waited for and for how long, and you can cancel. Told
how much of a limit is left, several agents at work together take turns
rather than all meet it.

**A model that declines** ends the turn, with its provider's words and what
kind of refusal it was. The declined message is left out of what the model is
shown next, so asking another way is not judged by the first. Naming another
model in `after_refusal`, in the declining model's entry of `models.toml`,
has that model answer instead, once, for the rest of the task, and you are
told. Nothing its provider's policy blocked is ever sent to another.

## A task that waits for you

When a daemon was down for an hour or more while a turn ran, it does not
continue that task by itself when it starts again: the intent may be stale,
so the task waits for you. `oath status`, `oath session list` and the shell
say so, and why ("the host was down 3 h 12 min, longer than an hour").
`:resume` in the shell, or `oath session resume <session>`, continues it.
A daemon that was down for less than an hour continues the task by itself,
unless the store was restored from a backup since the turn began: then the
task waits for you however long the daemon was down ("the store was restored
from a backup taken 2026-11-10 14:02 UTC"), and continues the same way
([Data](data.md#backup-and-restore)).

## Nothing is configured

`oath` and `oath session new` say where they looked for a `models.toml`
and to run `oath setup`: [First run](first-run.md).

## A command cannot reach the daemon

A command that needs a daemon starts one, and says so. When it cannot, it
says why: the socket's path, a daemon that refused to start and its words,
or the user service's status. `oath daemon status` shows the daemon's pid,
its start, its executable and its log; `oath daemon stop` and `oath daemon
restart` stop and restart it. `--in-process` runs a command in its own
process instead, refused while a daemon serves the same data.
