# Headless use

`oath session prompt`, `oath session resume` and `oath session answer` run a
turn, and each can be run from a script, a scheduler or a pipeline: it says
how the turn ended by its exit code, can write JSON lines a program reads,
can end when the turn needs you instead of waiting, and takes its prompt
from standard input.

## A prompt waits for its turn

Through a daemon, which is how a command runs unless you say
`--in-process`, `oath session prompt` waits until the turn it starts ends,
printing what the turn shows as the shell would, and then exits with the
turn's code from the table below. A turn that comes to wait on you, for an
approval, a question, a sign-in or a pause, is waited through: the command
prints the question once, you answer it from anywhere (another terminal,
the shell, your editor), and the command goes on with the turn and ends
when it does.

```sh
oath session prompt last "run the tests and fix what fails"
```

`--detach` returns as soon as the prompt is recorded and leaves the turn to
run in the daemon. `oath session show <session>` says later how it went.

A turn one of these commands starts is one nobody is known to watch, so it
runs within `[turn.unattended]` as well as `[turn]`: by default sixteen
model calls, sixty-four tool calls and an hour of running time, the time it
works and not the time it waits on you. Where it reaches one, it stops, the
command ends with `9` naming the key that raises it, and another prompt
goes on. A turn keeps the limits it started with, so attaching the shell to
it, or restarting the daemon, changes neither, and a turn the next daemon
continues after a restart has only what the stopped one left; a prompt you
type in the shell starts a turn you watch, which `[turn]` alone bounds
([Configuration](configuration.md)).

Ctrl-C cancels the turn the command follows, as it does with
`--in-process`: a question the turn waits on is withdrawn, and the command
ends with `130` once the turn has stopped. A second Ctrl-C ends the command
at once. To stop watching a turn and leave it running, start it with
`--detach` instead.

`oath session resume` and `oath session answer` follow the turn they let
go on in the same way, and end by the same table:

```sh
oath session answer last <question> "use the dev branch" --no-wait --json
```

With `--decline` in place of an answer the agent is told that you would rather
not say, and goes on without.

An answer to a paused session's question is kept, and its turn goes on
once you resume the session: the command waits for that, or with
`--no-wait` ends at once with `6`.

A command run with `--in-process` is its own host and ends with its turn:
a turn that comes to wait is left waiting, the command saying how to
answer it, and `oath session resume <session>` goes on once you have.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | the turn completed |
| `1` | an internal error, anything not classed below |
| `2` | the command line was not one the command takes |
| `3` | a configuration file was refused, or no deployment is declared |
| `4` | a credential was refused, or a sign-in is needed |
| `5` | policy refused what the turn could not go on without |
| `6` | the turn waits on you (an approval, a question, a sign-in or a pause), with --no-wait |
| `7` | the turn failed |
| `8` | a rate or plan limit: try later |
| `9` | a budget ran out |
| `10` | the model declined to answer |
| `130` | interrupted, by you or by its host's stop |
| `141` | its output was closed before it was done, as `head` closes it |

A failed turn whose provider refused a key, or a plan whose sign-in has
lapsed, ends with `4` even when another deployment it fell back to failed
for some other reason, since only you can fix that. A turn whose provider
throttled it, or whose ChatGPT plan reached its usage limit, ends with `8`,
so a scheduler knows to run it again later. Any other failure is `7`, and
its reason is on standard error, the same words `oath session show` gives.

A refused configuration is `3` however the command reaches its host. With
no daemon serving, a command that would start one first refuses, as one
run with `--in-process` does, when no deployment is declared or a
`models.toml` cannot be read; a daemon it starts that refuses any other
file of its configuration ends with `3` itself, and the command, saying the
daemon's words, with `3` too, and so does one the user service starts,
which the service does not start again; what it said is in
`journalctl --user -u oath`.

A turn interrupted because its daemon stopped ends with `130`. The next
daemon continues it by itself when the daemon was down for less than an
hour; after a longer outage, or once the store was restored from a backup,
it waits for you, and `oath session resume` continues it and ends by this
table.

Every other command keeps `0` for done and `1` for anything that stopped
it, `oath backup` and `oath restore` among them, but `oath daemon run`,
which ends with `3` when it refuses its configuration. `oath doctor` keeps
its own: `0` when it finds nothing wrong, `1` when it finds something, and
`2` when it could not look.

Every oath command, not these alone, ends with `141` and says nothing when
whatever reads its output stops reading, as `head` does in
`oath events | head`: the code a shell gives a program stopped that way.

## `--json`

With `--json`, standard output holds JSON lines and nothing else: one
record for each event the turn shows, then, last, its result. Everything
written for a person, the capabilities granted, a question's words, why a
turn failed, goes to standard error.

```json
{"type":"event","event":"session.assistant_message.completed","text":"< the tests pass now","data":{"content":{"text":"the tests pass now"}},"cursor":"c1_42","turn":"turn_01..."}
{"type":"result","session":"session_01...","turn":"turn_01...","outcome":"TURN_COMPLETE","ending":null,"usage":{"input_tokens":12345,"output_tokens":1100,"priced":"UNPRICED","invocations":3},"exit_code":0}
```

An event record holds the event's name, the line the shell would show for
it as `text`, its body as `data`, its position as `cursor` and its turn.
The result holds the session, the turn, its `outcome`, its `ending` (why it
ended in words, and for a failure in the provider each deployment tried,
its host, the class of its failure and the provider's message, keys never
included), its `usage`, and the `exit_code` the command ends with. The
result is written for a turn that failed as for one that completed.

A turn that comes to wait on you under `--no-wait` writes a `waiting`
record before its result, naming the approvals, questions, sign-ins and
pause it waits on. `--detach` writes one `recorded` record with the
prompt's position.

## `--no-wait`

```sh
oath session prompt last "deploy the preview" --no-wait --json
```

A turn that comes to wait on you ends the command at once with `6`, naming
the question and the command that answers it. The turn stays waiting,
kept across restarts, and goes on as soon as it is answered from anywhere.
Nothing is answered for you: an approval is yours to give. A turn waiting
for a process or a child agent to end waits on no person, so the command
waits with it even under `--no-wait`.

## A prompt from standard input

`oath session prompt <session> -` reads the prompt from standard input, as
does `oath session prompt <session>` with no prompt when standard input is
not a terminal:

```sh
git diff | oath session prompt last -
```

A prompt read this way may hold up to 1 MiB of UTF-8 text; a larger one is
refused with `2`, and so is one that is empty. A larger text belongs in a
file the agent can read in its folder.

## Saying something to a turn at work

`oath session say <session> <words>` speaks to a turn as it works, one started by
another command, a shell or an editor, and returns at once. The turn reads it as
soon as what it is doing is done; with `--now` it stops what it is writing or
running to read it; and where it had asked you something, it is the answer. `-`
reads the words from standard input, and `--attach <file>` gives a file with
them. With no turn at work nothing is said, and the command says so and fails.
