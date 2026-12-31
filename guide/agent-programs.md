# Agent programs as workers

Other companies make agents of their own that run on your computer, such as
Google's Antigravity. oath can give one a whole task: your main agent, on
whatever model you use, hands it over, answers its questions, and gets back
what it changed and what it found. The program works on the plan you already
pay its company for, not on an API's price.

Each one works in its own copy of the project. Nothing it does reaches your
folder until its changes are published, which you or your main agent decide
as with any other worker's.

## Set one up

```sh
oath agents add
```

It asks which program, what it may do, and signs you in. For Antigravity you
need its command-line program, `agy`, installed for your user; `oath setup`
offers to set it up when it finds it there.

You are asked:

- **Whether it may have commands run**, such as tests and builds. One answer
  for the program, not a list of commands: oath runs them in a sandbox that
  sees the program's copy of the project and nothing of your sign-ins, and
  asks you when one needs a website.
- **Whether it is shown your own rules and skills for it**, if you have some
  in `~/.gemini/config`. Never your hooks, and never the MCP servers you set
  up there: those would start beside its sign-in. oath offers to run each of
  those servers itself, apart from it, which any worker can then be handed.
- **To sign in.** The program signs you in itself, in a sandbox, by its
  company's own page. What it keeps of that goes into your keyring, and is
  given back to it each time it runs. oath never reads it and no agent sees
  it.
- **Which model**, from the list your plan has, or none, so that your main
  agent chooses for each task.

Then it shows you what enabling the program agrees to, and enables it when you
say so. Any other setting is on a list you can look through or pass.

By flags instead, asking nothing:

```sh
oath agents add antigravity --commands yes --own-rules no --yes
```

`oath doctor` says when a program you set up is missing something, and `oath
doctor --agents` starts each one and asks for its version, whether it is
signed in and its models, which uses none of your plan.

## Give it work

Ask for it by name, or leave the choice to your main agent:

```text
Have antigravity port the parser to the new API, and check its tests pass.
```

The first time a session gives a program a task you are asked, since what it
reads goes to its company. Then your main agent goes on with its own work or
waits, as it sees fit.

While the program works:

- **You see what it does** as it does it, under its own name: what it says,
  its steps, its plan and the tokens it used. `:programs` in the shell lists
  the tasks and where each is; an editor shows each as a tool call of its own.
- **Its questions** go to your main agent, which answers what the task
  answers and asks you the rest.
- **You can speak to it**: `:tell <words>` in the shell, `/tell <words>` in an
  editor, `oath agents tell <task> <words>` from a terminal. Your main agent is
  told that you did.
- **A command that needs a website** asks you, for that command.
- **Searching the web** is yours to allow, once for the task or always: a
  program's own search does not pass through oath. One with no search of its
  own is given oath's, and you are shown the words it would send
  ([Searching the web](web-search.md)).
- **oath's browser** is there for it as for any agent: what it serves opens
  with no question, and you are asked about each site
  ([A browser for your agents](browser.md)).
- **A page it asks you to open** comes to you the same way, with its whole
  address. oath opens none for it.
- **What your project would run beside it**, its hooks, servers and plugins for
  that program, is not started, since it would run beside your sign-in. You are
  told which were left out: one may be a check your project relies on.

When it is done, its changes are a change set like any other worker's, read
from the files themselves whatever it says of them. Your main agent can send
it back to put something right, in the same conversation and files, or have
another agent check it. Two agents from different companies, one writing and
one checking, works well.

## When it stops part way

A task that stops keeps its work, and can be taken up where it was:

| Why it stopped | How it goes on |
| --- | --- |
| your plan has nothing left | it says when it returns. `--when-plan-returns` has it go on by itself then; `--model <another>` now |
| it used the time it had | `--minutes 30` |
| it used the tokens, share or cost it was given | `--tokens 500000`, `--plan-percent 10`, `--past-plan-tokens 500000` or `--cost "2.00 USD"` |
| nobody answered its question | your answer takes it up again |
| you paused the session | it goes on when the session does |
| oath stopped | it goes on with the task that waited for it, at the next start |

You say so where you are, with the same words after each: `:programs resume` in
the shell, `/programs resume` in an editor, `oath agents resume <task>` from a
terminal. `--say <words>`, last, tells it something as it goes on. The first two
take the end of a task's name after them where several are at work.

`:programs`, `/programs` and `oath agents list` show what is at work or paused,
with the command that goes on from there. `cancel` in place of `resume` ends one
and keeps what it had changed. An ended task can be gone on with for thirty days,
or as long as `keep_days` in its file says; its changes stay after that.

## What it costs

Tasks use the plan you are signed in with. oath reads what is left of it
before a task begins and as it goes, without using any. In the program's file
(`~/.config/oath/integrations/<name>.toml`):

- `plan_share = 25` stops a task that has used a quarter of a quota window;
- `task_tokens = 2000000` stops a task that has used that many tokens;
- `task_cost = "5.00 USD"` stops one that has cost that much, for a program that
  says what its work costs;
- `pay_past_plan = true` with `past_plan_tokens = 500000` lets a task go on
  when your plan has nothing left, which costs you more, for that many tokens.
  Without both, it never does. The limit is in tokens because Antigravity does
  not say how many credits it spent.

## Any other program

`oath agents add acp` takes any program that speaks the
[Agent Client Protocol](https://agentclientprotocol.com), by its command.
Check first that its terms let another program run it. What it can do depends
on how much of the protocol it has, and you are told what it lacks before you
enable it:

- **Signing in.** Many say by the protocol how they sign you in, and
  `[sign_in]` in its file, even an empty one, has oath do that: at a terminal of
  its own, or by a page in your browser. Where it has several ways you choose
  one, and `method` in its file names it for good. Where a program does not
  say, name what it is given: `command = ["login"]`.
- **A page in your browser** is shown to you first and opened when you say so.
  Such a page ends at an address of your own computer, which oath passes on to
  the program in its sandbox. When your browser is on another computer than
  oath, that last address does not open there: copy it to the prompt, and oath
  passes it on.
- **A key instead.** `env = { EXAMPLE_API_KEY = "example" }` names a key in
  your `credentials.toml`. The program is given a stand-in, which works only at
  the hosts that entry names, and never the key.
- **Going on after a stop** needs `conversations`, the folder below your home
  it keeps its conversations in. Name that folder alone, since it is the one
  thing kept from one run to the next.
- **Its commands** run apart from it where it asks its client to run them, as
  the protocol allows. One that runs them itself runs them in its own
  sandbox, where a command could read its sign-in; you are told so.
- **Its own search of the web** asks you first where it asks oath, as the
  protocol has it. One that does not ask still reaches no host but those you
  named.
- `own_files` lists files of yours it is shown, such as its settings, `network`
  the hosts it needs, `local_network` the machines of your own network it does,
  such as `gpu.local:11434` for a model you serve there, and `project_files` what in a project tells it what to do,
  hidden from it in one you have not trusted.

`oath agents add command` takes one that speaks nothing: it is given one task
and its answer is what it prints. It cannot ask, be told more, or go on after a
stop.

Every key, with an example, is in
[`examples/integrations/`](../examples/integrations).

## What it can and cannot reach

A program runs in a sandbox like every command oath runs. It sees its copy of
the project, with secret files empty, and its company's hosts; not your home,
your other projects, your other sign-ins or oath's data. In a project you have
not trusted, it is not shown what the project says to agents.

Its sign-in is in its sandbox with it, since it signs in as itself. That is
why a program oath knows, as Antigravity, is given no way to run a command there:
oath runs its commands in another sandbox. A skill of yours that runs a file of
its own finds it there. A program can still send what it reads to its own company,
as it does when you run it yourself.

## Signing out

```sh
oath agents sign-out antigravity
```

has the program end the sign-in and forgets it here. `oath extension disable`
stops tasks being given to it, and removing its file removes it.
