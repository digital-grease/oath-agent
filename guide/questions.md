# Common questions

Short answers, in the words people ask in, and where the whole of each is
said.

## Money and time

### How do I stop it spending too much?

`[turn] max_cost = 2.00` in your `config.toml` is the most dollars one turn
and its workers may cost, and `[turn.unattended] max_cost` the same for a turn
nobody watches. It counts by each deployment's `pricing`, so a deployment
without one, and a plan, are not counted: `[turn] max_output_tokens` bounds
those. `:usage` says what a session has used.
[Configuration](configuration.md#configtoml)

### How do I use a cheaper model for the workers?

Add a second deployment with `oath model add`, and give it
`workloads = ["AGENT_SUBTASK"]` in `models.toml`. Every worker then goes there
while it can serve them, and your conversation stays where it is.
[models.toml](configuration.md#modelstoml)

### How do I make it think harder, or faster?

`:reasoning high` for this session, or `[turn] reasoning` for every one; less
is quicker and costs less. `:speed fast` has the same model serve you sooner,
at about twice the price. [The shell](shell.md#commands)

### Can I use my ChatGPT or Google plan and not pay for the API?

A ChatGPT plan, yes: `oath model login` signs you in to it, and its deployment
is served by the plan. A Google plan, through Antigravity as a worker, to which
your agent gives tasks. [First run](first-run.md),
[Agent programs](agent-programs.md)

## What it may do

### How do I stop it asking me for permission?

Answer `session` to allow a thing for the rest of the session, or `policy` for
good; each covers what was asked about and nothing else. `oath policy rules`
lists what you allowed, and `oath policy withdraw` takes one back.
[Asking you first](sandbox.md#asking-you-first)

### Why can't it reach the internet?

A command has no network until you say yes to a site, and then reaches that
site alone. Answer the question it asks, or tell it which site it needs. It
looks things up with its own search, which asks once in a task.
[What a sandbox sees](sandbox.md#what-a-sandbox-sees),
[Searching the web](web-search.md)

### Why can't it see a tool I have installed?

A command sees the system's directories and the project, never your home. Name
the folder the tool is in under `[sandbox] toolchains`, and its `bin` under
`[sandbox] path`. [Your toolchain](sandbox.md#your-toolchain)

### Why won't it read my `.env` file?

A file that looks like it holds a secret is there and empty to a command, and
its agent is asked about before it reads one. Say yes to the question if you
mean it to see what is inside.
[What a sandbox sees](sandbox.md#what-a-sandbox-sees)

### How do I see or stop the server it started?

`:processes` lists what your agents keep running, shows what one prints as it
comes, and stops one alone; `oath process` does at a terminal.
[What your agent keeps running](shell.md#what-your-agent-keeps-running)

### Can a program it left running read the secret I just saved?

It is hidden from the program again at once, and you are told: a program that
reads the file the instant it changes may still have seen it.
[What you save while a program runs](sandbox.md#what-you-save-while-a-program-runs)

### It asked me for a password. Do I give it?

No. What you answer is kept with the session and sent to the model. An agent is
told never to ask for one, and a question that plainly does is refused to it.
One put another way may still reach you.
Give a deployment's key with `oath model key set`, sign in to a server with `oath
extension login`, and sign in to a site in [the browser's own
page](browser.md#where-you-are-signed-in). You can say that you would rather not
answer: `:decline` in the shell, or decline the form in your editor.

### Can it undo what it did?

`:undo` shows what undoing the latest turn would change, and `:restore` does
it; `:redo` takes that back. Your files go back, and the conversation with
them. [Undoing a turn](shell.md#undoing-a-turn)

## Models and sign-ins

### How do I add another model, or change which one answers?

`oath model add` adds one. `:pin` holds a session to the one you name, and
`:unpin` lets oath choose again. With several, `[routing]` in `models.toml` says
which is preferred. [models.toml](configuration.md#modelstoml)

### How do I use a model on my own computer?

`oath setup`, and the address of Ollama, LM Studio, llama.cpp or vLLM.
[Models on your own machine](local-models.md)

### It says my key or my sign-in was refused. What now?

`oath model key set <name>` gives a key anew, and `oath model login` signs you
in to ChatGPT again; `oath model key status` lists the names.
[When a provider fails](troubleshooting.md#when-a-provider-fails)

### Where is my key kept, and does the agent see it?

In your keyring, or, where there is none, in a file only you can read. No agent
sees it, no command of one can read it, and no log has it.
[Where everything is](data.md#where-everything-is)

## Your data

### Who sees what I type?

The provider of the model that answers, and nobody else but a site or a service
you let an agent reach. oath reports to nobody.
[Data](data.md)

### Where are my conversations stored?

In `~/.local/share/oath/`, on this computer alone. `oath config paths` prints
each folder. [Where everything is](data.md#where-everything-is)

### How do I delete a conversation?

`oath session delete <session> --yes` removes it and everything only it holds,
for good; without `--yes` it says what would go. `oath session archive` puts it
out of the way and keeps it. [Delete a session](data.md#delete-a-session)

### How do I make it remember something, or forget it?

Tell your agent to remember it, or run `oath memory remember`. `oath memory
list` shows what is kept, `oath memory correct` puts one right and `oath memory
forget` clears one. What holds for one project goes in its `AGENTS.md`.

### How do I move oath to another computer?

`oath backup <folder>` here, copy the folder, and `oath restore <folder>` there.
Keys and sign-ins are left out unless you say `--with-credentials`.
[Backup and restore](data.md#backup-and-restore)

## Using it

### How do I change the colours?

`:theme` shows each theme as you move through the list. `[shell] theme` keeps
one. [Themes](shell.md#themes)

### How do I use it from my editor?

`oath acp` serves any editor that speaks the Agent Client Protocol, and the full
screen client runs in any editor's terminal. [Your editor](editor.md)

### Can it tell me when it needs me?

`[notify] bell = true` rings the terminal's bell, and `[notify] command` runs a
program of yours, such as `notify-send`, when it asks something or is done.
[The shell](shell.md#settings)

### Can I give it a picture, a PDF or a recording?

`:attach <file>` gives one with your next message, and Ctrl-V the picture on your
clipboard. [Pictures, documents and recordings](files.md)

### I changed a setting and nothing happened. Why?

A running daemon goes by what your files said when it read them. `oath config
reload` shows what differs and, on your yes, has it go by that from the next turn
on. `oath config show` says which file set each.
[When a change takes effect](configuration.md#when-a-change-takes-effect)

### Can I ask my agent about oath itself?

Yes: "why can't you reach github.com", "what is my spending limit", "how do I
add another model". It reads this guide, what is set on your machine and what
set it, what was refused in your session and why, and what `oath doctor` finds.
It can also [propose a change](proposals.md), which only you apply. It is told
only that a setting is set where its value is private: a program's arguments,
headers, an address on your own network. Leave `settings.read` out of `[grants]
default` for an agent that should not know.
[Changing settings by asking](proposals.md)

### Something is wrong. Where do I look?

`oath doctor` checks this machine and what oath keeps, and says what to do about
each thing it finds. [Troubleshooting](troubleshooting.md)
