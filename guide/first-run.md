# First run

`oath setup` takes you from nothing to an answer from a model: it asks a
few questions, shows you every setting oath has, writes your `models.toml`,
`credentials.toml` and `config.toml`, keeps your key where only you can read
it, asks the model a short question, and shows you its answer.

```sh
oath setup
```

## The five kinds of provider

Each kind is set up by the same steps in the same order; only the third
step differs, as the kind needs.

| Kind | `--provider` | Its name by default | What the third step asks | Where the model list comes from |
| --- | --- | --- | --- | --- |
| Anthropic | `anthropic` | `anthropic` | how oath gets access: a key, a browser sign-in with `ant`, another program that prints access, this machine's own identity ([Anthropic with no API key](anthropic-without-a-key.md)), or a cloud you pay ([Models through a cloud](clouds.md)); then what that way needs | Anthropic's model list with a key, and the catalog |
| ChatGPT plan | `chatgpt` | `chatgpt` | a name for the account, and a sign-in to it in a browser | your plan's model list, and the catalog |
| Google Gemini API key | `google` | `google` | the key, typed with the echo off, and the address, Google's own or a gateway's; or a project on Google Cloud ([Models through a cloud](clouds.md)) | Google's model list, and the catalog |
| OpenAI API key | `openai` | `openai` | how oath gets access: a key, this machine's own identity, a program that prints access, or Amazon or Microsoft ([Models through a cloud](clouds.md)); then what that way needs | OpenAI's model list, and the catalog |
| OpenAI-compatible server | `compatible` | `compatible` | the server's address, whether plain HTTP to it stays on this network, and whether it needs a key | the server's own model list, and the catalog |

**Gemini.** A key is made at `https://aistudio.google.com/apikey`. Gemini Neon
and Carbon need a project with billing. On Google's free tier it may use what
you send to improve its products; on a paid project it does not. oath asks it
to store no conversation, and its prompt cache still holds what was sent for up
to a day, in part on disk, encrypted. Google refuses a key it was made a moment
ago for up to a minute; setup offers to ask again until it knows it. A Google AI
plan includes monthly credits that pay for a key. The plan itself cannot be
signed in to from oath: it works through Google's own Antigravity program, as a
worker ([Agent programs](agent-programs.md)).

The steps:

1. **The kind**, from the list above.
2. **The deployment's name**, the kind's by default. It names this
   deployment in your files and in what oath tells you, and its key's
   entry is named after it.
3. **The key, the sign-in or the server**, as the table says. A server's
   address may be its base, `http://127.0.0.1:8080/v1`, its
   `/v1/chat/completions` or its `/v1/responses` (Ollama, llama.cpp, vLLM,
   LM Studio, OpenRouter and the like). One that reads too little of its model
   for an agent's work is asked to read more
   ([Models on your own machine](local-models.md)).
4. **The model**, chosen from what the endpoint says it serves, with its
   window and output limit drafted from the endpoint's own answer or from
   the catalog of well-known models oath carries, which says when each
   entry was last checked. A limit neither gives, you type.
5. **Everything else**: a list of every other setting, by what it is about.
   Each has a default that works, so Enter goes on. [Every
   setting](#every-setting) says more.
6. **What it will write**: the lines it adds to each file, shown before
   anything is written, and a yes. A file it cannot read is named with its
   error and never written over.

An answer that is not one is asked again, with why.

Then it asks the model to answer, checks what the deployment does, and
shows what it answered. A check that fails says what to do next, and leaves
your files as they were written.

With a daemon running, setup writes the files but cannot ask the model
beside it, and says so. Stop the daemon with `oath daemon stop`, then run
`oath model probe <name>`; the daemon reads the new deployment when it next
starts, as `oath` starts it.

## Every setting

The list has the deployment's own settings (its price, its timeouts, what it
is used for), its model's, how oath chooses between deployments, and
everything `config.toml` holds: what an agent may do, when a turn stops, the
sandbox, memory, the shell, notifications, undo and the rest. Choose a line
by its number to see its settings, each with what it does and what it holds
now, and one of those to change it:

```text
turn.max_model_calls: the most model calls one turn makes
  now: no limit
  takes: a whole number from 1 to 1,000,000; for example, 200
New value (Enter keeps it, - for the default): 200
  turn.max_model_calls is now: 200, set by you
```

A value oath would refuse is refused as you type it. The list's last line
names what has a file or a command of its own instead: MCP servers, rules,
profiles, themes and more. `oath setup --search` alone chooses who searches
the web for your agents ([Searching the web](web-search.md)). [Configuration](configuration.md) describes each
setting in full.

Run `oath setup` again whenever you want the list: with a provider set up,
its first question offers the settings alone, as `oath setup --settings`
does. A deployment set up again under the same name keeps the settings you
gave it, but not its price when it serves another model or is reached at
another address. Its model's limits are drafted afresh, and where they differ
from your file's you are shown the difference and asked.

## Every answer as a flag

```sh
echo "$ANTHROPIC_KEY" | oath setup --provider anthropic --model claude-sonnet-5-5 --key-stdin --yes
oath setup --provider compatible --endpoint http://127.0.0.1:11434/v1 --no-key --model qwen3-coder --context-limit 32768 --output-limit 8192 --yes
oath setup --provider chatgpt --account chatgpt --yes
```

`--deployment` names it, `--endpoint` gives a server's address,
`--local-network` allows plain HTTP to a server on this host's network,
`--no-key` says a server needs none, `--no-browser` prints the sign-in's
address instead of opening it, `--context-limit` and `--output-limit` give
a limit the draft lacks, and `--replace` replaces an entry of the same
name, which `--yes` alone never does. A key is never an argument: give it
on standard input with `--key-stdin`. [Anthropic with no API
key](anthropic-without-a-key.md) has the flags for the other ways to reach
Claude.

`--set` gives any setting on the list, as you would type it there, once for
each:

```sh
oath setup --settings --yes --set turn.reasoning=high --set shell.theme=nord
oath setup --settings --yes --set "sandbox.toolchains=~/.rustup ~/.cargo"
```

## Where your key goes

Into your keyring, the Secret Service entry `oath`/`<name>`, where one can
be reached; otherwise into `~/.local/state/oath/keys/<name>.key`, a file
only you can read, in a directory only you can list. Setup says which. The
key is in no other file, no log and nothing oath records.

`oath model key status` says where each key is found, `oath model key set
<name>` keeps a new one, and `oath model key remove <name>` removes it from
both places. Setup run again with a new key, the rest as before, keeps the
new one in place of the old once you say yes, though neither file changes,
and asks the model with it.

## Then

```sh
cd ~/some/project
oath
```

`oath` opens the shell on the folder's latest session, or a new one your
first prompt starts. [The shell](shell.md) says how to use it.

## More deployments

`oath model add` adds another the same way, without asking the model to
answer. Name the kind and the model, `oath model add openai gpt-6-luna`, or
leave either out and it asks, the model chosen by number or name from the
same list setup shows, each with its window and output limit. The
deployment's name is the kind's while no deployment has it, and otherwise
the kind's and the model's, `openai-gpt-6-luna`, asked after the model with
that name shown. A key you already gave for the same kind at the same
address is offered, "Use the key kept for `openai`?", so you never type it
twice: the new deployment's entry reads the same keyring entry, and where
no keyring can be reached a copy goes in the new deployment's own
protected file. `--credential <name>` picks a kept key by the name `oath
model key status` shows it under; with `--yes` the one kept is used, and
with several you name one. A server's address is offered from the server
you set up before. A ChatGPT plan uses the account already signed in.
The deployment's own settings and routing's are listed, as setup lists them.
What it will write is shown and asked about, and an entry of the same name
is replaced only with `--replace`.

`oath model discover <deployment or URL>` prints what an endpoint serves
as drafts, and `--write` offers them to your `models.toml`. With more than
one deployment, a turn falls back to the next when one fails in a way
another might not.

## Nothing configured

With no deployment declared, `oath` and `oath session new` record nothing
and say where oath looked: `/etc/oath/models.toml` and
`~/.config/oath/models.toml`, and to run `oath setup`.
