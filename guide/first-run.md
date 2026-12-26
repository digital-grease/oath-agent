# First run

`oath setup` takes you from nothing to an answer from a model: it asks a
few questions, writes your `models.toml` and `credentials.toml`, keeps your
key where only you can read it, asks the model a short question, and shows
you its answer.

```sh
oath setup
```

## The four kinds of provider

Each kind is set up by the same steps in the same order; only the third
step differs, as the kind needs.

| Kind | `--provider` | Its name by default | What the third step asks | Where the model list comes from |
| --- | --- | --- | --- | --- |
| Anthropic API key | `anthropic` | `anthropic` | the key, typed with the echo off | Anthropic's model list, and the catalog |
| ChatGPT plan | `chatgpt` | `chatgpt` | a sign-in to your ChatGPT account in a browser | your plan's model list, and the catalog |
| OpenAI API key | `openai` | `openai` | the key, typed with the echo off | OpenAI's model list, and the catalog |
| OpenAI-compatible server | `compatible` | `compatible` | the server's address, whether plain HTTP to it stays on this network, and whether it needs a key | the server's own model list, and the catalog |

The steps:

1. **The kind**, from the list above.
2. **The deployment's name**, the kind's by default. It names this
   deployment in your files and in what oath tells you, and its key's
   entry is named after it.
3. **The key, the sign-in or the server**, as the table says. A server's
   address may be its base, `http://127.0.0.1:8080/v1` or its
   `/v1/chat/completions` (Ollama, llama.cpp, vLLM, LM Studio, OpenRouter
   and the like).
4. **The model**, chosen from what the endpoint says it serves, with its
   window and output limit drafted from the endpoint's own answer or from
   the catalog of well-known models oath carries, which says when each
   entry was last checked. A limit neither gives, you type.
5. **What it will write**: the lines it adds to each file, shown before
   anything is written, and a yes. A file it cannot read is named with its
   error and never written over.

Then it asks the model to answer, checks what the deployment does, and
shows what it answered. A check that fails says what to do next, and leaves
your files as they were written.

With a daemon running, setup writes the files but cannot ask the model
beside it, and says so. Stop the daemon with `oath daemon stop`, then run
`oath model probe <name>`; the daemon reads the new deployment when it next
starts, as `oath` starts it.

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
on standard input with `--key-stdin`.

Claude needs no key where this machine has an identity Anthropic can check,
or where a program can print access: [Anthropic with no API
key](anthropic-without-a-key.md) has the flags.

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
