# Changing settings by asking

Ask your agent for a change of how oath is set up, in your own words: "use the
nord theme", "ring the bell when you finish". It reads what is set on your
machine and proposes a change. Nothing changes until you say so.

```text
Proposal 3, for every session from now on:
  `notify.bell`: no -> yes
It is applied on your yes, and `oath proposal undo` puts it back.
Your agent's reason, in its words: "you asked to hear when I finish"
```

Everything but the last line is oath's own account of what would happen, worked
out from your files as they are, not from what your agent says of it: every
setting that would be another, work that would move to another model, a key that
would be sent somewhere new, and what the change would not do for all that it
says. Where your agent had read what others wrote, a page, a server's answer, a
file you gave it, that is said beneath, since any of it may have asked for this.

It can also propose a whole model server with its model and how it signs in, and
one of your [other files](configuration.md): an integration, a policy, an agent
profile, a theme.

## Answering

| Where you are | Show it | Yes | No | Put it back |
|---|---|---|---|---|
| the shell | `:proposals 3` | `:proposals yes 3` | `:proposals no 3` | `:proposals undo 3` |
| your editor | `/proposals 3` | `/proposals yes 3` | `/proposals no 3` | `/proposals undo 3` |
| a terminal | `oath proposal show 3` | `oath proposal yes 3` | `oath proposal no 3` | `oath proposal undo 3` |

`:proposals` alone lists those that wait, and so do `/proposals` and `oath
proposal`. A yes is to what you were shown last: if you edit the file in between,
oath shows you again what the change would do now. An editor that shows forms puts
one that a yes applies to you as a form too, whole. What you say yes to holds from
the next turn on, with no restart, and whatever else you have changed in the
file goes on waiting for [`oath config reload`](configuration.md#when-a-change-takes-effect).

After a no your agent proposes nothing more until you write to it again.

## What a yes does not do

Some changes are yours to make by hand, whoever suggests them: one that lets
agents do more or spend more, names a program to run, says where your words or
your keys go, or moves work to another model. For those a yes does nothing, in
any client. In a terminal,

```sh
oath proposal apply 3
```

shows the change and asks, and for the most serious of them asks you to type its
name. A change is as serious as its most serious part: with one part by hand, all
of it is. Of a whole file, a policy that only denies, asks or protects more is
applied on a yes, and every other is by hand.

**A model server that needs a key** has it asked for then, in that terminal, where
nothing shows what you type. The key goes to your keyring, as `oath model key set`
puts it there, and into no message: your agent never has it. oath then offers to
ask the server something, to see that it answers, and tells your agent whether it
did.

Your agent may be talked into proposing something by a page it read or a project
it works in. It cannot apply anything, and what you are shown is oath's.

## Putting one back

`undo` puts back what the change replaced, setting by setting, and leaves what
you wrote since as you wrote it. It shows you first. A change is kept, with what
undoes it, for as long as its session is.

## What your agent is told

That it was applied, refused or put back, in a later turn. Of a setting whose
value is private, a program's arguments, headers or an address on your own
network, it is told only that it is set.

## How a proposal is written

For your agent, which reads this page when it needs to. `oath` takes `propose`:

```json
{"propose": {"changes": [{"key": "notify.bell", "to": true}], "why": "you asked to hear when I finish"}}
```

- `changes` has a part for each setting, by its key as `read` "settings" gives it.
  Each has exactly one of `to`, a value; `unset`: true, back to what holds with
  nothing set; `add`, one item into a list; `remove`, one out of it.
- `of` names the deployment, model or binding a part is of, where there are
  several: `{"key": "deployment.slots", "of": "work", "to": 2}`.
- `entries` makes a deployment, a model or a way to sign in, or takes one away
  whole where `with` is left out. Its settings are those of the
  [file it is in](configuration.md#modelstoml), each by its own name:

  ```json
  {"entries": [
    {"kind": "model", "name": "qwen", "with": {"family": "qwen", "version": "3",
      "context_limit": 32768, "output_limit": 8192, "tools": true}},
    {"kind": "deployment", "name": "ollama", "with": {"model": "qwen",
      "provider": "openai_compatible", "provider_model": "qwen3:14b",
      "endpoint": "http://127.0.0.1:11434/v1/chat/completions"}}],
   "why": "you run Ollama here"}
  ```

  One that signs in with a key names a `credential`, which says where the key is
  kept and never what it is: `{"kind": "credential", "name": "work", "with":
  {"deployment": "work", "keyring": {"service": "oath", "account": "work"}}}`.
  Never ask for a key in the chat: the person is asked for it apart.
- `file` makes, replaces or takes away one whole file:

  ```json
  {"file": {"kind": "policy", "name": "no-commands", "with": {"rule": [
    {"effect": "deny", "capability": "process.exec"}]}}, "why": "you asked for it"}
  ```

  `kind` is `integration`, `policy`, `profile`, `theme`,
  `plugins`, `evaluation` or `harness`; the last three are one file each and take
  no `name`. The guide's `examples/` has one of each. An integration takes part
  once the person turns it on, with `oath extension enable`.
- `why` is one line, shown to the person as the agent's own words.
- `reach` is `"session"` for a change of this session alone, of `turn.reasoning`
  or `deployment.speed`, which writes no file; without it the change is for every
  session from now on.

Another proposal of the same session takes the place of one that waits. Propose
what was asked for and nothing beside it: one part the person must apply by hand
makes all of it so.
