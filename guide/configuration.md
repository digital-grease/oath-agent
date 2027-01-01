# Configuration

Every file oath reads is TOML, starts with `schema_version = 1`, and lives
in one of three places:

| Layer | Where | Who it is for |
| --- | --- | --- |
| system | `/etc/oath/` | everyone on this machine, set up by its administrator |
| yours | `~/.config/oath/` (`$XDG_CONFIG_HOME/oath/`) | you |
| project | a folder's `.oath/`, read only once you trust the folder | the project, for what a project may say |

For a daily setting yours wins over the system's, key by key, and a flag
on the command line wins over both. A rule that restricts, a policy file's
deny or a protected path, is never overridden: every layer's applies. A
project's folder can only restrict. It can never name a model, a
credential, a toolchain or a setting below.

You need not write any of them by hand: `oath setup` lists every setting of
`config.toml`, of a deployment and of its model, with what each holds, and
writes the ones you change ([First run](first-run.md#every-setting)).
[`examples/`](../examples/README.md) holds a commented copy of each file.

## Trusting a folder

A folder's `AGENTS.md`, and the other names `[instructions] compatible`
lists, are its instructions to the agent. They are followed only once you
trust the folder: `oath workspace trust <folder>`, or `oath workspace
trust` in it. Until then the agent is told they are there, and may read
them as it reads any file, but not that they are its instructions. Both
shells, `oath session show` and an editor that shows notices say so as a
session opens: which files are not followed, and the command that trusts
the folder. Trust
applies from the next turn. `oath workspace untrust` takes it back.

Trusting a folder also lets its `.oath/` files count. A project's policy
files deny and protect paths whether trusted or not, since that only
restricts. In a trusted folder, an instruction file an agent may have
rewritten is not followed until you accept it: `:show` it, then `:accept`
it, in either shell.

## When a file is wrong

Every refusal names the file's absolute path, the line and column, and the
key, and for a key oath does not know, the nearest one it does: "did you
mean `idle_minutes`?". It never quotes a value, since a value may be a
secret. In `config.toml` a key oath does not read is ignored with a
warning, and the rest of the file is read; a value of the wrong type sets
the whole file aside with a warning. Where ignoring something could widen
what an agent may do, the file is refused instead: a `models.toml` or a
`credentials.toml` with a key oath does not read, a policy file that cannot
be read, and a `config.toml` naming `[grants]`, `[turn]` or `[verify]` that
would be set aside, however it is quoted, encoded or sized. A `config.toml`
that is there but cannot be read at all is refused too, since oath cannot
tell what it holds. The same words reach the shell and your editor when a daemon
cannot start.

```sh
oath config validate   # every file, changing nothing; non-zero on what a start would refuse
oath config show       # every file found, absent or set aside and why; every value and the layer that set it; every directory
oath config paths      # where each file and directory is
oath config reload     # what your files say that the running daemon does not go by, and take it up
```

## When a change takes effect

A daemon goes by what your files said when it read them. Nothing you save
beside it takes effect by itself, whichever file it is: `config.toml`,
`models.toml`, `credentials.toml`, `harness.toml`, your policies, your
profiles, your integrations. `oath status` and your shell say when one has
changed since.

`oath config reload` shows each setting that differs, by file and key, and
asks. On your yes the daemon goes by all of them from the next turn on, with
no restart; a turn at work ends by what it began with. If any file has a line
oath cannot read, it says which and takes up nothing. `--yes` takes it up with
nobody asked. `oath daemon restart` reads every file again too, and is what
another version of oath needs.

A setting a flag of `oath daemon run` gives stays as the flag says, and the
list says so. A trusted project's own files are read when a session opens its
folder.

## Keeping your configuration elsewhere

Any of these files, and the `policies`, `profiles`, `integrations` and
`plugins` folders, may be a link to one you keep elsewhere, in a folder of
dotfiles for example. You can work on that folder with an agent as on any
other: it can read what you linked and change what lies beside it, and it
cannot write a linked file, or anything in a linked folder, whatever you allow
it. It tells you what to change instead. A command it runs cannot write
anywhere in the folder a linked file lies in, so keep yours in a folder of
their own, `dotfiles/oath/` and not `dotfiles/` itself, where a command could
write nothing at all. The whole `~/.config/oath` folder may be a link too: you
can work on the folder that holds what it leads to, and nothing in that is
written but by you.

## `config.toml`

Yours and the system's, never a project's. Every key is optional.

| Key | Default | What it does |
| --- | --- | --- |
| `[instructions] compatible` | none | other files besides `AGENTS.md` read as a folder's instructions |
| `[memory] embedding` | none | an OpenAI-compatible embedding endpoint `{ endpoint, model, dimensions, credential }`, with `local_network = true` for one on your network, or `{ local = true }` for the model `oath memory install-embedder` fetched; without either, memory is searched by its words |
| `[memory] curator` | none | the deployment that curates memory, after a turn and beside what you do next; without one the rules curate alone |
| `[memory] idle_consolidation_minutes` | `30` | how long a daemon is idle before it consolidates memory, 0 to 10,080; 0 never does |
| `[grants] default` | every capability the built-in tools use | what a turn may do when no `--allow` says; `[]` grants none. A file naming `[grants]` that cannot be read stops every start rather than being set aside |
| `[grants] also`, `without` | none | capabilities a turn has beside those, and those it does not have whichever names them: one more or one fewer, with the rest as each version of oath has them |
| `[shell] history` | `1000` | prompts kept in the shell's history, 0 to 100,000 |
| `[shell] mouse`, `color`, `title`, `open_wait` | `true` | the full-screen client's mouse, colour and terminal title, and whether opening a file waits for the editor |
| `[shell] print_on_exit` | `false` | whether the full-screen client prints the conversation to the terminal's scrollback as it leaves; it always prints the `oath session show` line |
| `[shell] open` | `$VISUAL` or `$EDITOR` | how a file is opened from the shell, a program and its arguments, `{path}` and `{line}` filled in |
| `[shell] theme` | `"default"` | the full-screen client's theme, a built-in or one in `themes/` ([Themes](shell.md#themes)) |
| `[shell] color_depth` | `"auto"` | the colours the terminal takes, `16`, `256` or `truecolor`; `OATH_COLOR_DEPTH` says over it |
| `[shell] banner`, `animate` | `true` | a theme's welcome banner, and its spinner |
| `[shell] thinking` | `true` | whether both shells show what a model says as it works, and its thinking, to begin with; `:thinking` turns it ([The shell](shell.md#reading-the-transcript)) |
| `[shell.folder_themes]` | none | a theme for each folder and the folders in it, a folder absolute or under `~`, at most 256 |
| `[theme]` | none | a theme file's sections, applied over whichever theme is chosen |
| `[sandbox] toolchains` | none | folders shown read-only in every sandbox, `~/` or absolute, at most 16, an evaluation's runs among them ([Sandbox](sandbox.md)) |
| `[sandbox] path` | none | `PATH` entries inside those folders, before the system's |
| `[sandbox] cache` | `false` | one writable build cache for every sandbox, `~/.cache/oath/build-cache`; never an evaluation's, so each run starts from its case alone |
| `[sandbox] cache_environment` | six build tools' variables when `cache = true` | variables set to directories inside the cache |
| `[python] idle_minutes` | `30` | a kernel unused this long is saved and ended, then restored at its next use, 1 to 10,080 |
| `[python] max_kernels` | `4` | the most kernels a host runs at once, 1 to 64 |
| `[notify] bell` | `false` | ring the terminal's bell when a question arrives and when the session's main turn ends, never a child agent's ([The shell](shell.md)) |
| `[notify] command` | none | a program the daemon runs for each question and each end of a turn of the session's main agent, given `waiting` or `finished`, the session's short id and one line |
| `[search] by` | `"model"` | who searches the web for your agents: `model`, the one that answers where its provider searches, or a deployment named for `WEB_SEARCH`; `tavily` or `exa`, with a key of yours; `searxng`, a server of yours; or `off` ([Searching the web](web-search.md)) |
| `[search] credential` | the one made for the service | the binding in `credentials.toml` a service is called with, one with `search = "tavily"` |
| `[search] address`, `local_network` | none, `false` | where your SearXNG is, and whether that may be another machine of your network, by plain HTTP |
| `[search] searches` | `3` | how many searches a model may make for one question, 1 to 10 |
| `[search] country`, `region`, `city`, `timezone` | none | where you are, told to whoever searches, for what is found near you |
| `[browser] executable` | the first found | the browser your agents open pages in ([A browser](browser.md)): Chromium, Chrome, Brave, Edge or Vivaldi, or another made from Chromium, by where it is |
| `[browser] max` | `6` | the most that run at once, all your agents' together, 0 to 64; 0 gives them none |
| `[browser] idle_minutes` | `30` | one unused this long is ended, and its pages with it, 1 to 10,080 |
| `[browser] loads` | `true` | whether a page of a site you said yes to loads what it needs from others |
| `[turn] max_model_calls`, `max_tool_calls` | none | the most model calls, and tool calls, one turn makes before it stops, 1 to 1,000,000; without them a turn has no limit on either. A child agent's share is carved from what is left |
| `[turn] max_iterations_without_progress` | `8` | how many steps in a row may change nothing before a turn is stopped, 1 to 1,000. Halfway there, oath tells the model so, once, so it can change course before it is stopped |
| `[turn] max_running_minutes` | none | the most minutes one turn runs before it stops, 1 to 10,080: time it works, never time it waits on you, a sign-in, a process or a pause. Checked before each call, so a turn ends the call it is in |
| `[turn] max_cost` | none | the most dollars one turn and its workers may cost, `2.50`, by each deployment's `pricing`: a call that could pass what is left is held to it or not made. A deployment with no `pricing`, and a plan's, is not counted |
| `[turn] max_output_tokens` | none | the most tokens the models of one turn and its workers may write, 1 to 1,000,000,000. A Claude model is told, from 20,000 on, and ends its work in time |
| `[turn.unattended] max_cost`, `max_output_tokens` | none | as `[turn]`'s, for a turn nobody is known to watch; a lower `[turn]` value bounds it too |
| `[turn] max_waiting_minutes` | none | the most minutes a turn waits for a provider's limit to pass where no other deployment may answer, 0 to 43,200; 0 never waits. Unset, it waits as long as the provider says, and 15 minutes where it does not say; never past the turn's running time, which a wait counts against |
| `[turn.unattended] max_running_minutes` | `60` | as `[turn]`'s, for a turn nobody is known to watch; a lower `[turn]` value bounds it too |
| `[turn.unattended] max_model_calls`, `max_tool_calls` | `16`, `64` | the most model calls, and tool calls, a turn nobody is known to watch makes before it stops: one `oath session prompt` or `oath session resume` starts. A lower `[turn]` limit bounds it too |
| `[turn.unattended] max_iterations_without_progress` | `8` | as `[turn]`'s, for a turn nobody is known to watch; a value `[turn]` names bounds it too |
| `[turn] reasoning` | `"medium"` | how hard a turn asks its model to think, `off`, `minimal`, `low`, `medium`, `high`, `xhigh` or `max`; a model without the level is asked for the nearest one it has. A session's own level, set with `:reasoning` or `oath session reasoning`, is used over it |
| `[undo] enabled` | `true` | a restore point before each turn's work |
| `[undo] keep_turns`, `keep_days` | `50`, `30` | how many turns, and how many days, of restore points each session keeps |
| `[undo] keep_bytes`, `keep_present_bytes` | `"2GiB"`, `"4GiB"` | how much of a folder's past versions, and of its present content, restore points keep |
| `[undo] include`, `exclude` | none | globs of what Git ignores to keep anyway, and of what to leave out |
| `[[verify.required]] folder`, `checks` | none | for a folder, by its absolute path, and every folder within it, the commands a verifier must have run, and listed, before a `policy` answer publishes its pass without asking you; one to 64, each as the verifier would run it ([below](#required-checks)) |

A running daemon takes up a change at `oath config reload`
([above](#when-a-change-takes-effect)); your shell reads `[shell]` when it opens. A turn keeps the `[turn]`
limits it started with to its end, through a wait and a restart; a change
bounds the turns that start after it.

A turn stopped at a `[turn]` or `[turn.unattended]` limit says which one,
and its next prompt starts a turn of its own. The shell and your editor
start turns you watch; a headless command's turn is one nobody is known to
watch, so it has `[turn.unattended]`'s limits as well
([Headless use](headless.md)). Since a turn has no limit on its calls unless you
set one, it stops on its own only once its steps keep changing nothing;
otherwise Ctrl-C on an empty prompt, `:cancel`, or `oath session cancel`
stops it. Like `[grants]`, a file
naming `[turn]` that cannot be read stops every start rather than dropping
the limits it sets.

A reasoning level is how a model is asked, never which model is chosen:
`oath session show` and the shell's `:status` say the level a session's
turns ask for and where it comes from. `off` tells a model that reasons not
to; one that cannot turn its reasoning off is found by `oath model probe`,
and is then asked for the least it has. A profile's own `[inference]
reasoning` is a requirement instead: its agent is routed only to a model
with that level.

`oath model probe` asks a model each level oath can send its provider, and
records those it answered. OpenAI's Responses API, a key's or a ChatGPT
plan's, has all seven, `xhigh` and `max` among them, though not every model
takes every one: a model without `max` refuses it, its probe's
`reasoning.max` checks fail saying so, and a session asking for `max` is
asked for the nearest level the model has. oath asks Anthropic's Messages
API every level but `minimal`, each with adaptive thinking at the effort of
its name, `xhigh` and `max` among them; a Claude model that always thinks
refuses `off`, and a session asking for `off` is asked for the least level
it has. A Claude model that turns thinking off its own way, as Claude
Sonnet 5.5 does, names that way when it refuses oath's, and oath turns
thinking off that way from then on. oath asks a Gemini model every level but `max`; one that thinks has no `off`,
so a session asking for `off` is asked for the least level it has. oath asks a
compatible server every level. A deployment
probed before oath sent `xhigh` and `max` is asked for `high` in their
place until it is probed again.

On OpenAI's Responses API, a key's or a ChatGPT plan's, a model that
reasons hands back its reasoning, encrypted, with each tool call it makes;
on Anthropic's Messages API a Claude model that thinks hands back its
thinking, signed; and Google takes back a Gemini model's answer whole, its
thoughts signed in it. For the rest of that turn oath sends it back with the
call's result, so the model carries on from where it was rather than
reasoning again from the start, and on the Messages API the turn's results
then go as the API's own tool results rather than as text. It is kept in
memory for the turn alone, never written to disk, and sent only to the
deployment that gave it, or, for a Gemini model's, to another of Google's. So it does not outlive what holds it: a turn the
daemon continues after a restart, a call that falls back to another
deployment, and every new turn start their reasoning again from the
session's own record, which keeps the turn's messages, calls and results
but never the provider's reasoning. Anthropic binds thinking to everything before it,
so where something before it changed during the turn, a task's state
among them, oath asks Anthropic to drop that thinking rather than refuse
the call; `:verbose` shows each call's count of what was carried and what
the provider set aside. `oath model probe` checks that the provider takes
it back, as `tools.result.<level>.carried`. A model may
reason none for a call that needs no thought, which leaves nothing to
carry, so where the provider counted no reasoning the check is asked again
a level up, named for the level it ends at, and says which levels it
passed. Where it fails because the model left nothing to carry, the check
says why: the answer held no reasoning (and how much its provider counted;
reasoning counted but not given back is the provider keeping it), its
reasoning came without its encrypted form, it was not right before the
call, or the server refused it.

### Required checks

A child agent's changes reach your folder once a verifier has passed them
and they are published. A `policy` answer publishes later passes without
asking you, but only those that rest on a command the verifier ran
([The sandbox](sandbox.md#asking-you-first)). `[[verify.required]]` names,
for a folder you work in, the commands such a pass must have run:

```toml
[[verify.required]]
folder = "/home/me/src/project"
checks = ["cargo test --workspace", "cargo clippy --workspace -- -D warnings"]
```

- `folder` is a folder you work in, by its absolute path. Its checks are
  required of a session working in it or in any folder within it, such as
  `oath` started in `project/crates/core` for an entry naming `project`,
  since a required check only adds to what is asked. It is compared with
  the session's folder as the system reads the path, links and `..`
  included; a folder that does not exist yet is compared as written.
- Each of `checks` is a command written as the verifier would run it: its
  program and arguments separated by spaces, or the script it gives a shell.
  A pass has run one only where the verifier's latest run of it, in its
  copy of your folder, exited 0, and the verifier listed it as a check by
  that command. A pass missing one is published only by an answer given
  for it, as a pass resting on nothing oath saw is.
- The verifier is told the folder's required checks, and to run and list
  each. Naming a check gives it nothing it was not granted.
- Your entries and the system's both apply: for one folder their checks are
  joined, and neither file can take away the other's. They apply whether or
  not you trust the folder, and a project's own files can never name them.
- A key `[verify]` does not read is refused, not ignored: a misspelt
  `checks` would drop every check it lists. A file naming `[verify]` that
  cannot be read, or with an entry that is not valid (a relative `folder`,
  an empty `checks`, a blank check), stops every start, since setting it
  aside would publish what you said must not be.

## `models.toml`

Yours and the system's: your deployments, and routing's preferences. `oath
setup` and `oath model add` write it. A file that cannot be read stops
every start.

A `[models.<name>]` entry says what a model can do: `family`, `version`,
`context_limit` and `output_limit` (tokens, required but of a model that takes
`AUDIO` alone), and as the provider
documents them `modalities` (`TEXT`, `IMAGE`, `DOCUMENT` for a PDF given as
itself, `AUDIO`, `VIDEO`), `tools`,
`structured_output`, `reasoning`, `lifecycle`, `quality`,
`provider_agnostic_name`, `image_long_edge` and `after_refusal`. Nothing is
assumed: a capability not declared is not used.

`after_refusal` names another `[models.<name>]` entry, which answers instead
where this model declines: once, for the rest of the task, and told to you.
Without it a refusal ends the turn. What a provider's policy blocked is
never sent to another model, whatever this says.

`image_long_edge` is the longest side, in pixels, the model reads an image
at, a whole number from 1 to 8000. An image larger than that is scaled down
to it before it is sent, its shape kept, so you do not pay to send pixels
the model never reads, unless the smaller copy would take more bytes than
the image itself (a lossy WebP is copied as a PNG), when the image is sent
as it is and the provider scales it; a smaller one is sent as it is. `oath
setup` and `oath model add` fill it in for the models whose providers
publish one. Without it, an image is scaled only where the provider would
otherwise refuse it: Anthropic's, past 3000 pixels a side, in a request of
more than 20 images. An image oath cannot read is left out, and the model
is told it was, and why. So is an image the provider would refuse unscaled
when its scaled copy is still too large to send, past 3 MiB, or would take
the images of one request past 16 MiB. oath never decodes an image whose
decoding would take more memory than it allows one image, nor a lossless
WebP, nor a lossy one whose transparency is stored losslessly, as libwebp
stores it unless told otherwise: such an image is sent as it is, for the
provider to scale, unless the provider would refuse it unscaled, when it is
left out.

A `[deployments.<name>]` entry says where a model is served: `model` (the
model entry's name), `provider` (`anthropic`, `openai`, `google` or
`openai_compatible`), `provider_model` (the provider's own name for it),
and as needed `endpoint` (HTTPS, or plain HTTP to this machine), `credential`
(a binding in `credentials.toml`), `local_network` (plain HTTP to a server
on this host's network), `context_limit` (narrower than the model's),
`pricing` (below), `slots`, `region`, `service_tier`, `policy_tags`,
`workloads`, `tools`, `structured_output`, `reasoning`, `timeout_seconds`,
`first_event_seconds`, `stall_seconds`, `prompt_cache`, `connection`, `thinking_shown`,
`speed`, `inference_geo`, `verbosity`, `reasoning_mode`, `headers` and `identify`
([Models through a cloud](clouds.md#a-key-several-people-use)), `workspace`, which
Claude Platform on AWS asks, and `request`, fields every request to a server of
your own carries ([Models on your own machine](local-models.md)).

`workloads` is what a deployment is for; one that names none serves every
agent. `AGENT_FOREGROUND` is the conversation, `AGENT_SUBTASK` the workers it
hands tasks to, `VERIFICATION` a worker that checks another's change, and
`MEMORY_EXTRACTION` and `MEMORY_CONSOLIDATION` what turns a session into memory,
which only a deployment that names them is sent, as is `TRANSCRIPTION`, writing
down what is said in a recording for a model that hears nothing
([Files](files.md)), and `WEB_SEARCH`, searching the web for the others
([Searching the web](web-search.md)). So a conversation on one
provider can have its workers on another: name `AGENT_SUBTASK` on the workers'
deployment and nothing else, and every worker goes there while it can serve
them, and where the conversation does when it cannot. A worker's model must
hold its answer to a schema (`structured_output`).

`prompt_cache` is how long Anthropic or OpenAI is asked to keep what your
turns begin with, the policy, the tools and the project's instructions, so
that it is read at a fraction of its price rather than sent again. `auto`, the
default, keeps it an hour at Anthropic in a turn you watch, since you may take
longer than five minutes to answer, and as long as the provider does by
default otherwise; `long` always asks for the longest (an hour at Anthropic,
twelve at OpenAI), which costs more to write; `short` never does; and `off`
marks nothing to be kept. Google keeps a prompt by itself, and takes no such
setting.

`connection` is how a turn's calls to OpenAI are made. `auto`, the default, keeps
one connection for each turn at OpenAI's own addresses, whose server remembers the
last answer it gave there, so that each call says only what is new: a turn of many
steps is sooner done, and nothing is kept once it ends or waits. Where no
connection can be had, or one is lost, the calls go as a request each for ten
minutes. `http` always sends them so, for a network that breaks such connections,
and `websocket` keeps one wherever the deployment's `endpoint` is.

`speed` is how fast Anthropic, OpenAI or Google serves it: the same model and the
same answer, sooner and at more. `fast` costs about twice the price, and OpenAI's
`ultrafast` up to six times it, and each call is counted at what the provider says
served it. `:speed` sets it for a session, over the deployment's own. A faster
speed has a limit of its own: at it the call is made at the ordinary speed at
once, and those after it for five minutes or as long as the provider says, and
you are told. `region` and `service_tier` are for your records and change no
request.

A call nobody waits for, the memory curator's and an evaluation's unless it is run
with `--measured` or `--now`, is asked for at half the price where OpenAI or Google sells the
model so (`flex`): it is answered as they have room, and after some minutes
without any is made as an ordinary call. A `speed` you name, `standard` too, has
none asked for so.

`inference_geo` is where Anthropic runs a deployment's calls: `us` for the United
States alone, at a tenth more, or `global`. A call it may not run there is
refused and not run elsewhere, and an answer that says it ran elsewhere is told
to you. OpenAI keeps work to a region by its `endpoint`.

`verbosity`, `low`, `medium` or `high`, is how many words an OpenAI model takes to
answer, and `reasoning_mode = "pro"` has one work harder on a hard task, for the
tokens that takes. What a model's server refuses is left out, and said once.

`thinking_shown` is what its provider is asked to show of a model as it works,
beside its answer. `auto`, the default, asks Anthropic for what a
Claude model writes for you between its steps, and, for a model that does not
tell that apart, for a summary of its thinking; and Google and OpenAI for a summary, OpenAI's with
what its model writes for you as it works, which comes unasked. `summaries`
asks for a summary of the thinking, `titles`, Anthropic's alone, for a line as
each part of it begins, and `off` for nothing. `updates` is `auto` without the
summary, and is for an `endpoint` that passes your calls on to Anthropic: what
another server sends is otherwise taken for thinking, and never kept. Anthropic gives one of them at
a time: with `auto` you do not see what a Claude model thinks, and with the
others what it writes between its steps comes shortened or mixed in with its
thinking, and is not kept. A summary is asked for only in a turn you watch.
OpenAI gives summaries only to an organization it has verified; oath asks
once, and goes on without them where it is refused. A server of your own sends
what it sends.

`pricing` is what a million tokens cost: `input` and `output`, and where they
are priced apart `cached_input`, `cache_write`, `lasting_cache_write` (a write
kept for longer, above) and `reasoning`; and `effective_from`, a date. Some models cost more once a prompt is long, every
token of it: `long_over` is that length in tokens, and `long_input`,
`long_output`, `long_cached_input`, `long_cache_write` and
`long_lasting_cache_write` the prices past it. A model that writes down what is
said may be charged by the `minute` of sound instead. `search` is what a thousand
searches of the web cost, $10 unless you say.
You are told before a call passes it. `oath setup` fills in what the provider
listed on the day it says, for a deployment on a key at the provider's own
address; change it if you pay another price. Without `pricing` a turn is "not
priced", and a ceiling on cost cannot hold it. A call its provider says it
served faster, slower or in one region is priced as that. Google does not say what a call wrote to its
cache, so all it did not read there is counted as written, at `cache_write` where
you name one: a Gemini cost is up to a quarter too high, and never too low.

A Gemini model writes at most 65,536 tokens in one request. One declared to
write more goes on in further requests, each charged for what it is sent again,
and its answer is one. Google ends any request after 20 minutes: a model still
thinking then is stopped, and you are told to ask for less or to lower its level.

An answer that is still coming is not cut off for being long. It ends if it
does not begin within `first_event_seconds` (60, and for a server of yours as
long as the next), or says nothing for `stall_seconds` (300, and longer for an
OpenAI model asked to think hard, which says nothing while it does);
`timeout_seconds` is the longest a call may take however much it is answering:
unset, ten minutes for an answer sent whole, an hour for one that streams from
a provider, and no limit for one that streams from a server of yours.

`oath model probe <deployment>` checks what a deployment does against what
it declares; `oath model discover <deployment>` lists what its endpoint
serves.

## `credentials.toml`

Yours and the system's. A binding says where a credential is found, never
the credential itself.

| Binding | Keys |
| --- | --- |
| an API key | `deployment`, `keyring = { service = "oath", account = "<name>" }`, optionally `environment` as a fallback |
| a ChatGPT plan | `deployment`, `type = "SUBSCRIPTION"`, `account` (the one `oath model login --account` signed in) |
| Anthropic by a workload's identity | `deployment`, `type = "CLOUD_IDENTITY"`, `organization`, `rule`, optionally `service_account` and `workspace`, and one of `identity_token_file` and `identity_token_command` |
| OpenAI by a workload's identity | `deployment`, `type = "CLOUD_IDENTITY"`, `identity_provider`, `service_account`, and one of `identity_token_file` and `identity_token_command` |
| a model on Google Cloud, by Google's own credentials | `deployment`, `type = "CLOUD_IDENTITY"`, `google_credentials` (`default`, `machine` or a file's path), optionally `impersonate` and `identity_token_command` |
| a model on Amazon, each request signed | `deployment`, `type = "CLOUD_IDENTITY"`, `aws_credentials_command` |
| any of them by a program that prints access | `deployment`, `type = "CLOUD_IDENTITY"`, `access_token_command` |
| a remote MCP server's sign-in | `integration`, `type = "OAUTH"`, optionally `issuer`, `client_id`, `redirect_port`, `scopes` |
| a credential for a process | `process = true` and `reveal = true`, or `destinations` with `inject` (`bearer`, `basic` with `username`, or `header` with `header`) |

A key is read from its keyring entry, then from
`~/.local/state/oath/keys/<name>.key`, then from its environment variable.
Each binding is for the one deployment it names. When `oath model add`
uses a key you already gave, the new deployment's binding names the same
keyring entry as the first, so a keyring holds the key once and `oath model
key set` on either binding changes it for both; with no keyring, each
binding's protected file holds its own copy.

A command is a list, a program and its arguments, never a shell's line:
`access_token_command = ["ant", "auth", "print-credentials",
"--access-token"]`. `environment_kept` lists the variables it is given
beside the few oath always passes on. [Anthropic with no API
key](anthropic-without-a-key.md) and [Models through a cloud](clouds.md) say how
to set each up and what oath does with it.

## `harness.toml` and `eval.toml`

Yours and the system's. `harness.toml` tunes how the agent's context is put
together: a `version` above the one beneath it, and any of `[ranking]`,
`[recall]`, `[context]` and `[tools]`, each whole; unknown keys are refused
and a file that cannot be read is set aside with a warning. `oath eval
policy` shows what is in effect. `eval.toml` holds `[budget]`:
`monthly_micros`, what evaluation's own agents may spend in a month, and
`deployment`, the one they run on; and `[corpus] held_out`, an absolute
directory holding your own held-out cases under `heldout/`, which `oath
eval` reads beside the corpus it is given. Keep it outside any folder an
agent works in, so nothing it evaluates can read it: one within the
corpus, or within the folder the command runs in, is refused, and so is
one holding `search/`.

## Policy files

`policies/*.toml` in each layer, read in name order. Each `[[rule]]` has an
`effect` (`allow`, `deny` or `require_approval`) and a `capability` or a
`setting`, optionally a `priority` and `[rule.constraints]` (`max_bytes`,
`max_operations`, `read_only`, `rate_limit_per_minute`). A file may also
list `protected_paths`, globs an agent may never write, and
`secret_paths`, globs it may never read, beside the built-in list. An `allow`
in a file never answers a question oath asks by itself, such as a site or a
publish: your own answer does, for as long as you say (`once`, `task`,
`session` or `policy`). A project's file counts only once you trust the
folder, but its protected and secret paths count at once, since they only
restrict. A policy file that cannot be read stops the host rather than
half-loading.

The answers you give in the shell with `policy` are rules too, kept by the
host: `oath policy rules` lists every rule with where it came from, `oath
policy withdraw <rule>` takes one back, and `oath grant list` lists the live
grants held with your authority. `oath policy explain` says why a call is
decided as it is.

## Profiles, integrations and plugins

- `profiles/<name>.toml`: an agent profile, a role with a capability
  ceiling and instructions, never a model, and under `[inference]` what it
  needs of one: `reasoning`, `min_context_tokens`, `min_output_tokens`,
  `modalities`, `requires_tools`, `requires_structured_output`. A
  `root.toml` with a higher `version` than the built-in one is the main
  agent's. `oath profile list` lists them.
- `themes/<name>.toml`: a theme for the full-screen client, yours or the
  system's, never a project's. `oath theme list` lists them and `oath theme
  check` checks one ([Themes](shell.md#themes)).
- `integrations/<name>.toml`: an MCP server, run on this machine in a
  sandbox (`transport = "stdio"`, `command`, `network`, `local_network` for
  machines of your own network, as `["nas.local:5000"]`, `[env]` naming
  bindings) or reached over the network, a remote agent, or an agent program
  as a worker (`protocol = "program"`, yours or the system's, never a
  project's: [Agent programs](agent-programs.md)). `oath extension list` shows
  each, and what it can reach.
- `plugins/<name>/plugin.toml`: a runtime plugin's manifest, yours or the
  system's, never a project's. `plugins.toml` says where plugins' exporters
  send.

## Where everything else is

[Data](data.md) lists every directory oath writes. Nothing in them is
configuration you need to edit.
