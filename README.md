# oath-agent

A model-agnostic persistent agent runtime for development, research, automation,
and other long-horizon tool-using work.

The system is a typed cognitive runtime around replaceable language models. The
runtime owns state, authority, memory, context, tools, persistence,
orchestration, security, and execution; a model provides reasoning within it.

```text
Events       = what actually happened
Artifacts    = detailed evidence and bulky data
Current state= what exists right now
Memory       = what the system believes it has learned
Task state   = what the agent is trying to accomplish
Context      = what deserves model attention now
Capabilities = what an actor is authorized to affect
Model        = replaceable reasoning engine
```

## Status

**Complete**, restored work held and images scaled. An agent works one task in
one workspace, end to end and durably, under capabilities and a Linux sandbox;
a client reaches it over a socket without owning any of it; and a person
answers its questions, trusts its workspaces and writes its policy, as the user
the socket says they are. It keeps state in a persistent Python kernel,
remembers what a person tells it and what it learns, within the scope each
applies to, and works in a context compiled for each call: bounded, explained,
and compacted as a session grows, with nothing lost that the ledger holds. It
hands typed tasks to child agents, with less authority and a share of its
budget, several at once: a child that writes does so in its own overlay, and
what it changed reaches the workspace only as a change set a verifier child has
passed and a person has approved publishing. It uses the skills and MCP servers
a person has configured, shown a bounded catalog and selecting only what it
needs, each server and executable skill in a sandbox of its own with no more
authority than its caller's. It routes each call among the models and
deployments a person has configured, local or in the cloud, under policy that
can keep it on this host's network, and falls back when a route fails without
losing the session. A host killed at any point starts again from what it
recorded: it settles everything its predecessor left by what the store, the
files and the journals show, never sending an effect twice, says plainly when
an outcome cannot be known, and continues the interrupted task, when its host
was down for under an hour, without asking a person again what they had already
answered; after a longer outage the task waits for its person, told why. A
person runs plugins that export its trace without being able to stop or reach
past the host, works with it from an editor that speaks ACP, and lets it hand a
task to a remote agent over A2A, whose answer it keeps as that agent's claim
and never as fact. Its harness is measured as well as built: a corpus of cases
runs sealed or live in balanced pairs, each metric from what was recorded or
said to be unknown; experiments switch a subsystem off or try one bounded
change and are gated before a person promotes anything; an eval agent drafts
cases from the failures that recur in a person's own sessions, reading only
their metadata; and nothing it learns changes how it runs until that person
adopts it. And a person who pays for ChatGPT signs in with that account and
serves OpenAI deployments on their plan rather than per token, its tokens kept
where only they can read them, and a plan's limit never quietly moving the work
to a model billed per token. A person pauses a session, which stops its
spending and nothing else, archives it, forks it from its latest checkpoint
into a session of its own with fresh authority, or deletes it and everything it
held; and a turn waits, across a restart, on a background process or on the
person's answer to its question. Every process it runs, a command, a kernel, a
skill, an MCP server or a plugin, runs under a syscall filter in a cgroup of
its own with memory, task and CPU bounds, and a host's death leaves none
running; a process cannot change a nested repository or a path a policy
protects, and one it creates is set aside and recorded; and a process reaches
the network only through a gateway on the host, to the destinations it was
granted, holding a stand-in the gateway swaps for the real credential at that
credential's own destinations alone. Code in a session's kernel reaches memory,
history, child agents, extensions, change sets and its task through the same
tools and checks the model's own calls go through; a call from code that needs
a person's approval waits for their answer, and a person restarts a kernel,
sees what its code displays, shows the model an image of it when the model
asks, and adds the packages that code imports, which no agent can. A person
signs in to a remote MCP server whose authorization server it names, from a
terminal, the shell or an editor, and a call that needs the sign-in waits for
it and is sent once; an agent reads a server's resources and a person invokes
its prompts, each kept as the server's words; a server a person marks private
taints the task that reads from it, after which every send outward asks them; a
trusted folder's `AGENTS.md` directs the agent, and one an agent may have
changed waits for its person; a child is handed exactly the skills and tools
its delegation names; and a local server or a skill reaches only the
destinations and secrets it declared. The constraints a person set, the terms
they gave a task and what they refused when asked, stand above a trusted
folder's instruction files in every call of that task, and nothing an agent or
a repository writes reaches their standing; an instruction file is held back
only when an agent's patch wrote it, through any link; a call from code waits
for its person's sign-in as the model's does; an image from a source the person
marks private reaches only a model on this host's network; a client reads only
the artifacts of the sessions it attached; and what nothing references is
collected when a host starts. Files shaped like credentials are read only when
a person allows it and are masked in every sandbox; a socket in the folder, an
editor's settings and the host's own files are out of a process's reach; the
file tools act on exactly the path they authorized; and an approval shows what
a call sends, with no hidden character kept from the person. A tool redefined
after it was accepted, a project server's program changed since it was enabled,
and a different account at a remote server each ask the person again. An answer
cut off, an empty answer or a stalled stream is never taken for a finished one;
a command past its timeout keeps what it printed; and a person's earlier words
reach the model whole after a long session is condensed. An agent's edits to a
folder are undone with the conversation that made them, and redone.

And a person sets it up and works with it day to day. `oath setup` goes from
nothing to a verified answer the same way for an Anthropic key, an OpenAI key,
a ChatGPT plan or any OpenAI-compatible server, keeping a key in the keyring
or, with none, a file only they can read. Every command reaches a daemon
without a flag, starting one when none serves, and `oath daemon stop` leaves
every running turn to be continued rather than cancelled; the daemon logs to a
file the person can find and says when its configuration or its executable
changed under it. `oath` in a folder opens a full-screen client on that
folder's latest session, with its transcript, its input, the questions waiting
for an answer and a status bar saying what the turn is doing and what it has
cost. A provider's failure names the deployment, its host and the next step; a
configuration error names its file, line and key; `oath config show` says
where every value came from; and `oath doctor` checks the machine beside a
serving daemon. The person's toolchain is read-only in the sandbox with one
build cache; an idle kernel is ended and restored; a task whose host was down
for an hour waits for its person; the store is copied before each migration,
and backed up and restored by command; `just install` installs it, `oath
uninstall` removes everything it made, and a guide in plain words ships beside
it. Neovim reaches it through ACP, and Fresh runs the client as its agent.

Every task a restored backup brings back unfinished, running, interrupted or
waiting on what the restore ended, waits for its person, told the backup's time
and how to go on, however recently the backup was taken; a backup is never
taken of work still open on a folder, and an undo asked as a turn ends waits
for that turn's restore point. An image is scaled in process, by a pure-Rust
codec, to the size its model reads, within a bound on the memory its decoding
may hold; an image the host does not decode within that bound is sent as it is
where only the model's size asks for a copy, and withheld, saying why, only
where the provider's own limit requires one. A release carries the licence
texts of every crate compiled into it.

A milestone is complete only after two sweeps: an adversarial review whose
findings survive independent refutation, and a documentation adherence check:
`just conformance` for the mechanical half, reading for the judgment half..

What works today:

- typed domain identities, records, and the event envelope;
- a SQLite event ledger with WAL, migrations, and transactional current-state
  updates;
- a content-addressed artifact store with a catalog, compression, ranges, search,
  and a collection at every host start of what nothing references;
- the agent loop: context demand, deterministic route selection, final context
  compilation, model invocation, harness-action interpretation, and a durable
  event for every step;
- direct tools — `inspect.file`, `inspect.search`, `patch`, `exec` — behind a
  capability broker that decides from grants, policy rules and approvals, and
  refuses everything else;
- a Linux sandbox for every process the host runs, an `exec`, a background
  process, a kernel, a skill, a local MCP server or a plugin: bubblewrap
  namespaces, a syscall filter, a cgroup of its own with memory, task and CPU
  limits that a stop or a dead host's successor ends whole, a rebuilt
  environment, and a workspace mounted read-write, read-only or not at all
  according to the grants held, with every `.git` and `.oath` at any depth,
  and the paths a policy classifies, read-only, and one a process creates
  moved into a quarantine. No network unless a process is granted a
  destination, which it then reaches through the host's egress gateway alone;
  a secret reference gives a process a stand-in the gateway swaps for the
  credential at its destinations, or a value a person reveals to that
  process. No session works in a folder that is or holds the home or the
  host's directories. A host that cannot build the sandbox runs nothing;
- workspace isolation: one root per directory, snapshot and overlay views
  made as Git worktrees or copies, change sets with their content stored, and
  an all-or-nothing publish journal that a restarted host completes or undoes;
- policy files at the system, user and project layers, a project's allowing
  nothing until a person trusts its directory, and a call that needs approval
  waiting, holding no model slot, until a person answers it from a client
  the socket identifies as them;
- persistent Python: `python.execute` runs code in a session's kernel, an
  IPython namespace in the same sandbox `exec` uses, on a CPython that `uv`
  provisions and pins. Variables survive turns, restarts of the kernel and of
  the host; the `oath` SDK reaches files, processes and artifacts through the
  same capability checks the direct tools use, each call recorded as an
  operation; long-running processes are started, read, written to and stopped
  as direct tools or from Python. The design adds `oath.memory`,
  `oath.history`, `oath.agents`, `oath.integrations`, `oath.workspace` and
  `oath.task`: each method the direct tool it names, taking that tool's
  arguments and answering a typed record, a selected MCP tool called by a
  proxy, a group of children, proposals from code that cite what the code read
  and stay proposals, and handles to memories, children, tasks and change sets
  that survive a kernel's restart where the host validates them; and `oath
  python restart` restarts a session's kernel at its person's asking,
  interrupting what runs in it and saving its namespace for the next, or with
  `--clean` setting the namespace aside so the next kernel starts empty, the
  processes its code started going on; and what code displays, with `display()`
  or an object's rich representations, an image, HTML, Markdown, JSON or text,
  kept as artifacts, recorded as each display is made and shown to clients: an
  editor sees an image in the tool call, the shell a line with the display's
  text form, the model a line per display, and `artifact.get` reads the bytes
  of an artifact its connection's sessions name in bounded slices; and a call
  from Python that needs a person's approval asks them and waits for the answer
  inside its execution, the time not counted against its timeout, while a
  command-line host says it waits and how to answer from another terminal, and
  a join from Python and `ProcessHandle.wait()` wait there too, the children
  running meanwhile; and `artifact.view` shows the model one image of its
  session, a plot its code displayed among them, once, beside the call's
  result, where its model takes images: a PNG, JPEG, GIF or WebP whose bytes
  are what they claim, sent by each live adapter as its provider documents an
  image, and refused, saying why, for anything else; and `oath python add`, at
  a person's terminal alone, gives every kernel working in a folder the
  packages they choose, a plotting library among them: `uv` locks them by hash
  against the runtime and installs them as wheels into an environment of their
  own, which each kernel sees read-only after the runtime's packages, so none
  can stand in for `oath` or IPython, and no agent, tool or repository file can
  add one;
- native memory: a person remembers, corrects, pins and forgets by command or
  by saying "remember" in chat, and is asked where a memory applies when they
  do not say; what an agent proposes is its inference, kept as a shadow item
  until a curator decides it: deterministic rules, and optionally a configured
  model that never decides past them. Each memory is scoped to a person, a
  project, a task or a session; recall shows a model what applies there,
  ranked, labelled with its standing and recorded, by exact and full-text
  match and, where an embedding source is configured, by meaning. A closed or
  idle session is consolidated into an episode. Every change is an event;
  forgetting purges the words and keeps the record;
- context compiler v2: optional material is spent from a recorded cap rather
  than filling whatever window a route offers, and every fragment a manifest
  keeps or leaves out says its class, its rank and why. A tool result is
  carried into later turns as a gist of its whole output, a failure deep in a
  log included, and one read from a file that has since changed only as a
  pointer saying so. A long session is compacted into checkpoints assembled
  from its records, with no model, that name what to page back in; the agent
  pages its own history back in with `history.search`, `history.read` and
  `history.event`, under a `history.read` grant; and a person asks why a
  context held what it did, and lists and reads their memory, with
  `oath context` and `oath memory list` and `show`;
- child agents: `agents.delegate` admits a read-only `explorer` child with its
  own task contract, a budget carved from the delegating turn, grants derived
  from the parent's delegable ones and never beyond its profile's ceiling, and
  a snapshot of the workspace. The parent waits for it durably with
  `agents.join`; the child works from its contract and its own past alone,
  never its parent's conversation; its approvals go to the person; and it
  returns a structured result the host records, with findings whose evidence
  is checked against the ledger. Cancelling the parent cancels the child, a
  child its host stopped running is recorded as lost, and a person inspects
  or cancels a child with `oath agent show` and `cancel`;
- write-isolated children and orchestration: an `implementer` child writes,
  builds and tests in its own overlay, with what writes or runs delegated over
  that view alone, and hands back a change set, Git-ignored build output left
  out; a `verifier` child checks it in an ephemeral copy of the workspace with
  it applied and gives a verdict, its pass pinned to the workspace as it
  verified it. `changeset.publish`, or a person's `oath changeset publish`,
  publishes only a change set a verifier passed onto the workspace it passed
  it for, after the person approves, through directory handles under a lock
  per workspace. Up to three children run at once, the rest queued, sharing
  what their parent's turn has left; a delegation hands its ended children's
  results and change sets on, showing as much of a sibling's reasoning as it
  asks and a verifier none; a parent and its children message each other, a
  child's question waking its parent while its siblings pause; and a join
  over many children shows each in a line;
- skills and MCP: the root agent sees one bounded catalog of the declarative
  skills and MCP servers configured for the system, the person and a trusted
  project; it searches tools with `integrations.search_tools`, selects them
  with `integrations.use`, each offered with the call rather than written into
  its context, and takes up a skill with `skills.activate`, its directory
  mounted read-only for the agent's processes. A remote server is reached over
  streamable HTTP with a stored credential only the gateway uses; a local one
  runs over stdio in a sandbox of its own with no network. Each MCP tool is a
  read or a write as a person classified it, asked about first unless they
  have answered for it, and a call cut off after it was sent is recorded
  `UNKNOWN`. An executable skill, installed only by a person's
  `oath extension install` into an environment of its own, runs in its own
  sandbox with its caller's grants within its ceiling, as a direct tool or
  from the kernel. A project's code takes part only once a person enables it,
  with `oath extension enable`, at the digest they were shown. The design adds
  a remote server's sign-in by OAuth (`oath extension login`, or from the shell
  or an editor through the daemon), its session's tokens kept where only its
  person can read them and renewed without them, a call that needs the sign-in
  held until it is given or declined; a server's resources, read with
  `integrations.read_resource`, and its prompts, invoked by a person alone;
  `data = "private"`, whose reads taint their task so each later write,
  delegation or network grant is asked of the person; a folder's `AGENTS.md`
  compiled at the project's standing once the folder is trusted; skills and MCP
  tools handed to a child by name; and `network` and `env` declared by a local
  server or a skill, granted at each launch;
- usage readiness: `oath setup`, one flow for an Anthropic key, a ChatGPT plan,
  an OpenAI key and an OpenAI-compatible server, by answers in one order or
  every answer a flag, drafting the model's limits from a dated catalog of
  well-known models and the endpoint's own listing, writing the person's
  `models.toml` and `credentials.toml` only after showing the difference, never
  over a file it cannot read and never a project's, and probing the deployment
  to a shown answer; a key kept in the keyring, or with no keyring reachable in
  a protected file, `oath model key status` saying where each was found; `oath
  model discover` and `add`; provider failures that name the deployment, the
  endpoint's host, a class and the next step, a missing model and a refused
  payment falling back and holding the deployment out, and a turn's ending
  naming every attempt; a stable prompt prefix and the Messages API's cache
  marks. A command that runs a session's work goes through a serving daemon
  with no flag and starts one where none serves, from the installed binary with
  a fixed environment or through the user service `oath daemon install-service`
  writes; `oath daemon stop` interrupts each running turn for the next start to
  continue; `--in-process` keeps a command in its own process. The daemon logs
  to a rotated file in the state directory, never its output, holding no
  credential, `oath daemon log` showing it, and says in `oath status` and to
  every attached client when a file it read or its executable changed, its
  sandboxes binding the build it started from. `oath doctor` runs beside a
  serving daemon, checking bubblewrap, user namespaces, cgroups, `prlimit`,
  `uv`, the keyring, the socket's path and, when asked, each deployment, each
  finding with its fix, its `--json --redact` report holding no folder and no
  credential. `oath` in a folder opens the full-screen client on the folder's
  latest active session, or starts one at the first prompt; `last` and a short
  id name a session. The client has a transcript that scrolls, is searched and
  copies a message, an input box that edits several lines, takes a paste whole
  and keeps its history, `$VISUAL` for a long prompt, a changed file opened at
  its line, a panel where each approval is answered with its reach stated
  first, and a status bar with the turn's state, the model it runs on, the
  session's usage and cost and the context's fill; F1 lists every key and
  command from one table; it gives the terminal back however it leaves, its
  transcript in the scrollback; and input that is not a terminal gets the line
  shell. Every client says why a turn ended and what it used, and a notifier
  the person names fires once per question and per end of a turn of the
  session's main agent. Configuration errors name the file, line, column and
  key, never a value; `oath config show`, `paths` and `validate` give every
  file looked for, every value with the layer that set it and every directory;
  daily settings, the embedding source, the curator, the default grants, the
  toolchain, the kernels' bounds, the notifier and the client's own, live in
  `config.toml` and never a project's. `oath policy rules`, `oath policy
  withdraw` and `oath grant list` show and withdraw standing answers, and
  evaluation cases count the questions a daily task asks. Folders a person
  lists are bound read-only into each sandbox with one writable build cache, a
  secret inside them masked; an idle kernel is saved and ended after 30 minutes
  and restored at its next use, at most four live; a task whose host was down
  for an hour or more waits for its person, told why. The store is copied
  before each migration; `oath backup` and `oath restore` take and put back the
  data directory, credentials only when asked. `just install` installs `oath`;
  `oath uninstall --dry-run` lists exactly what `oath uninstall` removes; a tag
  builds a release binary with its checksum; `guide/` and `examples/` ship,
  every example read by the host's own reader; each kind of ending has its exit
  code, `--json` ends in a result with its usage, and `--no-wait` ends a
  command whose turn waits on a person. In an editor, Neovim launches `oath
  acp` as its ACP plugins do, a failed turn's reason and a cancel's outcome
  reach it, and a session whose folder is gone loads read only; Fresh's
  orchestrator runs the full-screen client as its agent and resumes the
  folder's session;
- undo of the main agent's edits: a restore point for each span of a root
  turn's work in its folder, taken through the folder's handles before the
  span's first operation and closed when the turn waits or ends, storing only
  what changed since the folder's last scan in a restore store of its own; what
  Git ignores kept within the set bounds, a large ignored directory, a
  `.toolstate/` among them, named as left out with the `[undo] include` line
  that keeps it, and a folder in no repository kept whole within its bounds;
  each change booked to who could have made it, the session's file tools,
  commands, kernel, local servers and skills, its publish, the person, another
  session or no one. `oath session undo` undoes a turn and every later one,
  `--before` restores to before a chosen turn, its own or one it inherited, and
  `oath session redo` undoes an undo; each prints its plan first, every path
  with what it would do and why, what reached beyond the folder and cannot be
  undone, what the archive ends and who else works there, and is made only at
  that plan's digest, with `--yes` or a yes at the terminal. The folder is put
  back through its handles, all or nothing against a host killed at any point,
  never over a file someone other than the session's agent changed unless the
  person names it, and the conversation goes back with it: the session
  continues in a fork from the checkpoint before the earliest undone turn, the
  original archived, its processes and kernel ended, no model called and
  nothing learned of the undone turns. `oath session restore-points` lists a
  session's turns, what each changed and how far back undo reaches; the shell's
  `:undo`, `:redo` and `:restore` and an editor's `/undo` and `/redo` offer the
  same, following the session the conversation continues in; restore points are
  kept for each session's latest 50 turns and 30 days within a folder's 2 GiB
  of past versions; and `oath doctor` says what they hold and leave out, and
  any restore a host left unsettled;
- security and correctness hardening: one resolver for every workspace path,
  walking from the folder's handle and never following a link out of it, and
  bounded walkers for the host's scans; secret-looking files, a `.git/config`
  holding a credential among them, a protected class for reading, asked before
  a tool reads one and masked in every sandbox mount; sockets and FIFOs in a
  mounted folder masked, and Landlock's socket restriction applied where the
  kernel offers it; `.vscode`, `.idea` and the other editor settings protected;
  a wildcard grant on a public suffix refused; an approval showing what its
  call sends, every hidden character made visible; a tool's definition accepted
  by digest and asked again when it changes, its schema bounded and secrets
  screened from what a call sends; a different account at a remote server
  resetting what the person approved for it, the sign-in's `iss` and hosts
  checked; a project server run from copies of the files its digest covers; an
  instruction file shown with its difference before `oath instructions accept`
  takes it at that digest; an answer cut off or empty continued once and then
  failed, a stalled stream ended by its own bounds, and a local server's silent
  truncation caught; a command's output kept past its timeout; an earlier
  execution's threads kept to their own execution; and a person's earlier words
  compiled whole after compaction;
- A person's constraints, the terms they gave a task and what they refused when
  asked, compiled as a fragment of their own above a trusted folder's
  instruction files and below their current words, each constraint's origin
  recorded by the host at the act that made it, so no text an agent, a tool or
  a repository writes can reach that standing; each patch's dispatch mark
  naming the file every write reached through the folder's links, so an
  instruction file is held back only when an agent's patch wrote it; a call
  from Python that needs a sign-in waiting inside its execution, the wait not
  counted against its timeout, sent once after the person signs in or raising
  `oath.SignInDeclined` when they decline; what the host stores from a source
  marked `data = "private"` classed `SENSITIVE`, its images shown by
  `artifact.view` and routed, at every fallback step and whatever a pin says,
  only to a model this host reaches on its own network; `artifact.get`
  answering only for an artifact a session the connection attached names, any
  other as one never held; and at every host start, after recovery, the
  artifacts nothing references, past a day's grace and never one pinned,
  removed record and blob, with `oath doctor` saying first what a start would
  remove;
- multi-provider routing: models and deployments declared in `models.toml`,
  each recorded by name, a provider's key bound to its deployment in
  `credentials.toml`; one router for every agent and the memory curator,
  scoring each candidate by its configured quality, cost and observed latency,
  preferring a local one within a margin, and recording every candidate it
  excluded and why. Each agent holds its route for its task in a recorded
  lease; each host watches its deployments' health, and a failed call is
  retried and then falls back order, never past a person's pin or policy, while
  a refusal ends the turn rather than shopping for another model and an
  overflowing context is compacted from the records before any larger model is
  tried. Policy settings deny the cloud or a provider, and with the cloud
  denied every call is confined to this host's network, a deployment placed
  where its connections actually go. A verifier prefers a model family other
  than its implementer's. A person pins a session to a model or a provider with
  `oath session pin`, and sets how hard its turns think with `[turn]
  reasoning`, `medium` unless they say otherwise, or for one session with
  `:reasoning` or `oath session reasoning`: a model without that level is asked
  for the nearest one it has, and the route decision records both, while a
  level an agent's profile states is a requirement. `oath model probe` runs the
  provider contract suite against a deployment and records what it found;
- recovery hardening: every effect is marked dispatched in a commit of its
  own just before it leaves the host, and a store durable at every commit.
  At every start, before it serves, a host ends a turn it finds running
  `INTERRUPTED` and settles each operation that turn left by how far it got:
  never marked, `CANCELLED`; marked, by what its strategy can read, a patch's
  files, a publish's journal, a record in the store, a process's record, and
  otherwise `UNKNOWN`, never retried. A person sees each `UNKNOWN` named by
  its tool and target and alone settles it, with `oath operation list` and
  `resolve`. The interrupted task continues in a new turn, by a daemon on its
  own below three interruptions in a row and within an hour of its host's
  last sign of life, or at a person's `session resume`, its model told what
  stopped and what each call came to. Stored grants are swept at start and
  while a daemon serves, a clean ending ends its own, and an answer given once
  is held for its call, spent when that call is sent and kept for the
  continuing turn when a host's death stopped the call first. A parent restarts
  a lost child with `agents.restart`, as a new task that continues the lost
  one. `oath doctor` looks at a store as its last host left it, without
  recovering or migrating, reports each defect and what recovery would do, and
  with `--repair` runs that recovery and rebuilds memory's index. The fault
  injection matrix kills the real binary at named points, compiled in only for
  tests, and checks every row's declared outcome;
- runtime plugins and interop: a person installs a telemetry exporter and
  enables it at its digest and at `METADATA` or `SAFE` visibility, and the
  daemon runs it in a sandboxed process of its own, with no network and no
  workspace, over JSON-RPC; a crash, a hang or a malformed answer is the
  plugin's, recorded, and it is launched again. Its trace is given to it at
  least once from a watermark over the ledger, and the host sends what it
  renders to the destination `plugins.toml` names, holding the credential
  itself. Answers stream to clients as the model writes them. `oath acp`
  lets an editor run sessions on the folder it is open on: prompts with the
  files it attaches, the answer as it streams, each tool call, a patch as a
  diff, each question answered once or for the task as the person, and the
  editor's MCP servers offered to its session; closing the editor leaves the
  session running. A person configures a remote agent, reads its card with
  `oath extension fetch` and enables it at the card's digest, and the root
  agent then delegates to it with `agents.delegate_remote`, asked about
  first: only the words and files it named are sent, its task followed by
  stream or by asking, its questions answered, cancelled when its time runs
  out, a send cut short recorded `UNKNOWN` and never repeated, and its result
  an `EXTERNAL_AGENT_ASSERTION` that no memory holds;
- working memory: each agent keeps tentative, private notes with
  `memory.note`, shown only in its own context, never evidence, screened for
  credentials before anything is recorded, and gone, words and all, when its
  task ends;
- an evaluation loop kept apart from a person's sessions, in an evaluation
  store of its own: a corpus of TOML cases in `tests/evals`, run by `oath eval`
  sealed from a printed seed or live against declared deployments, each run in
  a lab of its own; oracles from world state to a person's rubric and a
  blinded model judge; and memory, retrieval, context, tool, latency and
  duplicate-work metrics, each exact or unknown, never guessed;
- controlled experiments: a manifest sealed before any trial, each subsystem
  switched off in a lab and never in production, pairs from one seed in
  alternating order, the frozen candidate run once on a sealed held-out set,
  and release gates a person's promotion waits on; and routing regret over a
  run's other eligible routes, within a ceiling the person sets;
- `oath-bench`, nine runtime benchmarks recording their environment, compared
  dimension by dimension with the same environment's last result, and run as a
  smoke in CI;
- profiles and a harness policy of four typed, bounded tables, read from the
  system's and the person's files, a profile from a trusted project's too, and
  changed only when the person adopts or promotes a version;
- production trace mining by the daemon over metadata, an eval agent drafting
  cases from what recurs within a monthly budget, the person accepting each
  one; and a narrow proposer whose one bounded change passes the same gates;
- ChatGPT plan accounts: `oath model login` signs a person in through
  OpenAI's Sign in with ChatGPT in their browser, registering a client of the
  host's own for their account, checking the ID token against OpenAI's keys
  and that plan use was allowed, and keeping the account in the host's state
  directory where only their user can read it, its tokens in the keyring or a
  protected file and in no record. A deployment bound to the account in
  `credentials.toml` is served on the plan route, streamed, its tools offered
  in a namespace and nothing stored at OpenAI, its usage recorded as the
  plan's at no cost per token; access is renewed before it expires, by one
  process at a time. A plan's usage limit pauses it and tells the person
  where to manage usage, and the work falls back only to another plan or to a
  deployment that costs nothing, never to one billed per token; background
  work uses a plan only when the person names it for that job. `oath model
  logout` ends the session at OpenAI, `accounts` lists what is kept,
  `catalog` names the models a plan offers, and `import` takes an account
  signed in on another machine;
- the session lifecycle: `oath session pause` stops a session's model calls,
  the call or tool in flight finishing and its processes and kernel running
  on, durably until the person's `session resume`; `archive` ends what it
  holds and hides it from the listing while it stays inspectable, and
  `unarchive` restores what it was. A runtime checkpoint is written at each
  quiescent point, naming the task's state, its context checkpoint and its
  kernel's save at the cut, and a waiting turn resumes from it. `oath session
  fork` makes a new session from the latest checkpoint, its task copied from
  the cut, its history its parent's to the cut and none after, its grants
  made anew and no approval carried. `oath session delete --yes` removes a
  session's history, records, artifacts nothing else references, and its
  evaluation copies, forgets the memories only it evidenced, and leaves a
  tombstone `oath doctor` reads; `oath eval forget --session` forgets the
  evaluation copies alone. A turn waits with `process.wait` on a background
  process's end, and with `person.ask` on its person's answer, given with
  `oath session answer`, `question.answer` or the next prompt; a client's
  snapshot lists the session's running processes and pending questions;
- structured output for a task with a result schema: routes that can constrain
  output natively are preferred, others are used only where trusted policy
  permits fallback parsing, every value passes one host validation against JSON
  Schema Draft 2020-12, and a turn that finishes without a valid value fails;
- task contracts and execution state as two records, with model proposals
  validated before they touch either;
- a deterministic scripted model implementing the provider-neutral inference
  contract, and three live adapters: the Anthropic Messages API, OpenAI's
  Responses API with nothing stored at the provider, on a key or a ChatGPT
  plan, and any server speaking
  the Chat Completions wire format, assumed to do nothing it is not declared
  or found to. The operator declares each model's limits, and a key is read
  from the Secret Service keyring or an environment variable by the host at
  the moment of a call, never by the agent loop and never persisted. Plain
  HTTP reaches loopback, or this host's network for a deployment an operator
  flags as there;
- the client protocol schema with deterministic generation and a CI drift check;
- a daemon serving that protocol over a Unix socket, with a session registry,
  per-session workers, snapshot and replay, and a slow client that cannot stall
  the runtime;
- a terminal shell that attaches, watches, and prompts, full-screen on a
  terminal and a line at a time otherwise: closing it leaves the session
  running, and reopening it recaps what it missed;
- an `oath` binary with `version`, `schema`, `store`, `session`, `task`,
  `events`, `daemon`, `approval`, `policy`, `workspace`, `grant`, `memory`,
  `context`, `agent`, `changeset`, `model`, `operation`, `doctor`, `python`,
  `extension`, `acp`, `eval`, `profile`, `status`, `instructions`, `config`,
  `sandbox`, `setup`, `backup`, `restore` and `uninstall` subcommands,
  running each session through the daemon, started when needed, or in
  process when asked.

What deliberately does not exist yet: a way to give a task constraints from
a client or to withdraw one; MCP resource subscriptions, argument
completion and sampling, and taint from file reads, memory or a kernel;
credential pools and
quotas, providers beyond the three, a local inference server the harness
manages, and learned routing; workers in processes of their own with
heartbeats, processes that outlive their host, a tool a person declares safe
to query or retry, and a file system shim for store faults; rewinding a
session to an earlier point but by undoing its turns, forking its workspace
or its memory as of a cut, or with another model to compare, waits on a time or an outside event, a pause
that stops processes, and deleting one turn, one event or by age; plugin
interfaces other than the telemetry exporter, push notifications from a
remote agent, and the editor's own file and terminal methods; measured capability scores a person
adopts into routing, graph retrieval, and resuming an interrupted experiment;
learned retrieval, learned routing and automatic profile refinement, which
places after the evaluation loop; and subscription accounts for Anthropic,
exporting a ChatGPT account to another host, and signing in to ChatGPT from an
editor rather than a terminal. Undo does not put back what reached beyond the
folder (a network call, an MCP call, a remote task), a file's times, owner,
extended attributes or access lists, a file over 64 MiB or a secret path's
content, or what a large ignored directory held; it cannot undo an older turn
while keeping a newer one, undo inside a child's view, or be asked by the model
of its own turn; and a session line is deleted one session at a time, newest
first. Usage readiness stops at the local machine: no container or remote host,
a release binary for x86_64 Linux alone, no self-update, and no installer but
`cargo install`; a scaled image too large for its request is withheld rather
than encoded again at a lower quality, and a lossless WebP is never decoded; a
fatigue case that reads an issue through an MCP server waits on an evaluation
lab that can hold an integration; the editor adapter does not show a changed
configuration or a held task; and what Fresh's documentation does not say about
a command of one's own, its environment and its signals, is reported in
`guide/editor.md` rather than guessed..

## Using oath

[`guide/`](guide/README.md) is the person's guide, in plain words:

```console
$ just install          # oath into ~/.local/bin, then what this machine lacks
$ oath setup            # a model: an Anthropic key, a ChatGPT plan, an OpenAI key or a compatible server
$ cd ~/some/project && oath
```

It covers [installing](guide/install.md) and
[uninstalling](guide/data.md#uninstall), the [first run](guide/first-run.md),
[every configuration file](guide/configuration.md), [the shell](guide/shell.md),
[your editor](guide/editor.md), [the sandbox](guide/sandbox.md),
[where data lives](guide/data.md), [headless use](guide/headless.md) with its
exit codes and JSON lines, and [troubleshooting](guide/troubleshooting.md).
[`examples/`](examples/README.md) holds a commented example of each file the
host reads, which a test reads with the host's own reader. A tag `v<version>`
the maintainer pushes builds a release binary for x86_64 Linux with its
checksum and provenance (`.github/workflows/release.yml`).

## Building

Requires the toolchain pinned in `rust-toolchain.toml`, and on Linux,
bubblewrap (`bwrap`) and `prlimit` for the sandbox that `exec` runs in, cgroup
v2 with a delegated subtree, which a systemd user manager gives a host, and
`uv` in a system directory (`/usr/bin`, `/usr/local/bin` or `/bin`) to
provision the managed Python runtime. Nothing else: no Node, no system Python,
no system SQLite. Without bubblewrap everything builds, every process is
refused rather than run unconfined, and the sandbox's adversarial tests fail
rather than skip; without `uv` the binary runs, and Python and its tests fail
rather than skip. `oath python install` provisions the runtime once, with
network access, `oath extension install` makes an executable skill's
environment the same way, and `oath python add` a folder's packages for its
kernels, from an index or a directory of wheels a person names with `--wheels`;
nothing installs anything at build time. Memory needs nothing more. Recall by
meaning is optional: an OpenAI-compatible embedding endpoint, or a local model
that `oath memory install-embedder` fetches once and checks against pinned
digests.

The tests run under [cargo-nextest](https://nexte.st), as CI runs them: every
test binary at once, each test in a process of its own. It runs no doctests,
which `cargo test` does:

```console
$ cargo build --workspace
$ cargo nextest run --workspace
$ cargo test --workspace --doc
$ cargo run -p oath-cli -- version
```

`cargo test --workspace` runs the same tests, one binary at a time.

The fault injection matrix needs the named failpoints compiled in, and
signing in to a ChatGPT account a fake issuer the binary can be pointed at,
which only a test build asks for, so neither runs without its feature
(`fault-injection` implies `test-issuer`):

```console
$ cargo nextest run -p oath-cli --features fault-injection --test fault_matrix --test plan_accounts --test uninstall
```

The file tools' and the host's walkers' races, a link swapped in at the
exact moment between a resolution or a listing and its use, are made at
failpoints too:

```console
$ cargo nextest run -p oath-execution --features fault-injection --test handle_races
$ cargo nextest run -p oath-runtime --features fault-injection --test handle_races
```

So is the order in which the artifact store makes a blob durable before
the record that names it:

```console
$ cargo nextest run -p oath-store --features fault-injection --test artifact_durability
```

`just check` runs everything CI runs.

## Milestone records

- Restored work held and images scaled: a restore holding every task it brings
  back for its person, a waiting turn among them, and cutting the dead host's
  record; a backup refused while work on a folder is open; an undo waiting for
  its turn's restore point; images scaled to the model's size within a decode
  bound that holds, a lossless WebP and an image past the bound sent as they
  are; the licence files and a release's third-party notices; and what its
  sweeps found.
- Usage readiness: `oath setup` and a first turn per provider, `oath config
  show` and `oath doctor`, the full-screen client and its keys, a daemon
  started on demand and stopped by `oath daemon stop`, `oath backup` and
  `restore`, `just install` and `oath uninstall`, `oath acp` in Neovim and
  `oath` inside Fresh, `--json`, `--no-wait` and the exit codes, long sessions
  benchmarked, and what its sweep found.
- Undo of the main agent's edits: a restore point before each turn, a turn
  undone with its conversation and redone, what a restore leaves and cannot
  undo shown first, a restore a killed host left settled at its next start,
  retention, the commands, the shell and the editor, and what its sweep found.
- Security and correctness hardening: the file tools acting on what they
  authorized, secret-looking files, sockets and editor settings, approvals that
  hide nothing, tool definitions and project programs held to what was
  accepted, a server's account, cut-off and stalled answers, output kept past a
  timeout, a person's earlier words, and what its sweep found.
- A person's constraints above a trusted project's files, a patch's resolved
  target, a call from code waiting for its sign-in, sensitive images kept on
  the host, `artifact.get` scoped to attached sessions, unreferenced artifacts
  collected at start, `AGENTS.md` trimmed, and what its sweep found.
- Extensions and MCP: a remote server's sign-in by OAuth and a call held for
  it, resources and prompts, private-data taint, project instructions, what a
  child is handed, declared network and secrets for local servers and skills,
  and what its sweep found.
- The Python SDK and kernel: the six modules and their parity with the direct
  tools, handles and restoring them, a person's restart, display data, waiting
  inside an execution, an image on request, packages a person adds, and what
  its sweep found.
- Sandbox completion: the trampoline, cgroups and the syscall filter for every
  sandboxed process, a dead host's sandboxes, folders and protected paths,
  per-process grants and secret references, the egress gateway and its
  stand-ins, and what its sweep found.
- The session lifecycle: pause and archive, the waits on a process and on the
  person, runtime checkpoints, forks and their lineage, deletion and its
  tombstone, the sandbox dropped while it is built, and what its sweep found.
- ChatGPT plan accounts: the sign-in client, the account store, renewal, the
  plan route and its errors, routing's plan rules, the `oath model` account
  commands, and what its sweep found.
- The evaluation and optimization loop: the evaluation store, cases and the
  runner, metrics, ablation and controlled experiments, live reenactment and
  routing regret, the runtime benchmarks, profiles and the harness policy a
  person adopts, production trace mining, the proposer, and what its sweep
  found.
- Runtime plugins and interop: the plugin host and telemetry delivery,
  streaming, editors' folders, context, approvals and servers, `oath acp`, the
  A2A client and remote delegation, the acceptance tests and fault rows, and
  what its sweep found.
- Recovery hardening: the dispatch mark, recovery at start, `UNKNOWN` in front
  of a person, the grant sweep and answers held for their calls, continuing an
  interrupted task, a lost child's restart, `oath doctor`, the fault injection
  matrix, and what its sweep found.
- Multi-provider routing: the recorded catalog, the router, leases, health and
  fallback, compaction before a model switch, the second and third adapters,
  placement by connection, pins, the contract suite and `oath model probe`, and
  what its sweep found.
- Skills and MCP: the catalog and its discovery tools, remote and local MCP
  servers, executable skills and their environments, and what its sweep found.
- Write-isolated agents and orchestration: change sets verified before they are
  published, children running at once, messages, and what its sweep found.
- Child agents: admission, read-only children one at a time, working memory,
  and what its sweep found.
- Context compiler v2: budgets and reasons, gists, freshness, checkpoints, the
  `history.*` tools, `context.inspect` and `memory.inspect`, and what its sweep
  found.
- Native memory: proposals and curation, scope, recall, the memory tools,
  embeddings, the model curator, consolidation, and what its sweep found.
- Persistent Python: the managed runtime, a kernel per session, saves and
  restores, the `oath` SDK, and what its sweep found.
- Workspace isolation, policy files and the approval client path, and what its
  sweep found.
- The capability broker, the Linux sandbox, structured output and the first
  live provider.
- The daemon and the client boundary.
- The vertical slice, and what a six-reviewer found in it.
- The foundation, the twenty defects its review found, and the twenty document
  conflicts it surfaced.

Open any of them in a browser.

## Layout

The design lives in `docs/` and is the source of truth. The design is
canonical; `AGENTS.md` at the repository root explains how to work here.

```text
crates/    core, store, cognition, inference, execution, extensions,
           runtime, protocol, telemetry
apps/      cli (the installed `oath` binary), daemon, tui, acp (`oath acp`)
python/    the oath runtime SDK and the kernel, embedded in the binary
sdk/       generated client SDKs                 (+)
schemas/   generated protocol JSON Schemas
scripts/   repository checks
tests/     cross-crate fixtures and suites
guide/     the person's guide
examples/  an example of each file the host reads
docs/      the architecture and design suite
```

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
