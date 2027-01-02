//! The agent loop, session runtime, scheduler, and worker abstraction.
//!
//! # Ownership
//!
//! This crate composes cognition, inference, execution, and the stores into a
//! running agent. It is the only crate permitted to depend on all of them.
//!
//! # The rule everything here serves
//!
//! > The model proposes actions; the runtime owns execution and continuity.
//!
//! [`action`] is where a model's proposal becomes a harness action, [`tools`] is
//! where an action becomes a capability call, and [`turn`] is where the whole
//! thing becomes a durable record. Nothing a model produces reaches canonical
//! state without passing through validation in one of the three.
//!
//! # Scope
//!
//! The vertical slice: an embedded [`session::SessionRuntime`], the loop, the tool-name-to-action interpretation
//! table, direct tools, task-state proposals, budgets, and durable events for every step.
//!
//! # Persistent Python
//!
//! [`kernels`] holds each session's kernel: started at its first `python.execute`, restored from the session's latest
//! save, saved after every execution and at shutdown, replaced when the workspace view its session's grants give
//! changes or its folder's packages do, and recorded at each step; it restarts one when its person asks, clean or
//! not, and a restore validates the handles a save names. [`turn`] runs an execution in it, and journals each host
//! call the code makes as an operation of its own, decided by the same capability a direct tool uses. [`python`]
//! provisions the managed runtime. [`sdk`] is the host's side of the SDK: the closed table of `(service, method)` to
//! the direct tool each method is, the one method with no tool, a method's call on the model's path and its typed
//! value, the bound on proposals from code and what a join from code read, and the evidence authority an execution's
//! result carries; [`waits`] holds a call from code inside its execution for its person's answer, its children, a
//! process or its person's sign-in. What an execution displays is kept by `displays`: each representation a `DISPLAY`
//! artifact, each display recorded as `kernel.display.produced` as it arrives, and a line per display in the
//! execution's observation. An image of the session, or of its folder, that `artifact.view` reads is shown to the
//! model beside its result, for the rest of the turn and into the next while there is room for it (`looks`), and
//! withheld where no route takes one ([`observation`]); one classed
//! `SENSITIVE` or `SECRET_ADJACENT` is shown only where the route keeps it on the host, its call asks routing for
//! such a route, and where none that takes an image can be had it is withheld, saying why. [`kernel_environments`]
//! records the packages a person adds for a folder, mounted into each of its kernels.
//!
//! A command past its timeout or cancelled is shown to the model with what it printed, in its failure's observation,
//! and its reason, which an outcome left unknown keeps, carries where it stopped; an execution's observation names
//! the host calls that failed, the first eight and a count of the rest, and how many lines an earlier execution's
//! thread wrote and the host dropped, and one whose kernel stopped answering keeps what it had received, said to be
//! partial. A kernel is started on the managed runtime, with its folder's environment, and a skill's runner on its
//! environment, only once each is found to hold files of its own and none of `uv`'s cache's, one found linked made
//! again first, whole; [`doctor`] names each linked (`environment_linked_to_cache`), and a host's start removes what
//! one made again set aside.
//!
//! [`make_removable`] re-exports the execution crate's handle walk that gives a tree its owner's bits back before it
//! is removed, for the command line's test fixtures, which reach that crate only through this one; every test
//! binary's fixtures make their directories with a helper that runs it, so no read-only view a test leaves outlives
//! it.
//!
//! # Native memory
//!
//! [`memory`] is memory's host side: a candidate becomes a proposal, the rules curate it, and what they decide
//! commits with its event; a person's "remember", command, correction, pin and forget act on their own memory; a
//! session's close withdraws its questions, ends its kernel and processes, and consolidates it into an episode.
//! [`recall`] shows a model what was remembered, scoped, ranked and labelled, and records each recall;
//! [`memory_tools`] gives the agent memory tools under `memory.read` and `memory.propose`; [`curator`] is the
//! configured model curator, run as a host workload of its own and never past the rules; the host embeds memory with
//! the configured source and recalls by meaning within one embedding space.
//!
//! # The context compiler v2
//!
//! [`observation`] turns a tool's recorded result into a fragment in any later compilation, at four fidelities, kept
//! as a pointer once a file it was read from has changed; [`checkpoint`] assembles what compaction leaves in place of
//! the history that leaves the transcript tail, from records and never by a model, and reads the person's words it
//! covers from the ledger for the fragment that keeps them whole within a budget at P2, its own request list a
//! pointer to it. [`about_oath`] lets a session's own agent say what oath is and how it is set up, under `settings.read`; [`history_tools`] lets the agent page its own session's history back in under `history.read`, and
//! [`inspect`] is what a person reads to learn why a context held what it did, and to list and read their memory: the
//! reads behind `context.inspect`, `memory.inspect` and `agent.inspect`.
//!
//! # Child agents
//!
//! [`agents`] admits a child under `agents.delegate`: its own task, a budget carved from its parent's turn, grants
//! derived from its parent's delegable ones and a view its profile's mode decides, and composes its result when it
//! ends. An `implementer@1` writes and runs in its own overlay, with what writes or runs delegated over that view
//! alone, and its task's completion makes the overlay into a change set, committed with it; a `verifier@1` checks one
//! change set in an ephemeral copy of its target, and its pass reviews it, pinned to the revision it verified, before
//! it is published. [`session`] holds the host's model slots, which every agent's model calls share. [`grants`]
//! stores the root's grants, which a child's derive from. [`session`] runs a child while its parent waits on
//! `agents.join`, resumes a child's approval waits, cancels the tree, and ends as `LOST` at host start a child its
//! host stopped running. [`situation`] narrows every input a compilation reads to the agent compiled for, and
//! [`working_memory`] is each agent's own disposable notes, written by `memory.note`.
//!
//! The root agent meets the host's extensions. [`extensions`] keeps what the host found and takes part now: the
//! catalog fragment, `integrations.search_tools`, `integrations.use` and `skills.activate`, an activated skill's body
//! compiled into context and its directory mounted in the agent's processes, an MCP tool's call authorized by its
//! classification, and a person's list, enable and disable. [`gateway`] reaches each integration's server, starting a
//! local one in a sandbox of its own with the session's grants narrowed to what it was configured for, and [`skills`]
//! runs an executable skill's export with its caller's grants within the skill's ceiling. A child meets only the
//! extensions its delegation hands it (below).
//!
//! [`models`] reads the deployments `models.toml` declares, records each model and deployment by its name with what
//! it declares it can do, and builds the one registry the host's router chooses from for the agent's workloads and
//! the curator's alike, a provider's key bound to its deployment in `credentials.toml`. The command line's flags
//! remain a shorthand for one of each. [`leases`] records the lease that holds an agent's route for its task and the
//! curator's for a pass, kept until a reason ends it. [`host_commands`] records a person's pin, and [`probe`] a
//! probe's findings on its deployment.
//!
//! # Recovery
//!
//! [`recovery`] runs at every host's start, before it serves: it ends a turn its host was running `INTERRUPTED`,
//! settles each operation it left by how far it got and what the store, its files, its journal or its process record
//! show, never running one again, and records what it changed between `recovery.started` and `recovery.completed`.
//! [`grant_sweep`] marks the stored grants past their time or bound, at start and while a daemon serves, and keeps an
//! interrupted task's. [`interruption`] is what a task its host's death interrupted continues with: the notice its
//! next turn is told, and when a daemon continues it by itself. [`agents`] restarts a lost child under
//! `agents.restart`, as a new task that continues the lost one; [`inspect`] lists the operations whose outcome is
//! unknown, which only a person settles; and [`doctor`] is the host's half of `oath doctor`, what recovery and the
//! sweep would do, foreseen without doing it. Recovery ends a stopped host's sandboxes, walks its processes' folders
//! and removes a half-made kernel environment; [`grants`] holds an answer for the call it was given for. Recovery's
//! last step collects the artifacts nothing references, stored more than a day before, and the blobs no record names,
//! and [`doctor`] reports what a start would collect.
//!
//! What a person does about authority is [`host_commands`]: an approval's answer, why policy decided, a workspace's
//! trust and a grant's revocation, their standing rules and live grants listed with where each came from and a
//! standing answer withdrawn, through [`standing`], the evaluation lab's scripted person answering through the same
//! act; [`policy_files`] reads the policy files a person and a project write, a project's through the no-follow
//! directory handles its instruction files are read with, as [`recovery`] reads a patch's files through the file
//! tools' resolver, and each file's `secret_paths`, from every layer, and a system's or the person's
//! `secret_paths_exempt`, a project's refused, which [`roots`] hands every launcher, walker and file tool over the
//! root. A refusal of a policy file shortens a long path from its middle, its file's name whole, and reveals what no
//! person can see; an instruction file's acceptance and [`instructions::invisible_in_held`] name the characters of
//! the set a file holds, and an extension's listing those of its file ([`extensions`]), for a person reviewing it;
//! and a question's reason shows a path's hidden characters as their escapes. An instruction file's content is kept
//! as an artifact whenever a read finds it changed, as read and, once accepted, as accepted; [`instructions::show`]
//! prints what was read, its hidden characters named and its difference from the version last accepted, and
//! [`instructions::accept`] takes one file at the digest of what was shown, refused when it changed since.
//!
//! A process holds grants and secret references of its own, which `exec` and `process.start` ask for it alone
//! ([`tools`]); among them a secret path's read, which its sandbox then leaves unmasked, and `inspect.file` asks a
//! secret path's read first, `inspect.search` saying how many it left out, a question naming the path as one that
//! looks like it holds a secret. The host asks the kernel at its start whether it offers Landlock's restriction on
//! connecting to a named socket, and gives every sandbox's supervisor what it found and the step the command line
//! names (`RuntimeConfig::with_landlock_step`), saying so in its log where the kernel offers none; [`doctor`] says so
//! too (`socket_restriction_unavailable`); and a question about an editor's settings' write says what they are. A
//! turn reads the free space of the disk holding the store before it starts and at each iteration, below a floor
//! refusing to start or ending `FAILED` ([`disk`]); [`doctor`] says a root of the host's directories open to others;
//! and a host binary builds its runtimes' threads with [`HOST_THREAD_STACK_BYTES`]. An MCP tool whose server changed
//! it since a person accepted it, or listed it after, is held back ([`extensions`]): offered to no model, found by no
//! search, its selection kept and not offered and the turn told why in every call, handed to no child, and its call
//! refused before any rule or question is consulted, and judged again once its connection is made, whose listing may
//! hold it back, before anything of it is sent; a person accepts it with [`extensions::ExtensionHost::accept_tools`]
//! at the digest they were shown, and [`extensions::held_back_in_session`] names what a session's agents selected for
//! a client. Every call whose arguments the host sends off it, an MCP tool's and a resource read's URI, from the
//! model or from code, passes the secret gate in the turn's `request_operation` before it is recorded
//! ([`extensions::screen_sent`]), one holding a credential recorded as the host's sentence and refused; and content
//! an evaluation exports is redacted at every visibility ([`eval`]).
//!
//! # Runtime plugins
//!
//! [`plugins`] is the host the daemon runs plugins with: each start is a run, its process sandboxed with no network
//! and no workspace, its grant minted under the rule its enabling created, its interfaces agreed over JSON-RPC; a
//! crash, a hang or a malformed answer marks it unhealthy and launches a new process after a growing delay, and a
//! stop, a disable or recovery at a later start ends it with its grants. [`plugin_delivery`] gives a telemetry
//! exporter the trace from a watermark over the ledger, at the visibility its grant allows before each batch, and
//! sends what it renders to the destination `plugins.toml` names, at least once.
//!
//! For editors, [`roots`] holds the folders a host's sessions work in, none
//! that is or holds the home or the host's directories: the host's own, and each an editor opened a session on, each
//! with its project's extensions and policy files read when this host first opens it. [`editor`] takes what an editor
//! attaches to a prompt: a file inside the session's folder, checked as the agent's read, screened for credentials,
//! stored and named by the message, and compiled as editor context below the person's instruction. [`extensions`]
//! takes the MCP servers an editor offers for a session, met by that session alone once a person enables each at its
//! digest, their headers held by the gateway and never recorded.
//!
//! For remote agents, [`remote_agents`] reads a remote agent's card on a
//! person's word and keeps it, and [`remote_tasks`] is
//! `agents.delegate_remote`: a task sent to a remote agent only while it
//! takes part, its record committed before the send is marked dispatched,
//! followed by its stream or by asking, its question answered with
//! `agents.message`, cancelled through the remote agent when its time or its
//! turn runs out, settled at start when its send was never answered, and its
//! result an `EXTERNAL_AGENT_ASSERTION` that no memory holds.
//!
//! # The evaluation loop
//!
//! [`eval`] is the host half of evaluation, kept apart from a person's sessions: a lab runs a case sealed or live in
//! a store of its own, its evidence read back into metrics; experiments run both arms in a lab per trial under a
//! sealed manifest and conclude each phase once; regret reruns a routed run on each other eligible route within a
//! ceiling; a judge decides a rubric in a store of its own; mining reads the person's sessions over metadata, and its
//! eval agent drafts cases within a monthly budget; an experiment's gates decide it; the proposer proposes one
//! bounded change; and only a person's promotion writes what passed into their own files. [`profiles`] reads the
//! profiles in effect from their layers and adopts a version, and [`harness`] reads `harness.toml`. [`budget`]
//! decides each model call before it is made, so a turn's ceilings bound what it spends.
//!
//! # ChatGPT plans
//!
//! [`accounts`] signs a person in to ChatGPT over a loopback listener, signs them out, imports an account signed in
//! elsewhere, and is the token source a deployment on a plan asks for access: renewed before it expires, or once the
//! API refused it, under the account's lock. [`models`] builds such a deployment on the plan route only, and keeps
//! every session out of the state directory that holds the accounts.
//!
//! What every sign-in does alike is [`sign_in`]: the loopback listener, renewal under a sign-in's lock, a refused
//! token marked expired, and signing out under the lock. [`accounts`] is a ChatGPT account's use of it, over OpenAI's
//! profile of the shared OAuth client, and [`mcp_sign_in`] a remote MCP server's: discovery, registration, the
//! request with its resource indicator, the session's token source the gateway sends its access token from, renewal,
//! signing out, the scopes its server asked kept for the next sign-in, and the state `oath extension list` shows.
//!
//! A renewal runs to its end though the turn that waits on it is cancelled ([`sign_in::to_its_end`]): its issuer has
//! rotated what it was given by then, and one dropped would end the session.
//!
//! [`cloud_identity`] is the token source of a deployment with no key: an identity token something else issued,
//! from a file or a program of the person's, exchanged at Anthropic for access that lives minutes or hours, one
//! exchange for every process and deployment on that identity; or a program that prints the access itself, kept in
//! memory for moments. Such a deployment is Anthropic's, at Anthropic's endpoint alone, and a failure of its
//! credential holds it for moments rather than until a restart. No session works in a folder that holds the file or
//! the program ([`cloud_identity::reserving_sources`]).
//!
//! A sign-in asks `openid` where the server lists it and keeps a digest of who it names as the session's account; one
//! as another account, or where either names none, withdraws in its own commit every standing answer and grant a
//! person gave for the integration ([`extensions`], `integration.account_changed`), a policy file's rule kept and
//! named, and the next question about one of its calls says why. The callback's issuer is checked before its code is
//! exchanged; the consent names the hosts the browser and the exchange reach; a request to the callback's path that
//! is not this sign-in's is answered so and the wait goes on, for a ChatGPT account and an MCP server alike
//! ([`sign_in`]); and a `resource_metadata` on another origin is never fetched. A trusted project's local server's
//! program is digested again before every launch, a change disabling it and naming the file ([`gateway`]); the launch
//! runs the program as that check digested it, each file's copy bound read-only over its place, so a file swapped
//! after the check, or while the server runs, is never what it reads.
//!
//! A call whose server needs its person to sign in, or to consent to more,
//! is held unsent: its operation stays `REQUESTED` and its turn waits durably, `turn.waiting` naming the integration,
//! until the integration's `integration.signed_in` commits, from the terminal or from a client, when it is sent once;
//! a person's decline fails it definitely, and a cancelled turn ends it unsent. [`session`] holds the wait, lists a
//! session's pending sign-ins and declines them; [`client_sign_in`] runs a sign-in a client starts through the
//! daemon, one per integration, giving back the address its person opens. A call from an execution's code waits
//! inside its execution instead, its turn running ([`waits`]): every hold is recorded by
//! `integration.sign_in.requested`, a code's `from_code` and listed so, every decline by
//! `integration.sign_in.declined` for each session it reaches, which a code's call reads, raising
//! `oath.SignInDeclined`; a wait no sign-in ends lapses after a day.
//!
//! An MCP server's resources are read by [`resources`]'s
//! `integrations.read_resource`, only a URI its server offered or linked to
//! the task, each item kept as an artifact and shown as external evidence;
//! and a prompt is its person's to invoke, [`integration_prompts`] getting
//! it before their message is recorded and compiling its answer as the
//! server's words at P1 for the turn it starts.
//!
//! A task that reads from an integration its person marked `data =
//! "private"` is tainted, [`taint`] recording `task.tainted` in the commit of
//! the result that carried the data in: a call's result, a resource, a
//! prompt's answer, a private remote agent's task; and the taint passes to a
//! parent receiving a tainted child's result, message or change set, to a
//! child at its admission, and to a fork at its cut. The broker then asks about each of the task's sends outward,
//! under the built-in taint rule, whatever a standing answer or a policy file allows. What the host stores from such
//! a source's answer, a tool's media, a resource's items, a prompt's answer and its media and a remote agent's files,
//! words and result, is classed `SENSITIVE` as it is stored ([`gateway`], [`integration_prompts`], [`remote_tasks`]).
//!
//! [`instructions`] reads a turn's project instruction files where its work
//! reaches, says whether each is followed, and records a person's
//! acceptance.
//!
//! A child is handed what its delegation names: [`handed`] resolves its skills and tools against what takes part now,
//! refusing a local server that mounts a workspace; [`agents`] derives a grant for each item from its parent's,
//! within its profile's ceiling, and commits its skills active and its tools selected with its admission. It has no
//! catalog and no discovery tool, and reads its instruction files from the person's folder at its parent's standing,
//! as a root turn does.
//!
//! A local server or an executable skill may declare network and secret
//! references: [`gateway`] and [`skills`] join each launch's questions to the call that starts it, launch it under
//! the grants minted for its process, through its own egress gateway, and stop a disabled integration's servers with
//! their grants revoked; a child reaches a running one and never starts one.
//!
//! # A person's constraints
//!
//! The host sets each contract term's origin at the act that writes it, never from its words: a root's terms given at
//! its creation, the person's; a child's at admission, its parent's with their origins and each inherited refusal's
//! by who refused ([`agents`]); a restart's, the lost task's as they were; a fork's, its parent's and each refusal
//! active at the cut by who refused ([`session`]). [`situation`] compiles the person's terms and refusals in every
//! turn of the task, a root's and a child's, as one fragment at `USER_CONSTRAINT`, and leaves the rest in the
//! contract and recorded-constraint fragments at `ACTIVE_TASK_STATE`.
//!
//! # The session lifecycle
//!
//! A person pauses a session, and it starts no model call: a turn finishes what it has in flight and waits durably on
//! the pause, its children's turns too, while its processes and kernel keep running; their `session.resume` continues
//! it, and no host's own resume does. A person archives a session, which ends what it holds as a close does and hides
//! it from the listing, and unarchives it to the status it was archived. A turn waits durably on a background
//! process, `process.wait` held until any one it names ends, which the execution layer tells once recorded; and a
//! root's turn on its person, `person.ask`'s question ([`questions`]) answered by `question.answer` or their next
//! prompt, an answer that grants nothing. A session is checkpointed at its quiescent points, a root turn's end with
//! nothing of it running, a pause and an archive, its root task's state at the cut kept whole as an artifact; a
//! waiting turn's resumption reads the ledger from the latest checkpoint before the turn began, and what follows a
//! checkpoint always wins over it. A person forks a session from its latest checkpoint: a new session, root and task
//! copied from the cut, its grants made anew, whose history is a projection over its lineage, the parent's events up
//! to the cut and then its own, read so by its context, its `history.*` tools and a client's replay, no event copied;
//! its kernel starts from the parent's save at the cut. A person deletes a session, irreversibly: what it holds ends,
//! the store removes its history and every record naming it in one commit, forgets the memories it was all the
//! evidence of and takes its evidence from the rest, removes the artifacts nothing else references, and leaves a
//! tombstone; its artifacts' content and evaluation copies go once the commit is made, or at the next start.
//!
//! # The model's answers
//!
//! [`turn`] never acts on an answer its provider cut off, finishing `LENGTH` or `UNKNOWN` ([`action::cut_off`]): its
//! text is its message, marked `cut_off`, its calls never run or made an operation, and the model is called once more
//! with the host's note at the end of the compiled input, a second in a row failing the turn; an empty answer
//! ([`action::InterpretedOutput::is_empty`]) is nudged once, and a second fails it; [`TurnOutcome::answer_failure`]
//! says which, for evaluation. A call whose arguments are not one complete JSON object
//! ([`action::arguments_complete`]) is refused at its preparation, never dispatched. The host's own join of a turn's
//! running children is marked by the host on the call it makes and in its record, never by an identity or arguments a
//! model writes. A Chat Completions answer reporting far fewer input tokens than the host sent is the overflow it
//! was, its answer never acted on and the window it served routed and compiled for; a stalled stream is retried on
//! its route once; and [`probe`] runs the window probe for a Chat Completions deployment.
//!
//! # A provider's failure, told
//!
//! A turn its provider failed ends with `turn.completed`'s `ending`, written by [`turn`] through `TurnEnding::new`
//! and `TurnAttempt::new` and held to `TurnCompleted::validate` before it is committed: its detail the last attempt
//! in the person's words, its deployment, its endpoint's host, the provider's message and
//! `oath_inference::error::next_step`'s line, then every attempt by deployment, host and class, then what stopped the
//! chain; and its `attempts[]`, the latest six. Every other ending with words for it, a budget, a policy block or a
//! failure of the host's, carries its detail alone. [`TurnOutcome::failure`] is the same detail, so the in-process
//! command prints what every client is sent.
//!
//! # What a turn used, and the person told
//!
//! Every `turn.completed` the runtime writes carries `usage`, [`usage::of_turn`] summing the
//! turn's invocations as the store holds them, its price decided by `Priced::and` (a call with no price leaves the
//! turn with none, never a partial sum as its cost); a cancel and a refusal carry their words too
//! ([`turn::CANCELLED_DETAIL`], [`turn::REFUSED_DETAIL`]). `[notify]` is read with the other daily settings
//! ([`settings::NotifySettings`]), and [`notify::Notifier`] is the person's program a serving daemon runs once per
//! question and once per root turn's end, outside every sandbox, with the daemon's fixed environment and no
//! credential, ended past [`notify::NOTIFY_WAIT`], never retried and answering nothing.
//!
//! # Configuration's errors, inspection and daily settings
//!
//! Every reader of a configuration file here refuses in one shape, `oath_core::config_error::ConfigError`, placed in
//! its file: `config.toml`'s ([`instructions`]), `models.toml`'s ([`models`]), `harness.toml`'s ([`harness`]), the
//! policy files' ([`policy_files`]), the profiles' ([`profiles`]), `eval.toml`'s and an evaluation case's.
//! [`settings`] reads the daily settings, `[memory]`, `[grants]` and `[shell]`, from the system's and the person's
//! `config.toml`, never a project's; a file naming `[grants]` that is set aside refuses the host rather than widening
//! its grants. `memory.curator` names the one deployment that curates, [`RuntimeConfig::curator_deployment`], held by
//! [`models`] to a deployment declaring a memory workload. [`effective`] is the effective configuration and its
//! provenance, every file looked for and every ordinary value with each layer that set it, which `config.inspect` and
//! `oath config` show and `oath config validate` checks, starting no host.
//!
//! # A first run
//!
//! [`first_run`] is what `oath setup`, `oath model key`, `oath model discover` and `oath model add` need of the host,
//! so the command line reaches none of the crates beneath: a key kept in the keyring judged reachable or in its
//! protected file, and where each binding's material is found; an endpoint's listing and the catalog's drafts; the
//! person's two files read with the host's own readers before they are written; a probe's failure in a provider
//! failure's terms; and the refusal, naming where the host looked, when no deployment is declared. [`options`] is
//! every setting those files hold that setup offers, with what each does and takes, held by a test to the readers' own
//! key lists, so that a key gained is one a person is shown.
//!
//! # A daemon's stop
//!
//! A host that is stopping raises a turn's cancellation as [`Cancellation::interrupt`], and the turn ends at its next
//! safe boundary `INTERRUPTED`, never `CANCELLED`, its ending naming the stop's time as its host's last sign of life,
//! and one about to wait waits ([`turn`]). [`TEST_BUILD_VARIABLES`] are what a daemon's fixed environment keeps of a
//! build for tests, none in a person's, and [`in_process_for_tests`] keeps the command line's tests in process unless
//! they name a daemon, in a build with `test-in-process` alone.
//!
//! # A changed configuration, and the executable
//!
//! [`effective::Watch`] keeps what a daemon's start read, profiles, integrations and plugins among it, and looks
//! again, a `stat` of each file and directory and a read of what changed, marking each file changed, appeared or
//! disappeared since by its bytes; nothing is reloaded. [`HostExecutable`] is the host's own executable, opened at
//! its start, which its sandboxes bind from that descriptor and never its path; [`scrub_handed_out`] keeps every
//! credential its resolver handed out out of its log; and [`log_in_data_for_tests`] puts a test's daemon's log under
//! its data directory, in a build with `test-in-process` alone. Since the fixes after that unit, a provider's failure
//! is scrubbed of the same values where the runtime takes it from an adapter, a turn's call and a probe's run, so a
//! key a provider echoes reaches no turn's ending, attempt or outcome, no child's end, no probe's words and nothing a
//! client is told; the patterns the secret gate knows were applied as the failure was built, in `oath-inference`.
//!
//! # The machine, for doctor
//!
//! [`doctor::environment`] is `oath doctor`'s half that runs beside a serving daemon as well, writing nothing:
//! bubblewrap, user namespaces, the cgroup, `prlimit`, `uv`, the keyring and the socket's path, each a finding with
//! its consequence and its fix, through a [`doctor::environment::Machine`] a test lays out under a temporary root;
//! what a cloud identity comes from, where it is not there;
//! each declared deployment's listing with `--deployments`; and a program's `--version` in a sandbox with `--run`,
//! the person's toolchain laid over it, which also reports the build cache's size, `build_cache_size`.
//!
//! # The person's toolchain
//!
//! `[sandbox]` is read beside the daily settings, from the system's and the person's `config.toml` alone
//! ([`settings::parse_sandbox`], [`settings::SandboxSettings`]); a host built for a person is told it
//! ([`ToolchainConfig`], [`RuntimeConfig::with_toolchain`]), judges it once at its start and lays it over each
//! sandbox that runs a command or a kernel, through its supervisor; the build cache is among the directories no
//! session works in ([`roots::reserved_for`]).
//!
//! # Idle kernels and the bound
//!
//! `[python]` is read beside the daily settings, from the system's and the person's `config.toml` alone
//! ([`settings::parse_python`], [`settings::PythonSettings`]), and a host is told it ([`kernels::KernelBounds`],
//! [`RuntimeConfig::with_kernel_bounds`]). A kernel holds one of the host's places from before its start is recorded
//! until after its end is; an execution that needs one and finds none free ends the least recently used kernel no
//! execution runs in, saved, `EVICTED`, or waits for one up to its own timeout. A serving host asks
//! [`session::SessionRuntime::end_idle_kernels`] each [`session::SessionRuntime::idle_kernel_look`], and each kernel
//! no execution has used for the idle bound is saved and ended `IDLE`, the point `kernel.idle_saved` between the two.
//! The next execution's result says why the kernel that saved its namespace ended.
//!
//! # A stale task waits
//!
//! A host's recovery begins after the host before it ([`recovery::HostRecovery::begin_after`]), whose `host.lock`
//! heartbeat the host read before writing its own record; where it finds a turn that host left running, it keeps that
//! host's last sign of life, the later of the heartbeat and the latest event, on `recovery.started` and on each turn
//! it interrupts; the host keeps that time in its own record until the recovery has run, so one that fails first
//! passes it on ([`recovery::PreviousHost`]). A daemon continues an interrupted task by itself only below three in a
//! row and with its host down for under [`interruption::CONTINUE_WITHIN`], measured from that time to its session
//! runtime's building ([`interruption::Interruption::continuation`]); each task it does not continue it records once,
//! `task.continuation.held`, which [`interruption::held_now`] reads back for the listing, the snapshot and `oath
//! status` while nothing has moved the task. [`host_clock`] is the clock a host binary keeps time by, which only a
//! fault-injection build moves.
//!
//! A task whose latest interrupted turn began before the latest `store.restored` in the ledger, by the ledger's order
//! and not a clock's ([`interruption::restored_before`]), is held `RESTORED` before the count and the hour are read,
//! naming the backup's time; and the last sign of life recovery reads passes by a restore's own event, so the
//! restored store's host is judged by the backup's latest event. Amended: a start's recovery also ends `INTERRUPTED`,
//! at step 12, each root turn the restored store holds waiting whose wait is over, its child or process recorded lost
//! or its approval expired by that start, or over before the backup, so it is held the same way rather than resumed
//! by itself ([`recovery::RESTORED_WAIT_DETAIL`]); "before" is the turn's latest `turn.started` or `turn.resumed`;
//! and a task held for another reason before the backup is held again `RESTORED` ([`interruption::already_held`]).
//!
//! # Restore points
//!
//! Every root turn of a host built for a person takes a restore point at each span of its work in its folder
//! ([`restore_points`]): at its `turn.started` and each `turn.resumed`, the folder scanned on a thread of its own
//! beside the turn's first compilation and model call, and closed by a scan after its `turn.waiting` or
//! `turn.completed`, its changes kept with who could have made each. The gate: no operation of a span starts before
//! its point is taken, a read's included ([`turn`]). A checkpoint is written before the message that triggers each
//! root turn, and before an interrupted task's continuation, and named by the turn's first point; one that cannot be
//! written is logged and the point names the latest earlier one ([`session`]). A scan that cannot be stored or
//! recorded records its point with coverage `NONE` and the span runs. A host's start closes each point of a turn's
//! span a dead host left open, `RECOVERY`, and leaves open one whose folder it cannot reach ([`recovery`]'s step 8).
//! `[undo]` is read beside `[instructions]` ([`instructions`]); a runtime built by [`RuntimeConfig::new`], for an
//! embedding, a test or a lab, takes none unless asked.
//!
//! A restore's plan ([`InProcessSessionRuntime::plan_restore`], [`RestoreAsk`]): undoing a turn, restoring to before
//! one, or a redo, read from the restore points of the session's line, its own spans and each ancestor's up to its
//! cut, and from the folder now, changing nothing; the target widened where a turn's checkpoint could not be written,
//! and refused while a session whose span it would reverse is not archived; the checkpoint and the session the
//! conversation forks from; what cannot be undone, what the archive ends and who else works in the folder; and the
//! digest a restore of it is made at.
//!
//! The restore itself ([`InProcessSessionRuntime::restore`], [`RestoreMade`]), the person's act at the digest of the
//! plan they were shown: refused while a turn of the session runs or waits, a turn of any session runs in the folder,
//! or another restore of it is unsettled; the folder's locks held from its first step to its last, by reference, so
//! no scan of it asks for them again; the plan verified under them; the journal with `workspace.restore.started`; the
//! staging directories probed; the session archived learning nothing, no model called and its working memory whole;
//! its own restore point named by the journal in the point's own commit ([`restores`]); the plan verified once more
//! from a look; the engine's writes; and its end, or on any stop a rollback recorded first,
//! `workspace.restore.rolled_back` and the session unarchived. A host's start settles a restore a dead host left in
//! two halves, the folder at step 4's end with the store and the execution layer alone, its outcome recorded on the
//! journal, and the end in [`recovery`]'s `finish` before step 8; one whose folder it cannot reach is left, logged,
//! and the host starts. While a restore is unsettled its folder, and every recorded folder overlapping it, refuses
//! every turn and prompt. The consolidation an undo's original owes reads only what the undo kept, its proposals from
//! undone turns rejected naming the restore ([`memory`]), and an instruction file whose content is the one last
//! accepted is followed whatever wrote it since ([`instructions`]).
//!
//! The conversation goes back with the folder: an undo's completion commits, in one commit, the fork the conversation
//! continues in, from the checkpoint before the earliest undone turn and under the identity its journal chose, at the
//! act and in a host's `finish` alike, refused unless the undo puts back every span of the line after that checkpoint
//! ([`restores`]). A redo, asked of the fork while it has started no turn, is the same act on an undo's own span: its
//! journal the original's, the fork archived learning nothing, the original brought back with its completion. A
//! restore's completion ends every grant still serving the session it archived. Where an archived session's
//! conversation continues is read through the line's journals ([`restores::continues_in`]), and a prompt to it is
//! refused naming that session; the fork's first root turn begins with a restore notice beside the fork notice
//! ([`restores::fork_notice_text`]).
//!
//! Retention: an expiry pass over a folder after each restore point's close, a turn's on its close's thread and a
//! restore's once it lets the folder's locks go, after a session's deletion, and in [`recovery`]'s step 12 over every
//! folder the restore store holds, followed there by the restore store's orphans' removal; each pass one folder's
//! under its locks and bounded, applying `[undo]`'s `keep_turns`, `keep_days` and `keep_bytes`
//! (`restore_points::UndoSettings::retention`). A scan's own state and change list, which an expiry of another folder
//! may take while they are reused, are checked again at its commit and stored again from their bytes. Doctor's
//! restore findings are the store's (`oath_store::doctor::restore_store`).
//!
//! A session's history as undo sees it ([`InProcessSessionRuntime::restore_listing`], [`RestoreListing`]): the line's
//! root turns, newest first, each with its position, the session holding it, the first line of the person's message,
//! what its spans changed, how many of its operations reached beyond the folder, the undo that reversed it and
//! whether it expired; the session's restores; where its conversation continues; what the folder's latest restore
//! point left out; and how far back undo reaches. The listing, a plan and a restore are [`SessionRuntime`]'s too, so
//! a daemon reaches them; a plan of an archived session a restore continued elsewhere is refused naming the session
//! that continues it; and a person's publish says beforehand whether it would wait for its folder
//! ([`InProcessSessionRuntime::publish_would_wait`]).
//!
//! The restore-point benchmark's seam: a resumed span of a recorded turn taken and closed by the host's own code
//! ([`restore_points::MeasuredSpan`], hidden, for `oath-bench` alone), each scan saying how many files it read; and a
//! scan's record placing its state and its change list in one batch at its commit.
//!
//! # A turn's limits
//!
//! After a person's first real task stopped at provisional sixteen model calls: a turn a person watches has no limit
//! on its model calls or its tool calls, and is still stopped once [`budget::NO_PROGRESS_ITERATIONS`] iterations in a
//! row change nothing ([`budget::TurnLimits::default`]). `[turn]` sets each, from the system's and the person's
//! `config.toml` alone ([`settings::parse_turn`], [`settings::TurnSettings`]), and a host is told it
//! ([`RuntimeConfig::with_turn_settings`]), so a root turn stopped at one says how to go on and which key raises it
//! ([`budget::BudgetExhausted::for_person`]); a file naming `[turn]` that is set aside refuses a start, as one naming
//! `[grants]` does. A root's children are carved from the host's limits now, not those its session stored. A turn no
//! person watches, evaluation's, keeps the old bounds ([`budget::TurnLimits::unattended`]).
//!
//! # A turn's reasoning level
//!
//! After every model call on their host had been asked for no reasoning: each route decision of a turn takes the
//! level its agent's profile requires, which is never approximated, or else the level a person prefers, their
//! session's ([`host_commands::HostAuthority::set_reasoning`]) or their host's default, `[turn] reasoning`, `MEDIUM`
//! unless it says otherwise ([`settings::DEFAULT_REASONING`], [`RuntimeConfig::with_reasoning`]), which a deployment
//! without it meets by the nearest level it offers. A turn reads the session's level with its pin before each
//! decision, so a change binds from the next model call. A host built with no default asks for the least a deployment
//! offers, as before.
//!
//! A turn also keeps the reasoning each answer leaves, opaque ([`oath_inference::contract::ReasoningState`]), in its
//! own memory and nowhere else, and carries it to each later call of the turn on the deployment that gave it: the
//! newest first, within an eighth of the call's input budget and only what the compiled context leaves, let go on
//! another deployment and on an overflow. A resumed turn has none.
//!
//! # What is deliberately absent
//!
//! * **Orchestration past depth one.** Children run while their parent
//!   waits, up to three of a task's at once and the rest queued, and pause
//!   while it works after a child's question or block wakes it; [`messages`]
//!   pass between a parent and its own children, never between siblings; a
//!   join over more than two children is compact. Recursion past depth one,
//!   retained specialists and messages between siblings have no milestone
//!   yet.
//! * **A scheduler.** The design owns admission across sessions and concurrency. [`budget`] bounds one turn, and a
//!   turn's children are charged to it; the budgets themselves are stored.
//! * **Waiting on background processes and callbacks.** Wake conditions are approvals, child results, background
//!   processes, and callbacks. A turn waits on the first two, and a child's turn on its parent's answer too
//!   (`AGENT_MESSAGE`): an answer, a child's result, or a parent's answer resumes it. The rest arrive with the work
//!   that produces them.

#![forbid(unsafe_code)]

pub mod about_oath;
pub mod accounts;
pub mod action;
pub mod agents;
mod asking;
pub mod browsers;
pub mod budget;
mod calls;
pub mod changing;
pub mod checkpoint;
mod citing;
pub mod client_sign_in;
pub mod cloud_identity;
pub mod config;
pub mod curator;
pub mod disk;
mod displays;
pub mod doctor;
pub mod editor;
pub mod editor_servers;
pub mod effective;
pub mod error;
pub mod eval;
mod examples;
pub mod extensions;
mod files;
pub mod first_run;
pub mod gateway;
pub mod given;
pub mod grant_sweep;
pub mod grants;
pub mod guide;
pub mod handed;
pub mod harness;
mod hearing;
pub mod held;
pub mod history_tools;
pub mod host_commands;
pub mod inspect;
pub mod instructions;
pub mod integration_prompts;
pub mod interruption;
pub mod kept;
pub mod kernel_environments;
pub mod kernels;
mod keys_sent;
pub mod layers;
pub mod leases;
mod let_go;
mod looks;
mod loopbacks;
pub mod mcp_sign_in;
pub mod memory;
pub mod memory_tools;
pub mod messages;
pub mod models;
pub mod notify;
pub mod observation;
pub mod options;
pub mod other_files;
mod others_words;
mod passes;
mod pause;
pub mod person_files;
pub mod plugin_delivery;
pub mod plugins;
pub mod policy_files;
mod printing;
pub mod probe;
pub mod profiles;
pub mod program_access;
pub mod program_agents;
pub mod program_calls;
pub mod program_tasks;
mod program_terminal;
mod program_time;
pub mod program_worker;
pub mod proposals;
pub mod proposing;
pub mod python;
pub mod questions;
pub mod recall;
pub mod recovery;
pub mod remote_agents;
pub mod remote_tasks;
pub mod required_checks;
pub mod resources;
pub mod restore_points;
pub mod restores;
pub mod roots;
pub mod sdk;
mod searching;
pub mod session;
pub mod settings;
pub mod sign_in;
pub mod situation;
pub mod skills;
pub mod standing;
pub mod taint;
pub(crate) mod titles;
pub mod tools;
pub mod turn;
pub mod usage;
pub mod waits;
pub mod whose;
pub mod working_memory;
pub mod workspaces;

pub use action::{HarnessAction, InterpretedOutput, NormalizationError, interpret};
pub use budget::{BudgetExhausted, TurnBudget, TurnLimits};
pub use config::{
    DeclaredModels, EmbeddingConfig, ModelSource, PlanIssuer, ProgramAgentsConfig, RuntimeConfig,
    ToolchainConfig, tool_capabilities,
};
/// The person's toolchain as a host judges it at its start, re-exported so the
/// command line's doctor lays it over `--run`'s sandbox through this crate
/// alone.
pub use oath_execution::sandbox::toolchain::Toolchain;
/// What a host needs to configure a live deployment, re-exported so a host
/// application configures one without depending on the inference crate.
pub mod live {
    pub use oath_inference::anthropic::{AnthropicDeployment, DEFAULT_ENDPOINT, DEFAULT_TIMEOUT};
    pub use oath_inference::chain::RetryTiming;
    pub use oath_inference::credential::{CredentialBinding, CredentialSource};
}
/// What a host needs to provision the local embedding model, re-exported for
/// the same reason as [`live`].
pub mod embedding {
    pub use oath_inference::embedding::{
        PINNED_MODEL, install_local_model, local_model_dir, local_model_installed,
    };
}
pub use error::{RuntimeError, RuntimeResult};
pub use kernels::{KernelRestarted, KernelSaved};

/// The stack every thread of a host's async runtime is given, its workers
/// and its blocking pool's: a host binary builds its runtimes
/// with it.
///
/// **Provisional**: 8 MiB, the bound Linux gives a process's main thread by
/// default, which an embedded host's turn already runs on. Measured on the
/// deepest path the suite has, a join from code in a woken turn
/// (`execution_waits`), a debug build needs just under 2 MiB, tokio's
/// default for every other thread, with less than 32 KiB of it to spare,
/// and a release build between 192 and 224 KiB. A daemon runs a session's
/// turn on a worker, so the default left a debug daemon one new frame from
/// an overflow. Four times the debug need, and `execution_waits` holds the
/// path to half of it.
pub const HOST_THREAD_STACK_BYTES: usize = 8 << 20;

/// The variables this build's test features read, and none in a build that
/// serves a person: what a daemon's fixed environment keeps beside its
/// closed list, so a test's daemon reads what its test set, and a person's
/// build keeps none.
pub const TEST_BUILD_VARIABLES: &[&str] = &[
    #[cfg(feature = "test-disk-floor")]
    disk::AMPLE_FOR_TESTS_VARIABLE,
    #[cfg(feature = "test-issuer")]
    "OATH_TEST_ISSUER",
    #[cfg(feature = "fault-injection")]
    "OATH_FAILPOINT",
    #[cfg(feature = "fault-injection")]
    "OATH_ID_SEED",
    #[cfg(feature = "fault-injection")]
    kernels::KERNEL_MINUTE_FOR_TESTS_VARIABLE,
    #[cfg(feature = "test-unconfigured")]
    first_run::UNCONFIGURED_FOR_TESTS_VARIABLE,
    #[cfg(feature = "test-in-process")]
    LOG_IN_DATA_FOR_TESTS_VARIABLE,
    #[cfg(feature = "fault-injection")]
    CLOCK_OFFSET_FOR_TESTS_VARIABLE,
];

/// The variable that, in a build with the `fault-injection` feature alone,
/// moves the clock a host binary keeps time by ([`host_clock`]) by its whole
/// number of seconds, so a row of the fault injection matrix can start a
/// daemon as if an hour or two had passed since the host before it died. A
/// build that serves a person never reads it.
pub const CLOCK_OFFSET_FOR_TESTS_VARIABLE: &str = "OATH_TEST_CLOCK_OFFSET";

/// The clock a host binary keeps time by, a daemon's and an in-process
/// command's alike: the system's, and in a build with the
/// `fault-injection` feature, moved by [`CLOCK_OFFSET_FOR_TESTS_VARIABLE`]
/// where it is set.
#[must_use]
pub fn host_clock() -> std::sync::Arc<dyn oath_core::time::Clock> {
    #[cfg(feature = "fault-injection")]
    if let Some(seconds) = std::env::var(CLOCK_OFFSET_FOR_TESTS_VARIABLE)
        .ok()
        .and_then(|value| value.parse::<i64>().ok())
    {
        return std::sync::Arc::new(OffsetClock { seconds });
    }
    std::sync::Arc::new(oath_core::time::SystemClock)
}

/// The system's clock moved by `seconds`, for the fault injection matrix
/// alone ([`host_clock`]).
#[cfg(feature = "fault-injection")]
#[derive(Debug)]
struct OffsetClock {
    seconds: i64,
}

#[cfg(feature = "fault-injection")]
impl oath_core::time::Clock for OffsetClock {
    fn now(&self) -> oath_core::time::Timestamp {
        let now = oath_core::time::Clock::now(&oath_core::time::SystemClock);
        oath_core::time::Timestamp::from_unix_nanos(
            now.unix_nanos() + i128::from(self.seconds) * 1_000_000_000,
        )
        .unwrap_or(now)
    }
}

/// The variable that, in a build with the `test-in-process` feature alone,
/// puts a daemon's log under its data directory: the command line's tests
/// always name a data directory of their own, and a test never writes the
/// machine's state directory. Whatever `XDG_STATE_HOME` says: every test's
/// command is given a state directory that does not exist, so that
/// none reads the person's, and a log there could not be opened; a test of
/// where a log goes clears the variable. A build that serves a person never
/// reads it.
pub const LOG_IN_DATA_FOR_TESTS_VARIABLE: &str = "OATH_TEST_LOG_IN_DATA";

/// Whether [`LOG_IN_DATA_FOR_TESTS_VARIABLE`] puts this process's daemon
/// log under its data directory: never outside a build with the
/// `test-in-process` feature.
#[must_use]
pub fn log_in_data_for_tests() -> bool {
    #[cfg(feature = "test-in-process")]
    if std::env::var_os(LOG_IN_DATA_FOR_TESTS_VARIABLE).is_some() {
        return true;
    }
    false
}

/// The variable that, in a build with the `test-in-process` feature alone,
/// runs a command of the command line's tests in process, as
/// `--in-process` does, unless it names a daemon with `--socket` or
/// `--daemon`: how a test that is not about which host a command uses starts no
/// daemon. A build that serves a person never reads it.
pub const IN_PROCESS_FOR_TESTS_VARIABLE: &str = "OATH_TEST_IN_PROCESS";

/// Whether [`IN_PROCESS_FOR_TESTS_VARIABLE`] keeps this process's command in
/// process: never outside a build with the `test-in-process` feature.
#[must_use]
pub fn in_process_for_tests() -> bool {
    #[cfg(feature = "test-in-process")]
    if std::env::var_os(IN_PROCESS_FOR_TESTS_VARIABLE).is_some() {
        return true;
    }
    false
}

/// A runtime of the kind a host binary runs on, multi-threaded or on the
/// calling thread alone, every thread it starts, its workers and its
/// blocking pool's, given [`HOST_THREAD_STACK_BYTES`], with every driver
/// enabled.
///
/// # Errors
///
/// Returns the failure to build it.
pub fn host_runtime(multi_thread: bool) -> std::io::Result<tokio::runtime::Runtime> {
    let mut builder = if multi_thread {
        tokio::runtime::Builder::new_multi_thread()
    } else {
        tokio::runtime::Builder::new_current_thread()
    };
    builder
        .thread_stack_size(HOST_THREAD_STACK_BYTES)
        .enable_all()
        .build()
}
/// Every credential value this process's resolvers have handed out,
/// scrubbed from a line of the host's log.
pub use oath_execution::credential::scrub_handed_out;
/// The egress forwarder's body, which the installed binary's hidden
/// subcommand runs inside a sandbox with network.
pub use oath_execution::egress::forwarder::{
    Forwarder as EgressForwarder, SUBCOMMAND as EGRESS_FORWARDER_SUBCOMMAND,
    run as run_egress_forwarder,
};
/// Make a tree the host made read-only, or one a process made unreadable,
/// removable again, through the host's handle walk, following no link out
/// of it: what a view's removal does, and what every test binary's
/// fixtures do before their temporary directories are removed, the command
/// line's among them, which reaches the execution crate only through this one.
pub use oath_execution::isolation::make_removable;
/// What an agent program signing its person in opens a page with in its
/// sandbox, the body of the installed binary's hidden subcommand.
pub use oath_execution::program_agent::browser::{
    SUBCOMMAND as PROGRAM_BROWSER_SUBCOMMAND, run as run_program_browser,
};
/// What an agent program starts in its sandbox to reach this host's tools,
/// the body of the installed binary's hidden subcommand.
pub use oath_execution::program_agent::tools_link::{
    SUBCOMMAND as PROGRAM_TOOLS_SUBCOMMAND, ToolsLink as ProgramToolsLink, run as run_program_tools,
};
/// The host's own executable, opened at its start and bound into its
/// sandboxes from that descriptor, never its path.
pub use oath_execution::sandbox::executable::HostExecutable;

/// This host's own folder of its person's runtime directory, gone with the host however
/// it ends: `None` where the platform names no such directory.
#[must_use]
pub fn host_run_folder() -> Option<std::path::PathBuf> {
    use oath_execution::program_agent::start;
    start::host_folder(&start::default_root()?)
}
/// The body of the step that lays a sandbox's covers again, which the installed binary's hidden
/// subcommand runs from outside it.
pub use oath_execution::sandbox::covers::{
    OWN_EXECUTABLE, SUBCOMMAND as COVERS_SUBCOMMAND, laid_by as covers_laid_by,
    run as run_covers_step,
};
/// The Landlock step's body, which the installed binary's hidden subcommand
/// runs inside a sandbox before its command.
pub use oath_execution::sandbox::landlock::{
    Probe as LandlockProbe, SUBCOMMAND as LANDLOCK_SUBCOMMAND, Step as LandlockStep,
    probe as landlock_probe, run as run_landlock_step,
};
pub use session::{
    AgentCancellation, AnsweredQuestion, Archived, ChangesetPublication, DeclinedSignIn, Deleted,
    Forked, HistoryRestore, HistoryTurn, InProcessSessionRuntime, InitialTask, PendingSignIn,
    RestoreAsk, RestoreListing, RestoreMade, SessionHandle, SessionRecords, SessionRuntime,
    checkpoint_task_state,
};
pub use tools::{ToolCatalog, ToolOutcome};
pub use turn::{Cancellation, TurnOutcome};

#[cfg(test)]
mod tests {
    /// Recurse `depth` times, each frame holding `FRAME` bytes the compiler
    /// cannot drop: a path `depth` times `FRAME` deep.
    #[inline(never)]
    fn deep(depth: usize) -> u8 {
        const FRAME: usize = 16 << 10;
        let frame = std::hint::black_box([depth as u8; FRAME]);
        if depth == 0 {
            frame[FRAME - 1]
        } else {
            deep(depth - 1).wrapping_add(std::hint::black_box(frame[0]))
        }
    }

    // A host runtime gives its workers and its blocking pool
    // `HOST_THREAD_STACK_BYTES`: a path of 3 MiB, more than tokio's default 2
    // MiB holds, runs on a multi-threaded one's worker and on either's blocking
    // pool. A runtime on the calling thread runs its tasks there, on whatever
    // stack that thread has.
    #[test]
    fn a_host_runtimes_threads_hold_more_than_tokios_default_stack() {
        const DEPTH: usize = 192; // 192 frames of 16 KiB: 3 MiB.
        let runtime = super::host_runtime(true).unwrap();
        let on_a_worker =
            runtime.block_on(async { tokio::spawn(async { deep(DEPTH) }).await.unwrap() });
        for multi_thread in [true, false] {
            let runtime = super::host_runtime(multi_thread).unwrap();
            let on_the_pool = runtime
                .block_on(async { tokio::task::spawn_blocking(|| deep(DEPTH)).await.unwrap() });
            assert_eq!(on_a_worker, on_the_pool);
        }
        assert_eq!(super::HOST_THREAD_STACK_BYTES, 8 << 20);
    }
}
