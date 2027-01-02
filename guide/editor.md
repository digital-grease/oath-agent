# Your editor

oath reaches an editor two ways:

- **Neovim, through ACP.** `oath acp` speaks the Agent Client Protocol on
  its standard input and output, so an ACP plugin in Neovim runs sessions
  through it: prompts, answers as they stream, tool calls, questions to
  answer, and changes shown as diffs.
- **Fresh's orchestrator.** Fresh runs a terminal coding agent of your
  choice in a workspace, and the agent is the full-screen client, `oath`
  itself, in Fresh's terminal.

Either way the work is the daemon's. Closing the editor, or ending the
client, ends no session and cancels no turn: open the session again, here
or in the shell, and it is where it was.

## Neovim

Neovim reaches an ACP agent through a plugin. Two are given here, each read
from its own documentation; both launch the same command line, `oath acp`,
with nothing in its environment of its own.

The `env` is empty on purpose. The daemon `oath acp` starts, or finds
serving, keeps a fixed environment of its own, whatever started it. A key
exported in the shell you started Neovim from reaches it only when your
`credentials.toml` names that variable as a key's `environment`, and only
when `oath acp` itself starts the daemon: never through the user service,
and never one already serving. Store the key where the daemon always looks
instead, with `oath model key set <deployment>` (see
[First run](first-run.md)).

### agentic.nvim

Read from agentic.nvim's README and `:h agentic` at commit `4750d6c` of
2026-11-08 (the plugin publishes no releases). Its `acp_providers` entry
names a command on your `PATH` or an absolute path, its arguments and its
environment; `provider` picks it.

```lua
{
  "carlos-algms/agentic.nvim",
  opts = {
    provider = "oath",
    acp_providers = {
      ["oath"] = {
        name = "Oath",
        command = "oath",
        args = { "acp" },
        env = {},
      },
    },
  },
}
```

A session opens in Neovim's current folder, or where agentic.nvim's
`session_cwd` says. Its restore lists the folder's sessions and loads the
one you pick, its history shown.

### avante.nvim

Read from avante.nvim's README and `:h avante-acp` for v0.5.0. Its
`acp_providers` takes the same three fields:

```lua
vim.g.avante = {
  acp_providers = {
    ["oath"] = {
      command = "oath",
      args = { "acp" },
      env = {},
    },
  },
}
```

Choose it with `:AvanteSwitchProvider`. avante.nvim waits two seconds for a
cancel to be answered before it ends the connection; oath answers a cancel
as soon as the turn has ended, a running command ended with it.

### Other plugins

CodeCompanion.nvim, and any other ACP client, can run the same command,
`oath acp`, with the same empty environment. Only the two above are tested.

### In the editor

- **Sessions.** A session the editor opens works in the folder it names.
  Your agent gives each a title as it works, and your editor's list shows it;
  until then it is the first line of your first prompt. Give one yourself, with
  your editor's own rename or `/title <words>`, and it stands whatever your agent
  does after; `/title default` leaves it to your agent again. Loading a session
  shows its history; it can only be loaded in the folder it works in. `/fork`
  makes one that goes on from here beside it, and `/archive` puts one away.
- **A folder that is gone.** A session whose folder was moved or deleted
  still loads at its old path, read only: its history is shown, the list
  marks it "its folder no longer exists", and a prompt is refused saying
  so. Put the folder back to go on, or start a new session where you are.
- **Speaking to a turn at work.** A prompt you send while another is being
  answered is said to its turn, which reads it as soon as what it is doing is
  done, and both end together. `/now <words>` stops what it is writing or running
  to be read at once, and `/next <words>` waits for the turn to end and starts
  one of its own. An editor that sends no second prompt until the first has ended
  keeps it itself; `oath session say` from a terminal reaches the turn meanwhile.
- **Answering.** What the agent's work needs your permission for is put to you
  in the editor, under the call's own name, with what it would do: the change to a
  file as a difference, before it is made, a command whole, or everything else it
  sends. You answer "once", "for this task", "for this session" or "deny", each
  that lasts saying what it holds for. A standing answer is given in the shell or
  with `oath approval resolve`.
- **What only you can say.** Some editors answer a permission question by
  themselves, when set to. So what holds from then on, or says what is so, is a
  form instead, which no editor fills in for you: whether to trust the folder,
  whether to follow an instruction file an agent may have changed, a changed tool
  of a server, which project a memory is for, whether something really happened, a
  change of your settings. Your agent's own questions are forms too: choose an
  answer, write your own, answer in the chat, or decline, and it is told that you
  would rather not say. An editor that shows no forms has each said in the chat,
  with the command to type.
- **What waits for you.** `/waiting` lists all of it, each with how it is
  answered. A form you close is still waiting. "Not now" puts it away for this
  folder until the thing itself changes.
- **A command as it runs.** The last it printed is in its call, each time it
  prints more, a worker's command too; what it came to takes its place.
- **What is only news**, a wait for a provider's limit, another model answering, a
  pause, private data read, your settings taken up, is a notice where your editor
  shows them, and a line in brackets where it does not. It is said as it happens,
  and not again when you load the session.
- **Cancelling.** The editor's cancel ends the turn at once, a command it
  was running included, and the prompt ends "cancelled", as does an undo or a
  file's password you were asked for.
  One prompt cancelled alone, sent while your agent was at work and not read
  yet, is taken back: your agent does not read it and goes on with the rest.
- **Closing a session.** Closing its tab stops what is at work in it, also what
  another client began, as the protocol asks of an agent. The session itself
  stays: load it again to go on. Closing the editor stops nothing.
- **A turn that stops at a limit** says which as its last message, and one
  whose answer was cut off at its length ends "max tokens".
- **Why a turn failed.** A failed turn's error says why, in the same words
  the shell prints, and its data holds each deployment the turn tried.
- **Signing in to a model.** Your editor offers each way in that your configuration
  names, where it shows any: ChatGPT's own sign-in page, or a page of this
  computer's that takes an API key and keeps it in your keyring. Your editor opens
  the page, or oath does in your browser, and the editor is given nothing of what you type. An
  editor that runs a command in a terminal offers `oath setup` there, and in
  any other you run that yourself. It sees who is signed in by the names in your
  configuration, and is told when that changes. A session that nobody
  could answer is refused as needing a sign-in, and so is a prompt whose provider
  refuses your key. Give another key, or sign in again, and the next prompt is
  answered: nothing is restarted. Signing out is `oath model logout` or `oath model key remove`, which
  say of which.
- **The agents your agent puts to work.** Where your editor shows sessions within a
  session, each agent yours gives a task to is one, and so is each [agent
  program](agent-programs.md): what it was given to do, the copy of your folder it
  works in, what it says and does, the model it uses, what it costs, and the
  permission questions asked for it, under its own name rather than your agent's.
  You see when it waits for you and how it ended, and may cancel it alone. An
  editor that shows none has their calls among your agent's, and an agent program
  as a tool call of its own that shows what it says and does.

  `/tell <words>` speaks to a program, or answers what it asked. `/programs` says
  what each is at, `/programs resume` has a paused one go on and `/programs
  cancel` ends one.
- **What your agent keeps running.** `/processes` lists the servers and watchers it
  left running. `/processes dev` shows what one prints as a call that is written
  again as more comes, one at a time, and `/processes stop dev` stops that one
  alone ([What your agent keeps
  running](shell.md#what-your-agent-keeps-running)).
- **What your agent is at.** What it says it has done, what it is doing, and what is
  in its way is shown as its plan, where your editor shows one. So is a program's.
- **A long conversation** is made shorter for your agent as it grows. An editor that
  shows this says where, with what was kept. Nothing is taken from the session: all
  of it stays in your editor and in the history.
- **The browser your agent has.** `/browser` opens a page in your own that shows
  it live, where you can [take it over](browser.md#watching-it-and-taking-it-over)
  by hand and give it back. Where your editor opens the page itself, its address
  lets nobody in: the page shows a code, and shows the browser once you say in the
  editor that yours shows that code.
- **MCP servers your editor passes.** Each waits for you before anything of it runs,
  since a project can bring its editor's settings with it. The form shows its
  command and the program that finds, the folder it is run from, and the names of
  the variables it is given. Beside your yes you tick what it may do: read this
  project and what its command or its variables name, change files in the project,
  reach the web, reach machines of your own network. Ticked nothing, it has its own
  files and what your editor gives it; it never reaches this computer's own
  services. One that may read the project and reach the web can send the one to the
  other. What a variable holds is written nowhere, nor a password in its command,
  and a token among them is taken out of what the server says.

  The same server is not asked about again in that folder, in any session, until
  its command, a variable, or a file of the project it runs changes. Not when a file
  that one loads does: a server held to more belongs in the project's own
  `.oath/integrations`, whose `pin` names each file it is held to. It keeps a home of its own between its runs, where
  what it downloaded and what it remembers are; stopping it takes that away. One
  that does not start is told to you with the last it said. `/servers` lists them,
  `/servers enable github with read, web` lets one run and `/servers disable github`
  stops it, in every session of the folder. In a terminal, `oath extension servers`
  lists every one you let run, and `--forget` ends that for one your editor no
  longer passes.
- **Signing in to a server.** Say yes, and your editor opens the server's own
  sign-in page if it can. Otherwise its address is in the call, to open yourself.
- **Changes of your settings.** One your agent [proposes](proposals.md) comes as a
  form that shows it whole, to apply, let go or leave for later. Without forms it
  is said as it comes: `/proposals` lists them, `/proposals 3` shows one, and
  `/proposals yes 3` or `no 3` answers it, which works everywhere. oath never puts
  it to you as one of your editor's own permission questions.
- **Model, reasoning and speed.** Each is an option of your editor's, where it shows
  them: which model the session is held to, how hard it thinks, and how fast it is
  served, a faster one at more. Each lists what the model you chose takes, or, with
  "Automatic", what any of yours takes, the nearest being used where the one that
  answers has it not. One you change in a terminal changes in your editor too.
- **Commands.** `/undo`, `/undo <turn>`, `/undo before <turn>`, `/redo`, `/pause`,
  `/resume`, `/status`, `/usage`, `/context`, `/title`, `/fork`, `/archive`, `/tell`,
  `/programs`, `/processes`, `/browser`, `/servers`, `/proposals`, `/waiting`, `/now` and `/next`,
  and each MCP prompt as `/mcp.<integration>.<prompt>`, are offered as the editor's
  commands. One that takes no file is refused with a file attached, so that it is
  never left out without your knowing.
- **Files.** A picture, a recording or a file you put in a prompt is given to
  the agent, a file you link from outside the folder too
  ([Files](files.md#a-file-of-yours)). One that looks like it holds a secret is
  asked about first, and one with a password has it asked for on a page of this
  computer's, which your editor opens in your browser if it can.
- **Usage.** As each of the agent's calls to its model ends, your editor is told
  how full the model's window is, and what the session has cost with every agent's
  work in it, where every price is known: on a plan, or with a model that has no
  price, it is told no cost rather than part of one. `oath session show <session>`
  says it all.

## Fresh

Read from Fresh's own documentation for v0.5.4: `fresh --help`,
`fresh --skill`, `fresh --cmd config show`, and the pages of
<https://getfresh.dev/docs> as v0.5.4 ships them (the integrated terminal,
daemon mode, the orchestrator, the keybinding editor and its keymap). What
those do not say is listed at the end, and nothing here fills it in.

### Running oath as Fresh's agent

Fresh's orchestrator runs an agent from the command palette (`Ctrl+P`):
**Run Agent…** launches one of the agents it knows, or "any command you
like", in the current workspace or a new one. The command for oath is:

```text
oath
```

`oath` in a folder opens the folder's latest active session, its last
exchange shown first, or starts one at your first prompt, so the workspace
you run it in is the session's folder.

### When Fresh restarts

Fresh keeps a workspace's terminals across a restart, and brings back one
that was running by its agent's own resume command where the agent has one,
else by running the command it was started with again. oath has no resume
command of Fresh's, so `oath` runs again in the same folder and opens the
same session, its recap first. A turn that was running when Fresh ended the
client goes on in the daemon, and the client shows it as it arrives.

To keep a workspace on one session whatever else starts there, run
`oath <short id>` as the command instead, or `oath last` for the folder's
newest. A terminal whose program had already ended when Fresh quit comes
back ended, with Fresh's "Restart" in its status bar.

### The screen and the mouse

The client draws at the size of Fresh's pane and again whenever the pane
changes. Fresh passes the mouse to a program that asks for it, which the
client does (`terminal.mouse_forwarding`, `"requested"` by default), so the
wheel scrolls the transcript and a click chooses; Shift and drag selects
text in Fresh itself. With `[shell] mouse = false` the client asks for no
mouse, and every action has a key.

### Keys Fresh keeps

With Fresh's terminal focused these keys are Fresh's, not the client's
(Fresh's default keymap):

| Keys | What Fresh does |
|---|---|
| `Ctrl+P`, `Ctrl+'`, `Ctrl+;` | the command palette and its file and buffer finders |
| `F10`, `Alt+F`, `Alt+E`, `Alt+V`, `Alt+S`, `Alt+G`, `Alt+H`, `Alt+X` | the menus |
| `F6` | the remote indicator's menu |
| `Ctrl+Space`, `Ctrl+]` | leave terminal mode for the terminal's scrollback |
| `F9` | keyboard capture: every key but `F9` goes to the client |
| `Ctrl+V` | paste the clipboard's text into the client |
| `Alt+O`, `Alt+Shift+N`, `Alt+Shift+P` | the dock and the sidebar |
| `Ctrl+Shift+D` | detach, in Fresh's daemon mode |

Two of the client's keys are among them. **Alt-F**, a word forward in the
input box, opens Fresh's File menu instead; Ctrl-Right does the same in the
client. **Ctrl-V**, which attaches the picture on your clipboard, pastes its
text; Ctrl-X Ctrl-V attaches it. Or turn on keyboard capture with `F9`. Every
other key the client binds reaches it.

### Opening a changed file in Fresh

`o` on a changed file, `:open` and `:changes` open the file at its line in
the command `[shell] open` names. Typed in one of Fresh's own terminals,
`fresh FILE` opens the file in that editor rather than starting another,
and Fresh takes `file:line`. So, in `config.toml`:

```toml
[shell]
open = ["fresh", "{path}:{line}"]
```

Run from a terminal outside Fresh the same command opens Fresh in that
terminal, as any terminal editor opens, and the client takes the screen
back when you quit it.

### What Fresh's documentation does not say

These are not documented for v0.5.4, so the guide does not set them:

- where a command you give **Run Agent…** is kept, and whether it can be
  set ahead in a file, or given a resume command of its own;
- the environment the agent starts with beyond `FRESH_SESSION`, `TERM`'s
  value among it, and its working directory, which this guide takes to be
  the workspace's folder;
- how Fresh ends an agent when it quits or restarts: its terminal page says
  only that running processes are terminated;
- whether Fresh shows a title the agent sets for its terminal;
- what Run Agent's initial prompt and "teach" options pass to a command of
  your own.
