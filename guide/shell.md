# The shell

`oath` with no command opens the shell on the folder you run it in: the
latest active session there, or a new one that your first prompt starts.
`oath --new` starts a new one whatever exists, and `oath <session>` opens
the one you name, by its short id, six or more of its last digits, or
`last`.

On a terminal the shell is a full-screen client. Where it cannot be, it is
the line shell, which reads a line per prompt and prints a line per event.

## The screen

From the top:

- **The header**: `oath` and the folder, and at its right the model the
  session runs on and how hard its turns think, `claude-sonnet-5-5 ·
  high`. It follows a change of either within a turn's first model call,
  and at once after `:reasoning` or `:pin`.
- **The transcript**: everything the client has shown since it opened, a
  recap of the session's last exchange first. Your prompts start with
  `›`, and the agent's answers are drawn as they stream, their Markdown
  drawn rather than shown: headings, bold and italic words, `code`, lists
  and blocks of code beside a gutter. Each tool call is one line saying
  what it did and what it came to, folded until you open it (see Reading
  the transcript below). A blank line sets each prompt, answer, turn's end
  and run of calls apart.
- **The questions panel**, folded to a line at the transcript's foot while
  a question waits, until you open it: then on the transcript's right when
  the terminal is at least 120 columns wide, and narrower, a box over the
  transcript's foot (see Questions and answers below).
- **The input box**, where you type a prompt or a `:` command.
- **The status bar**: the session's short id; the turn's
  state, one of idle, running (for how long, and on what model), retrying
  (with why and the attempt), waiting for a provider's limit (which, and
  for how long), waiting on you (with how many questions),
  paused, cancelling, or held (and why); the session's tokens so far and
  its cost, `not priced` for a model whose prices you did not declare
  (never a cost of zero) or `plan` for a ChatGPT plan; and the context's
  fill as of the last turn's end, `ctx 34%` and a thin bar of ten cells,
  drawn as a warning from 80% and an alarm from 95%. Its parts are apart by
  a dot. At its right, what the client has to tell you: a search's count, a
  copy, `restart to apply` once the daemon's configuration or executable
  changed, or the keys of the pane you are in. Short of room it leaves out
  the cost. The folder is the header's; a theme's `[layout] status` can put
  it in the bar too.

From 60 columns by 16 rows the screen is as above. Below that there is no
header, the input box is one line and the status bar leaves out the cost,
keeping the short id, the turn's state, the tokens and the context's fill.
And below 40 by 10 the client says the terminal is too small and draws
everything again once it is larger. Nothing that arrives meanwhile is lost.

## Typing

Type a prompt in the input box and press Enter to send it, whatever lines
it holds. An empty one sends nothing. Alt-Enter or Ctrl-J starts a new line,
and so does Enter after a `\` at a line's end, the backslash dropped. A
pasted block goes into the box whole, its lines kept, and is never sent by
its own line breaks: Enter sends it. The box is three rows high and grows
with what it holds to a third of the screen.

It edits as a shell's line does, over several lines: the arrows, Home and
End, Ctrl-A and Ctrl-E, Ctrl-W, Ctrl-U and Ctrl-K, Alt-B and Alt-F by words.
A wide character takes the columns it is drawn in.

Commands start with `:`, as in the line shell: `:quit` leaves, `:sessions`
lists the folder's sessions, `:resume` continues a task the daemon held for
you, `:cancel` cancels the running turn, and `:undo`, `:show`, `:accept`,
`:signin` and the rest work as they do there. A line is a command when
`:` and a letter begin it; one beginning `:)` or `: ` is a prompt, as in
the line shell. The client's own are never sent as a prompt:

- `:attach <path>` gives a file with your next message, or with your answer to
  the agent's question, and `:attach` alone, or Ctrl-V, the picture on your
  clipboard ([Files](files.md#a-file-of-yours)). Paste a file's path or drop
  the file on the terminal, and the box offers it: Tab attaches it, and nothing
  in it is read before. The box names what goes with the message.
- `:edit` composes a prompt in your editor, as Ctrl-X Ctrl-E does with what
  the box holds: `$VISUAL`, else `$EDITOR`, else `vi`, on a file only you
  can read in the runtime directory. Once the editor ends the client takes
  the screen again and sends what you saved, once, and nothing if you saved
  nothing; the file is removed.
- `:open <path>[:<line>]` opens a file of the session's folder in your
  editor at a line, and `:open <n>` the `n`th that `:changes` lists;
  `:open` alone offers those files to pick from.
- `:changes` lists the files the latest turn changed, each with its first
  changed line.
- `:history clear` empties the history.
- `:copy file` writes a copy to a file (see Copying below).
- `:help` shows the keys and the commands, as F1 does.
- `:drop` discards a prompt held while a question waits.

Every command is in the table under Commands below.

## What your agent keeps running

Your agent can start a program and leave it running while it goes on: a
development server, a watcher, a database. You see it, and stop it alone.

- **`:processes`** lists each: what it runs, for how long, the last line it
  printed, and, for those that ended lately, how.
- **`:processes dev`** shows what one prints, as it comes. It follows the end;
  scroll up and it stays where you are, `End` follows again, Esc closes it.
  Name one by a word of its command or by the end of its name in the list, or
  leave the name out where one alone runs.
- **`:processes stop dev`** asks it to end, and ends it five seconds later if it
  has not; `stop dev now` does not ask. `interrupt` sends what Ctrl-C does, and
  `reload` a hang-up, which many servers take for reading their settings again.
  Your agent is told that it was you, so it does not start it again unasked.
- **`:processes type y`** types to it, and `close` ends its input. Where several
  run, name it by the end of its name, `:processes type 4f2a y`: a word would be
  taken for what you are typing.
- **`:processes type --hidden`** asks for a secret: what you type is shown to
  nobody, is in no history and no record, and is taken out of what the program
  prints, as it is or in base64. Without it, what the program prints back is what
  your agent can read. A program that writes it some other way still can.

In an editor the same are `/processes`, but for `--hidden`, since an editor keeps
what you write in it. At a terminal they are `oath process list`, `show`, `stop`,
`interrupt`, `reload`, `type` and `close`; `show --follow` goes on as it prints.

It shows the latest four megabytes while a program runs. A program draws nothing
here that needs a whole screen, as `htop` does, and one that holds back what it
prints when it is not at a terminal is seen when it lets go of it.

## Speaking to your agent while it works

You need not wait for a turn to end. What you type while one runs is said to
it: your agent reads it as soon as what it is doing is done, answers it if you
asked something, and goes on with it in mind.

- **A command that is still running goes on**, and your agent hears you beside
  it. One that takes a second or two is waited for.
- **A turn that waits** for a process, or for agents it gave work to, stops
  waiting to hear you, and waits again once it has answered. Its agents are
  not stopped.
- **`:now <words>`** does not wait for anything: the answer being written ends
  where it is, and so does the command or code being run, and your agent reads
  you at once. What it had written is kept, marked as cut off.
- **`:next <words>`** keeps a prompt for the next turn, which begins with it once
  this one ends.

The words are marked until your agent has read them. A turn never ends over
something it has not read, and if one fails, or meets a limit you set, before it
could answer you, the next begins by itself with what you said. Cancelling
is different: nothing begins, and your words stay in the conversation for your
next prompt.

A turn that waits for an approval reads you once you have answered it. While your
agent waits for you to answer a *question*, what you type is held, as the next
section says.

From another terminal, `oath session say <session> <words>` does the same, with
`--now` for at once and `--attach <file>` for a file.

## Questions and answers

Every question the session waits on you for, an approval, a question its
agent asked you or a sign-in to an MCP server, is listed in the questions
panel, oldest first, the selected one opened. The panel is folded until you
open it, so the transcript has the whole width: while a question waits, a
line at the transcript's foot says how many, the status bar counts them,
and the transcript shows each as it arrives. A question arriving never
opens the panel or takes the focus from the input box. Ctrl-Q or a click
on that line opens it and moves you to it, beside the transcript on a
terminal at least 120 columns wide and over its foot on a narrower one.
Esc, Ctrl-Q again or a click on its title folds it, and it folds once
none waits.

An approval is shown with each answer it offers and what that answer would
allow, before you choose it:

```text
? process.exec: build the crate
  d  deny
  o  once     this call only: process.exec on workspace ...
  t  task     process.exec on workspace ... until this task ends
  s  session  process.exec on workspace ... until this session ends
  p  policy   a standing rule for you: process.exec on workspace ..., in every session, until you withdraw it
  d o t s p to answer, Enter for all it sends
```

Press an answer's letter, or move to it with Up and Down and press Enter,
or click it. `policy` makes a standing rule, so the panel asks once more:
press `p` again to make it, or Esc to leave the approval unanswered. From
the input box, `:a <letter>` answers the oldest approval and
`:a <approval> <letter>` the one named by its short id; `:a p` asks once
more in the panel, and `:a p yes` is your second yes. Enter on the approval
itself, or `:show approval <approval>`, shows everything its call would
send, scrolled with the arrows and searched with `/`; Esc closes it. An
answer the host did not say the reach of is not offered; deny always is.
`oath approval resolve <approval>` with no answer prints the same lines in
another terminal, and `oath policy rules` lists the standing rules you
made, `oath policy withdraw` withdrawing one.

What you type, or compose in your editor, while the agent waits for you to
answer a question of its own is not taken for the answer: it is held, shown
above the input box, and sent once the turn ends and nothing waits. `:drop`
discards it. An approval is never answered by words, so what you type while one
waits is said to the turn.

A question the agent asked you is answered in the input box, but only once
you choose it: Enter on it in the panel turns the input box to its answer,
labelled with the question; your next Enter sends it, and Esc turns the box
back to a prompt. `d` says that you would rather not answer it, as `:decline`
does: the agent is told so and goes on without. It is told never to ask for a
password or a key, and a question that plainly does is not put to you. A sign-in is
begun by Enter, as `:signin` begins it, and declined by `d` the same way.

In the line shell the same questions are printed with their answers, and
answered with `:a`, `:a <letter> yes` for a standing rule, and
`:answer <question> <words>`.

## History

Every prompt and command you send is kept in
`$XDG_STATE_HOME/oath/shell_history` (`~/.local/state/oath/shell_history`),
the latest 1,000, so the next client has them too. The file is yours alone,
`0600` in a directory `0700`; a file or directory another user could read is
not used, and the client says so. Up on the box's first line and Down on its
last walk the history, and Down past the latest gives back what you were
typing. Ctrl-R searches it: type to narrow, Ctrl-R or Up for an older match,
Down for a newer, Enter puts the match in the box without sending it, Esc
closes. `[shell] history = 0` keeps none.

## Cancelling and leaving

Ctrl-C clears the box. On an empty box with a turn running it cancels the
turn, as `:cancel` does, and the status bar says `cancelling` until the turn
ends, whichever of the two asked. A second Ctrl-C within two seconds of one
on an empty box, a turn running or not, leaves the client; the session goes
on. Any other key between the two makes the second a first again. Ctrl-Z
leaves the screen and suspends the client; `fg` brings it back.

## Undoing a turn

`:undo` shows the plan of putting the folder back as it was before the
latest turn, or before the one named and every later one, and `:restore`
carries out the plan the shell printed last; `:redo` plans the reverse. The
conversation goes back with the folder: you go on in a new session, as it was
before that turn, and the one undone is archived, for `:redo` to bring back.
Undo works on the folder alone: the files the session's agents changed
there, by a patch, a command, Python or a child's published change set,
from the restore point taken before each turn. A file you changed since
is left as you left it, and listed. What a turn did beyond the folder,
a request it sent, a message, a push, a call to an MCP server or a remote
agent, undo cannot take back: the plan says "it cannot undo what reached
beyond the folder" and names each such operation, so you can see what is
left to put right yourself. Neither undo nor redo runs a turn again:
they put files back.

Restoring a backup is not undo either: work that was open when the
backup was taken is not continued by itself after `oath restore`, but
waits for you ([Data](data.md#backup-and-restore)).

## Opening a changed file

A `patch` call names the file it changed with its first changed line, as
`tool patch src/lib.rs:12`; a file a command changed is not named, and
`:changes` does not list it. Select the call in the transcript and press `o` to
open the file in your editor at that line. The file is the session's folder
joined with the path the call named, and one that resolves anywhere outside
the folder, by `..` or a link, is not opened.

The editor is `[shell] open`, a program and its arguments with `{path}` and
`{line}` where the file and the line go, run without a shell. Without it the
client runs `$VISUAL`, else `$EDITOR`, else `vi`, with `+{line} {path}`, the
form vi, Vim, Neovim, nano and Emacs take; an editor taking another form is
set with `open`. The client leaves the screen while a terminal editor runs
and takes it again once the editor ends; with `[shell] open_wait = false` it
starts a graphical editor and goes on.

## Keys

The client's keys are one table, the one F1 and `:help` show. Tab moves
between the input box, the transcript and the questions panel, and Esc goes
back to the input box.

| Keys | Where | What they do |
|---|---|---|
| F1 | everywhere | show the keys; Esc closes |
| `?` | the transcript, the panel | show the keys; in the input box it is a character of the prompt |
| PageUp | everywhere | scroll the transcript a page up |
| PageDown | everywhere | scroll it a page down |
| Shift-Up | everywhere | scroll the transcript a line up |
| Shift-Down | everywhere | scroll it a line down |
| Tab | everywhere | move the focus: the input box, the transcript, the panel |
| Shift-Tab | everywhere | move the focus back |
| Esc | everywhere | close the search, the history or the keys; else back to the input box |
| Ctrl-C | everywhere | clear the prompt; on an empty one cancel the running turn; twice within two seconds, leave the client, the session going on |
| Ctrl-Z | everywhere | leave the screen and suspend; `fg` brings it back |
| Enter | the input box | send the prompt, whatever lines it holds; after a `\` at a line's end, a new line |
| Alt-Enter, Ctrl-J | the input box | add a line |
| Left | the input box | a character back |
| Right | the input box | a character forward |
| Up | the input box | a line up; on the first line, the prompt sent before |
| Down | the input box | a line down; on the last line, the prompt sent after |
| Home, Ctrl-A | the input box | the line's start |
| End, Ctrl-E | the input box | the line's end |
| Alt-B, Ctrl-Left | the input box | a word back |
| Alt-F, Ctrl-Right | the input box | a word forward |
| Backspace, Ctrl-H | the input box | delete the character before the cursor |
| Delete | the input box | delete the character under the cursor |
| Ctrl-W | the input box | delete the word before the cursor |
| Ctrl-U | the input box | delete to the line's start |
| Ctrl-K | the input box | delete to the line's end |
| Ctrl-R | the input box | search the prompts sent before: type to narrow, Ctrl-R or Up for an older one, Down a newer, Enter takes it, Esc closes |
| Ctrl-V, Ctrl-X Ctrl-V | the input box | attach the picture on your clipboard, as `:attach` does; Tab attaches the files a paste names |
| Ctrl-X Ctrl-E | the input box | compose the prompt in your editor, as `:edit` does |
| Up | the transcript | select the message above |
| Down | the transcript | select the message below |
| Home | the transcript | go to the transcript's start |
| End | the transcript | go to its end |
| `/` | the transcript | search it as you type; Enter keeps the search, Esc closes it |
| `n` | the transcript | the next match |
| `N` | the transcript | the previous match |
| `y` | the transcript | copy the selected message |
| `Y` | the transcript | copy the latest answer |
| `o` | the transcript | open the file the selected tool call changed in your editor, at its line |
| Enter, Space | the transcript | open the selected tool call to show all it returned, or fold it to its line; a click on its line does the same |
| Ctrl-O | everywhere | open every tool call, or fold every one; the calls after it arrive the same way |
| Ctrl-Q | everywhere | open the questions panel and move to it; again, fold it; a question arriving never opens it or takes the focus |
| Up | the panel | the question or answer above |
| Down | the panel | the question or answer below |
| Enter | the panel | on an answer, give it; on an approval, show all its call sends; on a question, answer it in the input box; on a sign-in, sign in |
| `d` | the panel | deny the selected approval, or decline the sign-in or the agent's question |
| `o` | the panel | allow it once, this call only |
| `t` | the panel | allow it for the task |
| `s` | the panel | allow it for the session |
| `p` | the panel | allow it from now on, a standing rule for you; `p` again makes it, Esc keeps it unanswered |

## Commands

A line that starts with `:` is a command, never sent as a prompt; one that
names no command is refused, and `:help` lists them. The full-screen client
takes every command the line shell does and its own; the editor offers the
few it can as its `/` commands.

| Command | Where | What it does |
|---|---|---|
| `:help` | both shells | list the commands, and in the full-screen client the keys |
| `:quit` | both shells | leave; the session goes on |
| `:a [<approval>] <d\|o\|t\|s\|p> [yes]` | both shells | answer the oldest pending approval, or the one named: deny, once, task, session or policy; a policy answer, a standing rule, is sent only with yes |
| `:answer <question> <words>` | both shells | answer the agent's question named with your words |
| `:drop` | the full-screen client | discard the prompt held while a question waits |
| `:next <words>` | both shells, the editor | keep a prompt for the next turn, once this one ends, rather than say it to the turn at work, as a line alone does |
| `:now <words>` | both shells, the editor | stop what the turn is writing or running and have it read this at once |
| `:show approval <approval>` | both shells | show an approval whole, everything its call sends, as `oath approval show` does |
| `:cancel` | both shells | cancel the running turn, as `oath session cancel` does |
| `:pause` | both shells, the editor | pause the session: its turn stops at the next step, until `:resume` |
| `:resume` | both shells, the editor | resume a paused session, or continue a task the daemon held for you |
| `:status` | both shells, the editor | the session's state, route, pending questions, processes, usage and context |
| `:usage` | both shells, the editor | the session's tokens and calls so far |
| `:context` | both shells, the editor | the latest context budget, as `oath context budget` shows it |
| `:attach [<path>]` | both shells | give a file with your next message, read as you from anywhere you can: a picture, a document, a sheet, a recording; with no path, the picture on the clipboard |
| `:detach [<name>]` | both shells | leave out a file `:attach` gave, or every one with none named |
| `:pin [<model>]` | both shells | hold the session's routing to a model `models.toml` declares; with none named, the models it can be pinned to, to pick from in the full-screen client |
| `:unpin` | both shells | let the session's routing choose again |
| `:reasoning [<level>\|default]` | both shells | how hard the session's turns think, from the next model call: off, minimal, low, medium, high, xhigh or max, the nearest a model offers where it lacks it; `default` for the host's; with none named, the level now, and in the full-screen client the levels to pick from |
| `:speed [<speed>\|default]` | both shells | how fast the session's calls are served, from the next: standard, fast at about twice the price, or ultrafast, OpenAI's fastest, at up to six times it; `default` for each deployment's own; with none named, the speed now, and in the full-screen client the speeds to pick from |
| `:title [<words>\|default]` | both shells, the editor | what the session is called in every list of sessions; with words, what you call it from now on, whatever its agent does; `default` for its agent's own title again |
| `:fork` | both shells, the editor | a new session that goes on from where this one is, beside it: each goes its own way |
| `:archive` | both shells, the editor | put the session away: it takes no more prompts and is left out of the lists until `oath session unarchive` brings it back |
| `:sessions` | both shells | list this folder's sessions |
| `:new` | both shells | leave this session, going on, for a new one in this folder that your next prompt starts |
| `:verbose` | both shells | show each frame raw as well, on and off |
| `:thinking` | both shells | show what a model says as it works, and its thinking, on and off |
| `:signin [<integration>]` | both shells | sign in to the MCP server a call waits on, printing the address to open |
| `:decline [<integration>\|<question>]` | both shells | say you would rather not answer what your agent asked, or decline the sign-in a call waits on |
| `:show <path>` | both shells | show an instruction file an agent may have changed, as the host read it |
| `:accept <path>` | both shells | accept the instruction file `:show` showed, as it showed it |
| `:undo [<turn> \| before <turn>]` | both shells, the editor | show the plan of undoing the latest turn, or the one named and every later one |
| `:undo list` | both shells | the session's history as undo sees it |
| `:redo` | both shells, the editor | show the plan of redoing the latest undo |
| `:restore` | both shells | make the plan the shell printed last |
| `:publish <change set>` | both shells | publish one of the session's change sets |
| `:programs [resume\|cancel [<program's task>] [--minutes <n> ...]]` | both shells, the editor | list the tasks the session gave agent programs and what each is at; have a paused one go on, with more to work with if you say so; or cancel one |
| `:processes [<which> \| stop\|interrupt\|reload\|close [<which>] \| type [<which>] <words>]` | both shells, the editor | list the programs your agents keep running; see what one prints, as it does; stop one, send it Ctrl-C or a hang-up; or type to it, --hidden for a secret |
| `:browser` | both shells, the editor | watch the browser your agent has, in your own; take it over by hand, for a captcha or a sign-in, and give it back; or stop it |
| `:waiting` | the editor | all that waits for you in the session, each with how it is answered |
| `:servers [enable <name> [with read, write, web, network] \| disable <name>]` | the editor | the MCP servers your editor passes the session: what each runs and is given, letting one run and do what you say, or stopping it |
| `:proposals [yes\|no\|undo] [<number>]` | both shells, the editor | the changes of your settings your agent proposed: list them, show one by its number, apply it with `yes`, let it go with `no`, or see what `undo` would put back |
| `:tell [<program's task>] <words>` | both shells, the editor | tell an agent program at work something, or answer what it asked; the only one at work, where none is named |
| `:prompts` | both shells | list the prompts the MCP integrations offer |
| `/mcp.<integration>.<prompt> [name=value ...] [-- words]` | both shells, the editor | invoke an MCP prompt, with your words after -- |
| `:edit` | the full-screen client | compose a prompt in your editor, as Ctrl-X Ctrl-E does |
| `:open [<path>[:<line>] \| <n>]` | the full-screen client | open a file of the folder in your editor at a line, or the nth of `:changes`; with none named, the files `:changes` lists to pick from |
| `:changes` | the full-screen client | list the files the latest turn changed, numbered for `:open <n>` |
| `:copy file` | the full-screen client | write the selected message, else the latest answer, to a file only you can read |
| `:theme [<name>]` | the full-screen client | pick a theme from a list, each drawn as it is moved to, or switch this client to the one named; `:theme reload` reads them again |
| `:history clear` | the full-screen client | empty the prompts kept across clients |

`:status`, `:usage`, `:context` and `:show approval` open a box over the
transcript in the full-screen client, closed by Esc; the line shell prints
them.

`:theme`, `:reasoning`, `:pin` and `:open` given nothing to name open a
picker of their options in the full-screen client, the one in effect
marked `●`: type to narrow them, Up and Down to move, Enter to choose, as
if you had typed the command with it, and Esc to close, choosing nothing.
A click on an option chooses it too.

## Reading the transcript

New output follows the end of the transcript only while you are at the end;
otherwise a marker counts what arrived below, and End takes you to it.

Each turn ends with a line saying how it ended and what it used, its
context's fill left to the status bar:

```text
  done · 12.3k in · 1.1k out
  turn failed: the provider failed on box (127.0.0.1): connection refused; is the server running? oath model probe box · 12.3k in · 1.1k out
```

A turn that failed, was blocked, ran out of budget or was interrupted is
drawn as an error. A model call that failed says so, with why (`a model
call failed: rate limit`), so a retry is never mistaken for an answer. The
transcript shows only what it can say in words; `:verbose` shows every
event raw as well. The line shell prints each turn's end on two lines,
the second with the context's fill.

What the agent says as it works, before its answer, is drawn dimmed and
apart from it: "Reading the parser first." It is kept with the session and
shown again when you open it, but it is no part of the conversation a later
turn is given, and nothing is remembered from it. Where the model's provider
or your own server gives its thinking, or a summary of it, that is drawn too:
the last few lines as they come, then one line, `thought · 14 lines`, which
Ctrl-O or a click opens. Thinking is kept nowhere: it is gone when you close
the client, which never prints it as it leaves. The line shell prints both
behind `~`. `:thinking` stops showing them, and starts again; `thinking = false`
under `[shell]` starts with them hidden. What a provider is asked for is the
deployment's `thinking_shown` ([Configuration](configuration.md)).

An answer that reaches the most a model may write at once goes on where the
provider can go on with it, as Anthropic can: the same answer, in another
call, inside a tool call too. Where it cannot, the text is kept, marked `(cut
off at the output limit: none of its tool calls ran)`, and the model is asked
to go on. An answer whose call failed part way is kept and marked the same way
where much of it had arrived, and written again where little had.

Each tool call is one line, folded: a mark saying how it ended, `✓` or
`✗`, and `…` while it runs; what it did, what it acted on drawn apart;
and, after a dot, what it came to in a few words. A call that failed, and
a command that exited other than 0, is marked `✗`.

```text
  ✗ ran cargo test · exit 101 · 14 lines
  ✓ edited src/inventory.py:31 · 1 change
  ✓ searched for "def restock" in src · 2 hits across 14 files · 3 lines
```

Enter or Space on a selected call, or a click on its line, opens it to
show all it returned beneath, its line kept where it was; again, it folds.
Ctrl-O opens every call, and the calls after it arrive open; again, it
folds them all. `y` copies a call whole, folded or not. The line shell
prints the same line for each call where it printed the tool's name, and
all it returned beneath, as before.

While a command runs, the last lines it printed are shown beneath its call,
opened or not, each time it prints more: how far a build is, or what a test
is at. Opened, more of them are. They go as it ends, and what it came to is
in their place. The line shell, which draws nothing twice, shows a command's
output once it has ended.

A search ignores case unless it holds a capital. Its matches are
highlighted, and the status bar counts them. It finds what a folded call
returned too, and opens the call to show the match.

## The mouse

While the client takes the mouse, the wheel scrolls the transcript under
it, and a click focuses the pane under it or selects the message there. A
click on a tool call's line opens or folds it, and one on the questions
panel's line or its title opens or folds the panel.

## Copying

`y` and `Y` copy a message whole through the terminal's clipboard escape
(OSC 52): an answer as the Markdown the model wrote, anything else as
plain text. Most terminals take it; inside `tmux` it needs
`set -g set-clipboard on`. No terminal says whether it took the escape, so
the status bar says only that a copy was sent. `:copy file` writes the same
text, the selected message or else the latest answer, to a file only you
can read in the runtime directory, and names it.

While the client takes the mouse, your terminal's own selection is Shift and
drag in most terminals.

## Leaving

`:quit`, or Ctrl-C twice on an empty prompt, leaves the client; the
session goes on. However the client ends, by `:quit`, a hang-up, a
terminate, the daemon going away or a crash, it gives the terminal back as
it found it and prints the `oath session show` command
that shows what the session did. The conversation stays out of your
scrollback: with `print_on_exit = true` the client first prints the latest 2,000 lines of
what it showed to the terminal's normal screen, so they are in your
scrollback above that command. When the daemon went away, the line saying so
is printed whatever you set. After a crash the crash's message is printed
first, and the line before that closing one names it again.

## Settings

In `~/.config/oath/config.toml` (or the system's `/etc/oath/config.toml`):

```toml
[shell]
history = 1000        # prompts kept across clients; 0 keeps none
mouse = true          # false leaves the mouse to the terminal
color = true          # false draws no colour; so does NO_COLOR
theme = "default"     # the theme the client draws in: see Themes below
color_depth = "auto"  # "16", "256" or "truecolor"; OATH_COLOR_DEPTH says over it
banner = true         # false hides a theme's welcome banner
animate = true        # false stops a theme's spinner
thinking = true       # false hides what a model says as it works, until :thinking
print_on_exit = false # true prints the conversation to your scrollback when the client leaves
open = ["nvim", "+{line}", "{path}"]  # absent: $VISUAL or $EDITOR with +{line} {path}
open_wait = true      # false starts a graphical editor and does not wait for it
title = true          # false leaves the terminal's title alone

[notify]
bell = true           # ring the terminal's bell when a question arrives and when the main turn ends
command = ["notify-send", "--app-name=oath"]  # run by the daemon for each
```

The client sets the terminal's title to the session's short id and its
state: `waiting` while a question waits, `finished` after a turn of the
session's main agent ends until your next key, so a tab or a `tmux` window says which session wants you.
Your terminal's own title comes back when the client leaves.

`[notify] command` is a program of yours the daemon runs, without a shell,
once for each question and once for each end of a turn of the session's
main agent (not a child agent's), given three more arguments: `waiting` or `finished`, the session's short id, and one line
such as `asks to allow process.exec` or `turn completed`, never what you or
the agent wrote. It runs outside the sandbox with the daemon's environment
and no credential, and is ended after 10 seconds. It never answers anything:
the agent's question waits for you however long it waits, and an approval
left unanswered for a day lapses, which refuses its call; a notifier
answers neither. No agent works in a folder that holds the program, or a script
it is given by its full path, since it could write what then runs as you; the
same is so of what `[shell] open` and `[browser] executable` name.

## Themes

The client draws in a theme. The default uses the sixteen colours every
terminal has, in your terminal's own palette, so it reads over SSH and
inside `tmux`; with `color = false` or the `NO_COLOR` variable set it draws
no colour at all, telling things apart by bold, underline and reverse. Built
in besides the default: `mono` (no colour), `light` (for a light
terminal), `high-contrast`, and `catppuccin`, `nord`, `tokyo-night` and
`dracula`, each painting its own background in the cells the client draws.

`oath theme list` lists every theme. `:theme` in the client offers them to
pick from, drawing each as you move to it, Esc putting back the one you
had; `:theme nord` switches this client to one at once. The switch lasts
until the client leaves: `[shell] theme = "nord"` in config.toml keeps
it. `[shell.folder_themes]` gives a folder,
and every folder in it, a theme of its own, the longest that holds a
session's folder first, so sessions in different projects look apart:

```toml
[shell.folder_themes]
"~/git/site" = "nord"
"~/work" = "light"
```

A theme of your own is a file in `~/.config/oath/themes/`, its name the
file's: `dusk.toml` is `dusk`, lower-case letters, digits and hyphens.
`examples/themes/dusk.toml` shows every section; `oath theme show nord`
prints a whole theme, every value marked with the theme that set it, to
start from. A theme names what it starts from with `inherits` (`default`
when it names none) and lists only what it changes:

- `[palette]` names colours once: one of the sixteen names, `black` to
  `bright_white`, `ansi:N` for 0 to 255, or `"#rrggbb"` in quotes. A hex
  colour is drawn as the nearest of 256, or of the sixteen, on a terminal
  that takes no more. `COLORTERM` says whether a terminal takes true
  colour, and SSH does not pass it on, so `OATH_COLOR_DEPTH=truecolor` says
  it for a connection.
- `[style]` gives each element a colour or palette entry for its text, or
  a table of `fg`, `bg`, `bold`, `dim`, `italic`, `underline` and
  `reverse`. Each element takes from its parent what it does not set:
  `base` is every cell, `status` the status bar and each of its parts,
  `tool` a call's line, `tool_target` what it acted on and `tool_done` and
  `tool_failed` its mark, and `heading`, `code`, `code_block` and the rest
  an answer's Markdown. `oath theme show` lists them all.
- `[marks]`: the marks before a prompt and an answer, before what you type,
  beside what a call returned (`rail`), before a call that succeeded,
  failed or still runs (`call_done`, `call_failed`, `call_running`), the
  questions panel folded and opened, and the borders, `plain`, `rounded`,
  `double`, `thick`, `ascii` or `none`. A copy takes what was said without
  them, and an answer's copy its Markdown as the model wrote it.
- `[labels]`: a line above each answer, one under the banner, and one
  printed as the client leaves.
- `[spinner]`: faces that turn beside "running" while a turn runs, faces
  of their own while a call runs, wings either side, and verbs said after
  the client's own words. It stops while a question waits for you.
- `[layout] status`: the status bar's parts in order, `session`, `folder`,
  `turn`, `usage` and `fill`. One you leave out still shows while it warns:
  the context's fill from 80%, the turn while a question waits.
- `[[banner]]`: lines drawn at the top of the transcript when the client
  opens, each with a style, whole or not at all.

`[theme]` in config.toml takes the same sections and applies them over
whichever theme is chosen: `[theme.marks] border = "rounded"` gives every
theme rounded borders.

A terminal's transparency shows only where the client draws in the
terminal's own background. The default, `mono`, `light` and
`high-contrast` leave that background alone. The ported themes, and any
theme whose `base` sets a `bg`, paint over it, and most terminals draw a
colour a program paints fully opaque whatever their opacity setting, unless
told otherwise (Ghostty's `background-opacity-cells`, for one, which does
so for every program). To keep your terminal's transparency in every
theme, take the theme's background away in config.toml:

```toml
[theme.style]
base = { bg = "none" }
```

`none` is the terminal's own colour. The transcript, the input and the
questions panel then sit on the terminal's background, translucent, while
the status bar, pop-ups, the selection and a picked row keep their own
colours. A theme's colours were chosen for its own background, so how
they read now depends on what shows through, and `oath theme check` can no
longer measure them against it.

A theme changes how things look and never what they say: what a question
asks, why something failed and every word of the client's are its own. The
client refuses a theme that draws text a person must read in its
background's colour, or nearly so, at the colours the terminal takes, and
one that draws a warning as an alarm, or a selection as nothing. `oath
theme check dusk.toml` reads a theme as the client would, prints how each
part reads against its background at 16, 256 and true colour, and names
the file, line and key of anything refused. A theme the client cannot use
is not used: it opens in the default and says why. Only your themes and
the system's are read, never a project's, and after you change one,
`:theme reload` reads them again.

## The line shell

`oath` is the line shell when its input or its output is not a terminal,
with `TERM=dumb`, and with `oath --plain`. Lines piped to it are prompts, each
taken once the turn before it ended, so a script can give it several:

```sh
printf 'summarise the open issues\n:quit\n' | oath
```

`oath session attach <session>` is always the line shell.
