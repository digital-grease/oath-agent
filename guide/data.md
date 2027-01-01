# Data

Everything oath writes for you is in five directories, each yours alone
(`0700`), plus the keyring. Nothing is written into a project's folder but
what an agent you allowed writes there.

## Where everything is

| Directory | Default | What it holds |
| --- | --- | --- |
| configuration | `~/.config/oath/` (`$XDG_CONFIG_HOME/oath/`) | your files: [Configuration](configuration.md) |
| data | `~/.local/share/oath/` (`$XDG_DATA_HOME/oath/`, or `--data-dir`) | `state.db`, every session's events, tasks and memory; `artifacts/`, large outputs and files kept by digest; `restore/`, undo's restore points; `workspaces/`, each worker's copy of a project; `program-tasks/`, agent programs' conversations, each kept for its own task; `python/`, the managed Python runtime; `embedders/`, a local embedding model; `eval/`, evaluation's records; `backups/`, the copies kept before a migration; `host.lock`, the record of the host working there |
| state | `~/.local/state/oath/` (`$XDG_STATE_HOME/oath/`) | `accounts/`, ChatGPT sign-ins; `oauth/`, remote MCP servers' sign-ins; `programs/`, agent programs' sign-ins; `keys/`, API keys kept where no keyring is; `workload/`, the hours-long access a deployment with no key was given; `egress-authority/`, the certificate the egress proxy signs with; `log/`, the daemon's log; `executables/`, a copy of the running build kept for its sandboxes after an install replaced it; `shell_history`, the shell's history; `host-id`, this machine's identity |
| runtime | `$XDG_RUNTIME_DIR/oath/` (the data directory without one) | `oath.sock`, the daemon's socket, and what running sandboxes need; gone at logout |
| cache | `~/.cache/oath/` (`$XDG_CACHE_HOME/oath/`) | `build-cache/`, the sandboxes' shared build cache |

The keyring, where one can be reached, holds every entry of service `oath`:
API keys by their binding's name, a sign-in's tokens, and the access a
deployment with no key was given.

`oath config paths` prints each directory as this machine names it, and
`oath status` the daemon's log.

## The daemon's log

`~/.local/state/oath/log/daemon.log`, at most 10 MiB, with the five
files before it beside it, `daemon.log.1` the newest. `oath daemon log` prints its end, and `oath daemon log
--follow` follows it. No key or token is ever written to it.

## Delete a session

`oath session delete <session>` says what it would remove, and with `--yes`
removes it for good: the session's history, its records, its kernels' saves and
what an evaluation copied of it. A file only it refers to goes with it, and so
does a memory that rested on it alone; one that rested on others too keeps what
they gave. Your folder, and what was published to it, is never touched. It is
refused while the session's turn runs or waits, while a process of its runs, and
while a session forked from it is there.

`oath session archive <session>` ends what it holds and leaves it out of `oath
session list`, and keeps everything: `oath session unarchive` brings it back.

## Backup and restore

```sh
oath backup ~/backups/oath-2026-11-10
oath restore ~/backups/oath-2026-11-10
```

`oath backup <directory>` writes into a directory that is not there yet or
is empty, yours, not a link and not inside any of the five directories
above, and makes it yours alone. A relative path is taken from where you
run the command, and a `..` in it as the system would follow it: what is
judged is where the backup would be written. A backup inside your
configuration directory would copy itself, and `oath uninstall` removes all
five, so a backup in any of them is refused, with nothing written. It can run while a daemon serves and a turn runs: each store
is copied as one moment saw it, then every artifact it names, the
evaluation store and your configuration directory, and `backup.toml`, its
manifest, is written last, so a backup without one is incomplete. It says
first what it holds and what it leaves out:

- the managed Python, which oath provisions again;
- undo's restore points and the content they keep, unless
  `--with-restore-points`;
- agent programs' conversations, which hold their projects' text: a task that
  was paused is given again after a restore;
- every token, key and keyring entry, unless `--with-credentials`, which
  adds your sign-ins, the protected key files and each keyring entry of
  service `oath`, read into files only you can read. Never `host-id` or the
  egress certificate, which are this machine's, nor access a deployment with
  no key was given, which runs out within a day.

Without credentials, a backup is what you move to another machine.

A backup keeps no store with work open on a folder, a publish or an undo
that was writing files when the backup's moment came: restored, the next
start would finish it against the folder as it is by then. Beside a
serving daemon the backup says it waits, and takes its snapshot again once
the daemon has settled the work, waiting at most a minute; work still open
then refuses it, named. With no host running, a backup of a store holding
such work is refused at once: start one (`oath daemon restart` starts one
where none is running), whose start settles it, then back up. A refused
backup leaves nothing behind.

`oath restore <directory>` puts a backup into the data directory. It needs
no host working there: it refuses while a daemon serves. It refuses a
backup with no `backup.toml`, one whose store is newer than this build, and
`--with-credentials` for a backup that holds none. Onto a data directory
that already holds a store it asks first; `--yes` does not ask. It stages
what it restores in `<data>/.restore-<time>/`, each store and content
checked, then moves what it replaces, the store, its artifacts, restore
points, evaluation store and configuration, aside to
`<data>.replaced-<time>/` (yours alone, kept until you remove it) and puts
the backup in its place. `--with-credentials` restores the credentials too,
what they replace moved to that directory's `credentials/`. Before it
moves anything it opens the staged store, migrating it if it is behind this
build (the copy before the migration is kept in `<data>/backups/`), and
records the restore in it, so a restore that fails while it stages,
migrates or records leaves your data directory as it was. As soon as it has
moved what it replaces, before it puts the backup in place, it says where
that went. It then forgets the host that last ran here, so `oath status`
names none, and checks the store as `oath doctor` does. A defect, or with
`--with-credentials` a credential it could not restore, fails the command
with the backup in place and what it replaced at
`<data>.replaced-<time>/`, which the failure names: see to the defect
before you start a host.

A turn the backup caught running is not a defect: it is said, and the next
daemon ends it. Nor is a process it caught running that could only read
the folder. A process it caught that could write the folder is a defect:
ending it, the next start sets aside, into `<data>/quarantine/`, every
nested `.git`, `.oath` and repository in that folder the process's launch
did not bind, and what you made there since the backup is among them, so
look at the folder first; nothing set aside is deleted: each is recorded,
and the session's next turn is told of it. A backup an earlier version
took while a publish or an undo was open still restores, with that work a
defect said with what the next start does: it finishes or undoes the
work in the folder as it is now, writing only files unchanged since the
backup and leaving every file changed since as it is.

Work the backup holds unfinished, a turn that was running, a task that was
interrupted, or a turn waiting on a child, a process or an approval whose
wait is over when the next daemon starts, is not continued by itself,
however recent the backup: the folder it worked in has moved on since.
The task waits for you, and `oath status`, `oath session list`, the shell
and your editor say so ("the store was restored from a backup taken
2026-11-10 14:02 UTC"). `:resume` in the shell, or `oath session resume
<session>`, continues it. A turn waiting for your answer, or on an
approval still within its day, keeps waiting for it.

## The copy before a migration

Before a new version of oath changes a store's schema, it copies the store
into `<data>/backups/`, as `state-<schema>-<time>.db`, and the evaluation
store into `<data>/eval/backups/`, as `eval-<schema>-<time>.db`, which the
older version can still open, and keeps the latest three of each. A
migration that cannot be copied first, for lack of space among other
reasons, is not made. `oath status` names the copy while the store is newer
than it. Deleting a session removes every copy of each store taken before a
migration, since each holds what the deletion removed; a backup you took
yourself is untouched.

## Uninstall

`oath uninstall --dry-run` lists what `oath uninstall` removes: the daemon,
stopped first; the user service; the configuration, data, state, runtime
and cache directories above; each `<data>.replaced-<time>/` a restore left;
and the keyring's entries of service `oath`.
`/etc/oath` is listed and never removed. `--keep-config` keeps the
configuration directory; `--keep-data` keeps the data and state directories,
what a restore moved aside and the keyring's entries, and removes only a
restore's leftover staging. The program itself is removed last, by the
command the list ends with.
