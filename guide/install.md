# Install

oath is one program, `oath`, for Linux. It runs every command an agent
runs in a sandbox of its own, and that sandbox is Linux's.

## What the machine needs

- **bubblewrap** (`bwrap`) and **prlimit** (from util-linux) in the
  system's directories. Without them nothing an agent asks to run is run:
  it is refused, never run unconfined.
- **Unprivileged user namespaces**, which bubblewrap uses. Some
  distributions restrict them through AppArmor; `oath doctor --environment`
  says where it is set. [Ubuntu](#on-ubuntu) is one.
- **A systemd user manager** on the session bus, which gives each host a
  cgroup of its own for its sandboxes. A desktop session has one. Over SSH,
  `loginctl enable-linger $USER` keeps one running.
- **uv**, in `/usr/bin`, `/usr/local/bin` or `/bin`, for Python: the managed
  runtime, its kernels and skills that run code. Everything else works
  without it.
- **A Secret Service keyring** (GNOME Keyring, KeePassXC and the like) is
  optional. Without one, API keys and sign-ins are kept in files only you
  can read, under `~/.local/state/oath/`.

Nothing else: no Node, no system Python and no system SQLite.

### On Ubuntu

From 25.04 on, Ubuntu lets bubblewrap make a sandbox, and everything your agents
run works as it is but their browser, which needs
[one step of yours](browser.md#on-ubuntu).

Ubuntu 24.04 lets no program make one until it has a rule that says so, and
nothing your agents ask to run is run there. The rule for bubblewrap that later
versions have is in a package of 24.04's:

```text
sudo apt install apparmor-profiles
sudo cp /usr/share/apparmor/extra-profiles/bwrap-userns-restrict /etc/apparmor.d/
sudo apparmor_parser -r /etc/apparmor.d/bwrap-userns-restrict
```

It lets bubblewrap make a sandbox, and holds every program in one from making
another. The browser needs the same step there.

## From a clone

With the Rust toolchain `rust-toolchain.toml` names (rustup installs it
when you build):

```sh
git clone https://github.com/digital-grease/oath-agent
cd oath-agent
just install
```

`just install` runs two commands, which you can run yourself without
`just`:

```sh
cargo install --path apps/cli --locked --root ~/.local
~/.local/bin/oath doctor --environment
```

The first puts `oath` in `~/.local/bin`; make sure that is on your `PATH`.
The second checks the machine and says, for each thing it lacks, what that
stops and how to fix it. It changes nothing.

## From a release

Each release on the repository's releases page holds
`oath-<version>-x86_64-linux.tar.gz`, a `SHA256SUMS` file and a build
provenance attestation. A release made while the repository was private has
no attestation, since GitHub attests only a public repository's builds on
its plan: check one of those by its checksum alone.

```sh
sha256sum --check SHA256SUMS
gh attestation verify oath-<version>-x86_64-linux.tar.gz --repo digital-grease/oath-agent
tar -xzf oath-<version>-x86_64-linux.tar.gz
install -m 0755 oath-<version>-x86_64-linux/oath ~/.local/bin/oath
oath doctor --environment
```

`oath version` says which version you have, the commit it was built from,
its target and whether it is a release build. oath never updates itself: a
new version is one you download or build.

## The daemon

Commands run through a daemon, which one of them starts when none is
running and which keeps running until you stop it with `oath daemon stop`.
To have it start at each login and keep its sandboxes in its own cgroup:

```sh
oath daemon install-service --enable
```

`oath daemon uninstall-service` removes it again.

## Next

[First run](first-run.md) sets up a model. [Configuration](configuration.md)
lists every file oath reads.

## Uninstall

```sh
oath uninstall --dry-run
oath uninstall
```

The first lists exactly what the second removes: the daemon (stopped
first), the user service, your configuration in `~/.config/oath`, the data,
state, runtime and cache directories, and every keyring entry of service
`oath`. It asks before it removes anything; `--yes` does not ask,
`--keep-config` keeps your configuration, and `--keep-data` keeps your
sessions, memory and artifacts with the sign-ins and keys they ran with.
`/etc/oath` is listed and never removed. The program itself is removed
last, by the `cargo uninstall` command the list ends with, or by removing
the file you installed from a release. [Data](data.md) says what each
directory holds.
