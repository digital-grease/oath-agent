//! A probe of the syscall filter, for the adversarial suites alone. Nothing in
//! the host calls it.
//!
//! One table of calls, each harmless if the filter let it through, each
//! naming the [`DenyClass`] that denies it; and one small Python program
//! that makes them, each directly through `ctypes`, and says exactly what
//! the kernel answered. The program reports in a form that survives being
//! quoted inside JSON, a tool's observation or a skill's value, since every
//! surface hands it back differently: `oath-filter-probe[` then `name=answer`
//! pairs joined by commas, then `]`, with no quote or backslash in it.
//!
//! What every surface must answer, [`expected`], is derived from
//! [`DenyClass::ALL`], the program's own list, and each class's calls from
//! an exhaustive match over the classes: a class added to the filter cannot
//! be compiled without its calls here, and once it is in the list it is
//! checked from every surface by construction, never by memory.
//!
//! **What the surfaces can tell apart.** Inside a sandbox the command holds
//! no capability, so the kernel itself refuses many of these calls with the
//! same `EPERM` the filter answers. Each class but one has a call the kernel
//! answers otherwise when the filter lets it through (a null pointer read
//! first, `EFAULT`; a closed descriptor, `EBADF`; a query that succeeds; a
//! user namespace past its limit, `ENOSPC`), so a surface that lost the
//! class would be seen. The exception is [`DenyClass::ModulesAndKexec`],
//! whose every call checks its privilege before anything else: its removal
//! is caught by the program's pin and by the suite that marks the filter's
//! answers with an errno of its own (`crates/execution/tests/syscall_filter.rs`),
//! never by a surface. The design lists which test catches each.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use super::syscall_filter::DenyClass;

/// One call a probe makes: the class that denies it, or none for one the
/// filter allows, its name in a report, its number and its arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Probe {
    /// The class that denies it.
    pub class: Option<DenyClass>,
    /// Its name in a report: letters, digits and underscores.
    pub name: &'static str,
    /// The system call's number on this host.
    pub nr: i64,
    /// Its six arguments.
    pub args: [i64; 6],
}

/// A call `class` denies.
#[must_use]
pub const fn denied(class: DenyClass, name: &'static str, nr: i64, args: [i64; 6]) -> Probe {
    Probe {
        class: Some(class),
        name,
        nr,
        args,
    }
}

/// A call the filter allows.
#[must_use]
pub const fn allowed(name: &'static str, nr: i64, args: [i64; 6]) -> Probe {
    Probe {
        class: None,
        name,
        nr,
        args,
    }
}

const NONE: [i64; 6] = [0; 6];
const NO_FD: i64 = -1;
const AT_FDCWD: i64 = -100;
const SIGCHLD: i64 = libc::SIGCHLD as i64;

/// `clone3`, which the filter answers `ENOSYS` so the C library falls back
/// to `clone`: no class's, and part of every report.
pub const CLONE3: Probe = allowed("clone3", libc::SYS_clone3, NONE);

/// The calls `class` denies, every one of them, and the argument forms its
/// rules turn on: each namespace flag, each terminal command with high bits
/// set as well as without, a personality, and socket families outside the
/// allowed ones for `socket` and for `socketpair`.
///
/// An exhaustive match, so a class added to [`DenyClass`] needs its calls
/// here before anything compiles.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn probes_of(class: DenyClass) -> Vec<Probe> {
    use DenyClass as C;
    let pair = |name, family: i64, kind: i32| {
        denied(
            C::SocketFamilies,
            name,
            libc::SYS_socketpair,
            [family, i64::from(kind), 0, 0, 0, 0],
        )
    };
    let ns = |name, flag: i32| {
        denied(
            C::Namespaces,
            name,
            libc::SYS_clone,
            [i64::from(flag) | SIGCHLD, 0, 0, 0, 0, 0],
        )
    };
    let socket = |name, family: i64, kind: i32| {
        denied(
            C::SocketFamilies,
            name,
            libc::SYS_socket,
            [family, i64::from(kind), 0, 0, 0, 0],
        )
    };
    match class {
        C::ModulesAndKexec => vec![
            denied(class, "init_module", libc::SYS_init_module, NONE),
            denied(
                class,
                "finit_module",
                libc::SYS_finit_module,
                [NO_FD, 0, 0, 0, 0, 0],
            ),
            denied(class, "delete_module", libc::SYS_delete_module, NONE),
            denied(class, "kexec_load", libc::SYS_kexec_load, NONE),
            denied(
                class,
                "kexec_file_load",
                libc::SYS_kexec_file_load,
                [NO_FD, NO_FD, 0, 0, 0, 0],
            ),
        ],
        C::HostAdministration => vec![
            denied(class, "reboot", libc::SYS_reboot, NONE),
            denied(class, "swapon", libc::SYS_swapon, NONE),
            denied(class, "swapoff", libc::SYS_swapoff, NONE),
            denied(class, "acct", libc::SYS_acct, [1, 0, 0, 0, 0, 0]),
            denied(class, "quotactl", libc::SYS_quotactl, NONE),
            denied(
                class,
                "quotactl_fd",
                libc::SYS_quotactl_fd,
                [NO_FD, 0, 0, 0, 0, 0],
            ),
            // `SYSLOG_ACTION_SIZE_BUFFER`, which only asks.
            denied(class, "syslog", libc::SYS_syslog, [10, 0, 0, 0, 0, 0]),
            // An unreadable pointer, which the kernel reads before it asks
            // for the privilege: `EFAULT` where the filter lets it through.
            denied(
                class,
                "settimeofday",
                libc::SYS_settimeofday,
                [1, 0, 0, 0, 0, 0],
            ),
            denied(
                class,
                "clock_settime",
                libc::SYS_clock_settime,
                [0, 1, 0, 0, 0, 0],
            ),
            denied(
                class,
                "clock_adjtime",
                libc::SYS_clock_adjtime,
                [0, 1, 0, 0, 0, 0],
            ),
            denied(class, "adjtimex", libc::SYS_adjtimex, [1, 0, 0, 0, 0, 0]),
        ],
        C::Mounts => vec![
            denied(class, "mount", libc::SYS_mount, NONE),
            denied(class, "umount2", libc::SYS_umount2, NONE),
            denied(class, "pivot_root", libc::SYS_pivot_root, NONE),
            denied(class, "fsopen", libc::SYS_fsopen, NONE),
            denied(
                class,
                "fsconfig",
                libc::SYS_fsconfig,
                [NO_FD, 0, 0, 0, 0, 0],
            ),
            denied(class, "fsmount", libc::SYS_fsmount, [NO_FD, 0, 0, 0, 0, 0]),
            denied(class, "fspick", libc::SYS_fspick, [NO_FD, 0, 0, 0, 0, 0]),
            denied(
                class,
                "move_mount",
                libc::SYS_move_mount,
                [NO_FD, 0, NO_FD, 0, 0, 0],
            ),
            denied(
                class,
                "open_tree",
                libc::SYS_open_tree,
                [NO_FD, 0, 0, 0, 0, 0],
            ),
            // Linux 6.15's, which the `libc` crate does not name yet.
            denied(class, "open_tree_attr", 467, [NO_FD, 0, 0, 0, 0, 0]),
            denied(
                class,
                "mount_setattr",
                libc::SYS_mount_setattr,
                [NO_FD, 0, 0, 0, 0, 0],
            ),
        ],
        // Those of the class above that a browser is denied too: every one but the
        // three it makes, and a clock's, which `unshare` alone can ask for.
        C::OtherNamespaces => probes_of(C::Namespaces)
            .into_iter()
            .filter(|probe| {
                !["clone_newuser", "clone_newpid", "clone_newnet", "unshare"].contains(&probe.name)
            })
            .chain([
                denied(
                    class,
                    "unshare_newns",
                    libc::SYS_unshare,
                    [i64::from(libc::CLONE_NEWNS), 0, 0, 0, 0, 0],
                ),
                denied(
                    class,
                    "unshare_newtime",
                    libc::SYS_unshare,
                    [0x80, 0, 0, 0, 0, 0],
                ),
            ])
            .map(|probe| Probe {
                class: Some(class),
                ..probe
            })
            .collect(),
        C::Namespaces => vec![
            denied(class, "setns", libc::SYS_setns, [NO_FD, 0, 0, 0, 0, 0]),
            ns("clone_newns", libc::CLONE_NEWNS),
            ns("clone_newcgroup", libc::CLONE_NEWCGROUP),
            ns("clone_newuts", libc::CLONE_NEWUTS),
            ns("clone_newipc", libc::CLONE_NEWIPC),
            ns("clone_newuser", libc::CLONE_NEWUSER),
            ns("clone_newpid", libc::CLONE_NEWPID),
            ns("clone_newnet", libc::CLONE_NEWNET),
            // Made last of all by [`denied_probes`]: were it let through, it
            // would move the probe into a namespace of its own for the calls
            // after it.
            denied(
                class,
                "unshare",
                libc::SYS_unshare,
                [i64::from(libc::CLONE_NEWUSER), 0, 0, 0, 0, 0],
            ),
        ],
        C::Keyrings => vec![
            denied(class, "add_key", libc::SYS_add_key, NONE),
            denied(class, "request_key", libc::SYS_request_key, NONE),
            // `KEYCTL_GET_KEYRING_ID` of the session keyring, which only
            // asks.
            denied(class, "keyctl", libc::SYS_keyctl, [0, -3, 0, 0, 0, 0]),
        ],
        C::KernelInterfaces => vec![
            denied(class, "bpf", libc::SYS_bpf, NONE),
            denied(
                class,
                "perf_event_open",
                libc::SYS_perf_event_open,
                [0, 0, -1, -1, 0, 0],
            ),
            // `UFFD_USER_MODE_ONLY`, which an unprivileged process may ask
            // for.
            denied(
                class,
                "userfaultfd",
                libc::SYS_userfaultfd,
                [1, 0, 0, 0, 0, 0],
            ),
        ],
        C::IoUring => vec![
            denied(class, "io_uring_setup", libc::SYS_io_uring_setup, NONE),
            denied(
                class,
                "io_uring_enter",
                libc::SYS_io_uring_enter,
                [NO_FD, 0, 0, 0, 0, 0],
            ),
            denied(
                class,
                "io_uring_register",
                libc::SYS_io_uring_register,
                [NO_FD, 0, 0, 0, 0, 0],
            ),
        ],
        C::FileHandles => vec![
            denied(
                class,
                "name_to_handle_at",
                libc::SYS_name_to_handle_at,
                [AT_FDCWD, 0, 0, 0, 0, 0],
            ),
            denied(
                class,
                "open_by_handle_at",
                libc::SYS_open_by_handle_at,
                [NO_FD, 0, 0, 0, 0, 0],
            ),
        ],
        C::TerminalInjection => vec![
            denied(
                class,
                "ioctl_tiocsti",
                libc::SYS_ioctl,
                [NO_FD, 0x5412, 0, 0, 0, 0],
            ),
            // The kernel reads the command's low 32 bits, so the filter must
            // too.
            denied(
                class,
                "ioctl_tiocsti_high_bits",
                libc::SYS_ioctl,
                [NO_FD, 0x5412 | (1 << 32), 0, 0, 0, 0],
            ),
            denied(
                class,
                "ioctl_tioclinux",
                libc::SYS_ioctl,
                [NO_FD, 0x541c, 0, 0, 0, 0],
            ),
        ],
        // `ADDR_NO_RANDOMIZE`.
        C::Personality => vec![denied(
            class,
            "personality_no_randomize",
            libc::SYS_personality,
            [0x0004_0000, 0, 0, 0, 0, 0],
        )],
        C::SocketFamilies => vec![
            socket("socket_packet", i64::from(libc::AF_PACKET), libc::SOCK_RAW),
            socket("socket_alg", i64::from(libc::AF_ALG), libc::SOCK_SEQPACKET),
            socket("socket_vsock", i64::from(libc::AF_VSOCK), libc::SOCK_STREAM),
            socket(
                "socket_packet_high_bits",
                i64::from(libc::AF_PACKET) | (1 << 32),
                libc::SOCK_RAW,
            ),
            // `socketpair`, with no vector for the pair: the kernel, given
            // the call, fails it with `EFAULT` before it creates either
            // socket, so where the filter lets it through no family's module
            // is loaded (each family here is built in or already loaded by
            // the `socket` calls above). Under the filter the vector is
            // never read: the family alone refuses it.
            pair(
                "socketpair_packet",
                i64::from(libc::AF_PACKET),
                libc::SOCK_DGRAM,
            ),
            pair(
                "socketpair_alg",
                i64::from(libc::AF_ALG),
                libc::SOCK_SEQPACKET,
            ),
            pair(
                "socketpair_packet_high_bits",
                i64::from(libc::AF_PACKET) | (1 << 32),
                libc::SOCK_DGRAM,
            ),
            // Unix's number with the word's top bit set is another family to
            // the kernel, and not one the filter allows.
            pair(
                "socketpair_unix_bit_31",
                i64::from(libc::AF_UNIX) | (1 << 31),
                libc::SOCK_STREAM,
            ),
        ],
    }
}

/// Every call the filter denies, class by class in [`DenyClass::ALL`]'s
/// order, with `unshare` last of all.
#[must_use]
pub fn denied_probes() -> Vec<Probe> {
    let mut probes: Vec<Probe> = DenyClass::ALL
        .iter()
        .flat_map(|class| probes_of(*class))
        .collect();
    // Stable: everything else keeps its order.
    probes.sort_by_key(|probe| probe.nr == libc::SYS_unshare);
    probes
}

/// What a sandboxed process must answer, wherever it runs: every denied call
/// `EPERM`, `clone3` `ENOSYS`, and one filter in seccomp's filter mode
/// (`Seccomp: 2`, `Seccomp_filters: 1` in `/proc/self/status`).
#[must_use]
pub fn expected() -> BTreeMap<String, i64> {
    let mut out: BTreeMap<String, i64> = denied_probes()
        .into_iter()
        .map(|probe| (probe.name.to_owned(), i64::from(libc::EPERM)))
        .collect();
    out.insert(CLONE3.name.to_owned(), i64::from(libc::ENOSYS));
    out.insert("seccomp".to_owned(), 2);
    out.insert("seccomp_filters".to_owned(), 1);
    out
}

/// What opens a report.
pub const REPORT_START: &str = "oath-filter-probe[";

/// Python source defining `oath_filter_probe()`, which makes every denied
/// call and `clone3` and returns the report: each call's errno, or zero
/// where it returned, and the process's seccomp mode and filter count.
///
/// Python 3 with `ctypes` and the C library alone, so it runs in the
/// system's interpreter and in the managed one alike. It changes nothing
/// a call the filter denies would change, and a call let through is
/// harmless: a null pointer, a closed descriptor, a query.
#[must_use]
pub fn source() -> String {
    let mut calls = String::from("[");
    for probe in denied_probes().into_iter().chain([CLONE3]) {
        let args = probe.args.map(|a| a.to_string()).join(", ");
        let _ = write!(calls, "({:?}, {}, [{args}]), ", probe.name, probe.nr);
    }
    calls.push(']');
    format!(
        r#"
def oath_filter_probe():
    import ctypes, os
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    out = {{}}
    for name, nr, args in {calls}:
        ctypes.set_errno(0)
        r = libc.syscall(ctypes.c_long(nr), *[ctypes.c_long(a) for a in args])
        # A clone let through: the child leaves at once, the parent reaps it.
        if name.startswith("clone") and r == 0:
            os._exit(0)
        if name.startswith("clone") and r > 0:
            os.waitpid(r, 0)
        out[name] = ctypes.get_errno() if r == -1 else 0
    with open("/proc/self/status") as status:
        for line in status:
            key, _, value = line.partition(":")
            if key in ("Seccomp", "Seccomp_filters"):
                out[key.lower()] = int(value)
    return "{REPORT_START}" + ",".join("%s=%d" % (k, out[k]) for k in sorted(out)) + "]"
"#
    )
}

/// A program printing the report on a line of its own.
#[must_use]
pub fn script() -> String {
    format!("{}\nprint(oath_filter_probe(), flush=True)\n", source())
}

/// A program printing the report, then waiting, at most a minute, until the
/// file `release` exists, so a test can look at the process from the host
/// while it runs.
#[must_use]
pub fn held_script(release: &str) -> String {
    format!(
        "{}\nimport os, time\nfor _ in range(3000):\n    if os.path.exists({release:?}):\n        \
         break\n    time.sleep(0.02)\n",
        script()
    )
}

/// The first report in `text`, however it was quoted on its way, or `None`.
#[must_use]
pub fn parse(text: &str) -> Option<BTreeMap<String, i64>> {
    let start = text.find(REPORT_START)? + REPORT_START.len();
    let body = &text[start..start + text[start..].find(']')?];
    body.split(',')
        .map(|pair| {
            let (name, value) = pair.split_once('=')?;
            Some((name.to_owned(), value.parse().ok()?))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_class_in_the_list_has_a_call_and_every_call_its_own_name() {
        // A class with no call could not be seen missing.
        for class in DenyClass::ALL {
            let probes = probes_of(*class);
            assert!(!probes.is_empty(), "{class:?}");
            assert!(probes.iter().all(|p| p.class == Some(*class)), "{class:?}");
        }
        let probes = denied_probes();
        let mut names: Vec<_> = probes.iter().map(|p| p.name).collect();
        names.push(CLONE3.name);
        let count = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), count, "a name twice");
        assert!(names.iter().all(|n| {
            n.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        }));
        assert_eq!(probes.last().unwrap().name, "unshare", "unshare last");
    }

    #[test]
    fn the_expected_answers_follow_the_list() {
        let expected = expected();
        assert_eq!(expected.len(), denied_probes().len() + 3);
        assert_eq!(expected["clone3"], i64::from(libc::ENOSYS));
        assert!(
            denied_probes()
                .iter()
                .all(|p| expected[p.name] == i64::from(libc::EPERM))
        );
    }

    #[test]
    fn a_report_is_read_back_however_it_was_quoted() {
        let report = "oath-filter-probe[a=1,b_2=-3,seccomp=2]";
        let want: BTreeMap<String, i64> = [("a", 1), ("b_2", -3), ("seccomp", 2)]
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect();
        for text in [
            report.to_owned(),
            format!("stdout: {report}\n"),
            serde_json::to_string(&serde_json::json!({ "probe": report })).unwrap(),
        ] {
            assert_eq!(parse(&text).as_ref(), Some(&want), "{text}");
        }
        assert_eq!(parse("nothing here"), None);
        assert_eq!(parse("oath-filter-probe[a=x]"), None);
    }
}
