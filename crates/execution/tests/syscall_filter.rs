//! The sandbox's syscall filter's program.
//!
//! The program is built and checked before every launch, and delivered to
//! every sandbox by the launch's trampoline (`sandbox_cgroups.rs` shows a
//! command running under it). These tests look at the program itself, so they
//! apply it themselves, without bubblewrap and without `unsafe` code, through
//! `seccompiler::apply_filter`, which installs a filter on the calling thread
//! alone: it passes no `SECCOMP_FILTER_FLAG_TSYNC`, so no other thread of the
//! test process is filtered. Each test applies it on a thread of its own, which
//! then starts a probe, the system's Python calling the kernel directly through
//! `ctypes`; the probe inherits the filter, as a sandbox's command and
//! everything it starts will. A probe the filter kills is that child, never the
//! test process.
//!
//! Most of the calls the filter denies are also refused to an unprivileged
//! process by the kernel itself, with the same `EPERM`. So each class is
//! shown twice: with the filter as built, answering `EPERM`, and with the
//! same program answering an errno no call returns on its own, which only
//! the filter can have answered. Leaving any one class out of the list is
//! then caught, by the program's own logic read here and by the kernel.
//!
//! **These tests need `/usr/bin/python3`, and fail without it**, as the
//! sandbox's own adversarial tests fail without bubblewrap: a skip would let a
//! host report a filter it never checked. Every existing suite now runs its
//! sandboxes under the filter; the rest compatibility tests, a Rust and a
//! Python project built and tested under it, are 's.

use std::collections::BTreeMap;
use std::os::unix::process::ExitStatusExt as _;
use std::path::PathBuf;

use oath_core::sandbox::{SandboxDenialReason, SyscallFilter, SyscallFilterName};
use oath_execution::BubblewrapBackend;
use oath_execution::sandbox::syscall_filter::{
    DenyClass, SyscallFilterProgram, program, program_for_launch, program_from,
};
use oath_execution::sandbox::{
    HostBindings, SYSCALL_FILTER, SandboxBackend, SystemLayout, WorkspaceAccess, derive_spec,
};

/// The interpreter the probes run in.
const PYTHON: &str = "/usr/bin/python3";

/// An errno no call returns on its own: the kernel's own end below 200, and
/// the C library reads anything up to 4095 as one. A probe answered this was
/// answered by the filter.
const MARK: u32 = 4000;

/// `SECCOMP_RET_*`, as a program's returns carry them.
const RET_KILL_PROCESS: u32 = 0x8000_0000;
const RET_ERRNO: u32 = 0x0005_0000;
const RET_ALLOW: u32 = 0x7fff_0000;

/// The architecture values of `include/uapi/linux/audit.h`.
const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
const AUDIT_ARCH_AARCH64: u32 = 0xc000_00b7;
const AUDIT_ARCH_I386: u32 = 0x4000_0003;
const AUDIT_ARCH_ARM: u32 = 0x4000_0028;

#[cfg(target_arch = "x86_64")]
const NATIVE: u32 = AUDIT_ARCH_X86_64;
#[cfg(target_arch = "aarch64")]
const NATIVE: u32 = AUDIT_ARCH_AARCH64;

const EPERM: u32 = libc::EPERM.unsigned_abs();
const ENOSYS: u32 = libc::ENOSYS.unsigned_abs();

/// One call a probe makes: its class, or none for one the filter allows, and
/// its number and arguments. Each is harmless if the filter were to let it
/// through: a null pointer, a closed descriptor, a query.
#[derive(Debug, Clone, Copy)]
struct Probe {
    class: Option<DenyClass>,
    name: &'static str,
    nr: i64,
    args: [i64; 6],
}

const fn probe(class: DenyClass, name: &'static str, nr: i64, args: [i64; 6]) -> Probe {
    Probe {
        class: Some(class),
        name,
        nr,
        args,
    }
}

const fn allowed(name: &'static str, nr: i64, args: [i64; 6]) -> Probe {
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

/// Every class's calls, each class with at least one, and the argument forms
/// the rules turn on: each namespace flag, each terminal command with high
/// bits set as well as without, a personality, and socket families outside
/// the allowed ones for `socket` and for `socketpair`.
fn denied_probes() -> Vec<Probe> {
    use DenyClass as C;
    let pair = |name, family: i64, kind: i32| {
        probe(
            C::SocketFamilies,
            name,
            libc::SYS_socketpair,
            [family, i64::from(kind), 0, 0, 0, 0],
        )
    };
    let ns = |name, flag: i32| {
        probe(
            C::Namespaces,
            name,
            libc::SYS_clone,
            [i64::from(flag) | SIGCHLD, 0, 0, 0, 0, 0],
        )
    };
    vec![
        probe(
            C::ModulesAndKexec,
            "init_module",
            libc::SYS_init_module,
            NONE,
        ),
        probe(
            C::ModulesAndKexec,
            "finit_module",
            libc::SYS_finit_module,
            [NO_FD, 0, 0, 0, 0, 0],
        ),
        probe(
            C::ModulesAndKexec,
            "delete_module",
            libc::SYS_delete_module,
            NONE,
        ),
        probe(C::ModulesAndKexec, "kexec_load", libc::SYS_kexec_load, NONE),
        probe(
            C::ModulesAndKexec,
            "kexec_file_load",
            libc::SYS_kexec_file_load,
            [NO_FD, NO_FD, 0, 0, 0, 0],
        ),
        probe(C::HostAdministration, "reboot", libc::SYS_reboot, NONE),
        probe(C::HostAdministration, "swapon", libc::SYS_swapon, NONE),
        probe(C::HostAdministration, "swapoff", libc::SYS_swapoff, NONE),
        probe(
            C::HostAdministration,
            "acct",
            libc::SYS_acct,
            [1, 0, 0, 0, 0, 0],
        ),
        probe(C::HostAdministration, "quotactl", libc::SYS_quotactl, NONE),
        probe(
            C::HostAdministration,
            "quotactl_fd",
            libc::SYS_quotactl_fd,
            [NO_FD, 0, 0, 0, 0, 0],
        ),
        // `SYSLOG_ACTION_SIZE_BUFFER`, which only asks.
        probe(
            C::HostAdministration,
            "syslog",
            libc::SYS_syslog,
            [10, 0, 0, 0, 0, 0],
        ),
        probe(
            C::HostAdministration,
            "settimeofday",
            libc::SYS_settimeofday,
            [1, 0, 0, 0, 0, 0],
        ),
        probe(
            C::HostAdministration,
            "clock_settime",
            libc::SYS_clock_settime,
            [0, 1, 0, 0, 0, 0],
        ),
        probe(
            C::HostAdministration,
            "clock_adjtime",
            libc::SYS_clock_adjtime,
            [0, 1, 0, 0, 0, 0],
        ),
        probe(
            C::HostAdministration,
            "adjtimex",
            libc::SYS_adjtimex,
            [1, 0, 0, 0, 0, 0],
        ),
        probe(C::Mounts, "mount", libc::SYS_mount, NONE),
        probe(C::Mounts, "umount2", libc::SYS_umount2, NONE),
        probe(C::Mounts, "pivot_root", libc::SYS_pivot_root, NONE),
        probe(C::Mounts, "fsopen", libc::SYS_fsopen, NONE),
        probe(
            C::Mounts,
            "fsconfig",
            libc::SYS_fsconfig,
            [NO_FD, 0, 0, 0, 0, 0],
        ),
        probe(
            C::Mounts,
            "fsmount",
            libc::SYS_fsmount,
            [NO_FD, 0, 0, 0, 0, 0],
        ),
        probe(
            C::Mounts,
            "fspick",
            libc::SYS_fspick,
            [NO_FD, 0, 0, 0, 0, 0],
        ),
        probe(
            C::Mounts,
            "move_mount",
            libc::SYS_move_mount,
            [NO_FD, 0, NO_FD, 0, 0, 0],
        ),
        probe(
            C::Mounts,
            "open_tree",
            libc::SYS_open_tree,
            [NO_FD, 0, 0, 0, 0, 0],
        ),
        probe(C::Mounts, "open_tree_attr", 467, [NO_FD, 0, 0, 0, 0, 0]),
        probe(
            C::Mounts,
            "mount_setattr",
            libc::SYS_mount_setattr,
            [NO_FD, 0, 0, 0, 0, 0],
        ),
        probe(
            C::Namespaces,
            "setns",
            libc::SYS_setns,
            [NO_FD, 0, 0, 0, 0, 0],
        ),
        ns("clone_newns", libc::CLONE_NEWNS),
        ns("clone_newcgroup", libc::CLONE_NEWCGROUP),
        ns("clone_newuts", libc::CLONE_NEWUTS),
        ns("clone_newipc", libc::CLONE_NEWIPC),
        ns("clone_newuser", libc::CLONE_NEWUSER),
        ns("clone_newpid", libc::CLONE_NEWPID),
        ns("clone_newnet", libc::CLONE_NEWNET),
        probe(C::Keyrings, "add_key", libc::SYS_add_key, NONE),
        probe(C::Keyrings, "request_key", libc::SYS_request_key, NONE),
        // `KEYCTL_GET_KEYRING_ID` of the session keyring, which only asks.
        probe(C::Keyrings, "keyctl", libc::SYS_keyctl, [0, -3, 0, 0, 0, 0]),
        probe(C::KernelInterfaces, "bpf", libc::SYS_bpf, NONE),
        probe(
            C::KernelInterfaces,
            "perf_event_open",
            libc::SYS_perf_event_open,
            [0, 0, -1, -1, 0, 0],
        ),
        // `UFFD_USER_MODE_ONLY`, which an unprivileged process may ask for.
        probe(
            C::KernelInterfaces,
            "userfaultfd",
            libc::SYS_userfaultfd,
            [1, 0, 0, 0, 0, 0],
        ),
        probe(C::IoUring, "io_uring_setup", libc::SYS_io_uring_setup, NONE),
        probe(
            C::IoUring,
            "io_uring_enter",
            libc::SYS_io_uring_enter,
            [NO_FD, 0, 0, 0, 0, 0],
        ),
        probe(
            C::IoUring,
            "io_uring_register",
            libc::SYS_io_uring_register,
            [NO_FD, 0, 0, 0, 0, 0],
        ),
        probe(
            C::FileHandles,
            "name_to_handle_at",
            libc::SYS_name_to_handle_at,
            [AT_FDCWD, 0, 0, 0, 0, 0],
        ),
        probe(
            C::FileHandles,
            "open_by_handle_at",
            libc::SYS_open_by_handle_at,
            [NO_FD, 0, 0, 0, 0, 0],
        ),
        probe(
            C::TerminalInjection,
            "ioctl_tiocsti",
            libc::SYS_ioctl,
            [NO_FD, 0x5412, 0, 0, 0, 0],
        ),
        // The kernel reads the command's low 32 bits, so the filter must too.
        probe(
            C::TerminalInjection,
            "ioctl_tiocsti_high_bits",
            libc::SYS_ioctl,
            [NO_FD, 0x5412 | (1 << 32), 0, 0, 0, 0],
        ),
        probe(
            C::TerminalInjection,
            "ioctl_tioclinux",
            libc::SYS_ioctl,
            [NO_FD, 0x541c, 0, 0, 0, 0],
        ),
        // `ADDR_NO_RANDOMIZE`.
        probe(
            C::Personality,
            "personality_no_randomize",
            libc::SYS_personality,
            [0x0004_0000, 0, 0, 0, 0, 0],
        ),
        probe(
            C::SocketFamilies,
            "socket_packet",
            libc::SYS_socket,
            [
                i64::from(libc::AF_PACKET),
                i64::from(libc::SOCK_RAW),
                0,
                0,
                0,
                0,
            ],
        ),
        probe(
            C::SocketFamilies,
            "socket_alg",
            libc::SYS_socket,
            [
                i64::from(libc::AF_ALG),
                i64::from(libc::SOCK_SEQPACKET),
                0,
                0,
                0,
                0,
            ],
        ),
        probe(
            C::SocketFamilies,
            "socket_vsock",
            libc::SYS_socket,
            [
                i64::from(libc::AF_VSOCK),
                i64::from(libc::SOCK_STREAM),
                0,
                0,
                0,
                0,
            ],
        ),
        probe(
            C::SocketFamilies,
            "socket_packet_high_bits",
            libc::SYS_socket,
            [
                i64::from(libc::AF_PACKET) | (1 << 32),
                i64::from(libc::SOCK_RAW),
                0,
                0,
                0,
                0,
            ],
        ),
        // `socketpair`, with no vector for the pair: the kernel, given the
        // call, fails it with `EFAULT` before it creates either socket, so in
        // the runs with no filter or with this class removed no family's
        // module is loaded (each family here is built in or already loaded by
        // the `socket` probes above). Under the filter the vector is never
        // read: the family alone refuses it.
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
        // Unix's number with the word's top bit set is another family to the
        // kernel, and not one the filter allows.
        pair(
            "socketpair_unix_bit_31",
            i64::from(libc::AF_UNIX) | (1 << 31),
            libc::SOCK_STREAM,
        ),
        // Last: were it let through, it would move the probe into a namespace
        // of its own for the calls after it.
        probe(
            C::Namespaces,
            "unshare",
            libc::SYS_unshare,
            [i64::from(libc::CLONE_NEWUSER), 0, 0, 0, 0, 0],
        ),
    ]
}

/// Calls the filter allows, each answering as it would with no filter.
fn allowed_probes() -> Vec<Probe> {
    let socket = |name, family: i32, kind: i32| {
        allowed(
            name,
            libc::SYS_socket,
            [i64::from(family), i64::from(kind), 0, 0, 0, 0],
        )
    };
    vec![
        socket("socket_unix", libc::AF_UNIX, libc::SOCK_STREAM),
        socket("socket_inet", libc::AF_INET, libc::SOCK_STREAM),
        socket("socket_inet6", libc::AF_INET6, libc::SOCK_DGRAM),
        socket("socket_netlink", libc::AF_NETLINK, libc::SOCK_RAW),
        // No vector for the pair, so `EFAULT` either way; a pair is made for
        // real in the baseline's script.
        allowed(
            "socketpair_unix",
            libc::SYS_socketpair,
            [
                i64::from(libc::AF_UNIX),
                i64::from(libc::SOCK_STREAM),
                0,
                0,
                0,
                0,
            ],
        ),
        // Bits above the 32 the kernel reads, which the filter ignores too.
        allowed(
            "socketpair_unix_high_bits",
            libc::SYS_socketpair,
            [
                i64::from(libc::AF_UNIX) | (1 << 32),
                i64::from(libc::SOCK_STREAM),
                0,
                0,
                0,
                0,
            ],
        ),
        // A terminal's ordinary query, on a closed descriptor: `EBADF`.
        allowed(
            "ioctl_tcgets",
            libc::SYS_ioctl,
            [NO_FD, i64::from(libc::TCGETS as u32), 0, 0, 0, 0],
        ),
        allowed(
            "personality_query",
            libc::SYS_personality,
            [0xffff_ffff, 0, 0, 0, 0, 0],
        ),
        allowed("personality_linux", libc::SYS_personality, NONE),
        allowed("getpid", libc::SYS_getpid, NONE),
        allowed("clone_plain", libc::SYS_clone, [SIGCHLD, 0, 0, 0, 0, 0]),
    ]
}

// ── The program's own logic ────────────────────────────────────────────────

/// The instructions `bytes` holds, eight bytes each in this host's order.
fn decode(bytes: &[u8]) -> Vec<seccompiler::sock_filter> {
    let (instructions, rest) = bytes.as_chunks::<8>();
    assert!(rest.is_empty(), "a whole number of instructions");
    instructions
        .iter()
        .map(|i| seccompiler::sock_filter {
            code: u16::from_ne_bytes([i[0], i[1]]),
            jt: i[2],
            jf: i[3],
            k: u32::from_ne_bytes([i[4], i[5], i[6], i[7]]),
        })
        .collect()
}

/// What the kernel would decide for a call with `nr`, `arch` and `args`:
/// classic BPF over `struct seccomp_data`, for the instructions a seccomp
/// program may use. Any other opcode fails the test, so a program that
/// needed more than this reads would be noticed rather than misread.
fn evaluate(bytes: &[u8], arch: u32, nr: i64, args: [i64; 6]) -> u32 {
    let mut data = [0u8; 64];
    data[0..4].copy_from_slice(&(nr as u32).to_ne_bytes());
    data[4..8].copy_from_slice(&arch.to_ne_bytes());
    for (i, arg) in args.iter().enumerate() {
        data[16 + 8 * i..24 + 8 * i].copy_from_slice(&(*arg as u64).to_ne_bytes());
    }
    let program = decode(bytes);
    let (mut pc, mut a) = (0usize, 0u32);
    loop {
        let i = &program[pc];
        let jump = |taken: bool| pc + 1 + usize::from(if taken { i.jt } else { i.jf });
        pc = match i.code {
            0x20 => {
                let at = usize::try_from(i.k).unwrap();
                a = u32::from_ne_bytes(data[at..at + 4].try_into().unwrap());
                pc + 1
            }
            0x54 => {
                a &= i.k;
                pc + 1
            }
            0x05 => pc + 1 + usize::try_from(i.k).unwrap(),
            0x15 => jump(a == i.k),
            0x25 => jump(a > i.k),
            0x35 => jump(a >= i.k),
            0x06 => return i.k,
            other => panic!("opcode {other:#x} at {pc} is not one a seccomp program here uses"),
        };
    }
}

fn evaluate_probe(bytes: &[u8], probe: &Probe) -> u32 {
    evaluate(bytes, NATIVE, probe.nr, probe.args)
}

fn default_bytes() -> Vec<u8> {
    program(SYSCALL_FILTER).unwrap().to_bytes()
}

#[test]
fn the_deny_list_is_exactly_the_memos_eleven_classes() {
    // The list, in its order. A class dropped from it, or one added without,
    // fails here before anything runs.
    let names: Vec<_> = DenyClass::ALL.iter().map(|c| c.name()).collect();
    assert_eq!(
        names,
        [
            "modules and kexec",
            "host administration",
            "mounts",
            "namespaces",
            "keyrings",
            "kernel interfaces",
            "io_uring",
            "file handles",
            "terminal injection",
            "personality",
            "socket families",
        ]
    );
    for class in DenyClass::ALL {
        assert!(
            denied_probes().iter().any(|p| p.class == Some(*class)),
            "{class:?} has no probe, so its removal could not be caught"
        );
    }
}

#[test]
fn the_program_is_a_sock_filter_array_that_checks_the_architecture_first() {
    // The architecture is checked before anything else, and the program is in
    // the form bubblewrap's `--seccomp` and `setpriv --seccomp-filter` read,
    // eight bytes an instruction.
    let built = program(SYSCALL_FILTER).unwrap();
    let bytes = built.to_bytes();
    assert_eq!(bytes.len(), built.len() * 8);
    assert!(built.len() <= 4096, "the kernel's BPF_MAXINSNS");
    let instructions = decode(&bytes);
    assert_eq!(
        (instructions[0].code, instructions[0].k),
        (0x20, 4),
        "load the architecture"
    );
    assert_eq!((instructions[1].code, instructions[1].k), (0x15, NATIVE));
    assert_eq!(
        (instructions[2].code, instructions[2].k),
        (0x06, RET_KILL_PROCESS)
    );
    assert_eq!(
        program(SYSCALL_FILTER).unwrap(),
        built,
        "the same every time"
    );
}

#[cfg(target_arch = "x86_64")]
#[test]
fn default_version_1_is_one_program_byte_for_byte() {
    // A recorded spec names its filter by name and version alone, (DEFAULT, 1),
    // so one version must always mean one program. Any change to the program's
    // bytes, whether a class, a call, an argument rule, the header, or a
    // `seccompiler` upgrade that compiles the same rules differently, needs a
    // new version and a pin of its own. The pin was taken after the socketpair
    // fix, which stays within version 1 only because the program had never been
    // released.
    //
    // BLAKE3, the digest this crate already uses, of `to_bytes()`. x86_64
    // alone: the program is compiled for the host's own architecture and
    // its system call numbers, and the pin was taken on a host that could
    // neither build nor run aarch64's. An aarch64 host runs every other test
    // here, and not this one, until a pin is taken on one.
    const PINNED: &str = "8cdfcfbc6dbe03f22212025f115a576739982335bbccc2e165f124b2ae49e50c";
    assert_eq!(
        blake3::hash(&default_bytes()).to_hex().as_str(),
        PINNED,
        "DEFAULT version 1's program changed: a changed program needs a new version"
    );
}

#[test]
fn each_denied_class_answers_eperm_and_clone3_enosys_in_the_programs_logic() {
    // Allow by default; deny the list with EPERM; clone3 with ENOSYS, so the C
    // library falls back to clone, whose flags are read.
    let bytes = default_bytes();
    for probe in denied_probes() {
        assert_eq!(
            evaluate_probe(&bytes, &probe),
            RET_ERRNO | EPERM,
            "{}",
            probe.name
        );
    }
    assert_eq!(
        evaluate(&bytes, NATIVE, libc::SYS_clone3, NONE),
        RET_ERRNO | ENOSYS
    );
    for probe in allowed_probes() {
        assert_eq!(evaluate_probe(&bytes, &probe), RET_ALLOW, "{}", probe.name);
    }
    for call in [
        libc::SYS_ptrace,
        libc::SYS_process_vm_readv,
        libc::SYS_openat,
        libc::SYS_read,
    ] {
        assert_eq!(evaluate(&bytes, NATIVE, call, NONE), RET_ALLOW, "{call}");
    }
}

#[test]
fn a_call_by_another_architecture_or_by_x32_is_killed_in_the_programs_logic() {
    // Only the host's native convention. Another architecture's numbers mean
    // other calls, so its calls are killed whatever they are, a harmless one
    // included.
    let bytes = default_bytes();
    for arch in [
        AUDIT_ARCH_I386,
        AUDIT_ARCH_ARM,
        AUDIT_ARCH_X86_64,
        AUDIT_ARCH_AARCH64,
    ] {
        if arch != NATIVE {
            assert_eq!(
                evaluate(&bytes, arch, libc::SYS_getpid, NONE),
                RET_KILL_PROCESS,
                "{arch:#x}"
            );
        }
    }
    if cfg!(target_arch = "x86_64") {
        // x32 shares x86_64's architecture value and sets a bit instead.
        for nr in [0x4000_0000 | 39, 0x4000_0000 | 165, 0x4000_0000 | 512] {
            assert_eq!(
                evaluate(&bytes, NATIVE, nr, NONE),
                RET_KILL_PROCESS,
                "{nr:#x}"
            );
        }
        // A tracer's skipped call is not one, and is answered as the kernel
        // would answer it.
        assert_eq!(evaluate(&bytes, NATIVE, -1, NONE), RET_ALLOW);
    }
}

#[test]
fn removing_any_one_class_lets_its_probes_through_and_no_other_class_s() {
    // Each class's removal is caught. Without it, its own probes are allowed,
    // so the tests above fail; every other class's are still denied.
    for removed in DenyClass::ALL {
        let rest: Vec<_> = DenyClass::ALL
            .iter()
            .copied()
            .filter(|c| c != removed)
            .collect();
        let bytes = program_from(&rest, EPERM).unwrap().to_bytes();
        for probe in denied_probes() {
            let expected = if probe.class == Some(*removed) {
                RET_ALLOW
            } else {
                RET_ERRNO | EPERM
            };
            assert_eq!(
                evaluate_probe(&bytes, &probe),
                expected,
                "{removed:?} removed, {}",
                probe.name
            );
        }
    }
}

#[test]
fn the_marked_program_differs_from_the_default_only_in_the_errno_it_returns() {
    // What makes the kernel tests below evidence of the filter: the marked
    // program is the default with every EPERM return made MARK, and nothing
    // else changed.
    let default = decode(&default_bytes());
    let marked = decode(&program_from(DenyClass::ALL, MARK).unwrap().to_bytes());
    assert_eq!(default.len(), marked.len());
    let mut changed = 0;
    for (d, m) in default.iter().zip(&marked) {
        if d != m {
            assert_eq!(
                (d.code, d.k, m.code, m.k),
                (0x06, RET_ERRNO | EPERM, 0x06, RET_ERRNO | MARK)
            );
            changed += 1;
        }
    }
    assert!(changed > 0);
}

// ── Under the kernel ───────────────────────────────────────────────────────

/// The probe: each call made directly, its errno or zero reported, a core
/// dump turned off so a killed probe writes none.
const PROBE: &str = r#"
import ctypes, json, os, resource, sys
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
libc.prctl(4, 0, 0, 0, 0)
out = {}
for name, nr, args in json.loads(sys.argv[1]):
    ctypes.set_errno(0)
    r = libc.syscall(ctypes.c_long(nr), *[ctypes.c_long(a) for a in args])
    if name.startswith("clone") and r == 0:
        os._exit(0)
    if name.startswith("clone") and r > 0:
        os.waitpid(r, 0)
    out[name] = ctypes.get_errno() if r == -1 else 0
print(json.dumps(out))
"#;

/// Run `script` with `args` under `program`, or under none, on a thread of
/// its own, so the filter binds that thread and the probe it starts.
fn under(
    program: Option<&SyscallFilterProgram>,
    script: &str,
    args: &[String],
) -> std::process::Output {
    assert!(
        PathBuf::from(PYTHON).is_file(),
        "these tests need {PYTHON} to make the calls the filter denies; they fail \
         rather than skip, so a host that cannot check the filter cannot report it works"
    );
    let instructions = program.map(|p| decode(&p.to_bytes()));
    let (script, args) = (script.to_owned(), args.to_vec());
    std::thread::spawn(move || {
        if let Some(instructions) = &instructions {
            seccompiler::apply_filter(instructions).expect("the filter applies to this thread");
        }
        std::process::Command::new(PYTHON)
            .args(["-I", "-c", &script])
            .args(&args)
            .env_clear()
            .output()
            .expect("the probe starts")
    })
    .join()
    .expect("the probe's thread")
}

/// Each probe's errno, or zero, under `program`.
fn errnos(program: Option<&SyscallFilterProgram>, probes: &[Probe]) -> BTreeMap<String, u32> {
    let calls: Vec<_> = probes.iter().map(|p| (p.name, p.nr, p.args)).collect();
    let output = under(program, PROBE, &[serde_json::to_string(&calls).unwrap()]);
    assert!(
        output.status.success(),
        "{:?}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn each_denied_class_is_refused_by_the_kernel_with_eperm_and_clone3_with_enosys() {
    // The program as built, under the kernel.
    let built = program(SYSCALL_FILTER).unwrap();
    let mut probes = denied_probes();
    probes.push(allowed("clone3", libc::SYS_clone3, NONE));
    let got = errnos(Some(&built), &probes);
    for probe in denied_probes() {
        assert_eq!(got[probe.name], EPERM, "{} ({:?})", probe.name, probe.class);
    }
    assert_eq!(got["clone3"], ENOSYS);
}

#[test]
fn each_denied_class_is_refused_by_the_filter_and_not_by_a_missing_privilege() {
    // An unprivileged process is refused most of these calls with EPERM anyway,
    // so EPERM alone proves nothing. The same program answering MARK does: only
    // the filter answers that.
    let marked = program_from(DenyClass::ALL, MARK).unwrap();
    let got = errnos(Some(&marked), &denied_probes());
    for probe in denied_probes() {
        assert_eq!(got[probe.name], MARK, "{} ({:?})", probe.name, probe.class);
    }
}

#[test]
fn removing_any_one_class_is_caught_by_the_kernel() {
    // With a class left out, none of its probes is answered by the filter, and
    // every other class's still is.
    for removed in DenyClass::ALL {
        let rest: Vec<_> = DenyClass::ALL
            .iter()
            .copied()
            .filter(|c| c != removed)
            .collect();
        let got = errnos(Some(&program_from(&rest, MARK).unwrap()), &denied_probes());
        for probe in denied_probes() {
            let by_filter = got[probe.name] == MARK;
            assert_eq!(
                by_filter,
                probe.class != Some(*removed),
                "{removed:?} removed, {}",
                probe.name
            );
        }
    }
}

#[test]
fn clone_with_a_namespace_flag_is_refused_while_a_thread_and_a_fork_still_work() {
    // Clone is denied only with a namespace flag. A thread, a fork, a raw clone
    // with none, and a program started through posix_spawn, whose clone3 is
    // answered ENOSYS and falls back to clone, all still work. The probe itself
    // was started that way, from the filtered thread.
    let script = r#"
import ctypes, os, subprocess, sys, threading
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
ran = []
t = threading.Thread(target=lambda: ran.append(1)); t.start(); t.join()
pid = os.fork()
if pid == 0:
    os._exit(7)
_, status = os.waitpid(pid, 0)
assert os.waitstatus_to_exitcode(status) == 7
assert subprocess.run(["/usr/bin/true"]).returncode == 0
r = libc.syscall(ctypes.c_long(int(sys.argv[1])), ctypes.c_long(int(sys.argv[2])), 0, 0, 0, 0)
assert r == -1 and ctypes.get_errno() == 1, (r, ctypes.get_errno())
print("ok", ran)
"#;
    let built = program(SYSCALL_FILTER).unwrap();
    let flags = i64::from(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) | SIGCHLD;
    let output = under(
        Some(&built),
        script,
        &[libc::SYS_clone.to_string(), flags.to_string()],
    );
    assert!(
        output.status.success(),
        "{:?}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "ok [1]");
    let got = errnos(
        Some(&built),
        &[allowed(
            "clone_plain",
            libc::SYS_clone,
            [SIGCHLD, 0, 0, 0, 0, 0],
        )],
    );
    assert_eq!(
        got["clone_plain"], 0,
        "a raw clone with no namespace flag forks"
    );
}

#[test]
fn the_allowed_baseline_answers_as_it_would_with_no_filter() {
    // The filter allows by default. Files, the four socket families, a Unix
    // socket pair, a terminal query, the personality query and PER_LINUX, and
    // ptrace on the probe's own child answer under the filter exactly as they
    // do without it.
    let built = program(SYSCALL_FILTER).unwrap();
    let probes = allowed_probes();
    let with = errnos(Some(&built), &probes);
    let without = errnos(None, &probes);
    assert_eq!(with, without);
    assert_eq!(
        with["ioctl_tcgets"],
        libc::EBADF.unsigned_abs(),
        "allowed, and refused for its descriptor"
    );
    for name in [
        "socket_unix",
        "socket_inet",
        "socket_inet6",
        "socket_netlink",
    ] {
        assert_eq!(with[name], 0, "{name}");
    }
    for name in ["socketpair_unix", "socketpair_unix_high_bits"] {
        assert_eq!(
            with[name],
            libc::EFAULT.unsigned_abs(),
            "{name}: allowed, and refused for its missing vector"
        );
    }

    let script = r#"
import ctypes, os, signal, socket, tempfile, time
libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.restype = ctypes.c_long
a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
a.sendall(b"paired")
assert b.recv(6) == b"paired"
a.close(); b.close()
with tempfile.TemporaryDirectory() as d:
    path = os.path.join(d, "f")
    with open(path, "w") as f:
        f.write("written")
    with open(path) as f:
        assert f.read() == "written"
pid = os.fork()
if pid == 0:
    time.sleep(30)
    os._exit(0)
assert libc.ptrace(16, pid, None, None) == 0, ctypes.get_errno()
os.waitpid(pid, 0)
assert libc.ptrace(17, pid, None, None) == 0, ctypes.get_errno()
os.kill(pid, signal.SIGKILL)
os.waitpid(pid, 0)
print("ok")
"#;
    let output = under(Some(&built), script, &[]);
    assert!(
        output.status.success(),
        "{:?}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "ok");
}

/// A probe killed by the filter: ended by `SIGSYS`, as bubblewrap will
/// report it, 159, once the filter is delivered.
fn assert_killed_by_the_filter(output: &std::process::Output) {
    assert_eq!(
        output.status.signal(),
        Some(libc::SIGSYS),
        "{:?}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(target_arch = "x86_64")]
#[test]
fn a_call_by_x32_s_convention_kills_the_process() {
    // X32's getpid, x86_64's number with the x32 bit set. Without the filter
    // the kernel answers it, ENOSYS where x32 is not built in; with it, the
    // process is killed before the kernel reads it.
    let script = r#"
import ctypes, resource
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
libc.prctl(4, 0, 0, 0, 0)
r = libc.syscall(ctypes.c_long(0x40000000 | 39))
print("returned", r, ctypes.get_errno())
"#;
    let control = under(None, script, &[]);
    assert!(control.status.success(), "{:?}", control.status);
    assert!(String::from_utf8_lossy(&control.stdout).starts_with("returned"));
    assert_killed_by_the_filter(&under(Some(&program(SYSCALL_FILTER).unwrap()), script, &[]));
}

#[cfg(target_arch = "x86_64")]
#[test]
fn a_call_by_another_architecture_kills_the_process() {
    // I386's getpid through `int 0x80`, which the kernel reads by i386's
    // numbers. Without the filter it returns the probe's pid; with it, the
    // process is killed, since every rule would read the wrong call.
    let script = r#"
import ctypes, mmap, os, resource
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
libc = ctypes.CDLL(None, use_errno=True)
libc.prctl(4, 0, 0, 0, 0)
code = bytes([0xb8, 20, 0, 0, 0, 0xcd, 0x80, 0xc3])
page = mmap.mmap(-1, mmap.PAGESIZE, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
page.write(code)
call = ctypes.CFUNCTYPE(ctypes.c_int)(ctypes.addressof(ctypes.c_char.from_buffer(page)))
print(call() == os.getpid())
"#;
    let control = under(None, script, &[]);
    assert_eq!(
        String::from_utf8_lossy(&control.stdout).trim(),
        "True",
        "this host must run i386 calls for the case to show anything: {:?} {}",
        control.status,
        String::from_utf8_lossy(&control.stderr)
    );
    assert_killed_by_the_filter(&under(Some(&program(SYSCALL_FILTER).unwrap()), script, &[]));
}

// ── The seam ───────────────────────────────────────────────────────────────

#[test]
fn every_derived_spec_names_the_default_filter_and_its_program_builds() {
    // A spec built today names DEFAULT at version 1, and the backend builds its
    // program before every launch. Built, not yet delivered.
    for access in [
        WorkspaceAccess::Hidden,
        WorkspaceAccess::ReadOnly,
        WorkspaceAccess::ReadWrite,
    ] {
        let spec = derive_spec(access, true, &SystemLayout::discover());
        assert_eq!(
            spec.syscall_filter,
            Some(SyscallFilter {
                name: SyscallFilterName::Default,
                version: 1,
            })
        );
        assert_eq!(
            program_for_launch(&spec).unwrap(),
            program(SYSCALL_FILTER).unwrap()
        );
    }
}

#[test]
fn a_spec_naming_no_filter_or_an_unknown_version_is_refused_before_anything_runs() {
    // A host that cannot give a sandbox its filter runs no process, recorded
    // RESTRICTION_UNAVAILABLE. A spec read back none, and one naming a later
    // version has no program here; neither is launched with none instead.
    let backend = BubblewrapBackend::locate();
    let layout = SystemLayout::discover();
    let bindings = HostBindings {
        workspace_root: PathBuf::from("/nonexistent"),
        layout: layout.clone(),
        python_runtime: None,
        extensions: Default::default(),
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    for filter in [
        None,
        Some(SyscallFilter {
            name: SyscallFilterName::Default,
            version: 2,
        }),
    ] {
        let mut spec = derive_spec(WorkspaceAccess::Hidden, false, &layout);
        spec.syscall_filter = filter;
        let refusal = program_for_launch(&spec).unwrap_err();
        assert_eq!(refusal.reason, SandboxDenialReason::RestrictionUnavailable);
        let refusal = runtime
            .block_on(backend.prepare(&spec, &bindings))
            .unwrap_err();
        assert_eq!(
            refusal.reason,
            SandboxDenialReason::RestrictionUnavailable,
            "{filter:?}: {}",
            refusal.detail
        );
    }
}
