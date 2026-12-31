//! The sandbox's syscall filter: its program, and its delivery.
//!
//! # What is built
//!
//! This module builds the one filter every sandbox asks for, `DEFAULT` at
//! version 1, as a classic BPF program, and hands it out as the bytes the
//! kernel's `struct sock_filter` array is made of: what bubblewrap's
//! `--seccomp FD` reads from a descriptor.
//!
//! **Its delivery** takes no `unsafe` code of this crate's own. The host
//! writes the program once into a memfd made close-on-exec and sealed against
//! every write, shrink and grow ([`SealedFilter`]), so the bytes bubblewrap
//! reads are provably those the host built, and no process the host starts
//! inherits it. Each launch opens it again, through the host's own
//! `/proc/self/fd/<n>`, for a description of its own read from the start, and
//! the host maps that onto descriptor 3 of the launch's trampoline, a fixed
//! shell script the backend runs in place of bubblewrap, which checks it is
//! there and becomes bubblewrap; bubblewrap, given `--seccomp 3`, applies it to
//! the command once the sandbox is built, and every descendant inherits it. The
//! trampoline does not open it through `/proc/<host pid>/fd/<n>` itself: a host
//! made non-dumpable, so a crash hands nothing to the coredump service, closes
//! that to its own children, so the host maps it instead. A trampoline without it
//! ends before bubblewrap runs, which the preflight reports as a refusal.
//! [`program_for_launch`] builds the program a spec names before every launch,
//! and refuses a spec naming no filter or one this host cannot build.
//!
//! # Its shape
//!
//! The architecture is checked first. A call made by any convention but this
//! host's own native one is ended by killing the process: another
//! architecture's, such as i386's through `int 0x80` on x86_64, which the
//! kernel numbers differently, so every rule below would read the wrong call,
//! and x86_64's x32, which shares x86_64's architecture value and sets a bit
//! in the number instead. A host whose own architecture is neither x86_64 nor
//! aarch64 gets no program, and so runs no process.
//!
//! The filter then allows by default and denies what [`DenyClass::ALL`] lists
//! with `EPERM`: it removes "obviously unnecessary dangerous syscall surfaces
//! where compatible", rather than describing what a build needs, which no list
//! could. `clone3` answers `ENOSYS`, since its flags are in a structure in
//! memory a filter cannot read; the C library then falls back to `clone`, whose
//! flags are an argument the filter can.
//!
//! `ptrace` and `process_vm_readv` are not denied: debuggers and tracers
//! need them, and within the sandbox's own PID namespace they reach only the
//! sandbox's own processes.
//!
//! # How it is compiled
//!
//! The rules are compiled by `seccompiler`, in pure Rust, with no C library
//! at build or run time as libseccomp would need. `seccompiler` gives one
//! program a single action for the calls its rules match, so the parts that
//! answer otherwise, the architecture and x32 check that kills and `clone3`'s
//! `ENOSYS`, are a short header written here, which falls through into
//! `seccompiler`'s program unchanged. Its own program begins with its own check
//! of the architecture, which the header has already made; the repetition costs
//! three instructions and keeps the compiled rules exactly as `seccompiler`
//! emits and tests them.

use std::collections::BTreeMap;

use oath_core::sandbox::{SandboxDenialReason, SandboxSpec, SyscallFilter, SyscallFilterName};
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch, sock_filter,
};

use super::{BROWSER_FILTER, SYSCALL_FILTER, SandboxRefusal};

/// `struct seccomp_data`'s offsets: the call's number, then its architecture
/// (`include/uapi/linux/seccomp.h`).
const DATA_NR: u32 = 0;
const DATA_ARCH: u32 = 4;

/// Classic BPF's opcodes, from `include/uapi/linux/bpf_common.h`: load a
/// word from the call's data (`BPF_LD | BPF_W | BPF_ABS`, the first two
/// zero), jump on a comparison with a constant (`BPF_JMP | BPF_JEQ | BPF_K`
/// and `BPF_JMP | BPF_JGE | BPF_K`), return a constant (`BPF_RET | BPF_K`).
const LOAD_WORD: u16 = 0x20;
const JUMP_EQUAL: u16 = 0x05 | 0x10;
const JUMP_AT_LEAST: u16 = 0x05 | 0x30;
const RETURN: u16 = 0x06;

/// The architecture values `include/uapi/linux/audit.h` gives the two
/// architectures this filter is built for: the ELF machine, 64-bit and
/// little-endian.
const AUDIT_ARCH_X86_64: u32 = 62 | 0x8000_0000 | 0x4000_0000;
const AUDIT_ARCH_AARCH64: u32 = 183 | 0x8000_0000 | 0x4000_0000;

/// The bit x86_64's x32 convention sets in a call's number
/// (`__X32_SYSCALL_BIT`).
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

/// The number a tracer writes over a call's to skip it, which the kernel
/// answers `ENOSYS` and which is not a call by another convention.
const SKIPPED_CALL: u32 = u32::MAX;

/// `open_tree_attr`, from Linux 6.15, which the `libc` crate does not name
/// yet. Numbered alike on both architectures, as every call from Linux 5.1's
/// shared table is.
const SYS_OPEN_TREE_ATTR: i64 = 467;

/// `TIOCSTI` and `TIOCLINUX`, as the kernel's generic ioctl numbers give
/// them, which both architectures use.
const TIOCSTI: u64 = 0x5412;
const TIOCLINUX: u64 = 0x541C;

/// `personality`'s query, which changes nothing, and `PER_LINUX`, the
/// personality every process already has.
const PERSONALITY_QUERY: u64 = 0xffff_ffff;
const PER_LINUX: u64 = 0;

/// The longest program the kernel accepts (`BPF_MAXINSNS`).
const MAX_INSTRUCTIONS: usize = 4096;

/// A class of calls the filter denies, each with why.
///
/// **Provisional**, every one: settles the list until it is corrected. Every
/// existing suite runs under it, and a small Rust and Python project build and
/// pass their tests under it (`tests/sandbox_compatibility.rs`). Each class
/// needs its calls in [`super::filter_probe::probes_of`], whose match is
/// exhaustive, and is then checked from every surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DenyClass {
    /// Loading and unloading kernel modules, and `kexec`.
    ModulesAndKexec,
    /// `reboot`, swap, `acct`, quota control, `syslog` and setting the clocks.
    HostAdministration,
    /// The mount calls, old and new, `pivot_root` and `umount2`.
    Mounts,
    /// `unshare`, `setns`, and `clone` with any namespace flag.
    Namespaces,
    /// The same but for what a browser confines each of its pages by: `setns`,
    /// and `unshare` and `clone` with the flag of any namespace but a user's, a
    /// process's and a network's. In a browser's filter in place of
    /// [`Self::Namespaces`], and in no other.
    OtherNamespaces,
    /// The kernel keyring calls.
    Keyrings,
    /// `bpf`, `perf_event_open` and `userfaultfd`.
    KernelInterfaces,
    /// The three `io_uring` calls.
    IoUring,
    /// `open_by_handle_at` and `name_to_handle_at`.
    FileHandles,
    /// `ioctl` with `TIOCSTI` or `TIOCLINUX`.
    TerminalInjection,
    /// `personality` other than the query and `PER_LINUX`.
    Personality,
    /// `socket` for any family but Unix, IPv4, IPv6 and netlink, and
    /// `socketpair` for any but Unix.
    SocketFamilies,
}

impl DenyClass {
    /// Every class the `BROWSER` filter denies: the default's, but that a
    /// browser may make the namespaces it confines each page in.
    pub const OF_A_BROWSER: &'static [Self] = &[
        Self::ModulesAndKexec,
        Self::HostAdministration,
        Self::Mounts,
        Self::OtherNamespaces,
        Self::Keyrings,
        Self::KernelInterfaces,
        Self::IoUring,
        Self::FileHandles,
        Self::TerminalInjection,
        Self::Personality,
        Self::SocketFamilies,
    ];

    /// Every class the `DEFAULT` filter denies, order.
    pub const ALL: &'static [Self] = &[
        Self::ModulesAndKexec,
        Self::HostAdministration,
        Self::Mounts,
        Self::Namespaces,
        Self::Keyrings,
        Self::KernelInterfaces,
        Self::IoUring,
        Self::FileHandles,
        Self::TerminalInjection,
        Self::Personality,
        Self::SocketFamilies,
    ];

    /// A short name, for a test's report.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ModulesAndKexec => "modules and kexec",
            Self::HostAdministration => "host administration",
            Self::Mounts => "mounts",
            Self::Namespaces => "namespaces",
            Self::OtherNamespaces => "other namespaces",
            Self::Keyrings => "keyrings",
            Self::KernelInterfaces => "kernel interfaces",
            Self::IoUring => "io_uring",
            Self::FileHandles => "file handles",
            Self::TerminalInjection => "terminal injection",
            Self::Personality => "personality",
            Self::SocketFamilies => "socket families",
        }
    }

    /// Why a sandboxed process is denied this class.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::ModulesAndKexec => {
                "Code loaded into the kernel, or a kernel booted in its place, is the \
                 host itself. Dropped capabilities already refuse them; denied here so \
                 that a flaw in a capability check is not the only thing between a \
                 process and the kernel."
            }
            Self::HostAdministration => {
                "Rebooting, swap, process accounting, quotas, the kernel's log and the \
                 clocks are the host's, shared with every other process on it, and no \
                 build or test needs to change them. The kernel's log can also tell a \
                 process where the kernel is in memory."
            }
            Self::Mounts => {
                "The sandbox's filesystem view is bubblewrap's, built before the command \
                 runs, and a process that could mount, unmount or move a mount could \
                 uncover what the view hides. The new mount calls are denied with the \
                 old: each would do the same. Calls that only read the mount table, \
                 such as `statmount` and `listmount`, are left, since the sandbox's \
                 `/proc` already shows it."
            }
            Self::Namespaces => {
                "New namespaces are the usual way back to capabilities, and through them \
                 to kernel code no unprivileged process reaches. bubblewrap already \
                 disables nested user namespaces; the filter denies the calls that \
                 would make or join any namespace, so a gap in that is not the only \
                 guard. `clone` is denied only with a namespace flag, so a thread or a \
                 fork still works."
            }
            Self::OtherNamespaces => {
                "A browser is its pages' own sandbox: it runs each where nothing is \
                 to be seen or reached, in a user, a process and a network namespace it \
                 makes, and a page that gets the better of it is still held by that. \
                 Refused them it would run its pages without. Its pages' own processes \
                 are denied them by a filter of its own. No mount can follow from one, \
                 since the mount calls are denied, and the rest it has no use for."
            }
            Self::Keyrings => {
                "The kernel's keyrings are the user's and the session's, not the \
                 sandbox's: a process that could read or add to them could reach the \
                 person's credentials, or leave something for the host to find."
            }
            Self::KernelInterfaces => {
                "`bpf` loads programs into the kernel, `perf_event_open` reads the \
                 kernel's and other processes' activity, and `userfaultfd` lets a \
                 process stall the kernel mid-copy, the commonest step in exploiting a \
                 kernel race. No build or test needs them."
            }
            Self::IoUring => {
                "An `io_uring`'s operations run in the kernel on the process's behalf \
                 without passing through this filter, so allowing it would allow the \
                 calls the filter denies; it has also been a steady source of kernel \
                 flaws. Programs that use it fall back to ordinary calls."
            }
            Self::FileHandles => {
                "`open_by_handle_at` opens a file by its handle, past every path a \
                 sandbox's mounts confine, which is how a container once read its \
                 host's files; `name_to_handle_at` makes the handles."
            }
            Self::TerminalInjection => {
                "`TIOCSTI` pushes characters into a terminal's input, and `TIOCLINUX` \
                 can do the same on a console: a process holding the person's \
                 terminal could type a command into their shell. Compared on the \
                 command's low 32 bits, as the kernel reads it, so higher bits set \
                 cannot slip past."
            }
            Self::Personality => {
                "A personality changes how the kernel treats the process, turning off \
                 address-space randomization among other things. The query and the \
                 default Linux personality are allowed, which is what programs ask \
                 for; a debugger that turns randomization off is told it cannot and \
                 goes on."
            }
            Self::SocketFamilies => {
                "Unix, IPv4, IPv6 and netlink sockets are what programs open, and the \
                 sandbox's network namespace already leaves the last three nothing to \
                 reach but its own loopback. Every other family is kernel code a \
                 sandboxed process has no use for, and the families nobody uses are \
                 where kernel flaws have been found. `socketpair` creates both its \
                 sockets of the family it is given, loading that family's module as \
                 `socket` would, so it is held to the families too: Unix alone, the \
                 one of the four that makes pairs. The family is compared on its low \
                 32 bits, as the kernel reads it, so higher bits set cannot slip past."
            }
        }
    }

    /// The calls this class denies, each with its rules: none for a call
    /// denied whatever its arguments, otherwise any one of them matching.
    fn rules(self) -> Result<Vec<(i64, Vec<SeccompRule>)>, seccompiler::BackendError> {
        let always = |calls: &[i64]| calls.iter().map(|&nr| (nr, Vec::new())).collect();
        // A 32-bit argument: the kernel reads only the low half of each one
        // compared here, so the filter does too.
        let word = |index: u8, op: SeccompCmpOp, value: u64| {
            SeccompCondition::new(index, SeccompCmpArgLen::Dword, op, value)
        };
        Ok(match self {
            Self::ModulesAndKexec => always(&[
                libc::SYS_init_module,
                libc::SYS_finit_module,
                libc::SYS_delete_module,
                libc::SYS_kexec_load,
                libc::SYS_kexec_file_load,
            ]),
            Self::HostAdministration => always(&[
                libc::SYS_reboot,
                libc::SYS_swapon,
                libc::SYS_swapoff,
                libc::SYS_acct,
                libc::SYS_quotactl,
                libc::SYS_quotactl_fd,
                libc::SYS_syslog,
                libc::SYS_settimeofday,
                libc::SYS_clock_settime,
                libc::SYS_clock_adjtime,
                libc::SYS_adjtimex,
            ]),
            Self::Mounts => always(&[
                libc::SYS_mount,
                libc::SYS_umount2,
                libc::SYS_pivot_root,
                libc::SYS_fsopen,
                libc::SYS_fsconfig,
                libc::SYS_fsmount,
                libc::SYS_fspick,
                libc::SYS_move_mount,
                libc::SYS_open_tree,
                SYS_OPEN_TREE_ATTR,
                libc::SYS_mount_setattr,
            ]),
            Self::Namespaces | Self::OtherNamespaces => {
                // One rule a flag: any one set is enough to deny.
                let any_of = |flags: &[u64]| {
                    flags
                        .iter()
                        .map(|&flag| {
                            SeccompRule::new(vec![word(0, SeccompCmpOp::MaskedEq(flag), flag)?])
                        })
                        .collect::<Result<Vec<_>, _>>()
                };
                if self == Self::Namespaces {
                    let mut calls: Vec<(i64, Vec<SeccompRule>)> =
                        always(&[libc::SYS_unshare, libc::SYS_setns]);
                    // Not `CLONE_NEWTIME`, whose bit `clone` reads as part of the
                    // child's exit signal; `clone` cannot ask for it.
                    calls.push((libc::SYS_clone, any_of(NAMESPACE_FLAGS)?));
                    calls
                } else {
                    let others: Vec<u64> = NAMESPACE_FLAGS
                        .iter()
                        .copied()
                        .filter(|flag| !A_BROWSERS_NAMESPACES.contains(flag))
                        .collect();
                    let mut calls: Vec<(i64, Vec<SeccompRule>)> = always(&[libc::SYS_setns]);
                    calls.push((libc::SYS_clone, any_of(&others)?));
                    // `unshare` can ask for a clock's.
                    let with_time: Vec<u64> = others.into_iter().chain([CLONE_NEWTIME]).collect();
                    calls.push((libc::SYS_unshare, any_of(&with_time)?));
                    calls
                }
            }
            Self::Keyrings => always(&[libc::SYS_add_key, libc::SYS_request_key, libc::SYS_keyctl]),
            Self::KernelInterfaces => always(&[
                libc::SYS_bpf,
                libc::SYS_perf_event_open,
                libc::SYS_userfaultfd,
            ]),
            Self::IoUring => always(&[
                libc::SYS_io_uring_setup,
                libc::SYS_io_uring_enter,
                libc::SYS_io_uring_register,
            ]),
            Self::FileHandles => {
                always(&[libc::SYS_open_by_handle_at, libc::SYS_name_to_handle_at])
            }
            Self::TerminalInjection => vec![(
                libc::SYS_ioctl,
                [TIOCSTI, TIOCLINUX]
                    .into_iter()
                    .map(|command| SeccompRule::new(vec![word(1, SeccompCmpOp::Eq, command)?]))
                    .collect::<Result<Vec<_>, _>>()?,
            )],
            Self::Personality => vec![(
                libc::SYS_personality,
                vec![SeccompRule::new(vec![
                    word(0, SeccompCmpOp::Ne, PERSONALITY_QUERY)?,
                    word(0, SeccompCmpOp::Ne, PER_LINUX)?,
                ])?],
            )],
            Self::SocketFamilies => {
                // One rule a call: a family unlike every allowed one denies.
                let outside = |allowed: &[u64]| -> Result<Vec<SeccompRule>, _> {
                    Ok(vec![SeccompRule::new(
                        allowed
                            .iter()
                            .map(|&family| word(0, SeccompCmpOp::Ne, family))
                            .collect::<Result<Vec<_>, _>>()?,
                    )?])
                };
                vec![
                    (libc::SYS_socket, outside(ALLOWED_SOCKET_FAMILIES)?),
                    (libc::SYS_socketpair, outside(ALLOWED_SOCKETPAIR_FAMILIES)?),
                ]
            }
        })
    }
}

/// The namespace flags `clone` may carry (`include/uapi/linux/sched.h`).
const NAMESPACE_FLAGS: &[u64] = &[
    libc::CLONE_NEWNS as u64,
    libc::CLONE_NEWCGROUP as u64,
    libc::CLONE_NEWUTS as u64,
    libc::CLONE_NEWIPC as u64,
    libc::CLONE_NEWUSER as u64,
    libc::CLONE_NEWPID as u64,
    libc::CLONE_NEWNET as u64,
];

/// Those a browser confines each page by.
const A_BROWSERS_NAMESPACES: &[u64] = &[
    libc::CLONE_NEWUSER as u64,
    libc::CLONE_NEWPID as u64,
    libc::CLONE_NEWNET as u64,
];

/// `CLONE_NEWTIME`, which `unshare` takes.
const CLONE_NEWTIME: u64 = 0x80;

/// The socket families a sandboxed process may open.
const ALLOWED_SOCKET_FAMILIES: &[u64] = &[
    libc::AF_UNIX as u64,
    libc::AF_INET as u64,
    libc::AF_INET6 as u64,
    libc::AF_NETLINK as u64,
];

/// The families a sandboxed process may make a pair of sockets in.
///
/// Unix alone. The kernel's `socketpair` creates both sockets, autoloading
/// the family's module and running its create function, before it asks the
/// family whether it makes pairs, so a family left to it reaches as much
/// kernel code as `socket` would; under no filter, `socketpair` of `AF_TIPC`
/// succeeds on a host with the module. Of the families `socket` allows, IPv4,
/// IPv6 and netlink make no pairs and answer `EOPNOTSUPP`, so refusing them
/// here takes nothing a program could have had.
const ALLOWED_SOCKETPAIR_FAMILIES: &[u64] = &[libc::AF_UNIX as u64];

/// Why a filter's program could not be built.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FilterUnavailable {
    /// The spec names no filter, as one recorded before sandboxes had filters
    /// does.
    #[error("the spec names no syscall filter")]
    NotNamed,
    /// The spec names a version this build has no program for.
    #[error("no program for syscall filter {name:?} version {version}")]
    UnknownVersion {
        /// The filter's name.
        name: SyscallFilterName,
        /// The version asked for.
        version: u32,
    },
    /// This host's architecture is neither x86_64 nor aarch64.
    #[error("no syscall filter for the {0} architecture")]
    Architecture(&'static str),
    /// The rules did not compile, which is a fault in this module.
    #[error("the syscall filter did not compile: {0}")]
    Compile(String),
}

impl From<FilterUnavailable> for SandboxRefusal {
    fn from(error: FilterUnavailable) -> Self {
        // Every one is a restriction the spec requires that cannot be applied
        // here: the vocabulary does not grow.
        Self::new(
            SandboxDenialReason::RestrictionUnavailable,
            error.to_string(),
        )
    }
}

/// A filter's program, compiled for this host's architecture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyscallFilterProgram {
    instructions: Vec<sock_filter>,
}

impl SyscallFilterProgram {
    /// The program as the kernel reads it: each instruction's `code`, `jt`,
    /// `jf` and `k`, in this host's byte order, eight bytes an instruction.
    ///
    /// The form bubblewrap's `--seccomp` reads from a descriptor and
    /// `setpriv --seccomp-filter` reads from a file.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.instructions.len() * 8);
        for instruction in &self.instructions {
            out.extend_from_slice(&instruction.code.to_ne_bytes());
            out.push(instruction.jt);
            out.push(instruction.jf);
            out.extend_from_slice(&instruction.k.to_ne_bytes());
        }
        out
    }

    /// How many instructions it has.
    #[must_use]
    pub fn len(&self) -> usize {
        self.instructions.len()
    }

    /// Whether it has none, which a compiled program never does.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.instructions.is_empty()
    }
}

/// The program `filter` names, for this host's architecture.
///
/// # Errors
///
/// Returns [`FilterUnavailable`] for a version this build has no program
/// for, or a host of another architecture.
pub fn program(filter: SyscallFilter) -> Result<SyscallFilterProgram, FilterUnavailable> {
    let classes = match filter {
        SYSCALL_FILTER => DenyClass::ALL,
        BROWSER_FILTER => DenyClass::OF_A_BROWSER,
        SyscallFilter { name, version } => {
            return Err(FilterUnavailable::UnknownVersion { name, version });
        }
    };
    compile(classes, libc::EPERM.unsigned_abs())
}

/// The program the sandbox `spec` describes is to run under.
///
/// The backend calls it before every launch, and a spec it refuses is never
/// launched. The program's bytes then reach bubblewrap through a
/// [`SealedFilter`], opened by the launch's trampoline.
///
/// # Errors
///
/// Returns a `RESTRICTION_UNAVAILABLE` refusal when the spec names no filter,
/// names one this build has no program for, or this host's architecture has
/// none.
pub fn program_for_launch(spec: &SandboxSpec) -> Result<SyscallFilterProgram, SandboxRefusal> {
    let filter = spec.syscall_filter.ok_or(FilterUnavailable::NotNamed)?;
    Ok(program(filter)?)
}

/// A filter's program, held by the host in a memfd sealed against every
/// change, for each launch to open again.
///
/// Made close-on-exec, so no process the host starts inherits it: a launch
/// opens it again by path, [`SealedFilter::reopen`], through the host's own
/// `/proc/self/fd`, for a description of its own, reading from the start,
/// which the host maps onto the launcher's descriptor 3. Sealed against
/// writes, shrinking and growing, and against further sealing, once the
/// program is written, so nothing, the host included, can change the bytes
/// a launch reads.
#[derive(Debug)]
pub struct SealedFilter {
    fd: std::os::fd::OwnedFd,
    path: std::path::PathBuf,
}

impl SealedFilter {
    pub(super) fn seal(name: &str, bytes: &[u8]) -> std::io::Result<Self> {
        use rustix::fs::{MemfdFlags, SealFlags};
        use std::io::Write as _;
        use std::os::fd::AsRawFd as _;
        let fd = rustix::fs::memfd_create(name, MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING)?;
        let mut file = std::fs::File::from(fd);
        file.write_all(bytes)?;
        rustix::fs::fcntl_add_seals(
            &file,
            SealFlags::WRITE | SealFlags::SHRINK | SealFlags::GROW | SealFlags::SEAL,
        )?;
        let fd = std::os::fd::OwnedFd::from(file);
        let path = std::path::PathBuf::from(format!("/proc/self/fd/{}", fd.as_raw_fd()));
        Ok(Self { fd, path })
    }

    /// Where the host opens it again: its own descriptor, through its own
    /// `/proc/self`, which a non-dumpable host may still open and no other
    /// process reaches as this host's.
    #[must_use]
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    /// A description of its own, read-only, close-on-exec and reading from
    /// the start: what a launch maps onto the launcher's descriptor 3, so
    /// one launch's read leaves the next one's at the start.
    ///
    /// # Errors
    ///
    /// Returns the failure to open it.
    pub fn reopen(&self) -> std::io::Result<std::os::fd::OwnedFd> {
        reopen(&self.path)
    }

    /// The descriptor the host holds it on.
    #[must_use]
    pub fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        std::os::fd::AsFd::as_fd(&self.fd)
    }
}

/// `path`, one of the host's own descriptors through `/proc/self/fd`,
/// opened again read-only and close-on-exec, for a description of its own.
pub(crate) fn reopen(path: &std::path::Path) -> std::io::Result<std::os::fd::OwnedFd> {
    use rustix::fs::{Mode, OFlags};
    Ok(rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )?)
}

/// The sealed memfds of the programs this host has launched with, one a
/// program, kept for the life of the process: a launch's trampoline opens one
/// by the host's descriptor number, which must stay open and stay the same.
static SEALED: std::sync::Mutex<Vec<(Vec<u8>, std::sync::Arc<SealedFilter>)>> =
    std::sync::Mutex::new(Vec::new());

/// `program`, sealed in a memfd: written once a program, and the same memfd
/// for every later launch with the same program.
///
/// # Errors
///
/// Returns the failure to make, write or seal the memfd.
pub fn sealed(program: &SyscallFilterProgram) -> std::io::Result<std::sync::Arc<SealedFilter>> {
    let bytes = program.to_bytes();
    let mut sealed = SEALED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((_, filter)) = sealed.iter().find(|(held, _)| *held == bytes) {
        return Ok(std::sync::Arc::clone(filter));
    }
    let filter = std::sync::Arc::new(SealedFilter::seal("oath-syscall-filter", &bytes)?);
    sealed.push((bytes, std::sync::Arc::clone(&filter)));
    Ok(filter)
}

/// The program with `classes` denied with `deny_errno`, for the adversarial
/// suite alone: a class left out shows a test catches its removal, and an errno
/// no call returns on its own shows a refusal is the filter's and not the
/// kernel's lack of a privilege. Nothing in the host calls it; every launch
/// takes [`program`]'s.
///
/// # Errors
///
/// As for [`program`].
#[doc(hidden)]
pub fn program_from(
    classes: &[DenyClass],
    deny_errno: u32,
) -> Result<SyscallFilterProgram, FilterUnavailable> {
    compile(classes, deny_errno)
}

/// What a host's architecture needs of the header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Native {
    target: TargetArch,
    audit: u32,
    /// Whether x86_64's x32 convention is to be refused by the number's bit.
    x32: bool,
}

/// The architecture `arch` names, if this filter is built for it.
///
/// Only ever asked of the architecture this crate was compiled for: the
/// system call numbers the rules name are that architecture's.
fn target_for(arch: &str) -> Option<Native> {
    match arch {
        "x86_64" => Some(Native {
            target: TargetArch::x86_64,
            audit: AUDIT_ARCH_X86_64,
            x32: true,
        }),
        "aarch64" => Some(Native {
            target: TargetArch::aarch64,
            audit: AUDIT_ARCH_AARCH64,
            x32: false,
        }),
        _ => None,
    }
}

fn compile(
    classes: &[DenyClass],
    deny_errno: u32,
) -> Result<SyscallFilterProgram, FilterUnavailable> {
    let arch = std::env::consts::ARCH;
    let native = target_for(arch).ok_or(FilterUnavailable::Architecture(arch))?;
    let compile_error = |e: &dyn std::fmt::Display| FilterUnavailable::Compile(e.to_string());

    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    for class in classes {
        for (nr, chain) in class.rules().map_err(|e| compile_error(&e))? {
            // Two classes naming one call would leave only the second's
            // rules, silently: refuse it instead.
            if rules.insert(nr, chain).is_some() {
                return Err(FilterUnavailable::Compile(format!(
                    "system call {nr} is named by more than one class"
                )));
            }
        }
    }
    let body: BpfProgram = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(deny_errno),
        native.target,
    )
    .and_then(BpfProgram::try_from)
    .map_err(|e| compile_error(&e))?;

    let mut instructions = header(native);
    instructions.extend(body);
    if instructions.len() > MAX_INSTRUCTIONS {
        return Err(FilterUnavailable::Compile(format!(
            "{} instructions, more than the kernel's {MAX_INSTRUCTIONS}",
            instructions.len()
        )));
    }
    Ok(SyscallFilterProgram { instructions })
}

/// The architecture check, x32's, and `clone3`'s `ENOSYS`, ahead of the
/// compiled rules. A jump's offset counts from the next instruction.
fn header(native: Native) -> Vec<sock_filter> {
    let statement = |code, k| sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    };
    let jump = |code, k, jt, jf| sock_filter { code, jt, jf, k };
    let mut out = vec![
        statement(LOAD_WORD, DATA_ARCH),
        jump(JUMP_EQUAL, native.audit, 1, 0),
        statement(RETURN, libc::SECCOMP_RET_KILL_PROCESS),
        statement(LOAD_WORD, DATA_NR),
    ];
    if native.x32 {
        out.extend([
            // A number below the x32 bit goes on to `clone3`'s check.
            jump(JUMP_AT_LEAST, X32_SYSCALL_BIT, 0, 2),
            // At or above it: a tracer's skipped call goes on too, and
            // anything else is a call by x32's convention, or no call at all.
            jump(JUMP_EQUAL, SKIPPED_CALL, 1, 0),
            statement(RETURN, libc::SECCOMP_RET_KILL_PROCESS),
        ]);
    }
    let clone3 = u32::try_from(libc::SYS_clone3).expect("a system call number fits a word");
    out.extend([
        jump(JUMP_EQUAL, clone3, 0, 1),
        statement(
            RETURN,
            libc::SECCOMP_RET_ERRNO | libc::ENOSYS.unsigned_abs(),
        ),
    ]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_x86_64_and_aarch64_have_a_filter() {
        // A host of another architecture is refused, since its calls would be
        // read by the wrong numbers.
        for arch in ["x86", "arm", "riscv64", "powerpc64", "s390x", "loongarch64"] {
            assert_eq!(target_for(arch), None, "{arch}");
        }
        assert!(target_for("x86_64").is_some_and(|n| n.x32));
        assert!(target_for("aarch64").is_some_and(|n| !n.x32));
    }

    #[test]
    fn only_default_version_1_has_a_program() {
        // A version this build does not know is refused, not launched under the
        // nearest one it does.
        assert!(program(SYSCALL_FILTER).is_ok());
        assert!(program(BROWSER_FILTER).is_ok());
        for version in [0, 2, u32::MAX] {
            assert_eq!(
                program(SyscallFilter {
                    name: SyscallFilterName::Default,
                    version,
                }),
                Err(FilterUnavailable::UnknownVersion {
                    name: SyscallFilterName::Default,
                    version,
                })
            );
        }
    }

    #[test]
    fn no_call_is_named_by_two_classes() {
        // A second class naming a call would replace the first's rules for
        // it; the compiler refuses that, and the list must never ask it to.
        let mut seen = std::collections::BTreeSet::new();
        for class in DenyClass::ALL {
            for (nr, _) in class.rules().unwrap() {
                assert!(seen.insert(nr), "{nr} named twice, again by {class:?}");
            }
        }
        assert!(
            !seen.contains(&libc::SYS_clone3),
            "clone3 is the header's, answered ENOSYS"
        );
        for call in [libc::SYS_ptrace, libc::SYS_process_vm_readv] {
            assert!(!seen.contains(&call), "The design leaves {call} allowed");
        }
    }

    #[test]
    fn every_class_gives_its_reason() {
        // The list is kept in the code with each entry's reason.
        for class in DenyClass::ALL {
            assert!(class.reason().len() > 80, "{class:?}");
        }
    }
}
