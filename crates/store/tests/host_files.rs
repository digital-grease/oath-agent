//! The host's own files: the roots of its data, state and runtime directories,
//! and a store's own directory, its user's alone; a link or another user's
//! refused; one open to others tightened; the store refused on a filesystem its
//! write-ahead log cannot rely on and warned on FUSE; and what `oath doctor`
//! says of each, changing nothing.

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use oath_store::doctor::{FindingKind, Findings, HostRoot, Weight};
use oath_store::paths::{
    self, DISK_FLOOR_BYTES, FilesystemVerdict, ROOT_MODE, RootSecured, judge_filesystem,
};
use oath_store::{Database, DatabaseConfig, StoreError};

fn mode(path: &Path) -> u32 {
    std::fs::symlink_metadata(path)
        .unwrap()
        .permissions()
        .mode()
        & 0o7777
}

fn chmod(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// Run `body` with the process's umask set to `umask`, and put it back.
fn with_umask<T>(umask: u32, body: impl FnOnce() -> T) -> T {
    let before = rustix::process::umask(rustix::fs::Mode::from_raw_mode(umask));
    let out = body();
    rustix::process::umask(before);
    out
}

// A fresh root is made its user's alone under the person's ordinary umask, and
// exactly so under one that would take the user's own bits away; a store opened
// at a path of its own has its directory made the same way, its parents left to
// the umask.
#[test]
fn a_fresh_root_and_a_stores_own_directory_are_made_their_users_alone_under_any_umask() {
    let dir = tempfile::tempdir().unwrap();
    for (umask, name) in [(0o022, "plain"), (0o277, "strict"), (0o000, "open")] {
        std::fs::create_dir(dir.path().join(name)).unwrap();
        let root = dir.path().join(name).join("oath");
        let secured = with_umask(umask, || paths::secure_root(&root).unwrap());
        assert_eq!(secured, RootSecured::Made, "{name}");
        assert_eq!(mode(&root), ROOT_MODE, "{name}");
        assert_eq!(paths::secure_root(&root).unwrap(), RootSecured::Private);
    }
    let store = dir.path().join("elsewhere/store");
    let db = with_umask(0o022, || {
        Database::open(DatabaseConfig::new(store.join("state.db"))).unwrap()
    });
    assert_eq!(mode(&store), ROOT_MODE);
    assert_eq!(
        mode(&dir.path().join("elsewhere")),
        0o755,
        "its parent is the umask's"
    );
    assert_eq!(db.filesystem_warning(), None);
}

// A root open to others is tightened, and the host is told what it was, to say
// in its log; a store opening in such a directory tightens it too.
#[test]
fn a_root_open_to_others_is_tightened_and_says_what_it_was() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("data");
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("kept"), "what the root holds").unwrap();
    chmod(&root, 0o755);
    assert_eq!(
        paths::secure_root(&root).unwrap(),
        RootSecured::Tightened { mode: 0o755 }
    );
    assert_eq!(mode(&root), ROOT_MODE);
    assert_eq!(
        std::fs::read_to_string(root.join("kept")).unwrap(),
        "what the root holds"
    );
    chmod(&root, 0o750);
    let db = Database::open(DatabaseConfig::new(root.join("state.db"))).unwrap();
    assert_eq!(
        mode(&root),
        ROOT_MODE,
        "opening a store tightens its directory"
    );
    let notices = db.notices();
    assert_eq!(notices.len(), 1, "{notices:?}");
    assert!(
        notices[0].contains("was open to other users (mode 0750)"),
        "and says so for its host to tell its person: {notices:?}"
    );
    drop(db);
    let again = Database::open(DatabaseConfig::new(root.join("state.db"))).unwrap();
    assert!(again.notices().is_empty(), "once");
    // The host lock's judgment makes a root that is not there and refuses
    // a link, and leaves one open to others for the store to tighten.
    let fresh = dir.path().join("fresh");
    assert_eq!(paths::make_root(&fresh).unwrap(), RootSecured::Made);
    assert_eq!(mode(&fresh), ROOT_MODE);
    chmod(&fresh, 0o755);
    assert_eq!(paths::make_root(&fresh).unwrap(), RootSecured::Private);
    assert_eq!(mode(&fresh), 0o755, "left for the store");
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&fresh, &link).unwrap();
    assert!(matches!(
        paths::make_root(&link),
        Err(StoreError::UnsafeDirectory { .. })
    ));
}

// A root that is a link, a file, or another user's is refused, and nothing is
// made or changed through it: not the link's target, and not another user's
// directory.
#[test]
fn a_root_that_is_a_link_a_file_or_another_users_is_refused_and_nothing_changes() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("target");
    std::fs::create_dir(&target).unwrap();
    chmod(&target, 0o755);
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let refused = |path: &Path| match paths::secure_root(path) {
        Err(StoreError::UnsafeDirectory { reason, .. }) => reason,
        other => panic!("{}: {other:?}", path.display()),
    };
    assert_eq!(refused(&link), "it is a link");
    assert_eq!(mode(&target), 0o755, "its target is not tightened");
    let file = dir.path().join("file");
    std::fs::write(&file, "").unwrap();
    assert_eq!(refused(&file), "it is not a directory");
    assert!(matches!(
        Database::open(DatabaseConfig::new(link.join("state.db"))),
        Err(StoreError::UnsafeDirectory { .. })
    ));
    assert!(
        !target.join("state.db").exists(),
        "no store was made through it"
    );
    assert!(matches!(
        paths::check_root(&link),
        Err(StoreError::UnsafeDirectory { .. })
    ));
    // A directory another user owns, the system's own root, unless the
    // tests run as that user.
    if rustix::process::geteuid().as_raw() != 0 {
        let before = mode(Path::new("/"));
        assert_eq!(refused(Path::new("/")), "it is another user's");
        assert!(matches!(
            paths::check_root(Path::new("/")),
            Err(StoreError::UnsafeDirectory { .. })
        ));
        assert_eq!(mode(Path::new("/")), before);
    }
}

// Doctor's `data_directory_exposed`, information, names each root open to
// others, a link or another user's, says what a host's start does, and changes
// nothing; a private root and one not there are not findings.
#[test]
fn doctor_names_each_root_open_to_others_or_refused_and_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let (open, private) = (dir.path().join("open"), dir.path().join("private"));
    for root in [&open, &private] {
        std::fs::create_dir(root).unwrap();
    }
    chmod(&open, 0o711);
    chmod(&private, 0o700);
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&private, &link).unwrap();
    let absent = dir.path().join("absent");
    let mut findings = Findings::default();
    oath_store::doctor::host_roots(
        &[
            HostRoot {
                name: "the data directory",
                dir: &open,
            },
            HostRoot {
                name: "the state directory",
                dir: &private,
            },
            HostRoot {
                name: "the runtime directory",
                dir: &link,
            },
            HostRoot {
                name: "the runtime directory",
                dir: &absent,
            },
        ],
        &mut findings,
    );
    let findings = findings.into_vec();
    assert_eq!(findings.len(), 2, "{findings:?}");
    assert!(
        findings
            .iter()
            .all(|f| f.kind == FindingKind::DataDirectoryExposed)
    );
    assert!(findings[0].subject.starts_with("the data directory"));
    assert!(
        findings[0].detail.contains("0711"),
        "{}",
        findings[0].detail
    );
    assert!(
        findings[1].detail.contains("link"),
        "{}",
        findings[1].detail
    );
    assert_eq!(mode(&open), 0o711, "doctor tightens nothing");
    assert!(!absent.exists());
    assert_eq!(
        FindingKind::DataDirectoryExposed.weight(false),
        Weight::Information
    );
    assert_eq!(
        FindingKind::DataDirectoryExposed.label(),
        "data_directory_exposed"
    );
}

// The store refuses to open on a filesystem whose shared memory SQLite
// documents as unsafe for its write-ahead log, naming it and asking for a local
// path, and makes nothing there; on FUSE it opens and warns; a filesystem whose
// type cannot be read refuses it, failing closed. A reader that must see a
// store as it was left is held the same.
#[test]
fn a_store_is_refused_on_nfs_and_warned_on_fuse() {
    let dir = tempfile::tempdir().unwrap();
    let at = |name: &str, filesystem: fn(&Path) -> std::io::Result<String>| {
        let mut config = DatabaseConfig::new(dir.path().join(name).join("state.db"));
        config.filesystem = filesystem;
        config
    };
    match Database::open(at("nfs", |_| Ok("nfs4".to_owned()))) {
        Err(StoreError::UnsafeFilesystem { filesystem, .. }) => assert_eq!(filesystem, "nfs4"),
        other => panic!("{other:?}"),
    }
    assert!(
        !dir.path().join("nfs/state.db").exists(),
        "nothing was made there"
    );
    let refused = Database::open(at("smb", |_| Ok("cifs".to_owned())))
        .unwrap_err()
        .to_string();
    assert!(
        refused.contains("cifs") && refused.contains("local disk"),
        "{refused}"
    );
    assert!(matches!(
        Database::open(at("unread", |_| Err(std::io::Error::other("no statfs")))),
        Err(StoreError::Io { .. })
    ));
    let fuse = Database::open(at("fuse", |_| Ok("fuse.gocryptfs".to_owned()))).unwrap();
    let warning = fuse.filesystem_warning().unwrap();
    assert!(
        warning.contains("fuse.gocryptfs") && warning.contains("FUSE"),
        "{warning}"
    );
    assert_eq!(fuse.notices(), [warning.to_owned()], "said to its host");
    drop(fuse);
    let existing = Database::open_existing(at("fuse", |_| Ok("fuse".to_owned()))).unwrap();
    assert!(existing.filesystem_warning().is_some());
    drop(existing);
    assert!(matches!(
        Database::open_existing(at("fuse", |_| Ok("9p".to_owned()))),
        Err(StoreError::UnsafeFilesystem { .. })
    ));
    assert_eq!(
        Database::open(at("local", |_| Ok("ext4".to_owned())))
            .unwrap()
            .filesystem_warning(),
        None
    );
}

// (provisional, the list): NFS, SMB in each of its names, 9p and virtiofs are
// refused, FUSE in each of its forms warned, and anything else is local.
#[test]
fn the_filesystems_refused_are_the_networks_and_a_virtual_machines_shared_folders() {
    for refused in [
        "nfs", "nfs4", "cifs", "smb", "smb3", "smbfs", "9p", "virtiofs",
    ] {
        assert_eq!(
            judge_filesystem(refused),
            FilesystemVerdict::Refused(refused.to_owned()),
            "{refused}"
        );
    }
    for fuse in ["fuse", "fuseblk", "fuse.sshfs", "fuse.gocryptfs"] {
        assert_eq!(
            judge_filesystem(fuse),
            FilesystemVerdict::Fuse(fuse.to_owned())
        );
    }
    for local in [
        "ext4",
        "btrfs",
        "xfs",
        "tmpfs",
        "overlay",
        "zfs",
        "0x58465342",
    ] {
        assert_eq!(judge_filesystem(local), FilesystemVerdict::Local, "{local}");
    }
    // Read from the mount table by the mount a path is on.
    assert_eq!(paths::filesystem_type(Path::new("/proc")).unwrap(), "proc");
    assert_eq!(
        paths::filesystem_type(Path::new("/proc/self")).unwrap(),
        "proc"
    );
}

// Doctor's `filesystem_unsafe` names a store on a filesystem it refuses, or on
// FUSE, a defect either way, the warning read as the weight that fails the
// check; and `disk_space_low`, information, a store's filesystem below the
// floor, or one whose free space cannot be read.
#[test]
fn doctor_says_a_store_on_an_unsafe_filesystem_and_a_disk_below_the_floor() {
    let dir = tempfile::tempdir().unwrap();
    let judged = |read: fn(&Path) -> std::io::Result<String>| {
        let mut findings = Findings::default();
        oath_store::doctor::filesystem(dir.path(), read, &mut findings);
        findings.into_vec()
    };
    assert!(judged(|_| Ok("ext4".to_owned())).is_empty());
    for read in [
        (|_: &Path| Ok("nfs".to_owned())) as fn(&Path) -> std::io::Result<String>,
        |_| Ok("fuse.sshfs".to_owned()),
        |_| Err(std::io::Error::other("unreadable")),
    ] {
        let found = judged(read);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].kind, FindingKind::FilesystemUnsafe);
    }
    assert!(
        judged(|_| Ok("nfs".to_owned()))[0]
            .detail
            .contains("refuses")
    );
    assert!(
        judged(|_| Ok("fuse".to_owned()))[0]
            .detail
            .contains("opens there and warns")
    );
    assert_eq!(FindingKind::FilesystemUnsafe.weight(false), Weight::Defect);

    let spaced = |free: fn(&Path) -> std::io::Result<u64>| {
        let mut findings = Findings::default();
        oath_store::doctor::disk_space(dir.path(), DISK_FLOOR_BYTES, free, &mut findings);
        findings.into_vec()
    };
    assert!(
        spaced(|_| Ok(DISK_FLOOR_BYTES)).is_empty(),
        "at the floor is enough"
    );
    let low = spaced(|_| Ok(DISK_FLOOR_BYTES - 1));
    assert_eq!(low.len(), 1);
    assert_eq!(low[0].kind, FindingKind::DiskSpaceLow);
    assert!(low[0].detail.contains(&(DISK_FLOOR_BYTES - 1).to_string()));
    assert_eq!(
        spaced(|_| Err(std::io::Error::other("no statvfs"))).len(),
        1
    );
    assert_eq!(FindingKind::DiskSpaceLow.weight(false), Weight::Information);
    assert_eq!(DISK_FLOOR_BYTES, 1 << 30, "provisional");
    // The machine's own free space is read, and a fresh temporary
    // directory's is some.
    assert!(paths::free_bytes(dir.path()).unwrap() > 0);
}

// Doctor's checks of a store read its filesystem as the store reads it: a store
// open on FUSE is reported `filesystem_unsafe`, and one below the floor
// `disk_space_low`, among the store's own findings.
#[test]
fn doctor_examines_the_filesystem_and_the_free_space_the_store_is_on() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = DatabaseConfig::new(dir.path().join("data/state.db"));
    config.filesystem = |_| Ok("fuse.sshfs".to_owned());
    config.free_space = |_| Ok(DISK_FLOOR_BYTES / 2);
    let db = Database::open(config).unwrap();
    let mut findings = Findings::default();
    oath_store::doctor::examine(
        &db,
        &dir.path().join("data/artifacts"),
        oath_store::doctor::ArtifactDepth::Sizes,
        &mut findings,
    )
    .unwrap();
    let kinds: Vec<FindingKind> = findings.into_vec().iter().map(|f| f.kind).collect();
    assert!(kinds.contains(&FindingKind::FilesystemUnsafe), "{kinds:?}");
    assert!(kinds.contains(&FindingKind::DiskSpaceLow), "{kinds:?}");
    let healthy = Database::open(DatabaseConfig::new(dir.path().join("other/state.db"))).unwrap();
    let mut findings = Findings::default();
    oath_store::doctor::examine(
        &healthy,
        &dir.path().join("other/artifacts"),
        oath_store::doctor::ArtifactDepth::Sizes,
        &mut findings,
    )
    .unwrap();
    assert!(
        findings.into_vec().is_empty(),
        "a healthy store on a local disk finds nothing"
    );
}
