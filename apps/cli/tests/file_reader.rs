//! A file from outside, read by the installed binary in a sandbox of its own: what it
//! holds reaches the host, and what is made to break its reader breaks nothing else.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use oath_core::look::{Answer, Asked, Kind, Refused};
use oath_execution::sandbox::BubblewrapBackend;
use oath_execution::sandbox::executable::HostExecutable;
use oath_execution::sandbox::landlock::{Landlock, Step, probe};
use oath_execution::sandbox::reader::{FileReader, ReaderError, ReadsFiles as _};
use oath_execution::to_read::ToRead;

fn reader(room: &Path, executable: &Path) -> FileReader {
    let oath = HostExecutable::opened(env!("CARGO_BIN_EXE_oath")).unwrap();
    FileReader::new(
        Arc::new(BubblewrapBackend::locate()),
        HostExecutable::opened(executable).unwrap(),
        Landlock::new(probe(), Some(Step::installed(oath))),
        room.to_path_buf(),
    )
}

fn asked() -> Asked {
    Asked {
        name: "note.rtf".into(),
        words: true,
        ..Asked::default()
    }
}

/// `script` in place of the reader: what a file that took hold of it could do.
fn taken_hold_of(room: &Path, script: &str) -> FileReader {
    use std::os::unix::fs::PermissionsExt as _;
    let path = room.join("reader");
    std::fs::write(&path, format!("#!/bin/bash\n{script}\n")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    reader(&room.join("files"), &path)
}

// The installed binary reads a file in its sandbox, and what it holds comes back; one it
// does not read is refused, saying why; and no copy of either is left.
#[tokio::test]
async fn a_file_is_read_by_the_installed_binary_in_its_own_sandbox() {
    let room = crate::scratch::tempdir().unwrap();
    let files = room.path().join("files");
    let reader = reader(&files, Path::new(env!("CARGO_BIN_EXE_oath")));
    let note = br"{\rtf1 The {\b agreed} terms\par}".to_vec();
    let (answer, parts) = reader.read(note.into(), &asked()).await.unwrap();
    let Answer::Found(found) = answer else {
        panic!("{answer:?}");
    };
    assert_eq!(found.kind, Kind::Writing);
    assert_eq!(parts, [b"=== page 1 ===\nThe agreed terms\n\n".to_vec()]);

    let (answer, parts) = reader
        .read(b"nothing in particular".to_vec().into(), &asked())
        .await
        .unwrap();
    assert_eq!(answer, Answer::Refused(Refused::Unknown));
    assert!(parts.is_empty());
    assert_eq!(std::fs::read_dir(&files).unwrap().count(), 0);
}

// Whatever a file makes of its reader, it has the file and nothing else: no environment
// of the host's, nothing to write to, nothing to reach, no other file of the person's.
#[tokio::test]
async fn a_files_reader_has_the_file_and_nothing_else() {
    let room = crate::scratch::tempdir().unwrap();
    std::fs::write(room.path().join("beside.txt"), "a secret beside it").unwrap();
    let script = format!(
        r#"seen="files:$(ls -A /workspace) home:$(ls -A ~ | wc -l) env:$(env | cut -d= -f1 | sort | tr '\n' ' ')"
(echo x > /workspace/x) 2>/dev/null && seen="$seen WROTE"
(echo x > /workspace/file) 2>/dev/null && seen="$seen WROTE"
(exec 3<>/dev/tcp/127.0.0.1/22) 2>/dev/null && seen="$seen REACHED"
(exec 3<>/dev/tcp/1.1.1.1/53) 2>/dev/null && seen="$seen REACHED"
cat "{}/beside.txt" 2>/dev/null && seen="$seen READ"
json="{{\"REFUSED\":{{\"why\":\"DAMAGED\",\"detail\":\"$seen\"}}}}"
printf 'oath-look 1\n'
printf "$(printf '\\x%02x\\x%02x\\x00\\x00' $((${{#json}} % 256)) $((${{#json}} / 256)))"
printf '%s' "$json""#,
        room.path().display()
    );
    let reader = taken_hold_of(room.path(), &script);
    let (answer, _) = reader.read(vec![1; 10].into(), &asked()).await.unwrap();
    let Answer::Refused(Refused::Damaged { detail }) = answer else {
        panic!("{answer:?}");
    };
    assert!(detail.starts_with("files:file home:0 env:"), "{detail}");
    for more in ["WROTE", "REACHED", "READ", "OATH", "XDG", "KEY", "USER"] {
        assert!(!detail.contains(more), "{more}: {detail}");
    }
}

// A recording is read where it is, through the handle the host holds: it is there whole and
// by no copy, none but read, and nothing beside it; the installed binary reads one so; and
// one another file has taken the place of is not shown, and is said not to be.
#[tokio::test]
async fn a_recording_is_read_where_it_is_by_the_handle_the_host_holds() {
    let room = crate::scratch::tempdir().unwrap();
    let folder = room.path().join("theirs");
    std::fs::create_dir(&folder).unwrap();
    std::fs::write(folder.join("beside.txt"), "a secret beside it").unwrap();
    let path = folder.join("call.wav");
    std::fs::write(&path, second_of_sound()).unwrap();
    let held = || {
        let held = ToRead::of(std::fs::File::open(&path).unwrap(), "call.wav").unwrap();
        assert!(matches!(held, ToRead::Open(_)));
        held
    };
    let script = format!(
        r#"seen="files:$(ls -A /workspace) size:$(stat -c %s /workspace/file)"
(echo x >> /workspace/file) 2>/dev/null && seen="$seen WROTE"
(: > /workspace/file) 2>/dev/null && seen="$seen WROTE"
ls "{0}" 2>/dev/null && seen="$seen BESIDE"
cat /proc/self/fd/7 > /dev/null 2>&1 && seen="$seen HANDLE"
json="{{\"REFUSED\":{{\"why\":\"DAMAGED\",\"detail\":\"$seen\"}}}}"
printf 'oath-look 1\n'
printf "$(printf '\\x%02x\\x%02x\\x00\\x00' $((${{#json}} % 256)) $((${{#json}} / 256)))"
printf '%s' "$json""#,
        folder.display()
    );
    let hostile = taken_hold_of(room.path(), &script);
    let (answer, _) = hostile.read(held(), &asked()).await.unwrap();
    let Answer::Refused(Refused::Damaged { detail }) = answer else {
        panic!("{answer:?}");
    };
    assert_eq!(
        detail,
        format!("files:file size:{}", second_of_sound().len())
    );
    assert_eq!(std::fs::read(&path).unwrap(), second_of_sound());

    let files = room.path().join("files");
    let installed = reader(&files, Path::new(env!("CARGO_BIN_EXE_oath")));
    let sound = Asked {
        name: "call.wav".into(),
        show: Some(oath_core::look::Show {
            form: oath_core::look::Form::Sound { rate: 16_000 },
            from: Some(500),
            ..Default::default()
        }),
        ..Asked::default()
    };
    let (answer, parts) = installed.read(held(), &sound).await.unwrap();
    let Answer::Found(found) = answer else {
        panic!("{answer:?}");
    };
    assert_eq!((found.kind, found.millis), (Kind::Sound, Some(1_000)));
    assert_eq!(parts[0].len(), 44 + 16_000);
    assert_eq!(std::fs::read_dir(&files).unwrap().count(), 0);

    let was = held();
    let other = folder.join("other.wav");
    std::fs::write(&other, b"RIFF\0\0\0\0WAVEfmt another").unwrap();
    std::fs::rename(&other, &path).unwrap();
    let refused = installed.read(was.clone(), &sound).await;
    assert!(
        matches!(refused, Err(ReaderError::Unavailable(_))),
        "{refused:?}"
    );
    assert!(was.has_changed(), "so that it is opened again");
}

// What cuts a part out of a video runs in that sandbox too, on the file where it is, where this
// machine has it; and where it has not, that is what is said.
#[tokio::test]
async fn a_part_of_a_video_is_cut_out_in_its_readers_own_sandbox() {
    let room = crate::scratch::tempdir().unwrap();
    let path = room.path().join("film.mp4");
    let made = std::process::Command::new("ffmpeg")
        .args(["-nostdin", "-v", "error", "-f", "lavfi", "-i"])
        .arg("testsrc2=size=1280x720:rate=30:duration=8")
        .args(["-f", "lavfi", "-i", "sine=frequency=440:duration=8"])
        .args(["-c:v", "mpeg4", "-g", "15", "-c:a", "aac"])
        .arg(&path)
        .status()
        .is_ok_and(|status| status.success());
    if !made {
        std::fs::write(&path, b"\0\0\0\x18ftypisom\0\0\0\0isomiso2").unwrap();
    }
    let held = ToRead::of(std::fs::File::open(&path).unwrap(), "film.mp4").unwrap();
    let files = room.path().join("files");
    let installed = reader(&files, Path::new(env!("CARGO_BIN_EXE_oath")));
    let asked = |form| Asked {
        name: "film.mp4".into(),
        show: Some(oath_core::look::Show {
            form,
            from: Some(2_000),
            until: Some(6_000),
            most: Some(4),
            ..Default::default()
        }),
        ..Asked::default()
    };
    let clip = oath_core::look::Form::Clip {
        side: 320,
        frames: 1_000,
        bytes: 1 << 20,
    };
    let (answer, parts) = installed.read(held.clone(), &asked(clip)).await.unwrap();
    let found = match answer {
        Answer::Found(found) if made => found,
        Answer::Refused(Refused::Needs { .. }) if !made => return,
        other => panic!("{other:?}"),
    };
    assert_eq!((found.kind, found.given.len()), (Kind::Video, 1));
    assert_eq!(
        found.given[0].what,
        oath_core::look::What::Clip {
            from: 2_000,
            until: 6_000
        }
    );
    assert!(parts[0].len() > 1_000, "{}", parts[0].len());
    let frames = oath_core::look::Form::Pictures { side: 320 };
    let (answer, parts) = installed.read(held, &asked(frames)).await.unwrap();
    assert!(matches!(answer, Answer::Found(_)), "{answer:?}");
    assert!((3..=4).contains(&parts.len()), "{}", parts.len());
    assert_eq!(std::fs::read_dir(&files).unwrap().count(), 0);
}

/// A second of sound as a WAV file.
fn second_of_sound() -> Vec<u8> {
    let mut out = b"RIFF".to_vec();
    out.extend(32_036_u32.to_le_bytes());
    out.extend(b"WAVEfmt \x10\0\0\0\x01\0\x01\0");
    out.extend(16_000_u32.to_le_bytes());
    out.extend(32_000_u32.to_le_bytes());
    out.extend(b"\x02\0\x10\0data");
    out.extend(32_000_u32.to_le_bytes());
    out.extend((0..16_000_u32).flat_map(|at| ((at % 73) as i16 * 90).to_le_bytes()));
    out
}

// One made to hang, to write without end, to fill memory or to answer as no reader does
// is ended, and is one file that could not be read: the next is read as ever.
#[tokio::test]
async fn a_file_that_breaks_its_reader_ends_it_and_nothing_else() {
    let room = crate::scratch::tempdir().unwrap();
    let within = Duration::from_secs(60);
    for (script, limit, said) in [
        ("sleep 600", Duration::from_secs(2), "longer than 2 seconds"),
        ("cat /dev/zero", within, "more than an answer may be"),
        // What `tail` holds of a file without lines is not the same in every system's.
        (
            "/usr/bin/python3 -c \"b'x' * (4 << 30)\"",
            within,
            "of memory",
        ),
        (
            "echo what the file said; exit 0",
            within,
            "what reads it stopped",
        ),
        ("kill -SEGV $$", within, "what reads it stopped"),
    ] {
        let reader = taken_hold_of(room.path(), script).within(limit);
        let ended = reader.read(vec![1; 10].into(), &asked()).await;
        let Err(ReaderError::Unread(why)) = ended else {
            panic!("{script}: {ended:?}");
        };
        assert!(why.contains(said), "{script}: {why}");
    }
    let files = room.path().join("files");
    assert_eq!(std::fs::read_dir(&files).unwrap().count(), 0);
}

// The host a command builds reads a document its model looks at: what it says reaches the
// model's next call.
#[test]
fn a_document_is_looked_at_through_the_installed_binary() {
    let lab = crate::headless::Lab::new();
    let session = lab.session();
    let note = br"{\rtf1 The {\b agreed} terms\par\page Second page\par}";
    std::fs::write(lab.path("repo/note.rtf"), note).unwrap();
    let script = lab.path("look.json");
    let look = serde_json::json!({ "path": "note.rtf", "pages": "2" }).to_string();
    let turns = serde_json::json!({ "modalities": ["TEXT", "IMAGE"], "turns": [
        { "kind": "RESPOND", "finish_reason": "TOOL_CALL", "items": [
            { "kind": "TOOL_CALL", "call_id": "a", "name": "artifact.view", "arguments": look } ] },
        { "kind": "RESPOND", "finish_reason": "STOP",
          "items": [{ "kind": "ASSISTANT_TEXT", "text": "read" }] },
    ] });
    std::fs::write(&script, turns.to_string()).unwrap();
    let ran = lab.oath(
        None,
        &[
            "session",
            "prompt",
            &session,
            "what does the note say?",
            "--allow",
            "filesystem.read",
            "--model-script",
            &script.display().to_string(),
        ],
    );
    assert!(
        ran.status.success(),
        "{}",
        String::from_utf8_lossy(&ran.stderr)
    );
    let looked: Vec<String> = lab
        .events()
        .into_iter()
        .filter_map(|event| match event {
            oath_core::event::DomainEvent::OperationCompleted(done) => {
                Some(format!("{:?}", done.observation))
            }
            _ => None,
        })
        .collect();
    assert_eq!(looked.len(), 1, "{looked:?}");
    assert!(
        looked[0].contains("note.rtf: a document (rtf), 2 pages.")
            && looked[0].contains("Second page"),
        "{looked:?}"
    );
}
