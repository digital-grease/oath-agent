//! `artifact.view` of a recording or a video too large to hold, on a machine that cuts a part
//! out of one: what its model is sent of it, what of it is kept, and when in the file what the
//! model says of it is. What cuts one is called here as a stand-in; `oath-look`'s tests cut
//! real ones, and `oath-cli`'s read one in its sandbox.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use oath_core::look::{
    Answer, Asked, Form, Found, Given, Kind, MAX_FILE_BYTES, RECORDING_WITHIN, Refused, What,
};
use oath_execution::sandbox::reader::{ReaderError, ReadsFiles};
use oath_execution::to_read::ToRead;
use oath_runtime::given::Given as Held;
use oath_runtime::{RuntimeError, SessionRuntime as _};
use serde_json::{Value, json};

use crate::configured_deployments::Lab;
use crate::looking_at_files::{HEARING, sent_in};

/// An hour, as long as every recording here is.
const HOUR: u64 = 3_600_000;

/// What cuts parts out of recordings, each saying which it is; and everything it was asked,
/// and how large the file was each time.
#[derive(Debug, Default)]
struct Cutter {
    asked: Mutex<Vec<(Asked, u64)>>,
    /// Until when in a part it gets before its time is up, where that is not its end.
    gets_to: Option<u64>,
    /// How many times it finds the file broken, which another wrote to meanwhile.
    breaks: Mutex<Vec<PathBuf>>,
    /// What another writes to as it is read, and nothing breaks.
    grows: Option<PathBuf>,
    /// Whether what cuts is there and fails.
    fails: bool,
    /// Whether it never ends by itself.
    hangs: bool,
}

/// Write some more to the file at `path`, as what records it does.
fn grow(path: &Path) {
    let mut file = std::fs::File::options().append(true).open(path).unwrap();
    file.write_all(b"and more").unwrap();
}

#[async_trait::async_trait]
impl ReadsFiles for Cutter {
    async fn read(
        &self,
        file: ToRead,
        asked: &Asked,
    ) -> Result<(Answer, Vec<Vec<u8>>), ReaderError> {
        assert!(matches!(file, ToRead::Open(_)), "none of it is held");
        self.asked
            .lock()
            .unwrap()
            .push((asked.clone(), file.size()));
        if let Some(path) = self.breaks.lock().unwrap().pop() {
            grow(&path);
            return Err(ReaderError::Unread("what reads it stopped".to_owned()));
        }
        if let Some(path) = &self.grows {
            grow(path);
        }
        if self.hangs && asked.show.is_some() {
            std::future::pending::<()>().await;
        }
        let seen = asked.name.ends_with("mp4");
        let mut found = Found {
            kind: if seen { Kind::Video } else { Kind::Sound },
            format: asked.name.rsplit('.').next().unwrap().to_owned(),
            pages: None,
            sheets: Vec::new(),
            millis: Some(HOUR),
            pixels: None,
            holds: Vec::new(),
            lost: Vec::new(),
            given: Vec::new(),
        };
        let Some(show) = &asked.show else {
            return Ok((Answer::Found(found), Vec::new()));
        };
        let from = show.from.unwrap_or(0);
        let until = show.until.unwrap_or(HOUR).min(HOUR);
        let until = self.gets_to.map_or(until, |to| until.min(from + to));
        if self.fails && matches!(show.form, Form::Voice | Form::Clip { .. }) {
            let refused = Refused::Damaged {
                detail: "no part of it could be cut out".to_owned(),
            };
            return Ok((Answer::Refused(refused), Vec::new()));
        }
        let (what, media_type) = match show.form {
            Form::Sound { .. } => (What::Sound { from, until }, "audio/wav"),
            Form::Clip { .. } if seen => (What::Clip { from, until }, "video/mp4"),
            Form::Voice | Form::Clip { .. } => (What::Sound { from, until }, "audio/mp4"),
            _ => return Ok((Answer::Found(found), Vec::new())),
        };
        let part = format!("{from} to {until}").into_bytes();
        found.given.push(Given {
            what,
            media_type: media_type.to_owned(),
            bytes: part.len() as u64,
        });
        Ok((Answer::Found(found), vec![part]))
    }
}

impl Cutter {
    fn shows(&self) -> Vec<Form> {
        let asked = self.asked.lock().unwrap();
        let shows = asked.iter().filter_map(|(asked, _)| asked.show.as_ref());
        shows.map(|show| show.form).collect()
    }
}

/// How large each recording here is: more than is ever held of a file.
const LARGE: u64 = MAX_FILE_BYTES + 4_096;

/// Write a file that begins as a video or a recording does, and takes no room on the disk.
fn large(path: &Path) {
    let mut file = std::fs::File::create(path).unwrap();
    let begins: &[u8] = if path.extension().is_some_and(|ending| ending == "mp4") {
        b"\0\0\0\x18ftypisom\0\0\0\0isomiso2"
    } else {
        b"ID3\x04\0\0\0\0\0\0"
    };
    file.write_all(begins).unwrap();
    file.set_len(LARGE).unwrap();
}

/// The last result of `body`, a call of `provider`: what it says, and what it carries.
fn last_look(body: &Value, provider: &str) -> (String, Value) {
    let input = body["input"].as_array().unwrap();
    if provider == "google" {
        let result = &input.last().unwrap()["result"];
        let said = result[0]["text"].as_str().unwrap().to_owned();
        return (said, result[1].clone());
    }
    // What is heard comes after the results, in a message of its own.
    let heard = input.last().unwrap()["content"][1].clone();
    let result = input
        .iter()
        .rfind(|item| item["type"] == "function_call_output")
        .unwrap();
    let said = match result["output"].as_str() {
        Some(said) => said.to_owned(),
        None => result["output"][0]["text"].as_str().unwrap().to_owned(),
    };
    (said, heard)
}

fn encoded(text: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(text)
}

/// What every artifact of `lab` is, and its size.
fn kept(lab: &Lab) -> Vec<(String, u64)> {
    let connection = lab.db.reader().unwrap();
    let mut all = connection
        .prepare("SELECT mime_type, size FROM artifacts ORDER BY created_at")
        .unwrap();
    all.query_map([], |row| {
        Ok((row.get(0)?, row.get::<_, i64>(1)?.cast_unsigned()))
    })
    .unwrap()
    .collect::<Result<_, _>>()
    .unwrap()
}

// Of a video of any size a model is sent the part that is meant, cut out and made small, and
// nothing is kept of it but that; the part begins at a whole second, its model is told where
// in the file that is, and what it says of when in the part is when in the file to its person.
#[tokio::test]
async fn a_video_too_large_to_hold_is_sent_a_part_at_a_time_and_its_times_are_the_files() {
    let lab = Lab::new();
    large(&lab.dir.path().join("work/talk.mp4"));
    let cutter = Arc::new(Cutter::default());
    let looks = [
        json!({ "path": "talk.mp4", "from_seconds": 125.4 }),
        json!({ "path": "talk.mp4", "from_seconds": 3_000, "to_seconds": 3_100,
                "frames_per_second": 2, "closely": true }),
    ];
    let (sent, said) = sent_in(
        &lab,
        "google",
        HEARING,
        cutter.clone(),
        &looks,
        "The door opens [[talk.mp4 from 2:05 1:32]] and shuts [[talk.mp4 from 50:00 at 0:07]], \
         and the title is at the front [[talk.mp4 0:03]].",
    )
    .await;
    let (first, part) = last_look(&sent[1], "google");
    assert!(
        first.starts_with("talk.mp4: a video (mp4), 1:00:00."),
        "{first}"
    );
    assert!(
        first.contains("Shown with this result: its part from 2:05 to 12:05, made small."),
        "{first}"
    );
    assert!(
        first.contains("cut out of it: its own 0:00 is 2:05 of the file."),
        "{first}"
    );
    assert!(
        first.contains("Not given: what is after 12:05: ask for it with `from_seconds`."),
        "{first}"
    );
    assert!(first.contains("[[talk.mp4 from 2:05 4:30]]"), "{first}");
    assert_eq!(
        part,
        json!({ "type": "video", "mime_type": "video/mp4",
                "data": encoded("125000 to 725000") })
    );
    let (second, part) = last_look(&sent[2], "google");
    assert!(!second.contains("Not given"), "{second}");
    assert_eq!(part["data"], encoded("3000000 to 3100000"));
    assert_eq!(part["resolution"], "high");
    // Every frame it has is read, and not one a second of them.
    assert_eq!(part["processing"], json!({ "type": "static", "fps": 2.0 }));
    assert_eq!(
        cutter.shows(),
        [(768, 1_000), (1_536, 2_000)].map(|(side, frames)| Form::Clip {
            side,
            frames,
            bytes: 13 * 1024 * 1024,
        })
    );
    let sizes: Vec<u64> = cutter
        .asked
        .lock()
        .unwrap()
        .iter()
        .map(|one| one.1)
        .collect();
    assert_eq!(sizes, [LARGE; 2]);
    assert_eq!(
        said,
        "The door opens [talk.mp4 3:37, not checked] and shuts [talk.mp4 50:07, not checked], \
         and the title is at the front [talk.mp4 0:03, not checked]."
    );
    let kept = kept(&lab);
    assert!(kept.iter().all(|(_, size)| *size < 1_000), "{kept:?}");
    let parts = kept.iter().filter(|(kind, _)| kind.contains("begins_at="));
    assert_eq!(parts.count(), 2, "{kept:?}");
}

// A recording goes as sound made small to whichever provider hears, where a few minutes of it
// as it is filled a call; a part that was not finished is as long as it got, and the rest is
// said to be asked for.
#[tokio::test]
async fn a_recording_goes_small_to_whoever_hears_and_says_how_far_it_got() {
    for (provider, named) in [("google", "audio/m4a"), ("openai", "audio/mp4")] {
        let lab = Lab::new();
        large(&lab.dir.path().join("work/call.mp3"));
        let cutter = Arc::new(Cutter {
            gets_to: Some(400_000),
            ..Cutter::default()
        });
        let looks = [json!({ "path": "call.mp3", "from_seconds": 60, "to_seconds": 900 })];
        let (sent, _) = sent_in(&lab, provider, HEARING, cutter.clone(), &looks, "done").await;
        let (said, part) = last_look(&sent[1], provider);
        assert!(
            said.contains("Shown with this result: its sound, 1:00 to 7:40."),
            "{said}"
        );
        assert!(said.contains("what is after 7:40: ask for it"), "{said}");
        let data = encoded("60000 to 460000");
        if provider == "google" {
            assert_eq!(
                (&part["type"], &part["data"]),
                (&json!("audio"), &json!(data))
            );
            assert_eq!(part["mime_type"], named);
        } else {
            assert_eq!(part["audio_url"], format!("data:{named};base64,{data}"));
        }
        assert_eq!(cutter.shows(), [Form::Voice]);
        let asked = cutter.asked.lock().unwrap()[0].0.show.clone().unwrap();
        assert_eq!((asked.from, asked.until), (Some(60_000), Some(900_000)));
    }
}

// Where what cuts is there and fails, nothing else of the file goes for it, however small it
// is: what is heard goes as samples, and never the whole with all it says of itself. However
// many ways are tried, they share one look's time.
#[tokio::test]
async fn a_recording_that_cannot_be_cut_is_never_sent_whole_for_it() {
    for name in ["call.mp3", "talk.mp4"] {
        let lab = Lab::new();
        let path = lab.dir.path().join("work").join(name);
        large(&path);
        // One a request would hold.
        std::fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(20_000)
            .unwrap();
        let cutter = Arc::new(Cutter {
            fails: true,
            ..Cutter::default()
        });
        let looks = [json!({ "path": name })];
        let (sent, _) = sent_in(&lab, "google", HEARING, cutter.clone(), &looks, "done").await;
        let (said, part) = last_look(&sent[1], "google");
        assert_eq!(part["mime_type"], "audio/wav", "{said}");
        assert!(!said.contains("The whole of it was sent"), "{said}");
        let kept = kept(&lab);
        assert!(kept.iter().all(|(_, size)| *size < 10_000), "{kept:?}");
        let most = u64::try_from(RECORDING_WITHIN.as_millis()).unwrap();
        let asked = cutter.asked.lock().unwrap();
        let within: Vec<u64> = asked.iter().map(|(one, _)| one.within.unwrap()).collect();
        assert!(
            within[0] <= most && within.is_sorted_by(|a, b| a >= b),
            "{within:?}"
        );
    }
}

// A look that would take minutes ends when its turn is stopped, and what its person says to be
// heard at once is heard: it does not wait for what cuts.
#[tokio::test]
async fn a_look_ends_when_its_turn_is_stopped() {
    let lab = Lab::new();
    large(&lab.dir.path().join("work/talk.mp4"));
    let script = lab.script(
        "sees",
        &[
            json!({ "kind": "RESPOND", "finish_reason": "TOOL_CALL", "items": [{
            "kind": "TOOL_CALL", "call_id": "1", "name": "artifact.view",
            "arguments": json!({ "path": "talk.mp4" }).to_string() }] }),
        ],
    );
    lab.models(&format!(
        "schema_version = 1\n[models.sees]\nfamily = \"some\"\nversion = \"1\"\n\
         context_limit = 128000\noutput_limit = 8192\ntools = true\nreasoning = [\"OFF\"]\n\
         modalities = [\"TEXT\", \"IMAGE\"]\n[deployments.sees]\nmodel = \"sees\"\n\
         provider = \"scripted\"\nscript = \"{}\"\n",
        script.display()
    ));
    let cutter = Arc::new(Cutter {
        hangs: true,
        ..Cutter::default()
    });
    let rt = lab
        .runtime_with_children()
        .with_files_read_by(cutter.clone());
    let session = rt.create_session("look at it").await.unwrap();
    let cancellation = oath_runtime::Cancellation::new();
    let stop = async {
        while cutter.asked.lock().unwrap().is_empty() {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        cancellation.cancel();
    };
    let turn = rt.prompt(session, "what happens?", cancellation.clone());
    let both = async { tokio::join!(turn, stop) };
    let (ended, ()) = tokio::time::timeout(std::time::Duration::from_secs(60), both)
        .await
        .expect("it does not wait for what reads the file");
    assert_eq!(
        ended.unwrap().outcome,
        oath_core::session::LoopOutcome::Cancelled
    );
}

// A file another program is still writing may read as broken: it is looked at once more, as it
// is by then, and no more than that. One that read well is shown, and said to have been
// written to.
#[tokio::test]
async fn a_recording_written_to_as_it_is_read_is_read_once_more() {
    for (breaks, reads) in [(1, 2), (3, 2)] {
        let lab = Lab::new();
        let path = lab.dir.path().join("work/call.mp3");
        large(&path);
        let cutter = Arc::new(Cutter {
            breaks: Mutex::new(vec![path; breaks]),
            ..Cutter::default()
        });
        let looks = [json!({ "path": "call.mp3" })];
        let (sent, _) = sent_in(&lab, "google", HEARING, cutter.clone(), &looks, "done").await;
        assert_eq!(cutter.asked.lock().unwrap().len(), reads);
        let said = sent[1].to_string();
        assert_eq!(
            said.contains("Shown with this result"),
            breaks == 1,
            "{said}"
        );
        assert_eq!(said.contains("what reads it stopped"), breaks > 1, "{said}");
    }

    let lab = Lab::new();
    let path = lab.dir.path().join("work/call.mp3");
    large(&path);
    let cutter = Arc::new(Cutter {
        grows: Some(path),
        ..Cutter::default()
    });
    let looks = [json!({ "path": "call.mp3" })];
    let (sent, _) = sent_in(&lab, "google", HEARING, cutter.clone(), &looks, "done").await;
    assert_eq!(cutter.asked.lock().unwrap().len(), 1);
    let said = sent[1].to_string();
    assert!(said.contains("Shown with this result"), "{said}");
    assert!(
        said.contains("It was written to while it was looked at"),
        "{said}"
    );
}

// A person may give one of any size: it is kept from its handle, as what it holds, and looked
// at as any they give; not where no room would be left beside it, nor one written to as it is
// read.
#[tokio::test]
async fn a_recording_a_person_gives_is_kept_whole_where_there_is_room() {
    let lab = Lab::new();
    let path = lab.dir.path().join("film.mp4");
    large(&path);
    let give = async |rt: &oath_runtime::InProcessSessionRuntime, session, path: &Path| {
        rt.give_file(
            oath_core::principal::LOCAL_USER,
            Some(session),
            oath_runtime::given::Giving {
                path: path.to_owned(),
                name: None,
                password: None,
                anyway: false,
            },
        )
        .await
    };
    let rt = lab
        .runtime_with_children()
        .with_files_read_by(Arc::new(Cutter::default()));
    let session = rt.create_session("look at it").await.unwrap();
    let Held::Held {
        file,
        described,
        bytes,
        digest,
    } = give(&rt, session, &path).await.unwrap()
    else {
        panic!("it is held");
    };
    assert_eq!(
        (described.as_str(), bytes),
        ("a video (mp4), 1:00:00", LARGE)
    );
    assert_eq!(file.media_type, "video/mp4");
    let held = ToRead::of(std::fs::File::open(&path).unwrap(), "film.mp4").unwrap();
    assert_eq!(
        digest,
        oath_execution::capability::hash_of(held.digest().unwrap())
    );
    assert!(kept(&lab).contains(&("video/mp4".to_owned(), LARGE)));

    /// A disk with so much room.
    #[derive(Debug)]
    struct Room(u64);
    impl oath_runtime::disk::FreeSpace for Room {
        fn available(&self, _: &Path) -> std::io::Result<u64> {
            Ok(self.0)
        }
    }
    let before = kept(&lab).len();
    for (free, kept_whole) in [(LARGE + 999, false), (LARGE + 1_000, true)] {
        let floor = oath_runtime::disk::DiskFloor {
            bytes: 1_000,
            free: Arc::new(Room(free)),
        };
        let rt = lab
            .runtime_with(|config| config.with_disk_floor(floor))
            .with_files_read_by(Arc::new(Cutter::default()));
        match give(&rt, session, &path).await {
            Ok(_) => assert!(kept_whole),
            Err(RuntimeError::Refused(why)) => {
                assert!(
                    !kept_whole && why.starts_with("film.mp4 cannot be kept"),
                    "{why}"
                );
            }
            Err(other) => panic!("{other:?}"),
        }
    }
    assert_eq!(kept(&lab).len(), before + 1);

    let rt = lab
        .runtime_with_children()
        .with_files_read_by(Arc::new(Cutter {
            grows: Some(path.clone()),
            ..Cutter::default()
        }));
    let refused = give(&rt, session, &path).await.unwrap_err().to_string();
    assert!(
        refused.contains("film.mp4 was written to while it was read"),
        "{refused}"
    );
    assert_eq!(kept(&lab).len(), before + 1, "and nothing of it is kept");
}
