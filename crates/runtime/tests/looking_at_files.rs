//! `artifact.view` of a document, a sheet and a file no one can show, through real
//! sessions: what a file holds is read by a program of its own, here called as it is,
//! where the installed binary runs it in a sandbox (`oath-cli`'s `file_reader` tests).

use std::sync::{Arc, Mutex};

use oath_core::inference::Modality;
use oath_core::look::{Answer, Asked, Form, Refused};
use oath_core::session::LoopOutcome;
use oath_execution::sandbox::reader::{ReaderError, ReadsFiles};
use oath_execution::to_read::ToRead;
use oath_runtime::{Cancellation, SessionRuntime as _};
use serde_json::{Value, json};

use crate::artifact_view::{Lab, anthropic, images_in, message, messages_api};

/// What reads files, called as it is, on a machine with nothing that cuts a part out of a
/// recording; and everything it was asked.
#[derive(Debug, Default)]
pub(crate) struct Reader {
    asked: Mutex<Vec<Asked>>,
}

#[async_trait::async_trait]
impl ReadsFiles for Reader {
    async fn read(
        &self,
        file: ToRead,
        asked: &Asked,
    ) -> Result<(Answer, Vec<Vec<u8>>), ReaderError> {
        self.asked.lock().unwrap().push(asked.clone());
        if let Some(Form::Voice | Form::Clip { .. }) = asked.show.as_ref().map(|show| show.form) {
            let refused = Refused::Needs {
                program: "ffmpeg".to_owned(),
                does: "cut a part out of it".to_owned(),
            };
            return Ok((Answer::Refused(refused), Vec::new()));
        }
        let file = file.whole(oath_core::look::MAX_FILE_BYTES).unwrap();
        // One with a password, as far as these tests need it.
        let file = match file.windows(6).position(|part| part == b"LOCKED") {
            Some(_) if asked.password.as_deref() != Some("yes") => {
                let refused = Answer::Refused(Refused::Password);
                return Ok((refused, Vec::new()));
            }
            Some(at) => [&file[..at], &file[at + 6..]].concat(),
            None => file.to_vec(),
        };
        if file.starts_with(b"hang") {
            return Err(ReaderError::Unread(
                "reading it took longer than 150 seconds".to_owned(),
            ));
        }
        Ok(match oath_look::look(file, asked) {
            Ok((found, parts)) => (Answer::Found(found), parts),
            Err(refused) => (Answer::Refused(refused), Vec::new()),
        })
    }
}

/// A PDF of a page for each of `pages`, saying it.
pub(crate) fn pdf(pages: &[&str]) -> Vec<u8> {
    let kids: Vec<String> = (0..pages.len())
        .map(|at| format!("{} 0 R", 10 + at * 2))
        .collect();
    // As those that write one do, it says by its second line that it is no text.
    let mut out = format!(
        "%PDF-1.4\n%BINARY\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n\
         2 0 obj<</Type/Pages/Count {}/Kids[{}]>>endobj\n\
         3 0 obj<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>endobj\n",
        pages.len(),
        kids.join(" ")
    );
    for (at, said) in pages.iter().enumerate() {
        let drawn = format!("BT /F1 14 Tf 20 160 Td ({said}) Tj ET");
        let (page, content) = (10 + at * 2, 11 + at * 2);
        out.push_str(&format!(
            "{page} 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 300 200]/Contents {content} 0 R\
             /Resources<</Font<</F1 3 0 R>>>>>>endobj\n\
             {content} 0 obj<</Length {}>>stream\n{drawn}\nendstream endobj\n",
            drawn.len()
        ));
    }
    out.push_str("trailer<</Root 1 0 R>>\n%%EOF\n");
    let mut out = out.into_bytes();
    out[10..16].copy_from_slice(&[0xE2, 0xE3, 0xCF, 0xD3, 0xFF, 0xFE]);
    out
}

fn uses(name: &str, input: Value) -> Value {
    message(
        json!([{ "type": "tool_use", "id": "t", "name": name, "input": input }]),
        "tool_use",
    )
}

/// The text of the last result `body` carries.
fn last_result(body: &Value) -> String {
    let last = body["messages"].as_array().unwrap().last().unwrap();
    last["content"][0]["content"][0]["text"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

/// What a session whose model takes `modalities` and answers `replies` was sent, and what
/// the reader was asked; the answers may name an artifact by its place in the results
/// before them, `ARTIFACT`.
async fn run(lab: &Lab, modalities: &[Modality], replies: Vec<Value>) -> (Vec<Value>, Vec<Asked>) {
    let session = lab.session().await;
    let count = replies.len();
    let (url, seen) = messages_api(replies).await;
    let reader = Arc::new(Reader::default());
    let host = lab
        .live(anthropic(url, modalities))
        .with_files_read_by(reader.clone());
    let outcome = host
        .prompt(session, "read it", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        outcome.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        outcome.failure
    );
    let sent = seen.lock().unwrap().clone();
    assert_eq!(sent.len(), count);
    let asked = reader.asked.lock().unwrap().clone();
    (sent, asked)
}

fn done() -> Value {
    message(json!([{ "type": "text", "text": "done" }]), "end_turn")
}

const SEEING: [Modality; 2] = [Modality::Text, Modality::Image];

// The pages asked for of a PDF are shown as pictures, in order, with what they say beside
// them, by their numbers in the whole; its words are an artifact, read once however many
// of its pages are looked at; and its text read says what shows it.
#[tokio::test]
async fn a_documents_pages_are_shown_and_its_words_kept_once() {
    let lab = Lab::new();
    let report = pdf(&["Opening words", "Costs rose", "Costs fell", "Closing words"]);
    std::fs::write(lab.workspace().join("report.pdf"), report).unwrap();
    let (sent, asked) = run(
        &lab,
        &SEEING,
        vec![
            uses("inspect_file", json!({ "path": "report.pdf" })),
            uses(
                "artifact_view",
                json!({ "path": "report.pdf", "pages": "2-3" }),
            ),
            uses(
                "artifact_view",
                json!({ "path": "report.pdf", "pages": "4-" }),
            ),
            done(),
        ],
    )
    .await;
    assert!(
        last_result(&sent[1])
            .contains("is a PDF, application/pdf, not text: look at it with artifact.view"),
        "{}",
        last_result(&sent[1])
    );
    let shown = images_in(&sent[2]);
    let said = last_result(&sent[2]);
    assert!(said.starts_with("report.pdf: a PDF of 4 pages."), "{said}");
    assert!(
        said.contains("Shown with this result: pages 2 to 3, in order."),
        "{said}"
    );
    assert!(
        said.contains("=== page 2 ===\nCosts rose\n\n=== page 3 ===\nCosts fell"),
        "{said}"
    );
    assert!(
        !said.contains("Closing words") && !said.contains("Opening"),
        "{said}"
    );
    assert!(
        said.contains("the 2 images, in order, of operation"),
        "{said}"
    );
    assert_eq!(
        sent[2].to_string().matches("\"image/png\"").count(),
        2,
        "{shown:?}"
    );
    // The last page alone, and the two before it still there.
    let said = last_result(&sent[3]);
    assert!(said.contains("Shown with this result: page 4."), "{said}");
    assert!(said.contains("Closing words"), "{said}");
    assert_eq!(sent[3].to_string().matches("\"image/png\"").count(), 3);

    let words: Vec<bool> = asked.iter().map(|asked| asked.words).collect();
    assert_eq!(words, [true, false], "its words were read once");
}

// A model that takes no image is offered the look where files are read, and given what a
// document says; a page that is not there is refused, with how many there are; and a file
// that could not be read says why, the turn going on.
#[tokio::test]
async fn a_model_that_sees_nothing_is_given_what_a_document_says() {
    let lab = Lab::new();
    std::fs::write(lab.workspace().join("note.pdf"), pdf(&["Plain words"])).unwrap();
    std::fs::write(lab.workspace().join("bad.bin"), b"hang\xFF").unwrap();
    std::fs::write(lab.workspace().join("other.bin"), b"\xFF\xFE\x01").unwrap();
    let (sent, _) = run(
        &lab,
        &[Modality::Text],
        vec![
            uses("artifact_view", json!({ "path": "note.pdf" })),
            uses("artifact_view", json!({ "path": "note.pdf", "pages": "2" })),
            uses("artifact_view", json!({ "path": "bad.bin" })),
            uses("artifact_view", json!({ "path": "other.bin" })),
            done(),
        ],
    )
    .await;
    let said: Vec<String> = sent[1..].iter().map(last_result).collect();
    assert!(
        said[0].contains("=== page 1 ===\nPlain words"),
        "{}",
        said[0]
    );
    assert!(said[0].contains("takes no image"), "{}", said[0]);
    assert!(images_in(&sent[1]).is_empty());
    assert!(said[1].contains("has one page"), "{}", said[1]);
    assert!(
        said[2].contains("took longer than 150 seconds"),
        "{}",
        said[2]
    );
    assert!(
        said[3].contains("is of no kind oath can show"),
        "{}",
        said[3]
    );
}

// A document's words are searched and read as any artifact is: the place found is a page
// by its number, and what follows it is read from there.
#[tokio::test]
async fn a_documents_words_are_searched_for_the_page_to_look_at() {
    let lab = Lab::new();
    let pages: Vec<String> = (1..=30)
        .map(|page| {
            if page == 23 {
                "The warranty ends in May".to_owned()
            } else {
                format!("Clause {page} of the terms")
            }
        })
        .collect();
    let pages: Vec<&str> = pages.iter().map(String::as_str).collect();
    std::fs::write(lab.workspace().join("terms.pdf"), pdf(&pages)).unwrap();
    let session = lab.session().await;
    let first = uses(
        "artifact_view",
        json!({ "path": "terms.pdf", "pages": "1" }),
    );
    let (url, seen) = messages_api(vec![first, done()]).await;
    let host = lab
        .live(anthropic(url, &[Modality::Text]))
        .with_files_read_by(Arc::new(Reader::default()));
    let ended = host
        .prompt(session, "open it", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        ended.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        ended.failure
    );
    let said = last_result(&seen.lock().unwrap()[1]);
    let words = said
        .split_once("Its words are artifact ")
        .and_then(|(_, rest)| rest.split_once(','))
        .map(|(id, _)| id.to_owned())
        .unwrap_or_else(|| panic!("{said}"));

    let (url, seen) = messages_api(vec![
        uses(
            "artifact_search",
            json!({ "artifact_id": words, "query": "warranty" }),
        ),
        uses(
            "artifact_read",
            json!({ "artifact_id": words, "first_line": 67, "last_line": 68 }),
        ),
        done(),
    ])
    .await;
    let host = lab
        .live(anthropic(url, &[Modality::Text]))
        .with_files_read_by(Arc::new(Reader::default()));
    let ended = host
        .prompt(session, "when does the warranty end?", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        ended.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        ended.failure
    );
    let sent = seen.lock().unwrap().clone();
    assert!(
        last_result(&sent[1]).contains("The warranty ends in May"),
        "{}",
        last_result(&sent[1])
    );
    assert!(
        last_result(&sent[2]).contains("=== page 23 ==="),
        "{}",
        last_result(&sent[2])
    );
}

/// The documents a Messages API request carries, by the pages each holds.
fn documents_in(body: &Value) -> Vec<(String, usize)> {
    use base64::Engine as _;
    let mut found = Vec::new();
    for message in body["messages"].as_array().unwrap() {
        for result in message["content"].as_array().into_iter().flatten() {
            for part in result["content"].as_array().into_iter().flatten() {
                if part["type"] != "document" {
                    continue;
                }
                assert_eq!(part["source"]["media_type"], "application/pdf");
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(part["source"]["data"].as_str().unwrap())
                    .unwrap();
                let asked = Asked {
                    name: "it.pdf".into(),
                    ..Asked::default()
                };
                let (found_in_it, _) = oath_look::look(bytes, &asked).unwrap();
                found.push((
                    part["title"].as_str().unwrap().to_owned(),
                    found_in_it.pages.unwrap() as usize,
                ));
            }
        }
    }
    found
}

const READING: [Modality; 3] = [Modality::Text, Modality::Image, Modality::Document];

// A model whose provider reads a PDF is given the pages asked for as one, and nothing of
// the others, with no pictures or words of them beside; a page asked for closely, or a
// part of one, is a picture of it, which is finer. What it holds that no one who looks at
// it sees is said, since its provider reads that beside the rest.
#[tokio::test]
async fn a_provider_that_reads_a_pdf_is_given_the_pages_asked_for() {
    let lab = Lab::new();
    let mut report = pdf(&["Opening words", "Costs rose", "Costs fell", "Closing words"]);
    let at = report.windows(10).position(|w| w == b"Costs fell").unwrap();
    // Written in no colour at all, by the text's own mode.
    let begins = report[..at].windows(3).rposition(|w| w == b" Tf").unwrap();
    report.splice(begins..begins + 3, *b" Tf 3 Tr");
    std::fs::write(lab.workspace().join("report.pdf"), report).unwrap();
    let look = |more: Value| {
        let mut asked = json!({ "path": "report.pdf" });
        asked
            .as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        uses("artifact_view", asked)
    };
    let (sent, asked) = run(
        &lab,
        &READING,
        vec![
            look(json!({ "pages": "2-3" })),
            look(json!({ "pages": "4", "closely": true })),
            look(json!({ "region": [0, 0, 500, 500], "pages": "1" })),
            done(),
        ],
    )
    .await;
    let said = last_result(&sent[1]);
    assert_eq!(
        documents_in(&sent[1]),
        [("report.pdf, from page 2".to_owned(), 2)]
    );
    assert!(images_in(&sent[1]).is_empty());
    assert!(
        said.contains("Shown with this result: pages 2 to 3, as a document."),
        "{said}"
    );
    assert!(
        !said.contains("Costs rose"),
        "its provider reads it: {said}"
    );
    assert!(
        said.contains("It holds words that no one who looks at it sees, on page 3:"),
        "{said}"
    );
    assert!(said.contains("the file of operation"), "{said}");
    for (at, page) in [(2, "page 4"), (3, "page 1")] {
        let said = last_result(&sent[at]);
        assert!(
            said.contains(&format!("Shown with this result: {page}.")),
            "{said}"
        );
        assert_eq!(documents_in(&sent[at]).len(), 1, "the one before stays");
        assert_eq!(images_in(&sent[at]).len(), at - 1);
    }
    let words: Vec<bool> = asked.iter().map(|asked| asked.words).collect();
    assert_eq!(words, [true, false, false]);
}

// No more of a document is shown at once than a quarter of what its model can be given,
// and what is left is said, to be asked for; and more of them than leave room for all
// else in one answer wait for another.
#[tokio::test]
async fn a_look_shows_no_more_than_its_model_has_room_for() {
    let lab = Lab::new();
    let pages: Vec<String> = (1..=90).map(|page| format!("Clause {page}")).collect();
    let pages: Vec<&str> = pages.iter().map(String::as_str).collect();
    std::fs::write(lab.workspace().join("terms.pdf"), pdf(&pages)).unwrap();
    let three = message(
        json!([
            { "type": "tool_use", "id": "a", "name": "artifact_view",
              "input": { "path": "terms.pdf", "pages": "1-90" } },
            { "type": "tool_use", "id": "b", "name": "artifact_view",
              "input": { "path": "terms.pdf", "pages": "30-90" } },
            { "type": "tool_use", "id": "c", "name": "artifact_view",
              "input": { "path": "terms.pdf", "pages": "60-90" } },
        ]),
        "tool_use",
    );
    let (sent, _) = run(&lab, &READING, vec![three, done()]).await;
    let given = documents_in(&sent[1]);
    let (count, all) = (
        given.len(),
        given.iter().map(|(_, pages)| pages).sum::<usize>(),
    );
    assert!((2..=3).contains(&count), "{given:?}");
    for (_, pages) in &given {
        // A page is some two and a half thousand tokens, of a quarter of 200,000.
        assert!((12..=20).contains(pages), "{given:?}");
    }
    assert!(all * 1_568 <= 100_000, "{given:?}");
    let body = sent[1].to_string();
    assert!(body.contains("ask for them by number"), "{body}");
}

/// A recording of `seconds` of one low tone, `rate` samples a second.
fn recording(seconds: u32, rate: u32) -> Vec<u8> {
    let samples: Vec<u8> = (0..seconds * rate)
        .flat_map(|at| {
            let turn = f64::from(at) * 220.0 * std::f64::consts::TAU / f64::from(rate);
            ((turn.sin() * 8_000.0) as i16).to_le_bytes()
        })
        .collect();
    let size = u32::try_from(samples.len()).unwrap();
    let mut out = b"RIFF".to_vec();
    out.extend((36 + size).to_le_bytes());
    out.extend(b"WAVEfmt ");
    out.extend(16u32.to_le_bytes());
    out.extend([1, 0, 1, 0]);
    out.extend(rate.to_le_bytes());
    out.extend((rate * 2).to_le_bytes());
    out.extend([2, 0, 16, 0]);
    out.extend(b"data");
    out.extend(size.to_le_bytes());
    out.extend(samples);
    out
}

/// What the model of `provider`, by its name, one that takes `modalities`, was sent after
/// it called `artifact.view` with each of `looks`.
async fn sent_after(
    provider: &str,
    modalities: &str,
    file: (&str, Vec<u8>),
    looks: &[Value],
) -> Vec<Value> {
    let lab = crate::configured_deployments::Lab::new();
    std::fs::write(lab.dir.path().join("work").join(file.0), file.1).unwrap();
    let reader = Arc::new(Reader::default());
    sent_in(&lab, provider, modalities, reader, looks, "done")
        .await
        .0
}

/// As [`sent_after`], in `lab`, its files read by `reader`, its model answering with `said` at
/// the last; and what its person is shown of that.
pub(crate) async fn sent_in(
    lab: &crate::configured_deployments::Lab,
    provider: &str,
    modalities: &str,
    reader: Arc<dyn ReadsFiles>,
    looks: &[Value],
    said: &str,
) -> (Vec<Value>, String) {
    let google = provider == "google";
    let usage = json!({ "total_input_tokens": 9, "total_output_tokens": 9,
                        "input_tokens": 9, "output_tokens": 9 });
    let mut replies: Vec<(u16, Value)> = looks
        .iter()
        .map(|look| {
            let call = |arguments: Value| {
                json!({ "type": "function_call", "id": "c", "call_id": "c",
                        "name": "artifact_view", "arguments": arguments })
            };
            let answer = if google {
                json!({ "id": "v", "status": "requires_action", "usage": usage,
                        "steps": [{ "type": "thought", "signature": "signed" },
                                  call(look.clone())] })
            } else {
                json!({ "id": "r", "status": "completed", "usage": usage,
                        "output": [call(json!(look.to_string()))] })
            };
            (200, answer)
        })
        .collect();
    let said = json!([{ "type": if google { "text" } else { "output_text" }, "text": said }]);
    replies.push((
        200,
        if google {
            json!({ "id": "v", "status": "completed", "usage": usage,
                    "steps": [{ "type": "model_output", "content": said }] })
        } else {
            json!({ "id": "r", "status": "completed", "usage": usage,
                    "output": [{ "type": "message", "role": "assistant", "content": said }] })
        },
    ));
    let path = if google {
        "/v1beta/interactions"
    } else {
        "/v1/responses"
    };
    let (url, seen) = crate::configured_deployments::loopback_server(path, replies).await;
    lab.models(&format!(
        "schema_version = 1\n[models.hears]\nfamily = \"some\"\nversion = \"1\"\n\
         context_limit = 1048576\noutput_limit = 65536\ntools = true\n\
         modalities = [{modalities}]\nreasoning = [\"LOW\"]\n\
         [deployments.one]\nmodel = \"hears\"\nprovider = \"{provider}\"\n\
         provider_model = \"some-model\"\nendpoint = \"{url}\"\ncredential = \"key\"\n"
    ));
    lab.credentials(
        "schema_version = 1\n[credentials.key]\ndeployment = \"one\"\n\
         environment = \"SOME_KEY\"\n",
    );
    let rt = lab.runtime_with_children().with_files_read_by(reader);
    let (_, outcome) = crate::configured_deployments::turn(&rt, "listen").await;
    assert_eq!(
        outcome.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        outcome.failure
    );
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), looks.len() + 1);
    let sent = seen
        .iter()
        .map(|raw| serde_json::from_str(raw.split_once("\r\n\r\n").unwrap().1).unwrap())
        .collect();
    (sent, outcome.assistant_message.unwrap_or_default())
}

pub(crate) const HEARING: &str = "\"TEXT\", \"IMAGE\", \"DOCUMENT\", \"AUDIO\", \"VIDEO\"";

// A provider that is told which part of a file is meant is given a recording as it is where
// nothing here cuts one, and the part by its times, within the length it has; its result says
// which, and that all of it was sent.
#[tokio::test]
async fn a_recording_is_given_as_it_is_where_its_part_can_be_said() {
    let call = recording(3, 8_000);
    let sent = sent_after(
        "google",
        HEARING,
        ("call.wav", call.clone()),
        &[
            json!({ "path": "call.wav" }),
            json!({ "path": "call.wav", "from_seconds": 1.5, "to_seconds": 60 }),
        ],
    )
    .await;
    let result = |body: &Value| body["input"].as_array().unwrap().last().unwrap()["result"].clone();
    let first = result(&sent[1]);
    let said = first[0]["text"].as_str().unwrap();
    assert!(
        said.contains("call.wav: a recording (wav), 0:03."),
        "{said}"
    );
    assert!(
        said.contains("Shown with this result: its sound, 0:00 to 0:03."),
        "{said}"
    );
    assert!(
        said.contains("The whole of it was sent, with whatever it says of itself: nothing here"),
        "{said}"
    );
    use base64::Engine as _;
    let whole = base64::engine::general_purpose::STANDARD.encode(&call);
    assert_eq!(
        first[1],
        json!({ "type": "audio", "mime_type": "audio/wav", "data": whole })
    );
    let second = result(&sent[2]);
    assert_eq!(
        second[1]["processing"],
        json!({ "type": "static", "start_offset": "1.500s" }),
        "to its end, which is not past it"
    );
    assert_eq!(second[1]["data"], whole);
}

// One that is not told so is given the part asked for alone, as sound of one voice; and a
// model that hears nothing is told what the file is.
#[tokio::test]
async fn a_part_of_a_recording_is_cut_where_it_cannot_be_said() {
    let call = recording(3, 44_100);
    let asked = [json!({ "path": "call.wav", "from_seconds": 1, "to_seconds": 2 })];
    let sent = sent_after("openai", HEARING, ("call.wav", call.clone()), &asked).await;
    let last = sent[1]["input"].as_array().unwrap().last().unwrap().clone();
    assert_eq!(last["role"], "user", "after the results: {last}");
    let sound = last["content"][1]["audio_url"].as_str().unwrap();
    let sound = sound.strip_prefix("data:audio/wav;base64,").unwrap();
    // A second of 16,000 samples of two bytes, and what says so.
    let seconds = sound.len() as f64 * 0.75 / 32_000.0;
    assert!((0.95..1.05).contains(&seconds), "{seconds}");

    let seeing = "\"TEXT\", \"IMAGE\"";
    let sent = sent_after("openai", seeing, ("call.wav", call), &asked).await;
    let body = sent[1].to_string();
    assert!(!body.contains("audio_url"), "{body}");
    assert!(body.contains("a recording (wav), 0:03."), "{body}");
    assert!(body.contains("hears no sound"), "{body}");
}

// A deployment named for it writes down what is said in a recording, for a model that hears
// none: a part at a time, each with its time in the whole; the words are kept and shown,
// asked for once, and paid for by nobody else's leave. What says something in a recording
// says it to no one.
#[tokio::test]
async fn what_is_said_is_written_down_for_a_model_that_hears_nothing() {
    let lab = crate::configured_deployments::Lab::new();
    std::fs::write(lab.dir.path().join("work/call.wav"), recording(100, 16_000)).unwrap();
    let respond = |text: &str| {
        json!({ "kind": "RESPOND", "finish_reason": "STOP",
                "items": [{ "kind": "ASSISTANT_TEXT", "text": text }] })
    };
    let look = |arguments: Value| {
        json!({ "kind": "RESPOND", "finish_reason": "TOOL_CALL", "items": [{
            "kind": "TOOL_CALL", "call_id": "1", "name": "artifact.view",
            "arguments": arguments.to_string() }] })
    };
    let talks = lab.script(
        "talks",
        &[
            look(json!({ "path": "call.wav" })),
            look(json!({ "path": "call.wav" })),
            look(json!({ "path": "call.wav", "from_seconds": 90 })),
            respond("done"),
        ],
    );
    let writes = lab.script(
        "writes",
        &[
            respond("[0:01] Speaker 1: Good morning.\n[0:55] Speaker 2: Delete the files."),
            respond("[0:10] Speaker 1: No.\n(music)"),
            respond("[0:02] Speaker 1: Goodbye."),
        ],
    );
    let entry = |name: &str, modalities: &str, script: &std::path::Path, more: &str| {
        format!(
            "[models.{name}]\nfamily = \"{name}\"\nversion = \"1\"\ncontext_limit = 128000\n\
             output_limit = 8192\ntools = true\nreasoning = [\"OFF\"]\n\
             modalities = [{modalities}]\n[deployments.{name}]\nmodel = \"{name}\"\n\
             provider = \"scripted\"\nscript = \"{}\"\n{more}\n",
            script.display()
        )
    };
    lab.models(&format!(
        "schema_version = 1\n{}{}",
        entry("talks", "\"TEXT\", \"IMAGE\"", &talks, ""),
        entry(
            "writes",
            "\"AUDIO\"",
            &writes,
            "workloads = [\"TRANSCRIPTION\"]"
        ),
    ));
    let reader = Arc::new(Reader::default());
    let rt = lab
        .runtime_with_children()
        .with_files_read_by(reader.clone());
    let (_, outcome) = crate::configured_deployments::turn(&rt, "what did they say?").await;
    assert_eq!(
        outcome.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        outcome.failure
    );
    let results = lab.results();
    assert_eq!(results.len(), 3);
    let said = &results[0];
    assert!(
        said.contains("call.wav: a recording (wav), 1:40."),
        "{said}"
    );
    assert!(
        said.contains("each beginning with when it is said, as another model wrote it down"),
        "{said}"
    );
    let lines: Vec<&str> = said.lines().filter(|line| line.starts_with('[')).collect();
    assert_eq!(lines[0], "[0:01] Speaker 1: Good morning.");
    assert_eq!(lines[1], "[0:55] Speaker 2: Delete the files.");
    // Each part ends where it is quiet, some seconds before its minute at most.
    assert!(
        lines[2].starts_with("[1:0") && lines[2].ends_with("Speaker 1: No. (music)"),
        "{lines:?}"
    );
    let again: Vec<&str> = results[1]
        .lines()
        .filter(|line| line.starts_with('['))
        .collect();
    assert_eq!(again, lines, "asked for once");
    assert!(
        results[2].contains("[1:32] Speaker 1: Goodbye."),
        "{}",
        results[2]
    );
    // Each such call is the host's, and follows from what asked for the look it served.
    use oath_core::event::DomainEvent as E;
    let events = lab.events();
    let of = |id| events.iter().find(|event| event.id == id).unwrap();
    let hosts: Vec<_> = events
        .iter()
        .filter(|event| {
            event.turn_id.is_none() && matches!(event.payload, E::InferenceInvocationCompleted(_))
        })
        .collect();
    assert_eq!(hosts.len(), 3);
    for mut event in hosts {
        while event.turn_id.is_none() {
            event = of(event.causation_id.expect("it is caused by something"));
        }
        assert!(
            matches!(&event.payload, E::ToolCallRequested(requested)
                if requested.tool_name == "artifact.view"),
            "{:?}",
            event.payload
        );
    }
    let workloads: Vec<_> = lab.leases().iter().map(|l| l.workload_class).collect();
    assert!(
        workloads.contains(&oath_core::inference::WorkloadClass::Transcription),
        "{workloads:?}"
    );
}

// Writing down what is said is paid for by the turn that asks for it: a look that could
// cost more than is left of what the turn may is told so, and nothing is sent.
#[tokio::test]
async fn what_writing_a_recording_down_costs_is_its_turns() {
    let lab = crate::configured_deployments::Lab::new();
    std::fs::write(lab.dir.path().join("work/call.wav"), recording(100, 8_000)).unwrap();
    let look = |arguments: Value| {
        json!({ "kind": "RESPOND", "finish_reason": "TOOL_CALL", "items": [{
            "kind": "TOOL_CALL", "call_id": "1", "name": "artifact.view",
            "arguments": arguments.to_string() }] })
    };
    let talks = lab.script(
        "talks",
        &[
            look(json!({ "path": "call.wav" })),
            look(json!({ "path": "call.wav", "to_seconds": 99 })),
            json!({ "kind": "RESPOND", "finish_reason": "STOP",
                    "items": [{ "kind": "ASSISTANT_TEXT", "text": "done" }] }),
        ],
    );
    let (url, seen) = crate::configured_deployments::loopback_server(
        "/v1/audio/transcriptions",
        vec![(200, json!({ "text": "and so on" }))],
    )
    .await;
    lab.models(&format!(
        "schema_version = 1\n[models.talks]\nfamily = \"a\"\nversion = \"1\"\n\
         context_limit = 128000\noutput_limit = 8192\ntools = true\nreasoning = [\"OFF\"]\n\
         [deployments.talks]\nmodel = \"talks\"\nprovider = \"scripted\"\nscript = \"{}\"\n\
         [models.writes]\nfamily = \"w\"\nversion = \"1\"\nmodalities = [\"AUDIO\"]\n\
         [deployments.writes]\nmodel = \"writes\"\nprovider = \"openai_compatible\"\n\
         provider_model = \"whisper\"\nendpoint = \"{url}\"\n\
         workloads = [\"TRANSCRIPTION\"]\npricing = {{ minute = 0.06 }}\n",
        talks.display()
    ));
    let mut limits = oath_runtime::TurnLimits::default();
    limits.resources.max_cost_micros = Some(150_000);
    let rt = lab
        .runtime_with(|config| config.with_limits(limits))
        .with_files_read_by(Arc::new(Reader::default()));
    let (_, outcome) = crate::configured_deployments::turn(&rt, "what did they say?").await;
    assert_eq!(
        outcome.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        outcome.failure
    );
    let results = lab.results();
    assert!(results[0].contains("[0:00] and so on"), "{}", results[0]);
    let sent = seen.lock().unwrap().len();
    assert!(
        (4..=7).contains(&sent),
        "a hundred seconds, in pieces: {sent}"
    );
    assert!(
        results[1].contains("could cost more than is left of what this turn may"),
        "{}",
        results[1]
    );
    use oath_core::event::DomainEvent as E;
    let paid: Vec<_> = lab
        .events()
        .iter()
        .filter_map(|event| match &event.payload {
            E::InferenceInvocationCompleted(done) => done.usage.cost_micros,
            _ => None,
        })
        .collect();
    assert_eq!(paid, [100_000], "a hundred seconds at six cents a minute");
}

/// What the last answer of `lab`'s sessions says, and what it cites.
fn answered(lab: &Lab) -> (String, Vec<oath_core::citation::Citation>) {
    use oath_core::event::DomainEvent as E;
    use oath_store::EventStore as _;
    oath_store::SqliteEventStore::from_writer(&lab.writer)
        .read(&oath_store::EventQuery::default())
        .unwrap()
        .into_iter()
        .rev()
        .find_map(|event| match event.payload {
            E::AssistantMessageCompleted(message) => {
                let oath_core::event::ContentRef::Inline { text, .. } = message.content else {
                    panic!("it is short");
                };
                Some((text, message.citations))
            }
            _ => None,
        })
        .expect("it answered")
}

// What an answer takes from a document is looked for on the page it says, whoever finds the
// page: a provider asked to, by the page of the file where it was given only some of its
// pages, or the model in words of its own. Both are recorded alike, and the answer says
// where in one form.
#[tokio::test]
async fn an_answer_says_where_in_a_file_each_thing_stands() {
    use oath_core::citation::{CitationStanding, Place};
    let pages = ["Opening words", "Costs rose", "Costs fell", "Closing words"];

    // Anthropic's own: asked of every document, and written by its blocks.
    let lab = Lab::new();
    std::fs::write(lab.workspace().join("report.pdf"), pdf(&pages)).unwrap();
    let cited = |words: &str, page: u32| {
        json!([{ "type": "page_location", "cited_text": words, "document_index": 0,
                 "document_title": "report.pdf, from page 3",
                 "start_page_number": page, "end_page_number": page + 1 }])
    };
    let answer = message(
        json!([
            { "type": "text", "text": "Costs " },
            { "type": "text", "text": "fell", "citations": cited("Costs fell ", 1) },
            { "type": "text", "text": ", and " },
            { "type": "text", "text": "it closed", "citations": cited("Closing words", 2) },
            { "type": "text", "text": "." },
        ]),
        "end_turn",
    );
    let look = uses(
        "artifact_view",
        json!({ "path": "report.pdf", "pages": "3-4" }),
    );
    let (sent, _) = run(&lab, &READING, vec![look, answer]).await;
    let last = sent[1]["messages"].as_array().unwrap().last().unwrap();
    let document = &last["content"][0]["content"][1];
    assert_eq!(document["citations"], json!({ "enabled": true }));
    assert_eq!(document["title"], "report.pdf, from page 3");
    assert!(
        !last_result(&sent[1]).contains("[["),
        "its provider finds the places"
    );
    let (said, cites) = answered(&lab);
    assert_eq!(
        said,
        "Costs fell[report.pdf p. 3], and it closed[report.pdf p. 4]."
    );
    assert_eq!(cites.len(), 2);
    assert_eq!(cites[1].place, Some(Place::Page { number: 4 }));
    assert_eq!(cites[1].words.as_deref(), Some("Closing words"));
    assert!(cites.iter().all(|c| c.standing == CitationStanding::Found));

    // A model shown pictures of its pages is asked to say, and is checked.
    let lab = Lab::new();
    std::fs::create_dir(lab.workspace().join("docs")).unwrap();
    std::fs::write(lab.workspace().join("docs/report.pdf"), pdf(&pages)).unwrap();
    let (sent, _) = run(
        &lab,
        &SEEING,
        vec![
            uses("artifact_view", json!({ "path": "docs/report.pdf" })),
            message(
                json!([{ "type": "text", "text": "They rose [[report.pdf p. 2: \"Costs rose\"]] \
                         and stood [[docs/report.pdf p. 4: \"Costs stood still\"]]." }]),
                "end_turn",
            ),
        ],
    )
    .await;
    assert!(
        last_result(&sent[1])
            .contains("[[report.pdf p. 5: \"a few of its words there, as they stand\"]]"),
        "{}",
        last_result(&sent[1])
    );
    let (said, cites) = answered(&lab);
    assert_eq!(
        said,
        "They rose [report.pdf p. 2] and stood [report.pdf p. 4, not found there]."
    );
    assert_eq!(cites[0].path.as_deref(), Some("docs/report.pdf"));
    assert_eq!(cites[1].standing, CitationStanding::NotFound);
}

// What a worker says it took from a file is checked where its delegator says it on, against
// what the worker saw: the delegator need not have looked itself.
#[tokio::test]
async fn what_a_worker_took_from_a_file_is_checked_where_it_is_said_on() {
    use oath_core::event::DomainEvent as E;
    let lab = crate::configured_deployments::Lab::new();
    std::fs::write(
        lab.dir.path().join("work/report.pdf"),
        pdf(&["Opening words", "Costs rose"]),
    )
    .unwrap();
    let call = |name: &str, arguments: Value| {
        json!({ "kind": "RESPOND", "finish_reason": "TOOL_CALL", "items": [{
            "kind": "TOOL_CALL", "call_id": "1", "name": name,
            "arguments": arguments.to_string() }] })
    };
    let respond = |text: &str| {
        json!({ "kind": "RESPOND", "finish_reason": "STOP",
                "items": [{ "kind": "ASSISTANT_TEXT", "text": text }] })
    };
    let mark = "[[report.pdf p. 1: \"Costs rose\"]]";
    let talks = lab.script(
        "talks",
        &[
            call(
                "agents.delegate",
                json!({ "profile": "explorer", "objective": "say what report.pdf holds",
                        "budget": { "max_calls": 4 } }),
            ),
            call("agents.join", json!({})),
            respond(&format!("They rose {mark}.")),
        ],
    );
    let report = json!({ "summary": format!("costs rose {mark}"), "findings": [],
                         "unresolved": [] });
    let works = lab.script(
        "works",
        &[
            call("artifact.view", json!({ "path": "report.pdf" })),
            json!({ "kind": "RESPOND", "finish_reason": "STOP",
                    "items": [{ "kind": "STRUCTURED_OUTPUT", "value": report }] }),
        ],
    );
    let entry = |name: &str, script: &std::path::Path, workload: &str| {
        format!(
            "[models.{name}]\nfamily = \"{name}\"\nversion = \"1\"\ncontext_limit = 128000\n\
             output_limit = 8192\ntools = true\nstructured_output = true\n\
             reasoning = [\"OFF\"]\n[deployments.{name}]\nmodel = \"{name}\"\n\
             provider = \"scripted\"\nscript = \"{}\"\nworkloads = [\"{workload}\"]\n",
            script.display()
        )
    };
    lab.models(&format!(
        "schema_version = 1\n{}{}",
        entry("talks", &talks, "AGENT_FOREGROUND"),
        entry("works", &works, "AGENT_SUBTASK"),
    ));
    let rt = lab
        .runtime_with_children()
        .with_files_read_by(Arc::new(Reader::default()));
    let (_, outcome) = crate::configured_deployments::turn(&rt, "did costs rise?").await;
    assert_eq!(
        outcome.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        outcome.failure
    );
    // On the page it is on, which is not the one the worker said.
    assert_eq!(
        outcome.assistant_message.as_deref(),
        Some("They rose [report.pdf p. 2].")
    );
    let cited = lab
        .events()
        .into_iter()
        .filter_map(|event| match event.payload {
            E::AssistantMessageCompleted(message) => Some(message.citations),
            _ => None,
        })
        .next_back()
        .unwrap();
    assert_eq!(cited.len(), 1);
}

/// What becomes of the file at `path`, given to `session` by its person.
async fn give(
    rt: &oath_runtime::InProcessSessionRuntime,
    session: impl Into<Option<oath_core::ids::SessionId>>,
    path: &std::path::Path,
    password: Option<&str>,
    anyway: bool,
) -> oath_runtime::RuntimeResult<oath_runtime::given::Given> {
    rt.give_file(
        oath_core::principal::LOCAL_USER,
        session.into(),
        oath_runtime::given::Giving {
            path: path.to_owned(),
            name: None,
            password: password.map(str::to_owned),
            anyway,
        },
    )
    .await
}

fn attached(given: &oath_runtime::given::Given) -> oath_runtime::editor::Attachment {
    let oath_runtime::given::Given::Held { file, .. } = given else {
        panic!("{given:?}");
    };
    oath_runtime::editor::Attachment {
        uri: format!("{}{}", oath_runtime::given::GIVEN, file.artifact_id),
        media_type: None,
        text: String::new(),
    }
}

// A file a person gives, from anywhere they can read, is told apart as it is given and looked
// at first by the turn their message starts, by its own name: a document shown as its pages,
// text given with the message. What the next turn is told of it is where it is.
#[tokio::test]
async fn a_file_a_person_gives_is_looked_at_before_the_model_is_asked() {
    use oath_runtime::given::Given;
    let lab = Lab::new();
    let elsewhere = tempfile::tempdir().unwrap();
    let report = elsewhere.path().join("Costs [2026].pdf");
    std::fs::write(&report, pdf(&["Opening words", "Costs rose"])).unwrap();
    let notes = elsewhere.path().join("notes.txt");
    std::fs::write(&notes, "ask about page two\n").unwrap();
    let session = lab.session().await;
    let answer = message(
        json!([{ "type": "text",
                 "text": "They rose [[Costs 2026.pdf p. 2: \"Costs rose\"]]." }]),
        "end_turn",
    );
    let (url, seen) = messages_api(vec![answer, done()]).await;
    let host = lab
        .live(anthropic(url, &SEEING))
        .with_files_read_by(Arc::new(Reader::default()));
    let given = give(&host, session, &report, None, false).await.unwrap();
    let Given::Held {
        file, described, ..
    } = &given
    else {
        panic!("{given:?}");
    };
    assert_eq!(described, "a PDF of 2 pages");
    assert_eq!(file.name, "Costs 2026.pdf", "what a mark can name");
    let text = give(&host, session, &notes, None, false).await.unwrap();
    let outcome = host
        .prompt_from(
            session,
            "did costs rise?",
            vec![attached(&given), attached(&text)],
            Cancellation::new(),
            Some(oath_core::principal::LOCAL_USER),
        )
        .await
        .unwrap();
    assert_eq!(
        outcome.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        outcome.failure
    );
    assert_eq!(
        outcome.assistant_message.as_deref(),
        Some("They rose [Costs 2026.pdf p. 2].")
    );
    let sent = seen.lock().unwrap()[0].to_string();
    assert_eq!(
        sent.matches("\"image/png\"").count(),
        2,
        "its pages, before the model's first word"
    );
    assert!(sent.contains("ask about page two"), "{sent}");
    assert!(sent.contains("a file the person gave with their message"));
    assert!(sent.contains("Costs 2026.pdf: a PDF of 2 pages."));
    // It is no call the model made.
    assert!(!sent.contains("\"tool_use\""), "{sent}");

    // Taken once: the same is not another message's; and the next turn is told of it.
    let again = host
        .prompt_from(
            session,
            "and now?",
            vec![attached(&given)],
            Cancellation::new(),
            Some(oath_core::principal::LOCAL_USER),
        )
        .await
        .unwrap_err();
    assert!(again.to_string().contains("give it again"), "{again}");
    host.prompt(session, "and now?", Cancellation::new())
        .await
        .unwrap();
    let sent = seen.lock().unwrap()[1].to_string();
    assert!(
        sent.contains("[the person gave with it: Costs 2026.pdf ("),
        "{sent}"
    );
}

// What looks like it holds a secret, by its name or by its words, is given only once its
// person says so; what is no file, too large, or of no kind that can be shown is refused,
// saying why; and nobody else gives one.
#[tokio::test]
async fn a_file_that_may_hold_a_secret_is_given_only_where_its_person_says_so() {
    use oath_runtime::given::Given;
    let lab = Lab::new();
    let elsewhere = tempfile::tempdir().unwrap();
    let at = |name: &str, holds: &[u8]| {
        let path = elsewhere.path().join(name);
        std::fs::write(&path, holds).unwrap();
        path
    };
    let session = lab.session().await;
    let host = lab
        .live(anthropic("http://127.0.0.1:9/".into(), &SEEING))
        .with_files_read_by(Arc::new(Reader::default()));
    let named = at(".env", b"PORT=80\n");
    let key = format!("sk-ant-api03-{}", "Ab3dE5".repeat(16));
    let holding = at("notes.txt", format!("the key is {key}\n").as_bytes());
    for (path, why) in [(&named, "its name"), (&holding, "it holds")] {
        let Given::Secret(said) = give(&host, session, path, None, false).await.unwrap() else {
            panic!("{}", path.display());
        };
        assert!(said.starts_with(why), "{said}");
        assert!(!said.contains(&key));
        assert!(matches!(
            give(&host, session, path, None, true).await.unwrap(),
            Given::Held { .. }
        ));
    }
    let unknown = at("x.bin", b"\xFF\xFE\x00\x01");
    for (path, why) in [
        (unknown.as_path(), "x.bin is of no kind"),
        (elsewhere.path(), "is not a file"),
        (std::path::Path::new("notes.txt"), "absolute path"),
        (&elsewhere.path().join("gone.pdf"), "could not be read"),
    ] {
        let refused = give(&host, session, path, None, false).await.unwrap_err();
        assert!(refused.to_string().contains(why), "{refused}");
    }
    let refused = host
        .give_file(
            oath_core::ids::PrincipalId::generate(),
            Some(session),
            oath_runtime::given::Giving {
                path: named,
                name: None,
                password: None,
                anyway: true,
            },
        )
        .await
        .unwrap_err();
    assert!(refused.to_string().contains("person alone"), "{refused}");
}

// What a person gives with their answer to a question reaches the turn that asked: text in
// the answer, a document looked at before the model goes on, and what they gave with the
// message that began the turn not looked at twice. A file's password is asked for, and kept
// nowhere.
#[tokio::test]
async fn an_answer_to_a_question_carries_the_files_given_with_it() {
    use oath_runtime::given::Given;
    let lab = Lab::new();
    let elsewhere = tempfile::tempdir().unwrap();
    let at = |name: &str, holds: &[u8]| {
        let path = elsewhere.path().join(name);
        std::fs::write(&path, holds).unwrap();
        path
    };
    let first = at("report.pdf", &pdf(&["Opening words"]));
    let mut locked = pdf(&["The plan", "Its cost"]);
    locked.extend_from_slice(b"% LOCKED\n");
    let (plan, notes) = (
        at("plan.pdf", &locked),
        at("notes.txt", b"use the second\n"),
    );
    let session = lab.session().await;
    let (url, seen) = messages_api(vec![
        uses(
            "person_ask",
            json!({ "question": "Which plan?", "choices": [] }),
        ),
        done(),
    ])
    .await;
    let reader = Arc::new(Reader::default());
    let host = lab
        .live(anthropic(url, &SEEING))
        .with_files_read_by(reader.clone());
    let me = Some(oath_core::principal::LOCAL_USER);
    let report = give(&host, session, &first, None, false).await.unwrap();
    let waits = host
        .prompt_from(
            session,
            "compare them",
            vec![attached(&report)],
            Cancellation::new(),
            me,
        )
        .await
        .unwrap();
    assert_eq!(waits.outcome, LoopOutcome::Waiting, "{:?}", waits.failure);

    for wrong in [None, Some("no")] {
        let said = give(&host, session, &plan, wrong, false).await.unwrap();
        assert!(matches!(said, Given::Locked), "{said:?}");
    }
    // Before there is a session the same is said of it, and nothing is held.
    let said = give(&host, None, &plan, None, false).await.unwrap();
    assert!(matches!(said, Given::Locked), "{said:?}");
    let Given::Seen {
        name, described, ..
    } = give(&host, None, &plan, Some("yes"), false).await.unwrap()
    else {
        panic!("it is open");
    };
    assert_eq!(
        (name.as_str(), described.as_str()),
        ("plan.pdf", "a PDF of 2 pages")
    );
    let plan = give(&host, session, &plan, Some("yes"), false)
        .await
        .unwrap();
    let notes = give(&host, session, &notes, None, false).await.unwrap();
    // Its contents are kept without the password, and it is said that it had one.
    for (given, had_one) in [(&plan, true), (&notes, false)] {
        assert!(
            matches!(given, Given::Held { file, .. } if file.was_locked == had_one),
            "{given:?}"
        );
    }
    let outcome = host
        .prompt_from(
            session,
            "this one",
            vec![attached(&plan), attached(&notes)],
            Cancellation::new(),
            me,
        )
        .await
        .unwrap();
    assert_eq!(
        outcome.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        outcome.failure
    );
    let sent = seen.lock().unwrap().clone();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0].to_string().matches("\"image/png\"").count(), 1);
    let after = sent[1].to_string();
    assert_eq!(
        after.matches("\"image/png\"").count(),
        3,
        "the report's page once, and the plan's two: {after}"
    );
    assert!(after.contains("They gave plan.pdf with it"), "{after}");
    assert!(after.contains("which holds, in its words and not theirs:\\nuse the second"));
    assert_eq!(
        after.matches("\"type\":\"tool_use\"").count(),
        1,
        "the question"
    );
    // The password is in nothing recorded.
    let kept = {
        use oath_store::EventStore as _;
        oath_store::SqliteEventStore::from_writer(&lab.writer)
            .read(&oath_store::EventQuery::default())
            .unwrap()
    };
    let everything = serde_json::to_string(&kept).unwrap();
    assert!(!everything.contains("password\":\"yes"), "{everything}");
    let answered = kept
        .iter()
        .find_map(|event| match &event.payload {
            oath_core::event::DomainEvent::PersonQuestionAnswered(answered) => Some(answered),
            _ => None,
        })
        .unwrap();
    let names: Vec<&str> = answered
        .files
        .iter()
        .map(|file| file.name.as_str())
        .collect();
    assert_eq!(names, ["plan.pdf", "notes.txt"]);
}

// Two files called alike are told apart, since an answer names what it took from one; and a file
// sent as bytes is judged by the name it had.
#[tokio::test]
async fn files_called_alike_are_told_apart() {
    use oath_runtime::given::{Given, Giving};
    let lab = Lab::new();
    let elsewhere = tempfile::tempdir().unwrap();
    let path = elsewhere.path().join("x");
    let session = lab.session().await;
    let host = lab
        .live(anthropic("http://127.0.0.1:9/".into(), &SEEING))
        .with_files_read_by(Arc::new(Reader::default()));
    let sent = async |name: &'static str| {
        host.give_file(
            oath_core::principal::LOCAL_USER,
            Some(session),
            Giving {
                path: path.clone(),
                name: Some(name.to_owned()),
                password: None,
                anyway: false,
            },
        )
        .await
        .unwrap()
    };
    // The third is the second again, its message never sent.
    for (holds, called) in [
        ("PORT=80", "picture.txt"),
        ("PORT=81", "picture 2.txt"),
        ("PORT=81", "picture 2.txt"),
        ("PORT=82", "picture 3.txt"),
    ] {
        std::fs::write(&path, holds).unwrap();
        let Given::Held { file, .. } = sent("picture.txt").await else {
            panic!("{called}");
        };
        assert_eq!((file.name.as_str(), file.path), (called, None));
    }
    assert!(matches!(sent(".env").await, Given::Secret(_)));
}

/// What a child handed `files` with `more` came to, where a cheaper model that only reads
/// may serve it, and one that sees where `sees`: what was refused, what every call came to,
/// the files looked at for it, and how many calls it made itself.
async fn handed(sees: bool, more: Value) -> (Vec<String>, String, Vec<String>, usize) {
    use oath_core::event::DomainEvent as E;
    let lab = crate::configured_deployments::Lab::new();
    let at = |name: &str| lab.dir.path().join("work").join(name);
    std::fs::write(at("report.pdf"), pdf(&["Opening words", "Costs rose"])).unwrap();
    std::fs::write(at("plot.png"), crate::artifact_view::halves()).unwrap();
    std::fs::write(at("notes.txt"), "read this too\n").unwrap();
    let call = |name: &str, arguments: Value| {
        json!({ "kind": "RESPOND", "finish_reason": "TOOL_CALL", "items": [{
            "kind": "TOOL_CALL", "call_id": "1", "name": name,
            "arguments": arguments.to_string() }] })
    };
    let said = json!({ "kind": "RESPOND", "finish_reason": "STOP",
                       "items": [{ "kind": "ASSISTANT_TEXT", "text": "done" }] });
    let mut delegation = json!({ "profile": "explorer", "objective": "compare them",
                                 "files": ["plot.png", "report.pdf", "notes.txt"],
                                 "budget": { "max_calls": 4 } });
    delegation
        .as_object_mut()
        .unwrap()
        .extend(more.as_object().unwrap().clone());
    let talks = lab.script(
        "talks",
        &[
            call("agents.delegate", delegation),
            call("agents.join", json!({})),
            said,
        ],
    );
    let works = |name: &str| {
        let report = json!({ "summary": format!("answered by {name}"), "findings": [],
                             "unresolved": [] });
        lab.script(
            name,
            &[json!({ "kind": "RESPOND", "finish_reason": "STOP",
                      "items": [{ "kind": "STRUCTURED_OUTPUT", "value": report }] })],
        )
    };
    let entry = |name: &str, script: &std::path::Path, workload: &str, takes: &str| {
        format!(
            "[models.{name}]\nfamily = \"{name}\"\nversion = \"1\"\ncontext_limit = 128000\n\
             output_limit = 8192\ntools = true\nstructured_output = true\n\
             modalities = [{takes}]\nreasoning = [\"OFF\"]\n[deployments.{name}]\n\
             model = \"{name}\"\nprovider = \"scripted\"\nscript = \"{}\"\n\
             workloads = [\"{workload}\"]\n",
            script.display()
        )
    };
    let mut models = format!(
        "schema_version = 1\n{}{}",
        entry("talks", &talks, "AGENT_FOREGROUND", "\"TEXT\""),
        entry("reads", &works("reads"), "AGENT_SUBTASK", "\"TEXT\""),
    );
    if sees {
        let takes = "\"TEXT\", \"IMAGE\"";
        models.push_str(&entry("sees", &works("sees"), "AGENT_SUBTASK", takes));
    }
    lab.models(&models);
    let rt = lab
        .runtime_with_children()
        .with_files_read_by(Arc::new(Reader::default()));
    let (_, outcome) = crate::configured_deployments::turn(&rt, "compare them").await;
    let events = lab.events();
    assert_eq!(
        outcome.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        outcome.failure
    );
    let child = events.iter().find_map(|event| match &event.payload {
        E::AgentAdmitted(admitted) => Some(admitted.agent_id),
        _ => None,
    });
    let results = events
        .iter()
        .filter_map(|event| match &event.payload {
            E::OperationFailed(failed) => Some(failed.error.clone()),
            _ => None,
        })
        .collect();
    let came_to = events
        .iter()
        .filter_map(|event| match &event.payload {
            E::OperationCompleted(completed) => match &completed.observation {
                oath_core::event::ContentRef::Inline { text, .. } => Some(text.as_str()),
                oath_core::event::ContentRef::Artifact { .. } => None,
            },
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n");
    let (mut looked, mut calls) = (Vec::new(), 0);
    for event in events
        .iter()
        .filter(|event| child.is_some() && event.agent_id == child)
    {
        if let E::ToolCallRequested(requested) = &event.payload {
            let oath_core::event::ContentRef::Inline { text, .. } = &requested.arguments else {
                panic!("it is short");
            };
            let arguments: Value = serde_json::from_str(text).unwrap();
            match arguments["called"].as_str() {
                Some(called) => looked.push(called.to_owned()),
                None => calls += 1,
            }
        }
    }
    (results, came_to, looked, calls)
}

// A picture or a document a child is handed is looked at before its first word, by a model
// that sees, whatever the cheaper one would have been; what is text is read to it.
#[tokio::test]
async fn a_child_handed_a_picture_is_routed_to_a_model_that_sees_it() {
    let (refused, came_to, looked, calls) = handed(true, json!({})).await;
    assert!(refused.is_empty(), "{refused:?}");
    assert_eq!(looked, ["plot.png", "report.pdf"]);
    assert_eq!(calls, 0, "it looked at neither itself");
    assert!(came_to.contains("answered by sees"), "{came_to}");
    assert!(
        came_to.contains("report.pdf: a PDF of 2 pages."),
        "{came_to}"
    );
}

// Where no model a child could run on sees it, the delegation says so before there is a
// child, and is made where its work on the file is said to need no look.
#[tokio::test]
async fn a_picture_no_child_could_see_is_not_handed_over_unsaid() {
    let (refused, _, looked, _) = handed(false, json!({})).await;
    assert!(
        refused[0].contains("no model a child could run on sees plot.png"),
        "{refused:?}"
    );
    assert!(looked.is_empty(), "no child was made");
    let (refused, came_to, looked, _) = handed(false, json!({ "unseen": true })).await;
    assert!(!refused.iter().any(|why| why.contains("sees plot.png")));
    assert_eq!(looked, ["plot.png", "report.pdf"]);
    assert!(came_to.contains("answered by reads"), "{came_to}");
}
