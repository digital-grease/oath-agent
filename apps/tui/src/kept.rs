//! `:processes`: the programs a person's agents keep running, in the shell. A list, one's output as
//! it comes, a stop, and what is typed to one.

use std::sync::Arc;

use oath_core::ids::{ProcessId, SessionId};
use oath_protocol::client::Client;
use oath_protocol::command::{Request, Response};
use oath_protocol::processes::{
    KeptProcess, MAX_LOOK_WAIT_MS, OfProcesses, Printed, ProcessActParams, ProcessListParams,
    ProcessLookParams, ProcessTypeParams, end_words, how, label, listed, of_processes,
};
use tokio::sync::mpsc::Sender;

/// The command, as the shell has it.
const NAME: &str = ":processes";

/// More of what one prints, for the view that follows it.
#[derive(Debug, Clone)]
pub struct Followed {
    /// Which following it is of: a program's view closed and opened again is another, and what the
    /// first was still to say is not the second's.
    pub number: u64,
    /// What the view is headed by.
    pub title: String,
    /// The lines that came since the last.
    pub lines: Vec<String>,
    /// The line not finished yet.
    pub unfinished: Option<String>,
    /// What the view holds for as long as it is open, given once, with the first: with nobody
    /// holding it, nothing more is asked for.
    pub open: Option<Arc<()>>,
}

/// What came of something asked.
#[derive(Debug)]
pub(crate) enum Came {
    /// Lines to print.
    Said(Vec<String>),
    /// A list, to be seen apart.
    Listed(Vec<String>),
    /// What one prints.
    More(Followed),
    /// What is to be typed to this one has to be asked for, and shown to nobody.
    Ask(ProcessId, String),
}

/// Whether `line` may hold what is typed to one, which is kept in no history.
#[must_use]
pub fn types(line: &str) -> bool {
    let mut words = line.split_whitespace();
    words.next() == Some(NAME) && words.next() == Some("type")
}

/// Do what `rest`, written after `:processes`, asks, telling `tell` what comes of it.
pub(crate) async fn asked(
    client: Arc<Client>,
    session_id: SessionId,
    rest: String,
    tell: Sender<Came>,
) {
    let said = |why: String| Came::Said(vec![format!("({why})")]);
    let kept = match list(&client, session_id).await {
        Ok(kept) => kept,
        Err(why) => {
            let _ = tell.send(said(why)).await;
            return;
        }
    };
    let asked = match of_processes(&kept, &rest, NAME) {
        Ok(asked) => asked,
        Err(why) => {
            let _ = tell.send(said(why)).await;
            return;
        }
    };
    let named = |id: ProcessId| {
        let one = kept.iter().find(|one| one.process_id == id);
        one.map_or_else(|| id.to_string(), label)
    };
    let came = match asked {
        OfProcesses::List => Came::Listed(listed(
            &kept,
            oath_core::time::Clock::now(&oath_core::time::SystemClock),
            &how(NAME),
        )),
        OfProcesses::Show(id) => {
            follow(&client, id, named(id), &tell).await;
            return;
        }
        OfProcesses::Act(id, act) => {
            let request = Request::ProcessAct(ProcessActParams {
                process_id: id,
                act,
            });
            match client.call(request).await {
                Ok(Response::ProcessAct(done)) => match done.ended {
                    Some(end) => said(format!("{}: {}", named(id), end_words(&end))),
                    None => said(format!("{} is told; it runs on", named(id))),
                },
                Ok(_) => said("the host answered something else".to_owned()),
                Err(error) => said(crate::shell::said_by_host(&error)),
            }
        }
        OfProcesses::TypeHidden(id) => Came::Ask(id, named(id)),
        OfProcesses::Type(id, text, line) => {
            typed(
                &client,
                ProcessTypeParams {
                    process_id: id,
                    text,
                    line,
                    secret: false,
                    close: false,
                },
            )
            .await
        }
        OfProcesses::Close(id) => {
            typed(
                &client,
                ProcessTypeParams {
                    process_id: id,
                    text: String::new(),
                    line: false,
                    secret: false,
                    close: true,
                },
            )
            .await
        }
    };
    let _ = tell.send(came).await;
}

/// Type what `params` holds, and say only what kept it from being taken in: what it came to is in
/// what the program prints.
pub(crate) async fn typed(client: &Client, params: ProcessTypeParams) -> Came {
    let closed = params.close;
    match client.call(Request::ProcessType(params)).await {
        Ok(Response::ProcessType(_)) if closed => {
            Came::Said(vec!["(its input is ended)".to_owned()])
        }
        Ok(Response::ProcessType(_)) => Came::Said(vec!["(typed)".to_owned()]),
        Ok(_) => Came::Said(vec!["(the host answered something else)".to_owned()]),
        Err(error) => Came::Said(vec![format!("({})", crate::shell::said_by_host(&error))]),
    }
}

async fn list(client: &Client, session_id: SessionId) -> Result<Vec<KeptProcess>, String> {
    match client
        .call(Request::ProcessList(ProcessListParams { session_id }))
        .await
    {
        Ok(Response::ProcessList(listed)) => Ok(listed.processes),
        Ok(_) => Err("the host answered something else".to_owned()),
        Err(error) => Err(crate::shell::said_by_host(&error)),
    }
}

/// Tell `tell` what `id` prints, from the last there is on, until it ends or nobody has its view
/// open.
async fn follow(client: &Client, id: ProcessId, title: String, tell: &Sender<Came>) {
    static FOLLOWED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let number = FOLLOWED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut open = Some(Arc::new(()));
    let held = open.as_ref().map(Arc::downgrade).unwrap_or_default();
    let (mut printed, mut from, mut shown) = (Printed::default(), None, None);
    loop {
        let request = Request::ProcessLook(ProcessLookParams {
            process_id: id,
            from,
            most: None,
            wait_ms: if from.is_some() { MAX_LOOK_WAIT_MS } else { 0 },
        });
        let mut lines = Vec::new();
        let over = match client.call(request).await {
            Ok(Response::ProcessLook(look)) => {
                match from {
                    None if look.from > 0 => lines.push(format!(
                        "(the last of what it printed; {} bytes came before)",
                        look.from
                    )),
                    Some(_) if look.skipped > 0 => lines.push(format!(
                        "({} bytes came faster than they could be shown, and are not kept)",
                        look.skipped
                    )),
                    _ => {}
                }
                from = Some(look.to);
                lines.extend(printed.more(&look.text));
                if let Some(end) = &look.ended {
                    lines.extend(std::mem::take(&mut printed).unfinished());
                    lines.push(format!("({})", end_words(end)));
                }
                look.ended.is_some()
            }
            Ok(_) => {
                lines.push("(the host answered something else)".to_owned());
                true
            }
            Err(error) => {
                lines.push(format!("({})", crate::shell::said_by_host(&error)));
                true
            }
        };
        let unfinished = printed.unfinished();
        if open.is_some() || !lines.is_empty() || unfinished != shown {
            shown.clone_from(&unfinished);
            let more = Followed {
                number,
                title: title.clone(),
                lines,
                unfinished,
                open: open.take(),
            };
            if tell.send(Came::More(more)).await.is_err() {
                return;
            }
        }
        if over || held.strong_count() == 0 {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // What is typed to a program is in no history; every other command is.
    #[test]
    fn a_line_that_types_to_a_program_is_known_for_one() {
        assert!(types(":processes type 1a2b hunter22"));
        assert!(types("  :processes   type --hidden"));
        for other in [
            ":processes",
            ":processes stop dev",
            "say :processes type",
            ":tell x",
        ] {
            assert!(!types(other), "{other}");
        }
    }
}
