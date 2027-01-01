//! `turn`'s own unit tests, moved from its file whole (a mechanical move, no
//! test changed).

use super::python_result::{
    JOINED_BYTES, JOINED_MORE_BYTES, PYTHON_FAILED_CALL_LINE_BYTES, PYTHON_FAILED_CALLS_BYTES,
    PYTHON_RESULT_BYTES,
};
use super::*;
use crate::calls::{Asker, question_reason};

// A file read's observation is the largest a tool records, as large as
// an event's inline content less what the loop may add after it: the
// line naming the processes a tainted task's call stopped, at most a
// session's running processes. With that line on a read filled to its
// bound, the observation is still recorded inline; were it not, the operation
// could not be recorded and the turn would stop.
#[test]
fn a_file_read_at_its_bound_with_every_process_a_taint_stops_is_still_recorded_inline() {
    let ended: Vec<oath_core::ids::ProcessId> = (0..oath_execution::background::MAX_RUNNING)
        .map(|_| oath_core::ids::ProcessId::generate())
        .collect();
    let mut observation = "x".repeat(crate::tools::MAX_FILE_OBSERVATION_BYTES);
    observation.push_str(&ended_for_taint(&ended));
    assert!(
        observation.len() <= oath_core::event::MAX_INLINE_CONTENT_BYTES,
        "{}",
        observation.len()
    );
    assert!(oath_core::event::ContentRef::inline(observation).is_ok());
}

// A turn's ending names at most six attempts, the latest, however many it met.
#[test]
fn a_failed_turn_names_its_latest_six_attempts() {
    let mut tried = Tried::default();
    let error = |n: usize| {
        oath_inference::ProviderError::new(oath_inference::ErrorClass::Overloaded, format!("{n}"))
    };
    for n in 0..8 {
        tried.push(DeploymentId::generate(), None, &error(n));
    }
    let StopReason::Provider { attempts, detail } = tried.stop(None) else {
        panic!("a provider's failure");
    };
    let said: Vec<_> = attempts
        .iter()
        .map(|a| a.message.clone().unwrap_or_default())
        .collect();
    assert_eq!(said, ["2", "3", "4", "5", "6", "7"]);
    assert!(detail.starts_with("the provider failed on "), "{detail}");
    let completed = turn_completed(
        TurnId::generate(),
        LoopOutcome::Failed,
        Some(&detail),
        Whence {
            attempts,
            ..Whence::default()
        },
        None,
    );
    assert!(completed.validate().is_ok());
    assert_eq!(completed.ending.map(|e| e.attempts.len()), Some(6));
}

// A turn's end that would break its record's rules is recorded without its
// ending rather than refused, so the turn still ends; one that holds keeps it.
#[test]
fn an_ending_that_breaks_its_rules_is_left_out_and_the_turn_still_ends() {
    let attempt = |host: &str| {
        oath_core::session::TurnAttempt::new(
            DeploymentId::generate(),
            "box",
            Some(host),
            RetryReason::Network,
            Some("refused"),
        )
    };
    let turn = TurnId::generate();
    let held = turn_completed(
        turn,
        LoopOutcome::Failed,
        Some("why"),
        Whence {
            attempts: vec![attempt("127.0.0.1")],
            ..Whence::default()
        },
        None,
    );
    assert_eq!(held.ending.map(|e| e.detail), Some("why".to_owned()));
    let broken = turn_completed(
        turn,
        LoopOutcome::Failed,
        Some("why"),
        Whence {
            attempts: vec![attempt("h/ost")],
            ..Whence::default()
        },
        None,
    );
    assert_eq!(broken.ending, None);
    assert!(broken.validate().is_ok());
    let completed = turn_completed(
        turn,
        LoopOutcome::TurnComplete,
        Some("why"),
        Whence::default(),
        None,
    );
    assert_eq!(
        completed.ending, None,
        "a turn that completed has nothing to explain"
    );
    let quiet = turn_completed(turn, LoopOutcome::Cancelled, None, Whence::default(), None);
    assert_eq!(quiet.ending, None);
    // A usage that breaks its rules is left out on its own, the ending
    // kept.
    let mut costed = crate::usage::summed([]);
    costed.cost_micros = Some(0);
    let unpriced_with_a_cost = turn_completed(
        turn,
        LoopOutcome::Failed,
        Some("why"),
        Whence::default(),
        Some(costed),
    );
    assert_eq!(unpriced_with_a_cost.usage, None);
    assert_eq!(
        unpriced_with_a_cost.ending.map(|e| e.detail),
        Some("why".to_owned())
    );
    let used = turn_completed(
        turn,
        LoopOutcome::TurnComplete,
        None,
        Whence::default(),
        Some(crate::usage::summed([])),
    );
    assert_eq!(used.usage.map(|u| u.invocations), Some(0));
}

// Every outcome says why in words; a cancel and a refusal, which the loop gives
// none, are given theirs.
#[test]
fn a_cancel_and_a_refusal_are_given_words_and_a_completed_turn_none() {
    assert_eq!(
        unexplained(LoopOutcome::Cancelled).as_deref(),
        Some(CANCELLED_DETAIL)
    );
    assert_eq!(
        unexplained(LoopOutcome::Refused).as_deref(),
        Some(REFUSED_DETAIL)
    );
    for outcome in [LoopOutcome::TurnComplete, LoopOutcome::TaskComplete] {
        assert_eq!(unexplained(outcome), None);
    }
    let refused = turn_completed(
        TurnId::generate(),
        LoopOutcome::Refused,
        unexplained(LoopOutcome::Refused).as_deref(),
        Whence::default(),
        None,
    );
    assert!(refused.validate().is_ok());
    assert!(refused.ending.is_some());
}

// A turn its host's stop interrupted says so, and names the stop's own time as
// its host's last sign of life.
#[test]
fn a_turn_its_hosts_stop_interrupted_names_the_stops_time() {
    let at = oath_core::time::Timestamp::from_unix_nanos(1_800_000_000_000_000_000).unwrap();
    let interrupted = turn_completed(
        TurnId::generate(),
        LoopOutcome::Interrupted,
        Some("its host was stopped while it ran"),
        Whence {
            host_last_alive_at: Some(at),
            ..Whence::default()
        },
        None,
    );
    assert!(interrupted.validate().is_ok());
    assert_eq!(
        interrupted.ending.and_then(|e| e.host_last_alive_at),
        Some(at)
    );
}

// A host's stop is raised as a cancel is, and says so.
#[test]
fn a_hosts_stop_cancels_and_is_told_from_a_persons_cancel() {
    let stop = Cancellation::new();
    let clone = stop.clone();
    stop.interrupt();
    assert!(clone.is_cancelled() && clone.is_interrupted());
    let cancel = Cancellation::new();
    cancel.cancel();
    assert!(cancel.is_cancelled() && !cancel.is_interrupted());
}

/// A result of `artifact.view` whose image waits, classed `class`.
fn waiting(class: Option<oath_core::sensitivity::Sensitivity>) -> crate::observation::Observation {
    crate::observation::Observation {
        tool: "artifact.view".into(),
        operation_id: oath_core::ids::OperationId::generate(),
        text: "artifact a: image/png, 1x1 pixels, 70 bytes, viewed.".into(),
        artifacts: Vec::new(),
        shown: Vec::new(),
        sources: Vec::new(),
        failed: false,
        evidence: None,
        image: Some(crate::observation::PendingImage {
            sensitivity: class,
            ..crate::observation::PendingImage::new(vec![Arc::new(
                oath_execution::capability::artifact::Viewed::image(
                    oath_core::ids::ArtifactId::generate(),
                    oath_core::image::ImageFacts {
                        media_type: "image/png",
                        width: 1,
                        height: 1,
                    },
                    &b"\x89PNG"[..],
                ),
            )])
        }),
        carried: false,
        notes: Vec::new(),
        asked: None,
        after: None,
    }
}

fn withheld(result: &crate::observation::Observation) -> Option<&str> {
    result.image.as_ref().unwrap().withheld.as_deref()
}

fn no_route(reason: &str) -> oath_inference::RoutingError {
    oath_inference::RoutingError::NoCandidate {
        exclusions: vec![oath_core::inference::RouteExclusion {
            model_id: oath_core::ids::ModelId::generate(),
            deployment_id: oath_core::ids::DeploymentId::generate(),
            reason: reason.to_owned(),
        }],
    }
}

// Where routing found no route because none local could take a sensitive image,
// that image alone is withheld first, saying its class and why, and a `NORMAL`
// one waits on, so the call is planned again with it; only if that call cannot
// be routed either is the rest withheld, withholds an image no route takes. A
// failure of any other kind withholds every image at once.
#[test]
fn a_sensitive_image_is_withheld_first_and_a_normal_one_waits_on() {
    use oath_core::sensitivity::Sensitivity;
    let mut results = vec![
        waiting(Some(Sensitivity::SecretAdjacent)),
        waiting(Some(Sensitivity::Normal)),
    ];
    let local = no_route(oath_inference::routing::LOCAL_REQUIRED);
    assert!(crate::looks::withhold(&mut results, &local));
    let why = withheld(&results[0]).unwrap();
    assert!(
        why.starts_with("classed SECRET_ADJACENT; shown only"),
        "{why}"
    );
    assert!(withheld(&results[1]).is_none(), "the normal one waits on");
    assert!(crate::looks::withhold(&mut results, &local));
    assert!(
        withheld(&results[1])
            .unwrap()
            .starts_with("no route that accepts IMAGE")
    );
    assert!(
        !crate::looks::withhold(&mut results, &local),
        "nothing left"
    );

    let mut results = vec![
        waiting(Some(Sensitivity::Sensitive)),
        waiting(Some(Sensitivity::Normal)),
    ];
    assert!(crate::looks::withhold(
        &mut results,
        &no_route("vision missing")
    ));
    for result in &results {
        assert!(
            withheld(result)
                .unwrap()
                .starts_with("no route that accepts IMAGE")
        );
    }
}

// An image's class is read from its record before each compilation and never
// lowered; one whose record cannot be read is withheld, saying why, and stays
// unclassed.
#[test]
fn an_images_class_is_read_before_each_compilation_never_lowered_and_unread_withheld() {
    use oath_core::sensitivity::Sensitivity;
    let mut results = [waiting(None), waiting(None), waiting(None)];
    let ids: Vec<_> = results
        .iter()
        .map(|r| r.image.as_ref().unwrap().viewed[0].artifact_id)
        .collect();
    let read = |id| {
        if id == ids[0] {
            Some((Sensitivity::Sensitive, false))
        } else if id == ids[1] {
            Some((Sensitivity::Normal, false))
        } else {
            None
        }
    };
    crate::looks::reclass(results.iter_mut(), read);
    let class = |r: &crate::observation::Observation| r.image.as_ref().unwrap().sensitivity;
    assert_eq!(class(&results[0]), Some(Sensitivity::Sensitive));
    assert_eq!(class(&results[1]), Some(Sensitivity::Normal));
    assert_eq!(class(&results[2]), None);
    assert!(withheld(&results[2]).unwrap().contains("could not be read"));
    // Read again lower, it is not lowered; read again higher, raised.
    crate::looks::reclass(results.iter_mut(), |id| {
        Some(if id == ids[0] {
            (Sensitivity::Normal, false)
        } else {
            (Sensitivity::SecretAdjacent, false)
        })
    });
    assert_eq!(class(&results[0]), Some(Sensitivity::Sensitive));
    assert_eq!(class(&results[1]), Some(Sensitivity::SecretAdjacent));
    assert_eq!(class(&results[2]), None, "a withheld one is left as it is");
}

// A person's yes to its being shown lets an image go to a model anywhere, whatever it is
// classed; one shown beside another they said nothing of stays with it.
#[test]
fn an_image_its_person_let_be_shown_asks_for_no_local_model() {
    use oath_core::sensitivity::Sensitivity;
    let local = |result: &crate::observation::Observation| {
        let pending = result.image.as_ref().unwrap();
        pending
            .attachments(pending.sensitivity.unwrap())
            .any(|attachment| attachment.stays_on_host())
    };
    let mut results = [waiting(None), waiting(None), waiting(None)];
    let other = waiting(None).image.unwrap().viewed.remove(0);
    let unsaid = other.artifact_id;
    results[2].image.as_mut().unwrap().viewed.push(other);
    let kept = results[1].image.as_ref().unwrap().viewed[0].artifact_id;
    crate::looks::reclass(results.iter_mut(), |id| {
        Some((Sensitivity::Sensitive, id != kept && id != unsaid))
    });
    assert!(!local(&results[0]));
    assert!(local(&results[1]));
    assert!(local(&results[2]));
    // One that may go nowhere else gives way alone.
    assert!(crate::looks::withhold(
        &mut results,
        &no_route(oath_inference::routing::LOCAL_REQUIRED)
    ));
    assert_eq!(withheld(&results[0]), None);
    assert!(withheld(&results[1]).unwrap().contains("classed SENSITIVE"));
}

// A question about a process's own authority says what a person would approve,
// the binding by its declared name, the destinations, the protected path on one
// line, and anything else names its tool and capability as before.
#[test]
fn a_processs_question_says_what_it_would_approve() {
    use oath_core::capability::ResourceScope;
    let binding_id = oath_core::ids::CredentialBindingId::generate();
    let credential = ResourceScope::Credential { binding_id };
    let reveal = question_reason(
        "exec",
        Asker::Model,
        &"secrets.reveal".parse().unwrap(),
        &credential,
        Some("signer"),
    );
    assert!(reveal.contains("credential binding signer"), "{reveal}");
    assert!(reveal.contains("for this process alone"), "{reveal}");
    let used = question_reason(
        "exec",
        Asker::Model,
        &"secrets.use".parse().unwrap(),
        &credential,
        Some("deploy-token"),
    );
    assert!(used.contains("credential binding deploy-token"), "{used}");
    assert!(used.contains("stand-in"), "{used}");
    let unnamed = question_reason(
        "exec",
        Asker::Model,
        &"secrets.use".parse().unwrap(),
        &credential,
        None,
    );
    assert!(unnamed.contains(&binding_id.to_string()), "{unnamed}");
    let network = question_reason(
        "process.start",
        Asker::Model,
        &"network.connect".parse().unwrap(),
        &ResourceScope::Network {
            destinations: vec![
                "evil.example.com:443".parse().unwrap(),
                "crates.io:443".parse().unwrap(),
            ],
        },
        None,
    );
    assert!(
        network.contains("reach evil.example.com:443, crates.io:443"),
        "{network}"
    );
    // A launch's question names the server or skill runner whose declaration
    // asks, never "its process".
    let server = question_reason(
        "mcp.github.search",
        Asker::Model,
        &"network.connect".parse().unwrap(),
        &ResourceScope::Network {
            destinations: vec!["api.github.com:443".parse().unwrap()],
        },
        None,
    );
    assert!(
        server.contains("the local MCP server it starts reach api.github.com:443"),
        "{server}"
    );
    assert!(
        server.ends_with("the server's configuration declares it"),
        "{server}"
    );
    let runner = question_reason(
        "skill.fetch.get",
        Asker::Model,
        &"secrets.reveal".parse().unwrap(),
        &credential,
        Some("signer"),
    );
    assert!(runner.contains("the skill's runner it starts"), "{runner}");
    assert!(runner.contains("for this process alone"), "{runner}");
    let workspace = oath_core::ids::WorkspaceId::generate();
    let path = question_reason(
        "fs.write",
        Asker::Model,
        &"workspace.protected_path_write".parse().unwrap(),
        &ResourceScope::workspace_path(workspace, "sub/.git/config\nallowed").unwrap(),
        None,
    );
    assert!(path.contains("sub/.git/config\\nallowed"), "{path}");
    assert!(!path.contains('\n'), "{path}");
    // A secret path's read names the path, says it looks like it holds a
    // secret, and whose read it is.
    let secret = question_reason(
        "inspect.file",
        Asker::Model,
        &"workspace.secret_path_read".parse().unwrap(),
        &ResourceScope::workspace_path(workspace, "app/.env\nx").unwrap(),
        None,
    );
    assert!(secret.contains("would read app/.env\\nx"), "{secret}");
    assert!(secret.contains("looks like it holds a secret"), "{secret}");
    assert!(!secret.contains('\n'), "{secret}");
    let process = question_reason(
        "exec",
        Asker::Code,
        &"workspace.secret_path_read".parse().unwrap(),
        &ResourceScope::workspace_path(workspace, ".env").unwrap(),
        None,
    );
    assert!(
        process.contains("asks that its process read .env"),
        "{process}"
    );
    // An editor's settings' write says what they are and that the editor runs
    // them, in any case and short form; another protected path's says it is
    // one.
    for editor in [
        ".vscode/tasks.json",
        "app/.IDEA/workspace.xml",
        "VSCODE~1/x",
    ] {
        let reason = question_reason(
            "patch",
            Asker::Model,
            &"workspace.protected_path_write".parse().unwrap(),
            &ResourceScope::workspace_path(workspace, editor).unwrap(),
            None,
        );
        assert!(
            reason.contains(&format!("would write {editor}, an editor's settings"))
                && reason.contains("when the folder is opened"),
            "{reason}"
        );
    }
    assert!(!path.contains("editor"), "{path}");
    assert_eq!(
        question_reason(
            "patch",
            Asker::Model,
            &"filesystem.write".parse().unwrap(),
            &ResourceScope::Workspace {
                workspace_id: workspace
            },
            None,
        ),
        "`patch` needs filesystem.write"
    );
    // One from an agent program names it, and says what searching, or reading
    // more of the session, sends to its vendor.
    let asked = |tool: &str, capability: &str| {
        question_reason(
            tool,
            Asker::Program("antigravity"),
            &capability.parse().unwrap(),
            &ResourceScope::integration(oath_core::ids::ExtensionId::generate()),
            None,
        )
    };
    let more = asked("history.search", "integration.program.delegate");
    assert_eq!(more.matches("antigravity").count(), 1, "{more}");
    assert!(
        more.contains("with `history.search`") && more.contains("to its vendor"),
        "{more}"
    );
    let search = asked("program.search", "integration.program.search");
    assert!(search.contains("its vendor's servers"), "{search}");
    assert!(
        question_reason(
            "exec",
            Asker::Program("antigravity"),
            &"network.connect".parse().unwrap(),
            &ResourceScope::Network {
                destinations: vec!["registry.npmjs.org:443".parse().unwrap()],
            },
            None,
        )
        .starts_with("`exec` from the agent program antigravity asks that its process reach"),
    );
    // A question from an execution's code says it comes from Python.
    assert_eq!(
        question_reason(
            "changeset.publish",
            Asker::Code,
            &"workspace.publish".parse().unwrap(),
            &ResourceScope::Workspace {
                workspace_id: workspace
            },
            None,
        ),
        "`changeset.publish` from Python needs workspace.publish"
    );
}

#[test]
fn cancellation_is_visible_once_requested() {
    let cancellation = Cancellation::new();
    assert!(!cancellation.is_cancelled());
    let handle = cancellation.clone();
    handle.cancel();
    assert!(
        cancellation.is_cancelled(),
        "a clone shares the signal, so a caller elsewhere can raise it"
    );
}

#[test]
fn a_digest_of_externalized_content_is_bounded_and_whole() {
    let long = "é".repeat(4000);
    let digest = digest_of(&long);
    assert!(ContentRef::artifact(oath_core::ids::ArtifactId::generate(), &digest).is_ok());
    assert!(digest.contains("4000 characters"));
    assert!(digest.is_char_boundary(digest.len()));
}

#[test]
fn an_execution_a_persons_restart_interrupted_is_unknown_and_says_why() {
    // An execution the restart interrupted ends `UNKNOWN`, as an interrupted
    // one does, and its observation says the person restarted the kernel and
    // what the next kernel holds.
    let dir = tempfile::tempdir().unwrap();
    let clock: Arc<dyn Clock> = Arc::new(oath_core::time::FixedClock::new(
        oath_core::time::Timestamp::UNIX_EPOCH,
        1,
    ));
    let db = Arc::new(
        oath_store::Database::open(oath_store::DatabaseConfig::new(dir.path().join("state.db")))
            .unwrap(),
    );
    let artifacts: Arc<dyn oath_store::artifact::ArtifactStore> = Arc::new(
        oath_store::artifact::LocalCasArtifactStore::open(dir.path().join("a"), db, clock).unwrap(),
    );
    let execution = Execution {
        status: "error".into(),
        interrupted: Some(Interrupted::Restarted),
        stdout: String::new(),
        stdout_total: 0,
        stderr: String::new(),
        stderr_total: 0,
        result: None,
        error: Some(("KeyboardInterrupt".into(), String::new(), String::new())),
        catalog: Default::default(),
        host_calls: 0,
        displays: Default::default(),
        failed_calls: Vec::new(),
        failed_calls_unnamed: 0,
        late_output_dropped: None,
    };
    let call = oath_inference::contract::ToolCall {
        call_id: "1".into(),
        name: "python.execute".into(),
        arguments: "{}".into(),
    };
    for clean in [false, true] {
        let note = restart_note(crate::kernels::RestartAsked { clean }, "while this ran");
        let outcome = python_outcome(
            &artifacts,
            OperationId::generate(),
            &call,
            oath_core::ids::KernelId::generate(),
            &execution,
            std::slice::from_ref(&note),
            &crate::sdk::JoinRead::default(),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
        assert_eq!(outcome.status, OperationStatus::Unknown);
        assert_eq!(
            outcome.error.as_deref(),
            Some("interrupted: the person restarted the kernel")
        );
        assert!(
            outcome
                .observation
                .contains("the person restarted the kernel while this ran"),
            "{}",
            outcome.observation
        );
        assert!(
            outcome.observation.contains(if clean {
                "with nothing restored"
            } else {
                "restored from the latest save"
            }),
            "{}",
            outcome.observation
        );
    }
}

#[test]
fn what_the_codes_joins_read_is_told_whole_or_left_unread_and_never_cut() {
    // Each message a code join read is named on a line of its own only when the
    // line fits, and only for an execution that completed, whose observation is
    // kept; those are the messages read with its outcome, and the rest stay
    // unread, counted. Each ending is a line of its own, and when not all fit
    // every one is listed in an artifact the lines name. Nothing is cut part
    // way.
    let dir = tempfile::tempdir().unwrap();
    let clock: Arc<dyn Clock> = Arc::new(oath_core::time::FixedClock::new(
        oath_core::time::Timestamp::UNIX_EPOCH,
        1,
    ));
    let db = Arc::new(
        oath_store::Database::open(oath_store::DatabaseConfig::new(dir.path().join("state.db")))
            .unwrap(),
    );
    let artifacts: Arc<dyn oath_store::artifact::ArtifactStore> = Arc::new(
        oath_store::artifact::LocalCasArtifactStore::open(dir.path().join("a"), db, clock).unwrap(),
    );
    let ids = oath_core::ids::SeededIds::new(6);
    let ids: &dyn oath_core::ids::IdSource = &ids;
    let child: oath_core::ids::AgentId = ids.next();
    let messages: Vec<serde_json::Value> = (0..10)
        .map(|n| {
            let id: oath_core::ids::AgentMessageId = ids.next();
            serde_json::json!({"message_id": id, "from": format!("child agent {child}"),
                                   "type": "QUESTION", "body": format!("which file, number {n}?")})
        })
        .collect();
    let results: Vec<serde_json::Value> = (0..30)
        .map(|_| {
            let agent: oath_core::ids::AgentId = ids.next();
            serde_json::json!({"agent_id": agent, "status": "COMPLETED"})
        })
        .collect();
    let mut read = crate::sdk::JoinRead::new();
    read.add(&serde_json::json!({"results": results, "messages": messages}));

    let told = joined_section(&artifacts, &read, true, JOINED_BYTES).unwrap();
    assert!(
        !told.told.is_empty() && told.told.len() < 10,
        "{}",
        told.text
    );
    assert_eq!(told.told, read.shown()[..told.told.len()].to_vec());
    for (id, line) in &read.messages {
        assert_eq!(
            told.text.contains(line.as_str()),
            told.told.contains(id),
            "a message is named whole exactly when it is told"
        );
    }
    assert!(
        told.text.contains(&format!(
            "{} more message(s) the code's agents.join read are left unread",
            10 - told.told.len()
        )),
        "{}",
        told.text
    );
    assert!(
        told.text.len() <= JOINED_BYTES + JOINED_MORE_BYTES,
        "{}",
        told.text.len()
    );
    assert_eq!(told.artifacts.len(), 1, "every ending listed");
    let listed = String::from_utf8(artifacts.get(told.artifacts[0]).unwrap()).unwrap();
    for ending in &read.endings {
        assert!(listed.contains(ending.as_str()));
    }
    assert!(
        told.text
            .contains(&format!("every one listed in {}", told.artifacts[0])),
        "{}",
        told.text
    );

    // An execution whose outcome is unknown keeps no observation: it
    // tells of no message, and leaves every one unread.
    let unknown = joined_section(&artifacts, &read, false, JOINED_BYTES).unwrap();
    assert!(unknown.told.is_empty());
    assert!(
        unknown.text.contains(
            "10 more message(s) the code's agents.join read are left unread, since this \
                 execution's outcome is unknown"
        ),
        "{}",
        unknown.text
    );
    // Nothing read, nothing said.
    let nothing =
        joined_section(&artifacts, &crate::sdk::JoinRead::new(), true, JOINED_BYTES).unwrap();
    assert!(nothing.text.is_empty() && nothing.artifacts.is_empty());
}

#[test]
fn a_python_result_is_bounded_whatever_the_execution_produced() {
    // Sweep finding R7: a flood, a huge traceback, a long value and a full
    // catalog together still make an observation inside the bound, with the
    // overflow stored.
    let dir = tempfile::tempdir().unwrap();
    let clock: Arc<dyn Clock> = Arc::new(oath_core::time::FixedClock::new(
        oath_core::time::Timestamp::UNIX_EPOCH,
        1,
    ));
    let db = Arc::new(
        oath_store::Database::open(oath_store::DatabaseConfig::new(dir.path().join("state.db")))
            .unwrap(),
    );
    let artifacts: Arc<dyn oath_store::artifact::ArtifactStore> = Arc::new(
        oath_store::artifact::LocalCasArtifactStore::open(dir.path().join("a"), db, clock).unwrap(),
    );
    let flood = "line of output\n".repeat(400_000);
    let execution = Execution {
        status: "interrupted".into(),
        interrupted: Some(Interrupted::Timeout),
        stdout: flood[..4 * 1024 * 1024].to_owned(),
        stdout_total: flood.len() as u64,
        stderr: "warning\n".repeat(10_000),
        stderr_total: 80_000,
        result: Some("r".repeat(100_000)),
        error: Some(("Boom".into(), "m".repeat(10_000), "t\n".repeat(50_000))),
        catalog: oath_execution::python::protocol::Catalog {
            entries: (0..50)
                .map(|i| oath_execution::python::protocol::CatalogEntry {
                    name: format!("variable_{i}"),
                    type_name: "str".into(),
                    repr: "v".repeat(80),
                    durable: true,
                })
                .collect(),
            total: 500,
        },
        host_calls: 3,
        displays: Default::default(),
        failed_calls: Vec::new(),
        failed_calls_unnamed: 0,
        late_output_dropped: None,
    };
    let call = oath_inference::contract::ToolCall {
        call_id: "c".into(),
        name: "python.execute".into(),
        arguments: "{}".into(),
    };
    let outcome = python_outcome(
        &artifacts,
        OperationId::generate(),
        &call,
        oath_core::ids::KernelId::generate(),
        &execution,
        &["a note".to_owned()],
        &crate::sdk::JoinRead::default(),
        &std::collections::BTreeSet::new(),
    )
    .unwrap();
    assert!(
        outcome.observation.len() <= crate::tools::MAX_OBSERVATION_BYTES + 3,
        "{}",
        outcome.observation.len()
    );
    assert_eq!(outcome.status, OperationStatus::Unknown);
    assert_eq!(
        outcome.artifacts.len(),
        3,
        "traceback, stdout and stderr kept"
    );
    assert!(outcome.observation.contains("Boom"));
    assert!(outcome.observation.contains("nothing after it"));
}

/// An artifact store in `dir`, for the tests of an execution's outcome.
fn outcome_store(dir: &std::path::Path) -> Arc<dyn oath_store::artifact::ArtifactStore> {
    let clock: Arc<dyn Clock> = Arc::new(oath_core::time::FixedClock::new(
        oath_core::time::Timestamp::UNIX_EPOCH,
        1,
    ));
    let db = Arc::new(
        oath_store::Database::open(oath_store::DatabaseConfig::new(dir.join("state.db"))).unwrap(),
    );
    Arc::new(oath_store::artifact::LocalCasArtifactStore::open(dir.join("a"), db, clock).unwrap())
}

/// An execution that displayed sixteen times, each display a text form
/// alone, and printed `stdout`, its namespace five names.
fn displaying(stdout: &str) -> Execution {
    Execution {
        status: "ok".into(),
        interrupted: None,
        stdout: stdout.to_owned(),
        stdout_total: stdout.len() as u64,
        stderr: String::new(),
        stderr_total: 0,
        result: None,
        error: None,
        catalog: oath_execution::python::protocol::Catalog {
            entries: (0..5)
                .map(|i| oath_execution::python::protocol::CatalogEntry {
                    name: format!("v{i}"),
                    type_name: "str".into(),
                    repr: "w".repeat(80),
                    durable: true,
                })
                .collect(),
            total: 5,
        },
        host_calls: 4,
        failed_calls: Vec::new(),
        failed_calls_unnamed: 0,
        late_output_dropped: None,
        displays: oath_execution::python::display::Displays {
            kept: (0..16)
                .map(|index| oath_execution::python::display::Kept {
                    index,
                    representations: vec![oath_core::kernel::DisplayRepresentation {
                        media_type: oath_core::kernel::DisplayMediaType::TextPlain,
                        size: 7,
                        artifact_id: oath_core::ids::ArtifactId::generate(),
                    }],
                    text: None,
                })
                .collect(),
            ..Default::default()
        },
    }
}

/// `execution`'s outcome as the model reads it: through
/// [`with_evidence`], its calls having returned an agent's inference,
/// so the evidence line goes in ahead of everything after the first
/// line.
fn read_with_weaker_evidence(
    artifacts: &Arc<dyn oath_store::artifact::ArtifactStore>,
    execution: &Execution,
    notes: &[String],
) -> ToolOutcome {
    let call = oath_inference::contract::ToolCall {
        call_id: "c".into(),
        name: "python.execute".into(),
        arguments: "{}".into(),
    };
    let outcome = python_outcome(
        artifacts,
        OperationId::generate(),
        &call,
        oath_core::ids::KernelId::generate(),
        execution,
        notes,
        &crate::sdk::JoinRead::default(),
        &std::collections::BTreeSet::new(),
    )
    .unwrap();
    let from: Vec<String> = (0..4)
        .map(|i| format!("agents.join_{i}_{}", "j".repeat(40)))
        .collect();
    let outcome = with_evidence(
        outcome,
        (
            oath_core::authority::EvidenceAuthority::AgentInference,
            from,
        ),
    );
    assert!(
        outcome.observation.contains("evidence: AGENT_INFERENCE"),
        "{}",
        outcome.observation
    );
    outcome
}

#[test]
fn the_display_lines_leave_the_output_s_start_and_the_evidence_line_their_room() {
    // With much said before them, the display lines take only the room that
    // leaves the evidence line and the start of the output and the catalog, so
    // a short stdout and the first name survive the observation's bound; what
    // does not fit is counted and listed in an artifact the observation names.
    let dir = tempfile::tempdir().unwrap();
    let artifacts = outcome_store(dir.path());
    let mut execution = displaying("MARK\n");
    execution.result = Some("r".repeat(PYTHON_RESULT_BYTES));
    let notes = vec!["n".repeat(300); 3];
    let outcome = read_with_weaker_evidence(&artifacts, &execution, &notes);
    let observation = &outcome.observation;
    assert!(
        observation.len() <= crate::tools::MAX_OBSERVATION_BYTES + "…".len(),
        "{}",
        observation.len()
    );
    assert!(
        observation.contains("--- stdout ---\nMARK\n"),
        "{observation}"
    );
    assert!(
        observation.contains("--- namespace: 5 name(s) ---\n"),
        "{observation}"
    );
    assert!(
        observation.contains(&format!("v0: str = {}\n", "w".repeat(80))),
        "{observation}"
    );
    let listing = outcome.artifacts.last().expect("the listing");
    assert!(
        observation.contains(&format!("every one listed in {listing}\n")),
        "{observation}"
    );
    let shown = observation
        .lines()
        .filter(|l| l.starts_with("display "))
        .count();
    assert!(shown < 16, "{shown} display lines");
}

#[test]
fn an_execution_s_display_listing_is_never_cut_by_what_comes_before_or_the_evidence_line() {
    // However much the notes, the error, its traceback and the value say, and
    // with the evidence line put in after them, the line naming where every
    // display line is listed is read whole, its artifact named; the traceback
    // gives way, whole in an artifact of its own.
    let dir = tempfile::tempdir().unwrap();
    let artifacts = outcome_store(dir.path());
    let mut execution = displaying("");
    execution.status = "error".into();
    execution.error = Some((
        format!("Error{}", "E".repeat(300)),
        "m".repeat(1000),
        "t".repeat(5000),
    ));
    execution.result = Some("r".repeat(1000));
    let notes = vec!["n".repeat(300); 3];
    let outcome = read_with_weaker_evidence(&artifacts, &execution, &notes);
    let observation = &outcome.observation;
    assert!(
        observation.len() <= crate::tools::MAX_OBSERVATION_BYTES + "…".len(),
        "{}",
        observation.len()
    );
    let listing = outcome.artifacts.last().expect("the listing");
    assert!(
        observation.contains(&format!("every one listed in {listing}\n")),
        "{observation}"
    );
    let traceback = outcome.artifacts.first().expect("the traceback");
    assert_eq!(
        String::from_utf8(artifacts.get(*traceback).unwrap()).unwrap(),
        "t".repeat(5000),
        "the traceback whole in its artifact"
    );
    assert!(observation.contains("ErrorE"), "{observation}");
}

// An execution's result names each failed call on a line of its own within its
// share of the observation, counts those past the eight it names, and says how
// many lines an earlier execution's thread wrote that were dropped, one and
// many; and nothing at all when there is neither.
#[test]
fn failed_calls_and_late_output_are_said_each_within_its_bound() {
    let mut execution = Execution {
        status: "ok".into(),
        interrupted: None,
        stdout: String::new(),
        stdout_total: 0,
        stderr: String::new(),
        stderr_total: 0,
        result: None,
        error: None,
        catalog: Default::default(),
        host_calls: 0,
        displays: Default::default(),
        failed_calls: Vec::new(),
        failed_calls_unnamed: 0,
        late_output_dropped: None,
    };
    assert_eq!(failed_and_late(&execution), "");
    execution.failed_calls = vec![oath_execution::python::kernel::FailedCall {
        method: "fs.patch".into(),
        error: "e".repeat(200),
    }];
    execution.failed_calls_unnamed = 3;
    execution.late_output_dropped = Some(1);
    let said = failed_and_late(&execution);
    let lines: Vec<&str> = said.lines().collect();
    assert_eq!(lines[0], "4 host call(s) failed:");
    assert!(lines[1].starts_with("  fs.patch: eee"), "{said}");
    assert!(
        lines[1].len() <= 2 + PYTHON_FAILED_CALL_LINE_BYTES + "…".len(),
        "{said}"
    );
    assert!(lines[1].ends_with('…'), "{said}");
    assert_eq!(lines[2], "  and 3 more");
    assert_eq!(
        lines[3],
        "1 line from an earlier execution's thread was dropped"
    );
    execution.late_output_dropped = Some(5);
    assert!(
        failed_and_late(&execution)
            .ends_with("5 lines from an earlier execution's thread were dropped\n")
    );
    const { assert!(PYTHON_FAILED_CALLS_BYTES <= crate::tools::MAX_OBSERVATION_BYTES / 3) };
}

#[test]
fn a_countdown_cancellation_fires_on_the_nth_check() {
    // The affordance the mid-turn cancellation test depends on. If this
    // stopped counting, that test would silently become the pre-turn case
    // again — which is exactly how the mid-turn branch went untested.
    let signal = Cancellation::after(3);
    assert!(!signal.is_cancelled());
    assert!(!signal.is_cancelled());
    assert!(signal.is_cancelled());
    assert!(signal.is_cancelled(), "and stays raised");

    let never = Cancellation::new();
    for _ in 0..10 {
        assert!(!never.is_cancelled());
    }
}
