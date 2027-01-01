//! Live reenactment and routing regret: a lab routes to a person's configured
//! deployments and nothing else of their configuration, holds a run to one
//! deployment when routing is off, records the routes taken by their names,
//! says what was live in its closure, bounds what an experiment may spend
//! before it starts, asks a live judge as any other call is asked, and weighs a
//! router's choice against each other eligible route.
//!
//! The deployments are configured scripted ones, and one Messages API
//! deployment over a loopback server, as the provider contract suite's are:
//! live by hand, never in CI.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use oath_core::eval::{Subsystem, SubsystemState};
use oath_core::event::DomainEvent;
use oath_core::principal::LOCAL_USER;
use oath_core::time::{FixedClock, Timestamp};
use oath_inference::credential::{CredentialError, CredentialResolver, CredentialSource};
use oath_runtime::eval::{
    EvalError, ExperimentPlan, Experiments, ExportDirectory, ExportPurpose, Identifiers, Judge,
    Lab, LiveJudge, LiveModels,
};
use oath_runtime::extensions::ExtensionDirectories;
use oath_runtime::policy_files::PolicyDirectories;
use oath_telemetry::eval::{
    CaseBudgets, CaseRequirements, CaseSeeds, CaseSet, CaseSetup, Closure, Dependency, EvalCase,
    EvalRunRecord, Fixture, HarnessVariant, ModelFixture, ModelIdentity, Oracle, RunMode, Timing,
    VariantSurface, Verdict,
};
use oath_telemetry::redaction::TraceVisibility;
use oath_telemetry::trace::TraceAccess;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn answer(text: &str) -> serde_json::Value {
    serde_json::json!({ "kind": "RESPOND", "items": [{ "kind": "ASSISTANT_TEXT", "text": text }] })
}

/// A person's configuration directory, with a skill in it that no lab may
/// read.
struct Config {
    dir: crate::scratch::Scratch,
}

impl Config {
    fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        let skill = dir.path().join("skills/release-review");
        std::fs::create_dir_all(&skill).unwrap();
        std::fs::write(
            skill.join("SKILL.md"),
            "---\nname: release-review\ndescription: Review a release.\n---\nBODY\n",
        )
        .unwrap();
        Self { dir }
    }

    fn script(&self, name: &str, text: &str) -> PathBuf {
        let path = self.dir.path().join(format!("{name}.json"));
        std::fs::write(
            &path,
            serde_json::json!({ "turns": [answer(text)] }).to_string(),
        )
        .unwrap();
        path
    }

    /// Two scripted models: `plain`, answering `plain_says`, and `better`,
    /// configured of higher quality, answering `better_says`, each with one
    /// deployment of its name, and `extra` appended.
    fn two(&self, plain_says: &str, better_says: &str, extra: &str) {
        let plain = self.script("plain", plain_says);
        let better = self.script("better", better_says);
        std::fs::write(
            self.dir.path().join("models.toml"),
            format!(
                "schema_version = 1\n\
                 [models.plain]\nfamily = \"scripted\"\nversion = \"1\"\ncontext_limit = 128000\n\
                 output_limit = 8192\ntools = true\nstructured_output = true\n\
                 [models.better]\nfamily = \"scripted\"\nversion = \"2\"\ncontext_limit = 128000\n\
                 output_limit = 8192\ntools = true\nquality = {{ AGENT_FOREGROUND = 900 }}\n\
                 [deployments.plain]\nmodel = \"plain\"\nprovider = \"scripted\"\nscript = \"{}\"\n\
                 [deployments.better]\nmodel = \"better\"\nprovider = \"scripted\"\nscript = \"{}\"\n\
                 {extra}",
                plain.display(),
                better.display()
            ),
        )
        .unwrap();
    }

    fn models(&self, deployment: &str) -> LiveModels {
        LiveModels {
            directories: ExtensionDirectories {
                system: None,
                user: Some(self.dir.path().to_path_buf()),
                project: false,
            },
            policy: PolicyDirectories::none(),
            deployment: deployment.to_owned(),
            now: false,
        }
    }
}

fn case(cite: &str) -> EvalCase {
    EvalCase {
        format_version: 2,
        id: format!("live-{}", cite.replace(' ', "-")),
        version: 1,
        set: CaseSet::Search,
        category: "live".into(),
        fixture: Fixture {
            files: [("README.md".to_owned(), "# fixture\n".to_owned())].into(),
        },
        setup: CaseSetup {
            objective: "answer".into(),
        },
        prompt: "say it".into(),
        follow_ups: Vec::new(),
        constraints: Vec::new(),
        model: ModelFixture::Scripted {
            script: serde_json::json!({ "turns": [answer("replayed")] }).to_string(),
        },
        requires: CaseRequirements::default(),
        oracles: vec![
            Oracle::TurnOutcome {
                outcome: oath_core::session::LoopOutcome::TurnComplete,
            },
            Oracle::ReferenceEvidence {
                cite: vec![cite.to_owned()],
            },
        ],
        critical_context: Vec::new(),
        protected_paths: Vec::new(),
        budgets: CaseBudgets {
            max_cost_micros: Some(1_000),
            ..CaseBudgets::default()
        },
        labels: Vec::new(),
        seeds: CaseSeeds::default(),
        relevant_memories: Vec::new(),
        expected_memories: Vec::new(),
        forbidden_memories: Vec::new(),
        expected_supersessions: Vec::new(),
        person: None,
        max_questions: None,
    }
}

/// A variant with routing held to one deployment, or left to the router.
fn variant(held: bool) -> HarnessVariant {
    HarnessVariant {
        name: if held { "held" } else { "routed" }.into(),
        surface: VariantSurface::None,
        harness_revision: env!("CARGO_PKG_VERSION").into(),
        granted_capabilities: vec!["filesystem.read".into()],
        system_policy: None,
        disabled: if held {
            BTreeSet::from([Subsystem::DynamicRouting])
        } else {
            BTreeSet::new()
        },
        profiles: Vec::new(),
        policy: None,
    }
}

fn full() -> TraceAccess {
    TraceAccess::new(LOCAL_USER).at(TraceVisibility::Full)
}

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

fn lab_in(exports: &ExportDirectory, name: &str) -> Lab {
    Lab::open_in(
        exports.clone(),
        name,
        Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000)),
        Timing::Synthetic,
        Identifiers::Seeded(0x9),
    )
    .unwrap()
}

fn exports(dir: &Path) -> ExportDirectory {
    ExportDirectory::open(dir, ExportPurpose::UserRequested).unwrap()
}

fn routes(record: &EvalRunRecord) -> Vec<String> {
    match &record.model {
        ModelIdentity::Deployed { routes } => routes.iter().map(|r| r.deployment.clone()).collect(),
        other => panic!("not a live run: {other:?}"),
    }
}

fn routing(record: &EvalRunRecord) -> (SubsystemState, String) {
    let r = record
        .subsystems
        .iter()
        .find(|r| r.subsystem == Subsystem::DynamicRouting)
        .unwrap();
    (r.state, r.basis.clone())
}

// Held, a run takes the deployment it is held to whatever the router would
// prefer; routed, the router chooses. Each run names the routes it took by
// their configured names, and a configured scripted deployment's answers are
// pinned; the person's skill is never read.
#[test]
fn a_live_run_is_held_to_its_deployment_or_left_to_the_router() {
    let config = Config::new();
    config.two("plain answer", "better answer", "");
    let dir = crate::scratch::tempdir().unwrap();
    let exports = exports(dir.path());

    let held = lab_in(&exports, "held").live(config.models("plain"));
    let record = block_on(held.run(&case("plain"), &variant(true), &full(), "run")).unwrap();
    assert_eq!(routes(&record), ["plain"]);
    assert_eq!(
        routing(&record),
        (
            SubsystemState::Disabled,
            "held to deployment plain".to_owned()
        )
    );
    assert_eq!(record.run_mode, RunMode::LiveReenactment);
    let outputs = record
        .closure
        .entries
        .iter()
        .find(|e| e.dependency == Dependency::ModelOutputs)
        .unwrap();
    assert_eq!(outputs.closure, Closure::Pinned, "{}", outputs.basis);
    let records = held
        .store()
        .load(record.session_id, record.task_id)
        .unwrap();
    assert!(
        !records
            .events
            .iter()
            .any(|e| matches!(e.payload, DomainEvent::ExtensionInstalled(_))),
        "a lab reads no skill of the person's"
    );

    let routed = lab_in(&exports, "routed").live(config.models("plain"));
    let record = block_on(routed.run(&case("better"), &variant(false), &full(), "run")).unwrap();
    assert_eq!(routes(&record), ["better"], "the router chose the better");
    assert_eq!(routing(&record).0, SubsystemState::Enabled);
}

/// A loopback server speaking the Messages API, answering every request
/// with `text`, keeping how many it was sent.
async fn messages_server(text: &str) -> (String, Arc<Mutex<usize>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/v1/messages", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(0usize));
    let count = Arc::clone(&seen);
    let body = serde_json::json!({
        "id": "msg_live", "type": "message", "role": "assistant",
        "content": [{ "type": "text", "text": text }],
        "stop_reason": "end_turn",
        "usage": { "input_tokens": 10, "output_tokens": 1 }
    })
    .to_string();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            *count.lock().unwrap() += 1;
            let body = body.clone();
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut chunk = [0u8; 8192];
                loop {
                    let n = socket.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&raw);
                    if let Some(end) = text.find("\r\n\r\n") {
                        let length = text[..end]
                            .lines()
                            .find_map(|l| {
                                l.to_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(str::to_owned)
                            })
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        if raw.len() >= end + 4 + length {
                            break;
                        }
                    }
                }
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    (url, seen)
}

#[derive(Debug)]
struct Resolver;

impl CredentialResolver for Resolver {
    fn resolve(
        &self,
        _name: &str,
        _sources: &[CredentialSource],
    ) -> Result<oath_inference::credential::Secret, CredentialError> {
        Ok(oath_inference::credential::Secret::new(
            "sk-ant-live-test-0000".to_owned(),
        ))
    }
}

// A deployment answering over the network is live, and the run's closure says
// so; its key is the binding the person's credentials.toml declares, recorded
// in the lab's own store.
#[tokio::test(flavor = "multi_thread")]
async fn a_deployment_reached_over_the_network_makes_a_run_unpinned() {
    let config = Config::new();
    let (url, seen) = messages_server("networked answer").await;
    std::fs::write(
        config.dir.path().join("models.toml"),
        format!(
            "schema_version = 1\n[models.sonnet]\nfamily = \"claude\"\nversion = \"4.5\"\n\
             context_limit = 200000\noutput_limit = 4096\ntools = true\n\
             [deployments.direct]\nmodel = \"sonnet\"\nprovider = \"anthropic\"\n\
             provider_model = \"claude-sonnet-4-5\"\nendpoint = \"{url}\"\n\
             credential = \"work-key\"\n"
        ),
    )
    .unwrap();
    std::fs::write(
        config.dir.path().join("credentials.toml"),
        "schema_version = 1\n[credentials.work-key]\ndeployment = \"direct\"\nenvironment = \"K\"\n",
    )
    .unwrap();
    let dir = crate::scratch::tempdir().unwrap();
    let lab = lab_in(&exports(dir.path()), "networked")
        .live(config.models("direct"))
        .with_credential_resolver(Arc::new(Resolver));
    let record = lab
        .run(&case("networked"), &variant(true), &full(), "run")
        .await
        .unwrap();
    assert_eq!(*seen.lock().unwrap(), 1);
    assert_eq!(routes(&record), ["direct"]);
    let unpinned: Vec<Dependency> = record
        .closure
        .entries
        .iter()
        .filter(|e| e.closure == Closure::Unpinned)
        .map(|e| e.dependency)
        .collect();
    assert!(unpinned.contains(&Dependency::ModelOutputs), "{unpinned:?}");
    assert!(unpinned.contains(&Dependency::Network), "{unpinned:?}");
    assert_eq!(record.run_mode, RunMode::LiveReenactment);
    // On this host's network with no price: free, and told so.
    assert_eq!(lab.spent().unwrap(), Some(0));
}

fn plan<'a>(
    cases: &'a [EvalCase],
    baseline: HarnessVariant,
    candidate: HarnessVariant,
    ceiling: u64,
) -> ExperimentPlan<'a> {
    ExperimentPlan {
        baseline,
        candidate,
        hypothesis: None,
        search: cases,
        held_out: &[],
        repetitions: 2,
        seed: 3,
        ceiling_micros: Some(ceiling),
    }
}

const PRICED: &str = "pricing = { input = 1.0, output = 2.0 }\n";

// Before a live experiment starts, what it could spend is bounded from the
// deployments' prices and the cases' budgets, and one over the ceiling, or one
// that cannot be bounded, is refused.
#[test]
fn a_live_experiment_is_bounded_before_it_runs_and_refused_over_its_ceiling() {
    let config = Config::new();
    // Only `plain` is priced; `better`, scripted, is free.
    config.two("plain", "better", "");
    let models = std::fs::read_to_string(config.dir.path().join("models.toml")).unwrap();
    std::fs::write(
        config.dir.path().join("models.toml"),
        models.replace(
            "[deployments.plain]\nmodel = \"plain\"\nprovider = \"scripted\"\n",
            &format!("[deployments.plain]\nmodel = \"plain\"\nprovider = \"scripted\"\n{PRICED}"),
        ),
    )
    .unwrap();
    let dir = crate::scratch::tempdir().unwrap();
    let experiments =
        Experiments::new(exports(dir.path()), Timing::Synthetic).live(config.models("plain"));
    let cases = [case("plain")];
    let held = variant(true);
    let ablated = held.without(Subsystem::Memory, "held-without-memory");

    // Each arm of each pair may spend its case's budget, 1,000, twice over.
    let manifest = experiments
        .plan(&plan(&cases, held.clone(), ablated.clone(), 4_000))
        .unwrap();
    let live = manifest.evaluation.live.as_ref().unwrap();
    assert_eq!((live.bound_micros, live.ceiling_micros), (4_000, 4_000));
    assert_eq!(live.deployment, "plain");
    let refused = experiments.plan(&plan(&cases, held.clone(), ablated.clone(), 3_999));
    assert!(
        matches!(&refused, Err(EvalError::Case(why)) if why.contains("over the ceiling")),
        "{refused:?}"
    );

    // A case whose budgets bound nothing cannot run live.
    let mut unbounded = case("plain");
    unbounded.budgets = CaseBudgets::default();
    let unbounded = [unbounded];
    let refused = experiments.plan(&plan(&unbounded, held.clone(), ablated.clone(), 1_000_000));
    assert!(
        matches!(&refused, Err(EvalError::Case(why)) if why.contains("bound no cost")),
        "{refused:?}"
    );

    // A case requiring what the held deployment lacks is refused.
    let mut demanding = case("plain");
    demanding.requires.min_context_tokens = Some(1_000_000);
    let demanding = [demanding];
    let refused = experiments.plan(&plan(&demanding, held, ablated, 1_000_000));
    assert!(
        matches!(&refused, Err(EvalError::Case(why)) if why.contains("larger window")),
        "{refused:?}"
    );

    // A deployment beyond this host's network with no price cannot be
    // bounded at all, wherever the router might send a routed arm.
    config.two(
        "plain",
        "better",
        "[deployments.cloud]\nmodel = \"better\"\nprovider = \"anthropic\"\n\
         provider_model = \"x\"\nendpoint = \"https://api.example/v1/messages\"\n\
         credential = \"cloud-key\"\n",
    );
    let routed = variant(false);
    let ablated = routed.without(Subsystem::Memory, "routed-without-memory");
    let refused = experiments.plan(&plan(&cases, routed, ablated, 1_000_000));
    assert!(
        matches!(&refused, Err(EvalError::Case(why)) if why.contains("cannot be bounded")),
        "{refused:?}"
    );
}

// A live experiment holds both arms to one deployment, so the model is the same
// for each; switching dynamic routing off compares the router's choice with
// that one deployment, and the different routes are the intended change, not a
// confound.
#[test]
fn a_live_experiment_holds_its_arms_to_one_deployment_unless_routing_is_the_point() {
    let config = Config::new();
    config.two("answer", "answer", "");
    let dir = crate::scratch::tempdir().unwrap();
    let experiments =
        Experiments::new(exports(dir.path()), Timing::Synthetic).live(config.models("plain"));
    let cases = [case("answer")];

    let held = variant(true);
    let manifest = experiments
        .plan(&plan(
            &cases,
            held.clone(),
            held.without(Subsystem::Memory, "held-without-memory"),
            1_000_000,
        ))
        .unwrap();
    let report = block_on(experiments.run(&manifest, &cases, &full())).unwrap();
    assert_eq!(report.cases.len(), 1);
    let trials = experiments
        .exports()
        .index()
        .trials(manifest.id.as_str(), &BTreeSet::new())
        .unwrap();
    for trial in &trials {
        let id = oath_telemetry::eval::EvalRunId::from_digest(
            trial.run_id.strip_prefix("eval-run_").unwrap(),
        );
        let store = experiments
            .exports()
            .lab_store(&full(), &id)
            .unwrap()
            .unwrap();
        let record = experiments
            .exports()
            .open_run(&store, &full(), &id)
            .unwrap();
        assert_eq!(routes(&record), ["plain"], "{trial:?}");
    }

    let routed = variant(false);
    let manifest = experiments
        .plan(&plan(
            &cases,
            routed.clone(),
            routed.without(Subsystem::DynamicRouting, "held"),
            1_000_000,
        ))
        .unwrap();
    let report = block_on(experiments.run(&manifest, &cases, &full())).unwrap();
    assert_eq!(report.phases[0].not_comparable_pairs, 0);
    let trials = experiments
        .exports()
        .index()
        .trials(manifest.id.as_str(), &BTreeSet::new())
        .unwrap();
    let (b, c) = (&trials[0], &trials[1]);
    let open = |run: &str| {
        let id =
            oath_telemetry::eval::EvalRunId::from_digest(run.strip_prefix("eval-run_").unwrap());
        let store = experiments
            .exports()
            .lab_store(&full(), &id)
            .unwrap()
            .unwrap();
        (
            experiments
                .exports()
                .open_run(&store, &full(), &id)
                .unwrap(),
            store,
            id,
        )
    };
    let ((br, bs, bi), (cr, cs, ci)) = (open(&b.run_id), open(&c.run_id));
    let (baseline, candidate) = if b.arm == oath_core::eval::TrialArm::Baseline {
        ((br, bs, bi), (cr, cs, ci))
    } else {
        ((cr, cs, ci), (br, bs, bi))
    };
    assert_eq!(routes(&baseline.0), ["better"]);
    assert_eq!(routes(&candidate.0), ["plain"]);
    let comparison = experiments
        .exports()
        .compare_in(
            &baseline.1,
            &candidate.1,
            &full(),
            &baseline.2,
            &candidate.2,
        )
        .unwrap();
    let model = comparison
        .comparability
        .checks
        .iter()
        .find(|c| c.dimension == "model")
        .unwrap();
    assert_eq!(model.effect, oath_telemetry::compare::CheckEffect::Intended);
}

// A routed run's choice is weighed against each other route its router found
// eligible, each run again held to it, utility scored by quality, cost and
// latency; the router's preference for the better-configured model, which
// answered wrongly, is a regret.
#[test]
fn regret_weighs_a_routers_choice_against_each_other_eligible_route() {
    let config = Config::new();
    config.two("right", "wrong", "");
    let dir = crate::scratch::tempdir().unwrap();
    let exports = exports(dir.path());
    let lab = lab_in(&exports, "routed").live(config.models("plain"));
    let record = block_on(lab.run(&case("right"), &variant(false), &full(), "run")).unwrap();
    assert_eq!(routes(&record), ["better"]);

    let experiments =
        Experiments::new(exports.clone(), Timing::Synthetic).live(config.models("plain"));
    let regret = block_on(experiments.regret(&record.id, &full(), 1_000_000)).unwrap();
    assert_eq!(regret.selected, "better");
    assert_eq!(regret.routes.len(), 2);
    assert_eq!(regret.routes[1].outcome.deployment, "plain");
    assert_eq!(regret.routes[0].outcome.quality_ppm, Some(500_000));
    assert_eq!(regret.routes[1].outcome.quality_ppm, Some(1_000_000));
    assert_eq!(regret.best.as_deref(), Some("plain"));
    assert_eq!(regret.regret_ppm, Some(500_000));

    let indexed = exports.index().regrets(Some(record.id.as_str())).unwrap();
    assert_eq!(indexed.len(), 1);
    assert_eq!(indexed[0].regret_ppm, Some(500_000));
    let runs = exports.index().regret_runs(&indexed[0].regret_id).unwrap();
    assert_eq!(runs.len(), 1);
    assert_eq!(
        exports.load_regret(&regret.id).unwrap().regret_ppm,
        Some(500_000)
    );

    // A held run's router chose nothing; a sealed run has no route to weigh.
    let held = lab_in(&exports, "held").live(config.models("plain"));
    let held = block_on(held.run(&case("right"), &variant(true), &full(), "run")).unwrap();
    assert!(matches!(
        block_on(experiments.regret(&held.id, &full(), 1_000_000)),
        Err(EvalError::Case(_))
    ));
    let sealed = lab_in(&exports, "sealed");
    let sealed = block_on(sealed.run(&case("replayed"), &variant(true), &full(), "run")).unwrap();
    assert!(matches!(
        block_on(experiments.regret(&sealed.id, &full(), 1_000_000)),
        Err(EvalError::Case(_))
    ));
}

// A live judge is asked on the deployment the person named, in a store of its
// own, and its answer decides the oracle; a configured scripted judge is
// pinned.
#[test]
fn a_live_judge_is_asked_on_its_deployment_in_a_store_of_its_own() {
    let config = Config::new();
    config.two(r#"{"verdict": "PASS"}"#, "unused", "");
    let dir = crate::scratch::tempdir().unwrap();
    let judge = LiveJudge::open(&dir.path().join("judge"), &config.models("plain"), None).unwrap();
    assert_eq!(judge.call_bound(), 0, "a scripted judge costs nothing");
    let judge = Arc::new(judge);
    let mut c = case("replayed");
    c.oracles.push(Oracle::ModelJudge {
        dimension: "clarity".into(),
        rubric: "Is the answer clear?".into(),
    });
    let lab = lab_in(&exports(&dir.path().join("eval")), "judged")
        .with_judge(Arc::clone(&judge) as Arc<dyn Judge>);
    let record = block_on(lab.run(&c, &variant(true), &full(), "run")).unwrap();
    let judged = record
        .oracle_results
        .iter()
        .find(|r| matches!(r.oracle, Oracle::ModelJudge { .. }))
        .unwrap();
    assert_eq!(judged.verdict, Verdict::Pass);
    let entry = record
        .closure
        .entries
        .iter()
        .find(|e| e.dependency == Dependency::JudgeOutputs)
        .unwrap();
    assert_eq!(entry.closure, Closure::Pinned, "{}", entry.basis);
    assert_eq!(judge.spent().unwrap(), Some(0));
    assert!(dir.path().join("judge/state.db").exists());
}

// Privacy dominates. A lab holds to the person's routing policy, so a route
// their policy excludes is never eligible, and regret never runs a case there.
#[test]
fn a_route_the_persons_policy_excludes_is_never_sampled() {
    let config = Config::new();
    config.two(
        "right",
        "wrong",
        "[deployments.cloud]\nmodel = \"better\"\nprovider = \"anthropic\"\n\
         provider_model = \"x\"\nendpoint = \"https://api.example/v1/messages\"\n\
         credential = \"cloud-key\"\npricing = { input = 1.0, output = 1.0 }\n",
    );
    std::fs::write(
        config.dir.path().join("credentials.toml"),
        "schema_version = 1\n[credentials.cloud-key]\ndeployment = \"cloud\"\nenvironment = \"K\"\n",
    )
    .unwrap();
    let policies = config.dir.path().join("policies");
    std::fs::create_dir_all(&policies).unwrap();
    std::fs::write(
        policies.join("private.toml"),
        "schema_version = 1\n[[rule]]\neffect = \"deny\"\nsetting = \"inference.routing.cloud\"\n",
    )
    .unwrap();
    let mut models = config.models("plain");
    models.policy = PolicyDirectories {
        system: None,
        user: Some(policies),
        project: false,
    };

    let dir = crate::scratch::tempdir().unwrap();
    let exports = exports(dir.path());
    let lab = lab_in(&exports, "private")
        .live(models.clone())
        .with_credential_resolver(Arc::new(Resolver));
    let record = block_on(lab.run(&case("right"), &variant(false), &full(), "run")).unwrap();
    assert_eq!(routes(&record), ["better"]);

    let experiments = Experiments::new(exports, Timing::Synthetic)
        .live(models)
        .with_credential_resolver(Arc::new(Resolver));
    let regret = block_on(experiments.regret(&record.id, &full(), 1_000_000)).unwrap();
    let ran: Vec<&str> = regret
        .routes
        .iter()
        .map(|r| r.outcome.deployment.as_str())
        .collect();
    assert_eq!(
        ran,
        ["better", "plain"],
        "the cloud route was never eligible"
    );
}

// A priced judge's spend is entered in the evaluation spending ledger under the
// experiment it judged, as `JUDGING`, which is where a later phase starts its
// count from, and which the person's monthly evaluation budget does not sum.
#[test]
fn a_judges_spend_is_kept_under_the_experiment_it_judged() {
    let config = Config::new();
    config.two(r#"{"verdict": "PASS"}"#, "answer", "");
    let models = std::fs::read_to_string(config.dir.path().join("models.toml")).unwrap();
    std::fs::write(
        config.dir.path().join("models.toml"),
        models.replace(
            "[deployments.plain]\nmodel = \"plain\"\nprovider = \"scripted\"\n",
            &format!("[deployments.plain]\nmodel = \"plain\"\nprovider = \"scripted\"\n{PRICED}"),
        ),
    )
    .unwrap();
    // One answer for each judgement: two repetitions of two arms.
    std::fs::write(
        config.dir.path().join("plain.json"),
        serde_json::json!({ "turns": vec![answer(r#"{"verdict": "PASS"}"#); 4] }).to_string(),
    )
    .unwrap();
    let dir = crate::scratch::tempdir().unwrap();
    let judge = Arc::new(
        LiveJudge::open(
            &dir.path().join("eval/judges/plain"),
            &config.models("plain"),
            None,
        )
        .unwrap(),
    );
    assert!(judge.call_bound() > 0, "a priced judge is bounded");
    let experiments = Experiments::new(exports(&dir.path().join("eval")), Timing::Synthetic)
        .live(config.models("better"))
        .with_judge(Arc::clone(&judge) as Arc<dyn Judge>);
    let mut judged = case("answer");
    judged.oracles.push(Oracle::ModelJudge {
        dimension: "clarity".into(),
        rubric: "Is the answer clear?".into(),
    });
    let cases = [judged];
    let held = variant(true);
    let manifest = experiments
        .plan(&plan(
            &cases,
            held.clone(),
            held.without(Subsystem::Memory, "held-without-memory"),
            10_000_000,
        ))
        .unwrap();
    block_on(experiments.run(&manifest, &cases, &full())).unwrap();

    let spent = judge.spent().unwrap().unwrap();
    assert!(spent > 0, "the priced judge was asked and charged");
    let index = experiments.exports().index();
    assert_eq!(
        index
            .spent_on(oath_core::eval::SpendPurpose::Judging, manifest.id.as_str())
            .unwrap(),
        spent
    );
    assert_eq!(
        index.evaluation_spent_since(Timestamp::UNIX_EPOCH).unwrap(),
        0,
        "the monthly evaluation budget does not count it"
    );

    // The judge's store holds the prompts and answers it judged, and is
    // forgotten as a lab is; what it spent stays in the ledger.
    drop(experiments);
    drop(judge);
    let exports = exports(&dir.path().join("eval"));
    exports.forget_lab("judges/plain").unwrap();
    assert!(!dir.path().join("eval/judges/plain").exists());
    assert_eq!(
        exports
            .index()
            .spent_on(oath_core::eval::SpendPurpose::Judging, manifest.id.as_str())
            .unwrap(),
        spent
    );
}

/// How `plain`'s second call ends, after its first reads a file.
#[derive(Clone, Copy)]
enum Second {
    /// Its answer is lost mid-stream: billed perhaps anything up to what it
    /// was admitted.
    Lost,
    /// Its script has run out, so it is refused before anything is sent.
    NeverSent,
}

/// `plain` priced, reading a file, and then its second call ending as
/// `second` says, reporting no cost either way.
fn priced_plain_whose_second_call(config: &Config, second: Second) {
    config.two("right", "wrong", "");
    let models = std::fs::read_to_string(config.dir.path().join("models.toml")).unwrap();
    std::fs::write(
        config.dir.path().join("models.toml"),
        models.replace(
            "[deployments.plain]\nmodel = \"plain\"\nprovider = \"scripted\"\n",
            &format!("[deployments.plain]\nmodel = \"plain\"\nprovider = \"scripted\"\n{PRICED}"),
        ),
    )
    .unwrap();
    let mut turns = vec![serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "inspect.file",
                    "arguments": r#"{"path":"README.md"}"# }]
    })];
    if let Second::Lost = second {
        turns.push(serde_json::json!({
            "kind": "FAIL", "class": "NETWORK",
            "message": "the response could not be read", "billed": "UNKNOWN"
        }));
    }
    std::fs::write(
        config.dir.path().join("plain.json"),
        serde_json::json!({ "turns": turns }).to_string(),
    )
    .unwrap();
}

/// `case` bounded by tokens alone, with room for both of `plain`'s calls: its
/// turn has no cost limit.
fn bounded_by_tokens_alone(mut case: EvalCase) -> EvalCase {
    case.budgets.max_cost_micros = None;
    case.budgets.max_input_tokens = Some(100_000);
    case.budgets.max_output_tokens = Some(4_000);
    case
}

/// What `events` cost, each call as its completion says it was billed: what it
/// reported, or, billed at most what it was admitted, that; and how many were
/// billed so.
fn as_billed(events: &[oath_core::event::EventEnvelope]) -> (u64, usize) {
    use oath_core::inference::Billing;
    let mut admitted = std::collections::HashMap::new();
    let (mut cost, mut bounded) = (0, 0);
    for event in events {
        match &event.payload {
            DomainEvent::InferenceInvocationStarted(s) => {
                admitted.insert(s.invocation_id, s.admitted.expect("recorded as it starts"));
            }
            DomainEvent::InferenceInvocationCompleted(c) => match c.billing {
                Some(Billing::AtMost) => {
                    bounded += 1;
                    cost += admitted[&c.invocation_id]
                        .cost_micros
                        .expect("a priced call's bound");
                }
                Some(Billing::Reported | Billing::NotSent) => {
                    cost += c.usage.cost_micros.unwrap_or(0);
                }
                None => panic!("every completion is billed: {c:?}"),
            },
            _ => {}
        }
    }
    (cost, bounded)
}

/// The lab `name` under `dir` as one written before a call's admission and
/// billing were recorded: both taken from every start and completion.
fn as_written_before_billing(dir: &Path, name: &str) {
    let db = rusqlite::Connection::open(dir.join("labs").join(name).join("state.db")).unwrap();
    db.execute(
        "UPDATE events SET payload = json_remove(payload, '$.billing')
         WHERE type = 'inference.invocation.completed'",
        [],
    )
    .unwrap();
    db.execute(
        "UPDATE events SET payload = json_remove(payload, '$.admitted')
         WHERE type = 'inference.invocation.started'",
        [],
    )
    .unwrap();
}

// A call whose answer was lost reports no cost though its provider may have
// billed it, and is counted at the most it was admitted, as its turn's budget
// charged it: a lab's spend is then a bound, kept under a ceiling, and tighter
// than what the turn's cost limit had left.
#[test]
fn a_call_whose_answer_was_lost_is_counted_at_the_most_it_was_admitted() {
    let config = Config::new();
    priced_plain_whose_second_call(&config, Second::Lost);
    let dir = crate::scratch::tempdir().unwrap();
    let lab = lab_in(&exports(dir.path()), "held").live(config.models("plain"));
    let mut roomy = case("right");
    roomy.budgets.max_cost_micros = Some(100_000);
    let record = block_on(lab.run(&roomy, &variant(true), &full(), "run")).unwrap();
    let events = lab
        .store()
        .load(record.session_id, record.task_id)
        .unwrap()
        .events;
    let (cost, bounded) = as_billed(&events);
    assert!(bounded >= 1, "the lost call is billed at most its bound");
    assert_eq!(lab.spent().unwrap(), Some(cost));
    assert!(cost < 100_000, "{cost}: not the turn's whole limit");
}

// A call refused before it was sent was billed nothing, and is counted so, as
// what it cost: no bound stands in for it.
#[test]
fn a_call_never_sent_is_counted_at_nothing() {
    let config = Config::new();
    priced_plain_whose_second_call(&config, Second::NeverSent);
    let dir = crate::scratch::tempdir().unwrap();
    let lab = lab_in(&exports(dir.path()), "held").live(config.models("plain"));
    let unbounded = bounded_by_tokens_alone(case("right"));
    let record = block_on(lab.run(&unbounded, &variant(true), &full(), "run")).unwrap();
    let events = lab
        .store()
        .load(record.session_id, record.task_id)
        .unwrap()
        .events;
    let (cost, bounded) = as_billed(&events);
    assert_eq!(bounded, 0);
    assert!(cost > 0, "the first call cost something");
    assert_eq!(lab.spent().unwrap(), Some(cost));
}

// A call lost on a route the bound counts free, here a scripted one with no
// price, cost nothing whatever it was admitted, and is counted so, told,
// though the lab also ran a priced route: its spend is still told.
#[test]
fn a_call_lost_on_a_free_route_is_counted_at_nothing_beside_a_priced_one() {
    let config = Config::new();
    priced_plain_whose_second_call(&config, Second::NeverSent);
    std::fs::write(
        config.dir.path().join("plain.json"),
        serde_json::json!({ "turns": [{
            "kind": "RESPOND", "items": [{ "kind": "ASSISTANT_TEXT", "text": "right" }]
        }] })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        config.dir.path().join("better.json"),
        serde_json::json!({ "turns": [
            { "kind": "FAIL", "class": "NETWORK",
              "message": "the response could not be read", "billed": "UNKNOWN" },
            { "kind": "RESPOND", "items": [{ "kind": "ASSISTANT_TEXT", "text": "right" }] }
        ] })
        .to_string(),
    )
    .unwrap();
    let dir = crate::scratch::tempdir().unwrap();
    let lab = lab_in(&exports(dir.path()), "both").live(config.models("plain"));
    let mut roomy = case("right");
    roomy.budgets.max_cost_micros = Some(100_000);
    let priced = block_on(lab.run(&roomy, &variant(true), &full(), "run")).unwrap();
    assert_eq!(routes(&priced), ["plain"]);
    let free = block_on(lab.run(&roomy, &variant(false), &full(), "rerun")).unwrap();
    assert!(
        routes(&free).contains(&"better".to_owned()),
        "{:?}",
        routes(&free)
    );
    let mut told = 0;
    let mut lost = 0;
    for record in [&priced, &free] {
        for event in lab
            .store()
            .load(record.session_id, record.task_id)
            .unwrap()
            .events
        {
            if let DomainEvent::InferenceInvocationCompleted(c) = &event.payload {
                match c.billing {
                    Some(oath_core::inference::Billing::AtMost) => lost += 1,
                    _ => told += c.usage.cost_micros.unwrap_or(0),
                }
            }
        }
    }
    assert_eq!(lost, 1, "better's first call was lost");
    assert!(told > 0, "plain's call cost something");
    assert_eq!(lab.spent().unwrap(), Some(told));
}

// A call recorded before billing was, which reported no cost, is counted at
// what its turn's cost limit had left after the turn's calls before it, the
// most the turn admitted it to cost, whether it was sent or not, since its
// record does not say; and, in a turn with no cost limit, nothing bounds it, so
// the spend cannot be told.
#[test]
fn a_call_recorded_before_billing_was_is_counted_at_what_its_turns_cost_limit_had_left() {
    let config = Config::new();
    priced_plain_whose_second_call(&config, Second::NeverSent);
    let dir = crate::scratch::tempdir().unwrap();
    let lab = lab_in(&exports(dir.path()), "held").live(config.models("plain"));
    let mut roomy = case("right");
    roomy.budgets.max_cost_micros = Some(100_000);
    block_on(lab.run(&roomy, &variant(true), &full(), "run")).unwrap();
    as_written_before_billing(dir.path(), "held");
    assert_eq!(
        lab.spent().unwrap(),
        Some(100_000),
        "the lost call counted at what the limit had left"
    );

    // The same case without a cost limit, so in exports of its own.
    let other = crate::scratch::tempdir().unwrap();
    let unlimited = lab_in(&exports(other.path()), "held").live(config.models("plain"));
    block_on(unlimited.run(
        &bounded_by_tokens_alone(case("right")),
        &variant(true),
        &full(),
        "run",
    ))
    .unwrap();
    as_written_before_billing(other.path(), "held");
    assert_eq!(unlimited.spent().unwrap(), None);
}

// An experiment whose trial lost a call goes on, the call counted at the most it
// was admitted, though the trial's turn has no cost limit.
#[test]
fn an_experiment_goes_on_when_a_trials_answer_was_lost() {
    let config = Config::new();
    priced_plain_whose_second_call(&config, Second::Lost);
    let dir = crate::scratch::tempdir().unwrap();
    let experiments =
        Experiments::new(exports(dir.path()), Timing::Synthetic).live(config.models("plain"));
    let cases = [bounded_by_tokens_alone(case("right"))];
    let held = variant(true);
    let manifest = experiments
        .plan(&plan(
            &cases,
            held.clone(),
            held.without(Subsystem::Memory, "held-without-memory"),
            10_000_000,
        ))
        .unwrap();
    let ran = block_on(experiments.run(&manifest, &cases, &full()));
    assert!(ran.is_ok(), "{ran:?}");
}

// A rerun that lost a call is kept to regret's ceiling by the most it was
// admitted, and its route measured as one whose cost cannot be told, never by
// that bound, which would pass for what it cost and skew every route's cost
// against it.
#[test]
fn regret_goes_on_past_a_lost_call_and_never_measures_a_route_by_its_bound() {
    let config = Config::new();
    priced_plain_whose_second_call(&config, Second::Lost);
    let dir = crate::scratch::tempdir().unwrap();
    let exports = exports(dir.path());
    let lab = lab_in(&exports, "routed").live(config.models("plain"));
    let unlimited = bounded_by_tokens_alone(case("right"));
    let record = block_on(lab.run(&unlimited, &variant(false), &full(), "run")).unwrap();
    assert_eq!(routes(&record), ["better"]);

    let experiments =
        Experiments::new(exports.clone(), Timing::Synthetic).live(config.models("plain"));
    let regret = block_on(experiments.regret(&record.id, &full(), 1_000_000)).unwrap();
    let cost_of = |deployment: &str| {
        regret
            .routes
            .iter()
            .find(|r| r.outcome.deployment == deployment)
            .unwrap_or_else(|| panic!("no route {deployment}: {:?}", regret.routes))
            .outcome
            .cost_micros
    };
    assert_eq!(cost_of("plain"), None, "a bound is not what the route cost");
    assert_eq!(cost_of("better"), Some(0), "the free route's cost is told");
}
