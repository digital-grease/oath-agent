//! Every migration is pinned to the checksum a store records when it applies
//! it.
//!
//! A store records each migration's checksum, of its whole text with its
//! comments, and a build whose migration of a version a store has applied
//! differs from it, by as much as a comment, is refused that store as one
//! migrated by a different build. Every store that applied it, the person's
//! own and each copy taken before a migration, would then open only under the
//! build that wrote it. So a migration a store may have applied does not
//! change: a change to the schema is a new migration, and a new migration adds
//! its line here. The lines are each migration's text as this repository holds
//! it; a store migrated by a build made before that text last changed, a
//! comment included, recorded another checksum, and this build refuses it
//! until its checksums are recorded again. A failure prints the lines as this
//! build records them.

use oath_store::migration::{self, Schema};

/// The operational store's migrations: version, name, checksum.
#[rustfmt::skip]
const OPERATIONAL: &[(i64, &str, &str)] = &[
    (1, "initial_schema", "3476fc39da116bd2153e06e26f3ef613c227b741449022ef8862c2d4507f10be"),
    (2, "structured_output_contract", "7788fb06af145ef747429a45b31506888f9a8438b7eae587b2e648c66d055328"),
    (3, "capability_policy_approval_trust", "3ac94d6b5b4951d163ad6b67c99a7a31ea4a525ddb41bd6561994a44dd6ca1ce"),
    (4, "policy_rule_approved_by", "c11073019fc0fda90ae9094081a45eca935df42c5724b770aca9673becc2a97c"),
    (5, "task_constraints", "b24d0dd2cfd815bf4c1e6575ba7fe87e498abd3282e4e5eca8b263e8525d6935"),
    (6, "manifest_candidate_coverage", "0d27c5ffcc81f11962617627ec62c34008de78939b5d095de98f7d1acc9f38e4"),
    (7, "artifact_content_state_and_invocation_lineage", "6edbb197987f9923d64a6491659ff99da8e252350a0586d3f53c0d78c574a8b0"),
    (8, "sandboxes_and_processes", "d1600e6ecaa1556e0ea70b3714b9a5d066a8264004071920de8a7856c94e41ea"),
    (9, "policy_settings_and_deliverables", "a3479bb0e45daa6e9b3b7744836f6073d34a7c9b939839c4b0d6c85c8530a6aa"),
    (10, "workspaces_changesets_and_file_rules", "0104263e4c1fd71ad619d6a99c42d13c525c9232c597b6f243e3c5127594c900"),
    (11, "publish_backup_modes", "65a366682dceb46913ed26182dace1ca0f946a0e0e94d3906182ee3cdb49b77a"),
    (12, "approval_expiry", "4edf49f6b8b2a97141bfc7bb4b68c76554036502d2197d3f21d8a13a9e345866"),
    (13, "python_kernels_and_snapshots", "c9f973e47d482a8fedd08d54b0754a7c5be1bb12eddf2042494314e92296f283"),
    (14, "memory_and_host_workloads", "2584145a0792206f598d9ed5d3c9da622e911c46d484c2ac3512e012bb0b052b"),
    (15, "context_checkpoints", "3530ad748fa136a001439d11dab7c7011e6c00ade38f68a8d706ca8af9bd116b"),
    (16, "child_agents", "d1762b580680c5f6d2a88b221b766878a3dcd136e2e11cb62b2ad754940d57d2"),
    (17, "orchestration", "b7c146b4a2ff4ac088ff8819aadc2947e535b043521a2514821fa99cd33a2ffc"),
    (18, "agent_message_bounds", "d08f60897319266186dbf6f223a94ba0ca043a4d51b054646977ec14ca15b5bf"),
    (19, "extensions", "ea18762323e035c466968b5903e701bc31958618cce357566e48dc1eb64b92fc"),
    (20, "integration_names", "5aabfce8712779cfdcc462c3a98bcea6b33f4c4e84647183e2955e2d5bbe6292"),
    (21, "routing", "1cd0a870450001d7c8bafd6401f40400a08196b4a9a016e7db7948df05161ead"),
    (22, "provider_model", "2da17e09faa56d9c2aa5a87252d3563c3eefb69776e1554c09be203ef7d64d65"),
    (23, "operation_recovery", "41aecfd9862433469f18f396f27baca46dd8cd1ac2ebdde12030177657cff604"),
    (24, "restart_links", "38fbe440681164fbf272878887bcf67884640e0c9b11f0da0fbda768beecd594"),
    (25, "held_grants", "377aa4245106739201e0e358b479c5a112cab1435e7a80330fe9cf0d777b0328"),
    (26, "runtime_plugins", "8c0af3a60711d3b14ca9f008200327f18d2491878bfb8a23ec2f33bbd6682719"),
    (27, "plugin_processes", "658e414b90f770e0b490ec555b00c91929dbe56ad94cf99eadb620fd867a6755"),
    (28, "approval_resolved_via", "4c3012a8d600607ac200002e2a0ed49c02895b5e242c95a7076cac81eb2f41ee"),
    (29, "remote_agents", "422661fe3e6922dd4fb6c56bd2b27f1704cf403f2399cedefe4bdb560669cc21"),
    (30, "remote_tasks", "d954d60dd1e234606471f954b769ad39f1bc3f3a05f6b91c717e53b0cca67813"),
    (31, "profile_instructions", "dffda2b1e9d19eb98aba3ee6728229cd3eb5a27744062ee58224acccc2228d0e"),
    (32, "chatgpt_plans", "db2b49e9e306a4eb4d162f711d148b6b0ff70cfa2a3e47b5c54a94354e3510c9"),
    (33, "session_lifecycle", "cf90d07bf5d826c61ad45d070130a9640e5b67f1ea2ba9c746eb0ae20646024a"),
    (34, "python_sdk_and_kernel", "00564e428ce641722c82a8035563b44c5701f596234353b716511fe778d61cac"),
    (35, "sandbox_completion", "7d8e2716aaa3540a27ae49f01a8a4cb0f9e86c72fc97967c1bb3d1975917d251"),
    (36, "stand_in_injection", "ad51631ded2642bbad98b8fc49104ab28d15ccbc5b1f70c138c37f4cf97439e9"),
    (37, "kernel_environments", "fd6fa4fa2e259c69c7538414eb9d5a9547438364f096b5b25ab5a1c1faa38a08"),
    (38, "extensions_and_mcp", "731b017ed36fc9a614c82c54e56a22b90697c1f851e22bc9f905feceec2748ca"),
    (39, "private_data_taint", "040f4f68c241be6c51b2d67774b9009c7b5de961d869c3ea0f058387657ea9c3"),
    (40, "owners_review", "527a2deafa379d552412a05976bdc3bd3a864409cc4d2f31e6a2c8b8517dc894"),
    (41, "hardening", "14d9640b45de284619dee7f646c65b707128422a9cab25ca55506f9dd3680184"),
    (42, "tool_acceptance", "43d8087893230da06d692974d430fc474e1f0b221ad813c0b11470ed4108c383"),
    (43, "project_programs", "a5bd033b4784db29af954ecbb8023ae8ab99b3a12fc909db1301fdd7b30f6ba5"),
    (44, "restore_points", "646c272b5cc1179002d09ad1bd2c2bb36030f5717554887a086680a5ced29883"),
    (45, "usage_readiness", "f4e9061f3e02b45900dc0674b561f36720f2089f7a0742b12f42ec06fbb7c83d"),
    (46, "reasoning", "00dc3679616520fb3f88558ec94cff92dd28b6d9b6addb2074420f356e8f5226"),
    (47, "reasoning_carried", "31e365d88593ee02d28a1ed6dedd8ca59b78c787ed360737bac12c45ac5cbe3e"),
    (48, "turn_allocations", "f7e18a094dd1a6eef30d6d08e830444324f36d108067b824a3fbba5a8db6bc29"),
    (49, "verification_evidence", "2311e300ea193b10d70e3802e389fc61cfb727dca99043b16ada9a0fd42b5d0a"),
    (50, "invocation_billing", "1a4dbbd9c8e014ca95dd55103c350cf2096678f1f13ab55a29904e193550b83d"),
    (51, "cloud_identity", "f1d5766a43878fb20ac42d37ec49269e26dde9017a14e9dfc54b7de570d9b95b"),
    (52, "program_agents", "9d98bb28172d4cba8b94b8e4dbce29e44bd3125b8a2d6222a3b1604bf95bd782"),
    (53, "billing_failures", "c84c8f6a21c282f3d13b102826a36c12443d7708eba8381df667baff4766ec03"),
    (54, "continued_answers", "05d1ed1e9da8919bb15ad2ca7f677468cd178f955e172bbd47a1d59928815bca"),
    (55, "google_deployments", "3ebeaf735947c23833b62c805997a1bfdffe0965aea60866196491e4d3f84cf5"),
    (56, "speed", "171d7b731e154aadcd0871e6df7fbe96b48a420ab8ddc541dfcee5c48425e511"),
    (57, "ways_in", "e7d633d54fd4079c2402ded99439dd07f5fa9b2a16152a82735ac11d7bb2f5d7"),
    (58, "said_to_a_turn", "a052412ba4ca4e0babb09f2bc5172a7fa011f505c27693e8822d6923675d7b84"),
    (59, "browsers", "30fd332d826cd03e11e8a5bc8545552c948b7e5afd7019e2aceff30cec7a7bdc"),
    (60, "signed_in_sites", "de5e4837a9ccbced5fe1ab698ecd5187da9eca08bfef95ce30201797df763019"),
    (61, "shown_by_yes", "faaafa19c1e5bdfd9b54f35383ed3d52a04fb7845b9b94aebba7c50f926ebbaf"),
    (62, "setting_proposals", "1317b6791b9fdeb42188112029c3206e6536dd0650f7f1c17f1ac99408c353e1"),
    (63, "editor_servers", "7e4c806d623e24510cd8f418e4535e95cc6feb938ff1ba7f2bb18f45c6c339f6"),
    (64, "asked_changes", "fcdee09fbbf73b6ab04e5e197d9bafba52ead28f3ef57dc96d2bec530289fc73"),
    (65, "session_titles", "14fe8131880dd0a3bebd5cb910cbf27aa55f6623d846d2f9f8330a35bcbf4939"),
    (66, "stopped_by_person", "2f1c7716fd475f35eed0018d8c4393c055208124983d5434eb49fa20d0c0fd2f"),
];

/// The evaluation store's migrations: version, name, checksum.
#[rustfmt::skip]
const EVALUATION: &[(i64, &str, &str)] = &[
    (1, "evaluation_store", "2b265b609dfd632fbed2fd48b9825ab1540b7d1dae7606cb869c388e079db8d8"),
    (2, "labs_and_rubric_scores", "5a66bb7e1f31e2bf6588b1c5d5081c34cbbbe3bec60a82d1a13abbf8aef56cbb"),
    (3, "experiments", "751177c36fcc1d0676943a43427375c3f4d36cfdca7ce6379693e17879a0e66c"),
    (4, "routing_regret", "5706e9d1bb1df86db4a4a4ea23ec80e6eff371ff33fe9e9c5aa4e11727863c8d"),
    (5, "benchmarks", "7ab809e9b5a8b4671e909c148e035ac54e9a80517e44e8714b8c1acbe2c66836"),
    (6, "profile_surface", "34ed7c9d3e2e55a76bf2391dd48d9cc1f90044ef323e896f78aeb0995c8608f5"),
    (7, "harness_policy", "c03aaeb9e798a7bda15f47691381a5b303deafdf332f6246cd8cb938d3284110"),
    (8, "mining", "c83447f072c8d25038d87a5c79ea6538ce268cb561a879c7b790d55826084e04"),
    (9, "proposals", "658f3854a22fcf236c8320ad5b5ebafc09d34d235b7dd4f10021ca82e6ceab0b"),
    (10, "forgetting_a_session", "a32b8a8ff90720d08c4920cd2eb56366f0a03c5f7c8d177fd1db82731e13d002"),
    (11, "restore_point_benchmark", "c8f1d680e59b68ee1b312c0c680f7114d80cb575679d0d4256d1d9f7b97fa560"),
    (12, "usage_readiness", "e568fe422bceb991072ff3d9911c337a2e930a756750b852f8de191c4930dde3"),
];

/// Each migration of `schema` as a store applying all of them records it.
fn recorded(schema: Schema) -> Vec<(i64, String, String)> {
    let connection = rusqlite::Connection::open_in_memory().unwrap();
    connection
        .pragma_update(None, "foreign_keys", "ON")
        .unwrap();
    migration::apply_schema_through(&connection, schema, i64::MAX).unwrap();
    let mut statement = connection
        .prepare("SELECT version, name, checksum FROM schema_migrations ORDER BY version")
        .unwrap();
    statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

fn line((version, name, checksum): &(i64, String, String)) -> String {
    format!("    ({version}, \"{name}\", \"{checksum}\"),")
}

/// Every pinned migration is recorded as it was pinned, and every recorded
/// one is pinned.
fn holds_to(schema: Schema, pins: &[(i64, &str, &str)]) {
    let recorded = recorded(schema);
    let mut changed = Vec::new();
    for &(version, name, checksum) in pins {
        match recorded.iter().find(|(v, _, _)| *v == version) {
            Some((_, n, c)) if n == name && c == checksum => {}
            Some(now) => changed.push(format!(
                "migration {version} {name} was {checksum}, and is now\n{}",
                line(now)
            )),
            None => changed.push(format!("migration {version} {name} is gone")),
        }
    }
    assert!(
        changed.is_empty(),
        "{schema:?}: a migration a store may have applied changed, which every such \
         store refuses; restore it as it was and make the change a new migration.\n{}",
        changed.join("\n")
    );
    let unpinned: Vec<String> = recorded
        .iter()
        .filter(|(v, _, _)| !pins.iter().any(|(p, _, _)| p == v))
        .map(line)
        .collect();
    assert!(
        unpinned.is_empty(),
        "{schema:?}: a migration is not pinned; add its line once it is final:\n{}",
        unpinned.join("\n")
    );
}

// A store's migration, once applied, is never edited, a comment included:
// every store that applied it would be refused by the build that changed it.
#[test]
fn no_operational_migration_changes_once_a_store_may_have_applied_it() {
    holds_to(Schema::Operational, OPERATIONAL);
}

// The evaluation store's migrations are held alike.
#[test]
fn no_evaluation_migration_changes_once_a_store_may_have_applied_it() {
    holds_to(Schema::Evaluation, EVALUATION);
}
