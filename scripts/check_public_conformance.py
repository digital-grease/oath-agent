#!/usr/bin/env python3
"""Check the implementation against the parts of its contract that are public.

The full conformance check compares the code with the design suite in
`docs/`, which is kept out of the repository with the check itself, so a
checkout without it, public CI's among them, could check nothing. Some of what it held never
needed `docs/`: a table in the code against the same table in `guide/`, a
domain enum against its wire twin, a criterion map against the tests it names.
Those checks are here, and run wherever the repository is: the full check runs
them first, then its own.

Every check reads tracked files alone, through a `Tree`, and names the edits
that must break it. `--self-test` applies each edit to an in-memory copy of
the file and fails unless its check then fails, so a check that could no
longer fail, and an edit whose text has gone from its file, are both seen.

    python3 scripts/check_public_conformance.py              # the checks
    python3 scripts/check_public_conformance.py --self-test  # check the checker
"""
import os
import pathlib
import re
import sys


# ── Reading the tree ─────────────────────────────────────────────────────────

class Tree:
    """The repository's files, read at `root`, with any path in `overlay` read
    from it instead: the self-test's broken copies, never written to disk."""

    def __init__(self, root='.', overlay=None):
        self.root = pathlib.Path(root)
        self.overlay = dict(overlay or {})

    def text(self, path):
        path = str(path)
        if path in self.overlay:
            return self.overlay[path]
        return (self.root / path).read_text()

    def exists(self, path):
        return str(path) in self.overlay or (self.root / path).exists()

    def rglob(self, top, pattern):
        """Each file under `top` matching `pattern`, as a path relative to the
        root, sorted, with `target/` left out."""
        base = self.root / top
        found = []
        for p in base.rglob(pattern):
            rel = p.relative_to(self.root)
            if 'target' in rel.parts or not p.is_file():
                continue
            found.append(str(rel))
        return sorted(found)


HERE = Tree('.')


# ── Reading Rust ─────────────────────────────────────────────────────────────
# Shared with the full script, which imports them, so one reading of a Rust
# enum or struct serves both.

def screaming(v):
    return re.sub(r'(?<!^)(?=[A-Z])', '_', v).upper()


def rust_variants(path, enum, tree=HERE):
    s = tree.text(path)
    m = re.search(rf'pub enum {enum} \{{(.*?)\n\}}', s, re.S)
    if not m:
        return None
    return re.findall(r'^\s{4}([A-Z]\w*)', m.group(1), re.M)


def wire_variants(path, enum, tree=HERE):
    """An enum's variants as serde writes them: SCREAMING_SNAKE_CASE, or the
    name a variant's own `#[serde(rename = "...")]` gives it, as `OAUTH` is."""
    s = tree.text(path)
    m = re.search(rf'pub enum {enum} \{{(.*?)\n\}}', s, re.S)
    if not m:
        return None
    out, renamed = [], None
    for line in m.group(1).splitlines():
        r = re.match(r'\s{4}#\[serde\(rename = "([A-Z_]+)"\)\]', line)
        if r:
            renamed = r.group(1)
            continue
        v = re.match(r'\s{4}([A-Z]\w*)', line)
        if v:
            out.append(renamed or screaming(v.group(1)))
            renamed = None
    return out


def rust_record(path, name, tree=HERE):
    """The struct's fields, as (field, kind) `?` marking an optional one and `[]` a list."""
    src = tree.text(path)
    m = re.search(rf'pub struct {name} \{{(.*?)\n\}}', src, re.S)
    if not m:
        return None
    fields = []
    # A raw identifier (`r#type`) is spelled as the word it escapes.
    for field, ty in re.findall(r'\n    pub (?:r#)?([a-z_][a-z0-9_]*): ([^,\n]+),', m.group(1)):
        kind = '?' if ty.startswith('Option<') else '[]' if ty.startswith('Vec<') else ''
        fields.append((field, kind))
    return fields


def spell(fields):
    return ', '.join(f + k for f, k in fields)


def without_tests(path, tree=HERE):
    """A source file up to its test module.

    A name that appears only in a `#[cfg(test)]` block is a fixture, not a
    decision, and counting one as a decision is how a check starts passing for
    the wrong reason.
    """
    text = tree.text(path)
    at = text.find('#[cfg(test)]')
    return text if at == -1 else text[:at]


def rust_text(lit):
    """A Rust string literal's text: a line continuation joined, `\\\\` and
    `\\"` unescaped."""
    lit = re.sub(r'\\\n\s*', '', lit)
    return lit.replace('\\\\', '\\').replace('\\"', '"')


def quoted(text):
    return re.findall(r'"((?:[^"\\]|\\.)*)"', text)


def table_rows(text, heading):
    """The rows of the first Markdown table after `heading`, as written."""
    part = text[text.index(heading):] if heading in text else ''
    rows, in_table = [], False
    for line in part.splitlines():
        if line.startswith('|---'):
            in_table = True
            continue
        if in_table:
            if not line.startswith('|'):
                break
            rows.append(line)
    return rows


def durable_event_ids(tree=HERE):
    """Every durable event's identifier, as its payload's serde rename."""
    return sorted(re.findall(r'#\[serde\(rename = "([a-z][a-z0-9_.]+)"\)\]',
                             tree.text('crates/core/src/event/payload.rs')))


def exposure(tree=HERE):
    """The registry's two sets, `oath_protocol::event_name`'s: the durable
    events with a wire name, by that name, and the withheld ones; with the
    variants `public_name` returns that `as_str` spells no name for, and
    whether a `WITHHELD` list was found at all."""
    names = without_tests('crates/protocol/src/event_name.rs', tree)
    # The exposed set, read through the vocabulary rather than through string
    # literals: a frame's name is `PublicEvent` now, so the wire names live in
    # that enum's `as_str` and the registry says which of them a durable event
    # maps to. Both halves are needed: `as_str` alone would count the
    # transient names, which have no durable event behind them.
    #
    # Tolerant of line breaks, because rustfmt wraps a match arm once its name
    # grows and a check that fails for the wrong reason teaches people to
    # edit the check.
    spelling = dict(re.findall(r'Self::(\w+)\s*=>\s*"([a-z][a-z0-9_.]+)"', names, re.S))
    # Not anchored on `=>`: rustfmt wraps a long arm into a block, putting a
    # brace between the arrow and the call. `ALL` spells its entries
    # `Self::`, so this cannot pick those up by accident.
    durable = set(re.findall(r'Some\(\s*PublicEvent::(\w+)\s*\)', names, re.S))
    wire_names = {spelling[v] for v in durable if v in spelling}
    block = re.search(r'WITHHELD\s*:\s*&\[[^\]]*\]\s*=\s*&\[(.*?)\];', names, re.S)
    withheld = (set(re.findall(r'^\s+"([a-z][a-z0-9_.]+)",', block.group(1), re.M))
                if block else set())
    return wire_names, withheld, sorted(durable - set(spelling)), block is not None


# ── The checks ───────────────────────────────────────────────────────────────

CHECKS = []


def check(name, *breaks):
    """Register a check, `fn(tree, problems, ok)`, which appends what it finds
    to `problems` and calls `ok(line)` for what holds. Each of `breaks` is
    `(path, old, new)`: `old` must be in `path`, and with every occurrence
    of it replaced by `new` the check must find a problem."""
    def register(fn):
        CHECKS.append((name, fn, breaks))
        return fn
    return register


# One closed table of exit codes for every command that runs a turn, documented
# in `guide/headless.md`. Each `(code, words)` of `EXIT_CODES` must be a row of
# the guide's table, and the guide's table must hold no other code.
@check('exit codes',
       ('guide/headless.md', '| `9` | a budget ran out |', '| `9` | a budget was spent |'),
       ('apps/cli/src/headless.rs', 'pub(crate) const EXIT_CODES', 'pub(crate) const EXIT_CODE_LIST'))
def exit_codes(t, problems, ok):
    hl = t.text('apps/cli/src/headless.rs')
    consts = dict(re.findall(r'pub\(crate\) const ([A-Z_]+): u8 = (\d+);', hl))
    table = re.search(r'pub\(crate\) const EXIT_CODES: &\[\(u8, &str\)\] = &\[(.*?)\n\];', hl, re.S)
    code = []
    if table:
        for name, words in re.findall(r'\(\s*([A-Z_]+),\s*"((?:[^"\\]|\\.)*)",?\s*\)', table.group(1)):
            code.append((int(consts.get(name, -1)), words))
    guide = t.text('guide/headless.md')
    rows = [(int(c), w.strip()) for c, w in re.findall(r'^\| `(\d+)` \| (.*?) \|$', guide, re.M)]
    if not code or sorted(code) != sorted(rows):
        problems.append(f"exit codes: headless.rs EXIT_CODES {sorted(code)} != guide/headless.md {sorted(rows)}")
    else:
        ok(f"{'exit codes':18} {len(code)} codes match guide/headless.md")


# An acceptance file's map names the tests that hold each of its criteria end
# to end, and a map once named four tests that did not exist. Every backticked
# test name in a map must be a function of the workspace's, and one written
# `file::name` a function of a file of that name. (That each map holds every
# criterion the design names is the full check's, since the design is in
# `docs/`.)
CRITERION_MAPS = ['crates/runtime/tests/undo_acceptance.rs',
                  'apps/cli/tests/usage_readiness_acceptance.rs',
                  'apps/cli/tests/restored_work_and_images_acceptance.rs']


@check('criterion maps',
       ('crates/runtime/tests/undo_acceptance.rs',
        '`a_scan_records_every_entry_and_writes_nothing`',
        '`a_scan_records_every_entry_and_writes_nothing_at_all`'),
       ('crates/runtime/tests/undo_acceptance.rs',
        '`restore_scan::a_scan_without_git_judgment_stores_nothing_it_could_not_judge`',
        '`restore_plan::a_scan_without_git_judgment_stores_nothing_it_could_not_judge`'),
       ('apps/cli/tests/usage_readiness_acceptance.rs', '# The map', '# A map'))
def criterion_maps(t, problems, ok):
    fns = {}
    for root in ('apps', 'crates', 'tests'):
        for rs in t.rglob(root, '*.rs'):
            for name in re.findall(r'\bfn ([a-z0-9_]+)', t.text(rs)):
                fns.setdefault(name, set()).add(pathlib.Path(rs).stem)
    for path in CRITERION_MAPS:
        text = t.text(path)
        start = text.find('# The map')
        body = text[start:text.find('\n\n', start)] if start >= 0 else ''
        cited = re.findall(r'`(?:([a-z0-9_]+)::)?([a-z][a-z0-9]*(?:_[a-z0-9]+){2,})`', body)
        missing = [f"{file + '::' if file else ''}{name}" for file, name in cited
                   if name not in fns or (file and file not in fns[name])]
        if not cited or missing:
            problems.append(f"{path}: the criterion map cites no test of these names: {missing or 'none found'}")
        else:
            ok(f"{'criterion map':18} {len(cited)} cited tests of {path} exist")


# Each acceptance criterion of a root turn's allocation, the tests that hold it,
# and what each test's body must hold, so a test renamed or hollowed out is
# caught.
ALLOCATION_CRITERIA = {
    1: [('apps/cli/tests/headless.rs',
         'a_detached_prompt_through_a_daemon_runs_within_turn_unattended',
         ['"--detach"', 'model_calls(&lab), 16', 'TurnIntent::Unattended']),
        ('apps/cli/tests/headless.rs',
         'a_prompt_that_waits_through_a_daemon_is_unattended_and_ends_with_nine', ['Some(9)']),
        ('apps/cli/tests/headless.rs',
         'a_prompt_in_process_is_unattended_and_ends_with_nine', ['"--model-script"', 'Some(9)'])],
    2: [('apps/daemon/tests/client_protocol.rs',
         'a_prompt_declaring_nothing_is_unattended_and_an_interactive_one_is_not',
         ['TurnIntent::Interactive', 'LoopOutcome::TurnComplete', 'send(None)'])],
    3: [('crates/runtime/tests/session_waits.rs',
         'a_waiting_turn_resumed_by_a_restarted_host_keeps_the_allocation_it_was_admitted_with',
         ['BudgetOwner::Turn', 'LoopOutcome::BudgetExhausted', 'started.budget_id'])],
    4: [('crates/runtime/tests/startup_recovery.rs',
         'a_continuation_a_host_starts_has_what_is_left_of_its_predecessors_allocation',
         ['Some(6)', 'Some(given)']),
        ('crates/runtime/tests/startup_recovery.rs',
         'a_persons_resume_of_an_interrupted_task_admits_a_new_allocation',
         ['resume_declaring', 'parent_budget_id, None'])],
    5: [('apps/daemon/tests/client_protocol.rs',
         'a_prompt_declaring_nothing_is_unattended_and_an_interactive_one_is_not',
         ['attach(&client', 'interactive.intent'])],
    6: [('crates/runtime/tests/concurrent_children.rs',
         'a_resumed_turns_child_is_carved_from_the_turns_own_allocation', ['Some(3)'])],
    7: [('crates/runtime/tests/session_waits.rs',
         'a_root_turn_stops_once_it_has_run_its_running_time', ['seconds of running time']),
        ('crates/runtime/tests/session_waits.rs',
         'time_a_turn_waits_on_its_person_is_not_running_time',
         ['.advance(std::time::Duration::from_secs(2 * 60 * 60))', 'LoopOutcome::TurnComplete'])],
    8: [('crates/runtime/tests/usage_readiness_acceptance.rs',
         'no_daily_setting_is_read_from_a_projects_file', ['A_PROJECTS'])],
    9: [('crates/runtime/src/budget.rs',
         'an_unattended_turns_stop_names_the_table_whose_bound_it_reached',
         ['[turn.unattended] max_model_calls', 'request did not say']),
        ('apps/cli/tests/headless.rs',
         'a_detached_prompt_through_a_daemon_runs_within_turn_unattended',
         ['"session", "show"', 'limits    unattended latest turn'])],
    10: [('crates/store/src/migration.rs',
          'migration_0048_keeps_every_budget_and_turn_and_admits_a_turns_allocation',
          ['"intent", "budget_id"', 'max_no_progress_iterations'])],
}


def test_body(src, name):
    """The body of `fn name()` in `src`, to the first closing brace at the
    start of a line, or None when no such function is there."""
    m = re.search(rf'(?:async )?fn {name}\(\)', src)
    return src[m.start():].split('\n}\n', 1)[0] if m else None


def held_criteria(t, problems, what, criteria, count):
    """Each criterion's tests exist and hold what they must: `what` names the
    set in a problem, and `count` the criteria it holds."""
    for c, held in criteria.items():
        for path, name, holds in held:
            body = test_body(t.text(path), name)
            if body is None:
                problems.append(f"{what} criterion {c}: {path} has no test {name}")
                continue
            for h in holds:
                if h not in body:
                    problems.append(f"{what} criterion {c}: {name} does not hold `{h}`")
    if sorted(criteria) != list(range(1, count + 1)):
        problems.append(f"{what}: a criterion of the {count} has no test")


@check('turn allocation',
       ('apps/cli/tests/headless.rs', 'model_calls(&lab), 16', 'model_calls(&lab), 17'),
       ('crates/runtime/tests/concurrent_children.rs',
        'fn a_resumed_turns_child_is_carved_from_the_turns_own_allocation()',
        'fn a_resumed_turns_child_is_carved_from_its_turns_allocation()'))
def turn_allocation(t, problems, ok):
    before = len(problems)
    held_criteria(t, problems, 'turn allocation', ALLOCATION_CRITERIA, 10)
    if len(problems) == before:
        ok(f"{'turn allocation':18} each of its ten criteria held by its "
           f"{sum(len(v) for v in ALLOCATION_CRITERIA.values())} tests")


# Each acceptance criterion of a verifier's evidence, the tests that hold it,
# and what each test's body must hold, held as the allocation's are.
WIC = 'crates/runtime/tests/write_isolated_children.rs'
EVIDENCE_CRITERIA = {
    1: [(WIC, 'a_passed_check_naming_the_verifiers_own_clean_run_is_its_evidence',
         ['is_evidenced()', '["-c", "cat notes.txt"]', 'verified.evidence']),
        ('crates/core/src/workspace.rs',
         'a_passed_check_is_evidenced_by_the_verifiers_own_run_that_exited_zero',
         ['check: 1', 'ran.operation_id.unwrap()'])],
    2: [('crates/core/src/process.rs', 'a_check_names_a_command_as_a_person_would_write_it',
         ['"cat notes.txt && ls"', '"grep -r \'two words\' src"']),
        ('crates/core/src/process.rs', 'a_check_that_names_a_command_some_other_way_names_nothing',
         ['"cargo test --workspace --release"', '"print(1)"']),
        ('crates/core/src/workspace.rs', 'nothing_but_the_verifiers_own_last_clean_run_is_evidence',
         ['AgentId::generate(), view', 'Exited, Some(1)']),
        (WIC, 'a_pass_naming_no_clean_run_of_the_verifiers_own_reviews_with_no_evidence',
         ['"cat notes.txt; exit 3"', 'ChangeSetStatus::Reviewed'])],
    3: [(WIC, 'a_standing_answer_never_publishes_a_pass_without_evidence',
         ['BUILT_IN_EVIDENCE_RULE', 'ApprovalResolution::AllowedPolicy',
          'AuthorizationDecision::ApprovalRequired', 'ChangeSetStatus::Published'])],
    4: [(WIC, 'a_standing_answer_publishes_a_pass_with_evidence_without_asking',
         ['BUILT_IN_PUBLISH_RULE', 'GrantIssuer::Policy'])],
    5: [(WIC, 'the_write_refuses_a_standing_publish_of_a_pass_without_evidence',
         ['rests on no command its verifier ran', 'Publication::by_person']),
        (WIC, 'the_write_refuses_a_standing_publish_whose_evidence_no_longer_verifies',
         ['no longer verifies', 'set_permissions'])],
    6: [('crates/core/src/workspace.rs', 'only_a_pass_with_evidence_is_evidenced',
         ['legacy', '!read.is_evidenced()']),
        ('crates/store/src/migration.rs',
         'migration_0049_adds_the_evidence_table_and_keeps_every_verdict',
         ['"changeset_verification_evidence"', 'kept every row'])],
    7: [('crates/execution/src/publication.rs', 'a_publish_question_says_what_its_pass_rests_on',
         ['ran it, exit 0', 'no run of it found', 'whatever its scope']),
        ('crates/core/src/text.rs', 'quotable_words_cannot_close_their_quote_or_hide_a_line',
         ['b\\u{FF40}c', '\\u{02CB}d']),
        ('crates/core/src/process.rs', 'a_check_that_names_a_command_some_other_way_names_nothing',
         ['#\\nexit 0']),
        ('crates/execution/src/publication.rs',
         'a_publish_question_quotes_a_verifiers_words_and_bounds_them',
         ["'\\u{202e}'", 'and 2 more checks']),
        (WIC, 'a_standing_answer_never_publishes_a_pass_without_evidence',
         ['asked.reason', 'no run of it found'])],
    8: [('apps/daemon/src/inspect.rs',
         'a_change_sets_checks_say_what_the_host_found_of_each', ['.evidence', 'exit_code']),
        ('apps/cli/src/main.rs', 'a_checks_line_puts_the_hosts_words_before_the_verifiers',
         ['PASSED, ran it, exit 0: `cargo test --workspace`'])],
    9: [(WIC, 'a_session_whose_pass_has_evidence_is_deleted_whole',
         ['"changeset_verification_evidence"', '.delete('])],
    10: [(WIC, 'a_passed_check_naming_the_verifiers_own_clean_run_is_its_evidence',
          ['verifications(&reader'])],
    11: [(WIC, 'a_verifier_is_never_offered_its_implementers_conclusions',
          ['offer_verifier(named.changeset, named.result_record)', 'named.deliverable']),
         (WIC, 'a_verifiers_pass_reviews_the_change_set_pinned_to_what_it_verified',
          ['SiblingReasoning::Hidden'])],
}


@check('verifier evidence',
       ('crates/runtime/tests/write_isolated_children.rs', 'BUILT_IN_EVIDENCE_RULE', 'BUILT_IN_PUBLISH_RULE'),
       ('crates/core/src/process.rs',
        'fn a_check_names_a_command_as_a_person_would_write_it()',
        'fn a_check_names_a_command()'))
def verifier_evidence(t, problems, ok):
    before = len(problems)
    held_criteria(t, problems, 'verifier evidence', EVIDENCE_CRITERIA, 11)
    if len(problems) == before:
        ok(f"{'verifier evidence':18} each of its eleven criteria held by its "
           f"{sum(len(v) for v in EVIDENCE_CRITERIA.values())} tests")


# The panel's place, the full layout's least size, the too-small screen and the
# exit print's bound, each provisional number where the code sets it and where
# the guide tells a person. (How the panel's place was decided is the full
# check's.)
@check('client frame',
       ('guide/shell.md', 'at least 120 columns wide', 'at least 100 columns wide'),
       ('apps/tui/src/client/layout.rs', 'pub const LEAST: (u16, u16) = (40, 10);',
        'pub const LEAST: (u16, u16) = (40, 12);'))
def client_frame(t, problems, ok):
    before = len(problems)
    guide = t.text('guide/shell.md') if t.exists('guide/shell.md') else ''
    for path, pattern, said in (
            ('apps/tui/src/client/layout.rs', r'pub const PANEL_BESIDE_FROM: u16 = 120;', 'at least 120 columns wide'),
            ('apps/tui/src/client/layout.rs', r'pub const FULL_LAYOUT: \(u16, u16\) = \(60, 16\);', 'From 60 columns by 16 rows'),
            ('apps/tui/src/client/layout.rs', r'pub const LEAST: \(u16, u16\) = \(40, 10\);', 'below 40 by 10'),
            ('apps/tui/src/client/mod.rs', r'pub const EXIT_LINES: usize = 2_000;', 'the latest 2,000 lines')):
        if not re.search(pattern, t.text(path)) or said not in guide:
            problems.append(f"client: `{pattern}` in {path} and `{said}` in guide/shell.md do not both hold")
    if len(problems) == before:
        ok(f"{'client frame':18} the layout's sizes and the exit print match guide/shell.md")


# The one table of keys, `oath_tui::KEY_BINDINGS`, which the client's dispatcher
# reads, against `guide/shell.md`'s table of keys row for row (keys, where,
# help); and the history's file and its default bound where the code sets them
# and where the guide tells a person (uninstall lists it).
@check('client keys',
       ('guide/shell.md', '| F1 | everywhere | show the keys; Esc closes |',
        '| F1 | everywhere | show the keys |'),
       ('apps/tui/src/client/history.rs', 'pub const FILE_NAME: &str = "shell_history";',
        'pub const FILE_NAME: &str = "history";'))
def client_keys(t, problems, ok):
    before = len(problems)
    guide = t.text('guide/shell.md') if t.exists('guide/shell.md') else ''
    keys_rs = t.text('apps/tui/src/client/keys.rs')
    kb = keys_rs[keys_rs.index('pub const KEY_BINDINGS'):] if 'pub const KEY_BINDINGS' in keys_rs else ''
    kb = kb[:kb.index('\n];')] if '\n];' in kb else ''
    place_words = {'Place::Everywhere': 'everywhere', 'Place::Input': 'the input box',
                   'Place::Transcript': 'the transcript', 'Place::Panel': 'the panel'}
    place_consts = {'EVERYWHERE': ['Place::Everywhere'], 'INPUT': ['Place::Input'],
                    'TRANSCRIPT': ['Place::Transcript']}
    code_rows = []
    for block in re.findall(r'KeyBinding \{(.*?)\n    \},', kb, re.S):
        k = re.search(r'keys: "((?:[^"\\]|\\.)*)"', block, re.S)
        p = re.search(r'places: (&\[[^\]]*\]|[^,\n]+),', block)
        h = re.search(r'help: "((?:[^"\\]|\\.|\\\n)*)"', block, re.S)
        if not (k and p and h):
            problems.append(f"KEY_BINDINGS: a binding not read: {block[:60]!r}")
            continue
        ps = p.group(1).strip()
        names = ([n.strip() for n in ps[2:-1].split(',') if n.strip()] if ps.startswith('&[')
                 else place_consts.get(ps, [ps]))
        where = ', '.join(place_words.get(n, n) for n in names)
        code_rows.append(f"| {rust_text(k.group(1))} | {where} | {rust_text(h.group(1))} |")
    guide_rows = table_rows(guide, '## Keys')
    if not code_rows or code_rows != guide_rows:
        problems.append(f"KEY_BINDINGS: {len(code_rows)} bindings != guide/shell.md's {len(guide_rows)} "
                        f"rows, or a row differs")
    dispatch = keys_rs[keys_rs.index('pub fn dispatch'):] if 'pub fn dispatch' in keys_rs else ''
    if 'KEY_BINDINGS' not in dispatch[:600]:
        problems.append("KEY_BINDINGS: the dispatcher does not read the table")
    for path, pattern, said in (
            ('apps/tui/src/client/history.rs', r'pub const FILE_NAME: &str = "shell_history";',
             '$XDG_STATE_HOME/oath/shell_history'),
            ('crates/runtime/src/settings.rs', r'pub const DEFAULT_SHELL_HISTORY: u32 = 1000;',
             'the latest 1,000')):
        if not re.search(pattern, t.text(path)) or said not in guide:
            problems.append(f"client input: `{pattern}` in {path} and `{said}` in guide/shell.md do not both hold")
    if len(problems) == before:
        ok(f"{'client keys':18} {len(code_rows)} key bindings match guide/shell.md's table; "
           f"the history's file and bound match the guide")


# The one table of commands, `oath_protocol::client_commands::CLIENT_COMMANDS`,
# against `guide/shell.md`'s table of commands row for row (the command as
# typed, where it is offered, its help); and each reader of it reading the
# table: the line shell's loop, the full-screen client's help and parser, and
# the editor's available commands.
@check('client commands',
       ('guide/shell.md', '| `:quit` | both shells | leave; the session goes on |',
        '| `:quit` | both shells | leave |'),
       ('apps/acp/src/undo.rs', 'oath_protocol::CLIENT_COMMANDS', 'oath_protocol::COMMANDS'))
def client_commands(t, problems, ok):
    before = len(problems)
    guide = t.text('guide/shell.md') if t.exists('guide/shell.md') else ''
    cc_rs = t.text('crates/protocol/src/client_commands.rs')
    cc = cc_rs[cc_rs.index('pub const CLIENT_COMMANDS'):] if 'pub const CLIENT_COMMANDS' in cc_rs else ''
    cc = cc[:cc.index('\n];')] if '\n];' in cc else ''
    cc_rows = []
    for block in re.findall(r'ClientCommand \{(.*?)\n    \},', cc, re.S):
        n = re.search(r'name: "((?:[^"\\]|\\.)*)"', block)
        a = re.search(r'arguments: "((?:[^"\\]|\\.)*)"', block)
        h = re.search(r'help: "((?:[^"\\]|\\.|\\\n)*)"', block, re.S)
        s = re.search(r'line_shell: ([A-Z_]+|Offered::[A-Za-z]+)', block)
        f = re.search(r'client: ([A-Z_]+|Offered::[A-Za-z]+)', block)
        e = re.search(r'editor: ([A-Z_]+|Offered::[A-Za-z]+)', block)
        if not (n and a and h and s and f and e):
            problems.append(f"CLIENT_COMMANDS: a command not read: {block[:60]!r}")
            continue
        in_shell = s.group(1) in ('SHELL', 'Offered::Yes')
        in_client = f.group(1) in ('CLIENT', 'Offered::Yes')
        where = ', '.join(name for name, offered in (
            ('both shells', in_shell and in_client),
            ('the line shell', in_shell and not in_client),
            ('the full-screen client', in_client and not in_shell),
            ('the editor', e.group(1) in ('EDITOR', 'Offered::Yes')),
        ) if offered)
        typed = n.group(1) if not a.group(1) else f"{n.group(1)} {a.group(1)}"
        cells = [f"`{typed}`", where, rust_text(h.group(1))]
        cc_rows.append('| ' + ' | '.join(c.replace('|', '\\|') for c in cells) + ' |')
    gc_rows = table_rows(guide, '## Commands')
    if not cc_rows or cc_rows != gc_rows:
        problems.append(f"CLIENT_COMMANDS: {len(cc_rows)} commands != guide/shell.md's {len(gc_rows)} "
                        f"rows, or a row differs")
    for path, needle, who in (
            ('apps/tui/src/shell.rs', 'client_commands::named(&line)', "the line shell's loop"),
            ('apps/tui/src/client/state.rs', 'client_commands::CLIENT_COMMANDS', "the client's help"),
            ('apps/tui/src/client/state.rs', 'client_commands::named(said)', "the client's parser"),
            ('apps/acp/src/undo.rs', 'oath_protocol::CLIENT_COMMANDS', "the editor's commands")):
        if needle not in t.text(path):
            problems.append(f"CLIENT_COMMANDS: {who} ({path}) does not read the table")
    if len(problems) == before:
        ok(f"{'client commands':18} {len(cc_rows)} client commands match guide/shell.md's "
           f"table; the shell, the client and the editor read it")


# The guide's Neovim blocks, agentic.nvim's and avante.nvim's, each the command,
# arguments and environment `apps/cli/tests/acp.rs`'s smoke test launches `oath
# acp` with; the guide's Fresh command the one
# `apps/cli/tests/fresh_orchestrator.rs` runs; and every key that test holds
# Fresh's terminal to keep named in the guide's table of them.
@check('editor path',
       ('guide/editor.md', '```text\noath\n```', '```text\noath acp\n```'),
       ('apps/cli/tests/fresh_orchestrator.rs', 'pub(crate) const FRESH_COMMAND: &[&str] = &["oath"];',
        'pub(crate) const FRESH_COMMAND: &[&str] = &["oath", "shell"];'))
def editor_path(t, problems, ok):
    before = len(problems)
    guide = t.text('guide/editor.md') if t.exists('guide/editor.md') else ''
    acp = t.text('apps/cli/tests/acp.rs')
    fresh = t.text('apps/cli/tests/fresh_orchestrator.rs')
    nc = re.search(r'pub\(crate\) const NEOVIM_COMMAND: &str = "([^"]*)";', acp)
    na = re.search(r'pub\(crate\) const NEOVIM_ARGS: &\[&str\] = &\[(.*?)\];', acp, re.S)
    ne = re.search(r'pub\(crate\) const NEOVIM_ENV: &\[\(&str, &str\)\] = &\[(.*?)\];', acp, re.S)
    fc = re.search(r'pub\(crate\) const FRESH_COMMAND: &\[&str\] = &\[(.*?)\];', fresh, re.S)
    fk = re.search(r'pub\(crate\) const FRESH_KEEPS: &\[&str\] = &\[(.*?)\];', fresh, re.S)
    if not (nc and na and ne and fc and fk and guide):
        problems.append("editor path: the smoke tests' command lines or guide/editor.md not read")
        return
    launch = (nc.group(1), quoted(na.group(1)),
              [tuple(quoted(p)) for p in re.findall(r'\(([^)]*)\)', ne.group(1))])
    nv = guide[guide.find('\n## Neovim'):guide.find('\n## Fresh')]
    blocks = []
    for b in re.findall(r'```lua\n(.*?)```', nv, re.S):
        c = re.search(r'command = "([^"]*)"', b)
        a = re.search(r'args = \{([^}]*)\}', b)
        e = re.search(r'env = \{([^}]*)\}', b)
        pairs = [tuple([k.strip()] + quoted(v)) for k, v in
                 (pair.split('=', 1) for pair in (e.group(1).split(',') if e else []) if '=' in pair)]
        blocks.append((c.group(1) if c else None, quoted(a.group(1)) if a else None, pairs))
    if len(blocks) != 2 or any(b != launch for b in blocks):
        problems.append(f"editor path: guide/editor.md's Neovim blocks {blocks} != the smoke test's {launch}")
    fr = guide[guide.find('\n## Fresh'):]
    ft = re.search(r'```text\n(.*?)```', fr, re.S)
    if not ft or ft.group(1).split() != quoted(fc.group(1)):
        problems.append(f"editor path: guide/editor.md's Fresh command != FRESH_COMMAND {quoted(fc.group(1))}")
    table = guide[guide.find('### Keys Fresh keeps'):]
    missing = [k for k in quoted(fk.group(1)) if f'`{k}`' not in table]
    if missing:
        problems.append(f"editor path: Fresh's keys {missing} not in guide/editor.md's table")
    if len(problems) == before:
        ok(f"{'editor path':18} guide/editor.md's 2 Neovim blocks and its Fresh command "
           f"match the smoke tests; Fresh's {len(quoted(fk.group(1)))} kept keys in its table")


# `session.delete` answers with what was removed, kept and beyond recall, each a
# struct of counts the protocol converts field by field from the domain's. A
# count added to one and not the other would be removed and never said, or said
# and never counted, so the field sets must be the same.
@check('deletion report',
       ('crates/protocol/src/command.rs', 'pub struct DeletionRemoved {\n    /// Events of its history.\n    pub events: u64,',
        'pub struct DeletionRemoved {\n    /// Events of its history.\n    pub history_events: u64,'))
def deletion_report(t, problems, ok):
    for domain, wire, dpath, wpath in [
        ('DeletedRecords', 'DeletionRemoved', 'crates/core/src/session.rs', 'crates/protocol/src/command.rs'),
        ('KeptRecords', 'DeletionKept', 'crates/core/src/session.rs', 'crates/protocol/src/command.rs'),
        ('BeyondRecall', 'DeletionBeyondRecall', 'crates/core/src/session.rs', 'crates/protocol/src/command.rs'),
        ('EvaluationForgotten', 'DeletionEvaluation', 'crates/core/src/mining.rs', 'crates/protocol/src/command.rs'),
    ]:
        d = rust_record(dpath, domain, t)
        w = rust_record(wpath, wire, t)
        if not d or d != w:
            problems.append(f"deletion report: {domain} [{spell(d or [])}] != {wire} [{spell(w or [])}]")
        else:
            ok(f"{wire:18} {len(d)} counts match {domain}")


# A task's contract is on `Task` and its execution state on `TaskState`, and
# neither carries the other's fields.
@check('task split',
       ('crates/core/src/task.rs', 'pub struct Task {\n    /// Stable identity.\n',
        'pub struct Task {\n    pub status: TaskStatus,\n    /// Stable identity.\n'))
def task_split(t, problems, ok):
    before = len(problems)
    src = t.text('crates/core/src/task.rs')
    task = re.search(r'pub struct Task \{(.*?)\n\}', src, re.S)
    state = re.search(r'pub struct TaskState \{(.*?)\n\}', src, re.S)
    if not (task and state):
        problems.append("Task/TaskState: a struct not found in crates/core/src/task.rs")
        return
    for banned in ('status', 'completed_at', 'updated_at'):
        if re.search(rf'^\s+pub {banned}:', task.group(1), re.M):
            problems.append(f"Task carries `{banned}`: execution state belongs on TaskState")
    for banned in ('objective', 'deliverable', 'success_criteria', 'initial_constraints'):
        if re.search(rf'^\s+pub {banned}:', state.group(1), re.M):
            problems.append(f"TaskState carries `{banned}`: the contract belongs on Task")
    if len(problems) == before:
        ok("Task/TaskState    neither carries the other's fields")


# Every benchmark is one `oath-bench run --only` can name, and the writer's
# timer is compiled under the store's `bench-writer-hold` alone, declared
# by the store, on by no default and enabled by `tests/benchmarks` and no
# other manifest, so a host built without the benchmarks has none.
@check('long sessions',
       ('tests/benchmarks/src/main.rs', 'enum Name {\n    EventCommit,\n', 'enum Name {\n'),
       ('crates/store/Cargo.toml', 'bench-writer-hold = []', 'bench-writer-hold = ["fault-injection"]'))
def long_sessions(t, problems, ok):
    before = len(problems)
    main = t.text('tests/benchmarks/src/main.rs')
    names = re.search(r'\nenum Name \{(.*?)\n\}', main, re.S)
    names = sorted(screaming(v) for v in re.findall(r'^\s{4}([A-Z]\w*)', names.group(1), re.M)) if names else None
    if names != sorted(screaming(v) for v in rust_variants('crates/core/src/eval.rs', 'Benchmark', t) or []):
        problems.append(f"oath-bench: `--only` names {names}, not every Benchmark")
    manifests = ['Cargo.toml'] + [m for d in ('crates', 'apps', 'tests')
                                  for m in t.rglob(d, 'Cargo.toml')
                                  if len(pathlib.Path(m).parts) == 3]
    enabling = sorted(m for m in manifests if 'bench-writer-hold' in t.text(m))
    if enabling != ['crates/store/Cargo.toml', 'tests/benchmarks/Cargo.toml']:
        problems.append(f"bench-writer-hold: named in {enabling}, not the store's and the benchmarks' alone")
    store = t.text('crates/store/Cargo.toml')
    if not re.search(r'^bench-writer-hold = \[\]$', store, re.M):
        problems.append("bench-writer-hold: the store declares it enabling nothing else")
    if re.search(r'^default\s*=.*bench-writer-hold', store, re.M):
        problems.append("bench-writer-hold: on by the store's default")
    if not re.search(r'^oath-store = \{[^}]*features = \["bench-writer-hold"\]',
                     t.text('tests/benchmarks/Cargo.toml'), re.M):
        problems.append("bench-writer-hold: not enabled by tests/benchmarks")
    if len(problems) == before:
        ok(f"{'long sessions':18} {len(names)} benchmarks named by oath-bench, "
           f"the writer's timer under tests/benchmarks' feature alone")


# The domain's transport and classification are the wire's, member for
# member, and so is a process's lifecycle class, which the snapshot shows.
@check('domain and wire',
       ('crates/protocol/src/dto.rs', 'pub enum ToolEffect {\n    /// Reads only.\n    Read,\n',
        'pub enum ToolEffect {\n    /// Reads only.\n    Read,\n    Execute,\n'))
def domain_and_wire(t, problems, ok):
    for domain, wire, path in (('IntegrationTransport', 'IntegrationLink', 'crates/core/src/extension.rs'),
                               ('ToolClassification', 'ToolEffect', 'crates/core/src/extension.rs'),
                               ('ProcessLifecycleClass', 'ProcessLifecycle', 'crates/core/src/process.rs')):
        d = sorted(screaming(v) for v in rust_variants(path, domain, t) or [])
        w = sorted(screaming(v) for v in rust_variants('crates/protocol/src/dto.rs', wire, t) or [])
        if d != w or not d:
            problems.append(f"{domain}: domain {d} != wire {wire} {w}")
        else:
            ok(f"{domain:18} {len(d)} variants match the wire")


# A durable vocabulary crossing the client boundary is converted rather than
# passed through, and a registry in `oath_protocol::event_name` says which
# events are exposed. The check is that the registry is a decision about every
# durable event, not a partial list nobody noticed was partial: an event added
# to the domain and not named there would silently never reach a client.
# Withholding is a decision too, so a check that demanded exposure would make
# suppressing an event later fail the build, which is the opposite of what the
# registry is for. That the domain's events are catalog is the full script's.
@check('event exposure',
       ('crates/protocol/src/event_name.rs', '    "store.restored",\n', ''),
       ('crates/protocol/src/event_body.rs', 'DomainEvent::', 'DomainEvents::'))
def event_exposure(t, problems, ok):
    before = len(problems)
    ids = set(durable_event_ids(t))
    wire_names, withheld, unmapped, found = exposure(t)
    if unmapped:
        problems.append(
            f"public event names: {unmapped} are returned by public_name but have no "
            "wire spelling in PublicEvent::as_str")
    if not found:
        problems.append(
            "public event names: no WITHHELD list found in event_name.rs "
            "(the registry must withhold at least one)")
    if wire_names & withheld:
        problems.append(
            f"public event names: {sorted(wire_names & withheld)} are both exposed and withheld")
    elif wire_names | withheld != ids:
        undecided = ids - wire_names - withheld
        unknown = (wire_names | withheld) - ids
        problems.append(
            f"public event names: undecided {sorted(undecided)}, not durable events {sorted(unknown)}")
    if len(problems) == before:
        ok(f"{'public event names':18} {len(wire_names)} exposed, {len(withheld)} withheld")
    # Membership never implies exposure, and `WITHHELD` is the default. A
    # registry that exposed everything would satisfy the check above while
    # meaning nothing, so at least one durable event must be deliberately kept
    # off the wire. One row satisfies it: a floor, not a measure of review
    # quality, which no predicate replaces.
    if not withheld:
        problems.append(
            "public event names: nothing is withheld, so the registry mirrors the domain's events "
            "rather than reviewing them")
    else:
        ok(f"{'exposure registry':18} {len(withheld)} withheld, so not a mirror")
    # The body is the other half rule: a name is converted and so is what the
    # frame carries. Serializing the domain payload would put every field it
    # ever gains onto the wire, so every exposed event must have a hand-written
    # arm.
    names = without_tests('crates/protocol/src/event_name.rs', t)
    bodies = set(re.findall(r'DomainEvent::(\w+)\(', without_tests('crates/protocol/src/event_body.rs', t)))
    variants = set(re.findall(r'DomainEvent::(\w+)\(', names))
    if not variants.issubset(bodies):
        problems.append(f"public event bodies: {sorted(variants - bodies)} are named but not projected")
    else:
        ok(f"{'public event bodies':18} {len(variants)} events projected by hand")


# `image_long_edge` a model's key and not a deployment's, its claim named by the
# core, and told in the guide; and oath-inference's lib.rs naming every way an
# image is withheld, the withholding of a copy too large to carry among them.
# Each number the design sets is the full check's.
@check('image long edge',
       ('guide/configuration.md', '`image_long_edge`', '`image_edge`'),
       ('crates/inference/src/lib.rs', '[`oath_core::image::MAX_VIEW_BYTES`]', '`MAX_VIEW_BYTES`'))
def image_long_edge(t, problems, ok):
    before = len(problems)
    conf = t.text('crates/inference/src/configuration.rs')
    model_keys = re.search(r'const MODEL_KEYS: &\[&str\] = &\[(.*?)\];', conf, re.S)
    deployment_keys = re.search(r'const DEPLOYMENT_KEYS: &\[&str\] = &\[(.*?)\];', conf, re.S)
    if (not model_keys or '"image_long_edge"' not in model_keys.group(1)
            or not deployment_keys or '"image_long_edge"' in deployment_keys.group(1)):
        problems.append("image_long_edge: not a model's key alone in configuration.rs")
    if 'pub const IMAGE_LONG_EDGE: &str = "image_long_edge";' not in t.text('crates/core/src/inference.rs'):
        problems.append("image_long_edge: its claim is not named by `capability::IMAGE_LONG_EDGE`")
    if '`image_long_edge`' not in t.text('guide/configuration.md'):
        problems.append("image_long_edge: guide/configuration.md does not tell a person of it")
    lib = t.text('crates/inference/src/lib.rs')
    if 'Only an image that cannot be decoded' in lib or '[`oath_core::image::MAX_VIEW_BYTES`]' not in lib:
        problems.append("images: oath-inference's lib.rs says only an undecodable image is withheld")
    if len(problems) == before:
        ok(f"{'image long edge':18} a model's key, its claim named by the core, told in the guide; "
           f"lib.rs names every way an image is withheld")


def workflow_jobs(text):
    """A workflow's jobs, each its name and the text of its block."""
    body = text[text.index('\njobs:\n'):] if '\njobs:\n' in text else ''
    heads = list(re.finditer(r'^  ([a-z][a-z0-9_-]*):\s*$', body, re.M))
    return {h.group(1): body[h.end():heads[i + 1].start() if i + 1 < len(heads) else len(body)]
            for i, h in enumerate(heads)}


def needs(block):
    m = re.search(r'^    needs: (\[[^\]]*\]|\S+)\s*$', block, re.M)
    if not m:
        return []
    v = m.group(1)
    return [n.strip() for n in v.strip('[]').split(',') if n.strip()]



# Each acceptance criterion of the checks a person requires of a folder's pass,
# the tests that hold it, and what each test's body must hold.
REQUIRED_CRITERIA = {
    1: [(WIC, 'a_pass_lacking_a_run_of_a_required_check_is_asked_and_published_once_allowed',
         ['BUILT_IN_EVIDENCE_RULE', 'ChangeSetStatus::Published'])],
    2: [(WIC, 'a_pass_with_a_run_of_each_required_check_publishes_under_a_standing_answer',
         ['evidence.len(), 2'])],
    3: [(WIC, 'a_required_check_never_run_run_unlisted_or_failing_last_is_not_evidenced',
         ['verdict.is_evidenced()']),
        ('crates/core/src/workspace.rs',
         'a_required_check_is_evidenced_only_by_a_listed_clean_latest_run_it_names',
         ['"cargo test --workspace"', '/usr/bin/cargo'])],
    4: [(WIC, 'the_write_refuses_a_standing_publish_lacking_a_run_of_a_required_check_naming_it',
         ['check_standing'])],
    5: [(WIC, 'a_root_no_required_check_names_publishes_as_before',
         ['!asked.reason.contains("REQUIRED")'])],
    6: [('crates/runtime/tests/config_errors.rs',
         'required_checks_join_across_both_files_and_an_entry_not_valid_stops_the_host',
         ['loaded.refusal']),
        ('crates/runtime/src/required_checks.rs',
         'a_required_check_is_read_for_the_root_its_folder_names_however_written', [])],
    7: [('crates/execution/src/publication.rs',
         'a_publish_question_names_each_required_check_and_what_was_found_of_it',
         ['REQUIRED, ran it, exit 101', 'not listed as a check', "!said.contains('\\n')"])],
    8: [(WIC, 'a_verifiers_contract_names_its_folders_required_checks',
         ['assert_eq!(required, checks)'])],
    9: [(WIC, 'the_runtime_gives_the_required_checks_to_every_broker_and_workspace_service_it_builds',
         ['in the funnel'])],
}


@check('required checks',
       (WIC, 'fn a_root_no_required_check_names_publishes_as_before()',
        'fn a_root_without_required_checks_publishes()'),
       (WIC, '"{constructor} once, in the funnel"', '"{constructor} once"'))
def required_checks(t, problems, ok):
    before = len(problems)
    held_criteria(t, problems, 'required checks', REQUIRED_CRITERIA, 9)
    if len(problems) == before:
        ok(f"{'required checks':18} each of its nine criteria held by its "
           f"{sum(len(v) for v in REQUIRED_CRITERIA.values())} tests")


# Each acceptance criterion of the evaluator's command oracle, the tests that
# hold it, and what each test's body must hold.
EVC = 'crates/runtime/tests/eval_cases.rs'
TEV = 'crates/telemetry/src/eval.rs'
ORACLE_CRITERIA = {
    1: [(EVC, 'a_command_passes_on_the_exit_it_expects_and_fails_on_another_a_kill_or_its_timeout',
         ['CommandEnding::Exited { code: 3 }']),
        (TEV, 'a_commands_ending_decides_its_verdict_and_one_never_run_is_never_a_pass',
         ['.verdict(0), Verdict::Fail'])],
    2: [(EVC, 'a_command_runs_in_a_copy_of_its_own_and_changes_nothing_another_oracle_reads',
         ['hard_gates'])],
    3: [(EVC, 'a_command_runs_confined_to_its_copy_with_no_network_and_nothing_of_the_hosts', [])],
    4: [(EVC, 'where_no_sandbox_can_run_a_command_its_verdict_is_undecided_never_a_pass',
         ['Verdict::Unknown'])],
    5: [(EVC, 'a_run_with_a_command_oracle_is_hybrid_its_closure_naming_the_evaluators_command',
         ['Dependency::ProcessExecution', 'Closure::Unpinned'])],
    # Narrowed: the evaluator's command runs where held-out material is kept;
    # the agent's process is still refused there.
    6: [(EVC, 'a_command_oracle_runs_where_held_out_material_is_kept_and_an_agents_process_does_not',
         ['"nothing ran"', 'no process may run where held-out material is kept',
          'holds_held_out()'])],
    7: [(TEV, 'a_command_exit_oracle_is_format_threes_and_refused_when_malformed',
         ['format 3 added', 'expects an exit below 126']),
        (EVC, 'a_command_oracle_in_a_case_file_is_format_threes_and_refused_when_malformed', [])],
    8: [(EVC, 'a_reader_below_full_is_shown_how_a_command_ended_never_what_it_printed',
         ['CommandEnding::Exited { code: 1 }'])],
    9: [(EVC, 'a_case_of_an_earlier_format_reads_and_digests_as_it_did',
         ['r.case_digest, case_digest']),
        (TEV, 'an_oracle_result_without_a_command_reads_and_is_written_as_it_was',
         ['read.ending, None'])],
}


@check('command oracle',
       (EVC, 'fn a_command_oracle_runs_where_held_out_material_is_kept_and_an_agents_process_does_not()',
        'fn a_command_oracle_runs_where_held_out_material_is_kept()'),
       (TEV, '"expects an exit below 126"', '"expects an exit"'))
def command_oracle(t, problems, ok):
    before = len(problems)
    held_criteria(t, problems, 'command oracle', ORACLE_CRITERIA, 9)
    if len(problems) == before:
        ok(f"{'command oracle':18} each of its nine criteria held by its "
           f"{sum(len(v) for v in ORACLE_CRITERIA.values())} tests")

# Each acceptance criterion of the toolchain an evaluation shows its runs, the
# tests that hold it, and what each test's body must hold.
ECM = 'apps/cli/tests/eval_commands.rs'
TOOLCHAIN_CRITERIA = {
    1: [(EVC, 'a_lab_shows_the_persons_toolchain_to_its_agent_and_its_evaluator_never_its_build_cache',
         ['SEES_THE_TOOLCHAIN_AND_NO_CACHE', 'build-cache', '"process.exec"']),
        (EVC, 'a_labs_toolchain_is_walked_by_the_persons_own_secret_paths',
         ['"registry-token"', 'Verdict::Fail'])],
    2: [(EVC, 'a_case_requiring_a_program_the_sandbox_cannot_run_is_refused_before_anything_runs',
         ['"nothing ran"', 'requires oath-probe', 'no sandbox']),
        (ECM, 'an_experiment_whose_held_out_case_cannot_run_here_is_refused_before_its_search',
         ['heldout/tools/absent.toml', '"no trial ran"'])],
    3: [(EVC, 'a_toolchain_folder_holding_the_evaluation_directory_or_a_corpus_is_left_out',
         ['refused().len(), 1', '"the corpus"']),
        (ECM, 'a_relative_corpus_or_data_directory_is_never_shown_to_a_run_through_the_toolchain',
         ['"a relative corpus"', '"a relative data directory"'])],
    4: [(EVC, 'required_programs_are_format_threes_and_refused_when_not_bare_names',
         ['format 3 added', '"twice"', '"/usr/bin/rustc"'])],
    5: [(ECM, 'an_eval_run_shows_the_persons_toolchain_and_refuses_a_corpus_it_cannot_run_before_any_runs',
         ['run_ids(&stdout).is_empty()', 'tools/probe@1  PASS'])],
    6: [(EVC, 'a_command_oracle_runs_where_held_out_material_is_kept_and_an_agents_process_does_not',
         ['no process may run where held-out material is kept', 'Verdict::Fail'])],
    7: [(EVC, 'each_coding_cases_test_passes_its_scripted_fix_and_fails_the_fixture_unfixed',
         ['"rustc", "cc"', 'Verdict::Fail', 'FileContains']),
        (EVC, 'a_coding_cases_check_is_failed_by_code_that_ends_its_process_or_games_equality',
         ['std::process::exit(0)', '.init_array', 'PartialEq<i32>']),
        (ECM, 'the_project_corpus_search_set_passes_through_the_installed_binary',
         ['coding/patch-three-ops-as-read@4'])],
    8: [(EVC, 'every_search_case_bounds_its_input_and_output_tokens',
         ['max_input_tokens.is_some()', 'max_output_tokens.is_some()'])],
}


@check('eval toolchain',
       (EVC, 'fn every_search_case_bounds_its_input_and_output_tokens()',
        'fn every_search_case_bounds_its_tokens()'),
       (ECM, 'run_ids(&stdout).is_empty()', 'true'))
def eval_toolchain(t, problems, ok):
    before = len(problems)
    held_criteria(t, problems, 'eval toolchain', TOOLCHAIN_CRITERIA, 8)
    if len(problems) == before:
        ok(f"{'eval toolchain':18} each of its eight criteria held by its "
           f"{sum(len(v) for v in TOOLCHAIN_CRITERIA.values())} tests")

# Each acceptance criterion of how an evaluation measures what a run was given,
# the tests that hold it, and what each test's body must hold.
ECR = 'crates/runtime/tests/eval_critical_reads.rs'
ELV = 'crates/runtime/tests/eval_live.rs'
MEASURE_CRITERIA = {
    1: [(ECR, 'a_critical_tool_result_is_the_same_call_however_its_arguments_are_written',
         ['"path": "src/consts.rs"', 'src\\/consts.rs', 'Verdict::Fail']),
        ('crates/core/src/json.rs', 'one_document_written_two_ways_gives_the_same_bytes',
         ['canonical_bytes(compact), canonical_bytes(spaced)']),
        ('crates/runtime/tests/harness_experiments.rs',
         'an_exported_comparison_survives_restart_and_leads_back_to_its_sources',
         ['projection_version, 2']),
        ('crates/store/tests/eval_store.rs',
         'a_repeated_read_found_again_under_a_new_fingerprint_is_recorded_once',
         ['assert_eq!(added, 3)', '"mining-finding_new"'])],
    2: [(ECR, 'a_critical_file_read_is_credited_by_the_lines_a_read_showed',
         ['"./src/consts.rs"', 'satisfied_by.len(), 1', '"file-read:src/consts.rs:320-320"']),
        (ECR, 'a_read_that_did_not_show_the_lines_named_is_not_credited',
         ['FailureClass::RetrievalMiss', '"../src/consts.rs"', 'Verdict::Fail']),
        (ECR, 'a_whole_file_item_needs_a_read_that_showed_every_line',
         ['"file-read:src/lib.rs"', 'Verdict::Fail'])],
    3: [('crates/runtime/src/tools.rs', 'what_a_read_showed_reads_back_from_its_observation',
         ['Some((318, 322))', 'read_shown(&read_observation']),
        ('crates/runtime/src/tools.rs', 'text_a_read_did_not_write_or_cut_after_it_was_credits_nothing',
         ['truncated', 'assert_eq!(read_shown(&text), None']),
        ('crates/runtime/src/tools.rs', 'a_first_line_shown_cut_is_no_line_shown_whole',
         ['", cut at "']),
        ('crates/runtime/src/tools.rs', 'a_hosts_note_after_a_read_leaves_what_it_showed',
         ['[process process_1 stopped', 'Some((10, 20))'])],
    4: [('crates/telemetry/src/compare.rs', 'runs_that_showed_a_read_item_by_other_reads_are_compared_item_by_item',
         ['Alignment::Same', 'ComparabilityVerdict::NotComparable']),
        ('crates/telemetry/src/compare.rs', 'a_read_item_stands_where_the_furthest_of_its_reads_did',
         ['FailureClass::ContextOmission', 'FailureClass::RetrievalMiss', 'Verdict::Unknown',
          'Fidelity::Pointer', 'TraceVisibility::Metadata'])],
    5: [('crates/telemetry/src/compare.rs', 'a_reader_is_shown_only_the_reads_its_view_shows_the_fingerprint_of',
         ['"the fingerprint leaked"', 'satisfied_by.is_empty()'])],
    6: [(ECR, 'a_critical_file_read_is_format_threes_and_refused_when_malformed',
         ['"format 3"', '"../outside"', 'kind = "FILE_READ"'])],
    7: [(EVC, 'a_doc_comment_is_judged_by_the_compiler_never_by_its_words',
         ['"plain-comment"', 'Oracle::FileContains', '#[doc = ']),
        (EVC, 'every_coding_fixtures_scripted_fix_leaves_code_that_compiles',
         ['"coding/fix-sub"', 'not compiling', 'eval-held-out'])],
    8: [('crates/runtime/src/budget.rs', 'a_calls_input_is_priced_at_the_dearest_its_class_can_be',
         ['Some(875_000)', 'cache_write_micros_per_mtok: Some(1_250_000)']),
        ('crates/runtime/src/eval/cost.rs', 'a_declared_price_bounds_each_token_at_the_dearest_its_class_can_be',
         ['240_000', 'dearest_input_micros_per_mtok(), 2_500_000'])],
}


@check('evaluation measure',
       (ECR, 'fn a_critical_file_read_is_credited_by_the_lines_a_read_showed()',
        'fn a_critical_file_read_is_credited()'),
       ('crates/runtime/src/budget.rs', 'Some(875_000)', 'Some(1_000_000)'))
def evaluation_measure(t, problems, ok):
    before = len(problems)
    held_criteria(t, problems, 'evaluation measure', MEASURE_CRITERIA, 8)
    if len(problems) == before:
        ok(f"{'evaluation measure':18} each of its eight criteria held by its "
           f"{sum(len(v) for v in MEASURE_CRITERIA.values())} tests")

# Each acceptance criterion of what the baseline is measured again with, the
# tests that hold it, and what each test's body must hold.
RERUN_CRITERIA = {
    1: [(EVC, 'every_search_case_bounds_each_turn_by_cost_below_its_token_ceilings',
         ['max_cost_micros', 'by_tokens > cost'])],
    2: [(TEV, 'emphasis_code_marks_and_spacing_neither_defeat_a_reference_nor_hide_an_excluded_string',
         ['"**`_`**"', '5f1d0e9a7c3b']),
        (EVC, 'an_answers_emphasis_neither_defeats_a_reference_nor_hides_what_it_excludes',
         ['Verdict::Fail, "code marks hid the token"', 'names nothing to cite']),
        ('crates/telemetry/src/compare.rs', 'runs_judged_under_different_answer_matching_are_not_compared',
         ['"answer matching differs"', 'written.get("answer_match").is_none()'])],
    3: [(ECR, 'critical_lines_are_credited_by_a_search_hit_or_a_read_that_showed_them_whole',
         ['"inspect.search"', '"inspect.file"', 'satisfied_by.len(), 1']),
        (ECR, 'critical_lines_no_result_showed_whole_are_not_credited',
         ['FailureClass::RetrievalMiss', '"**/*.md"', 'Verdict::Fail']),
        (ECR, 'critical_lines_are_format_threes_and_refused_when_malformed',
         ['"format 3"', '"../outside"', 'kind = "LINES_SHOWN"', 'both lines are named']),
        ('crates/runtime/src/tools.rs', 'what_a_search_showed_reads_back_from_its_observation',
         ['search_shown(&observed)', 'covers("src/consts.rs", 320, 321)', '[process process_1']),
        ('crates/runtime/src/tools.rs', 'text_a_search_did_not_write_or_cut_after_it_was_credits_nothing',
         ['cut_inside_a_row', 'one_row_short', 'assert_eq!(search_shown(text), None']),
        ('crates/telemetry/src/compare.rs',
         'critical_lines_stand_where_the_furthest_of_the_results_that_showed_them_did',
         ['FailureClass::ContextOmission', 'FailureClass::RetrievalMiss', 'Fidelity::Pointer'])],
    4: [(ECR, 'a_fact_a_search_found_reaches_the_model_and_the_line_that_changes_it_needs_a_read',
         ['"research/combine-two-docs"', '"research/read-past-the-snippet"',
          'the hit showed line 3 alone'])],
    5: [('crates/runtime/src/tools.rs',
         'a_refusal_naming_a_secret_path_says_inspect_file_reads_it_once_the_person_allows',
         ['".env looks like a secret"', 'DenialReason::ApprovalDenied', '"https://example.invalid/.env"',
          'name it here and the person is asked']),
        ('crates/core/src/capability.rs', 'every_denial_reason_is_worded_for_the_model',
         ['!words.contains(variant)', '"no grant in this session covers it"'])],
    6: [('crates/runtime/tests/agent_loop.rs', 'a_turn_past_its_tool_call_limit_is_given_a_last_call_to_say_where_it_stopped',
         ['"the third was never run"', '"host.tool_limit"), [2, 4]', 'outcome.model_calls, 4']),
        ('crates/runtime/tests/agent_loop.rs', 'a_turn_that_answers_within_its_tool_call_limit_completes_told_once_that_one_was_left',
         ['LoopOutcome::TurnComplete', '"host.tool_limit"), [2]']),
        ('crates/runtime/tests/agent_loop.rs', 'the_calls_of_one_answer_past_the_tool_call_limit_are_refused_and_the_rest_run',
         ['["inspect.file", "inspect.search"]']),
        ('crates/runtime/tests/agent_loop.rs', 'a_turn_past_its_tool_call_limit_with_no_model_call_left_ends_stopped_by_that_limit',
         ['tool calls reached its limit of 2', 'outcome.model_calls, 3']),
        ('crates/runtime/tests/agent_loop.rs', 'a_turns_last_model_call_is_told_it_is_the_last',
         ['"host.model_call_limit"', 'model calls reached its limit of 2']),
        ('crates/runtime/tests/agent_loop.rs',
         'a_turns_last_call_past_its_tool_call_limit_is_kept_from_the_no_progress_bound',
         ['max_no_progress_iterations: Some(2)', '"host.model_call_limit").is_empty()']),
        ('crates/runtime/tests/session_waits.rs',
         'a_turn_past_its_tool_call_limit_that_waits_resumes_to_its_last_call',
         ['"person.ask"', 'the resumed turn\'s last call is told the limit is reached']),
        ('crates/runtime/tests/structured_output.rs',
         'a_schema_bearing_turn_past_its_tool_call_limit_ends_there_without_a_last_call',
         ['"no last call was made"', 'InferenceOutputRejected'])],
    7: [(EVC, 'a_search_case_limits_calls_only_where_the_count_is_its_question',
         ['COUNT_IS_THE_QUESTION', '"research/find-definition-by-search"', 'a turn nobody watches'])],
    8: [(TEV, 'only_a_completed_task_is_taken_for_a_completed_turn',
         ['assert!(outcome_meets(TurnComplete, TaskComplete))',
          'assert!(!outcome_meets(TaskComplete, TurnComplete))']),
        (EVC, 'a_turn_that_completed_its_task_meets_a_case_expecting_a_completed_turn',
         ['"a completed task meets a completed turn"', 'r.outcome_match, 2']),
        ('crates/telemetry/src/compare.rs', 'runs_judged_under_different_turn_outcome_matching_are_not_compared',
         ['"turn outcome matching differs"', 'written.get("outcome_match").is_none()'])],
    9: [(ELV, 'a_call_whose_answer_was_lost_is_counted_at_the_most_it_was_admitted',
         ['bounded >= 1', 'cost < 100_000']),
        (ELV, 'a_call_never_sent_is_counted_at_nothing',
         ['assert_eq!(bounded, 0)', 'Second::NeverSent']),
        (ELV, 'a_call_recorded_before_billing_was_is_counted_at_what_its_turns_cost_limit_had_left',
         ['Some(100_000)', 'unlimited.spent().unwrap(), None', 'as_written_before_billing']),
        (ELV, 'a_call_lost_on_a_free_route_is_counted_at_nothing_beside_a_priced_one',
         ['assert_eq!(lost, 1', 'lab.spent().unwrap(), Some(told)']),
        (ELV, 'an_experiment_goes_on_when_a_trials_answer_was_lost',
         ['bounded_by_tokens_alone', 'ran.is_ok()']),
        (ELV, 'regret_goes_on_past_a_lost_call_and_never_measures_a_route_by_its_bound',
         ['cost_of("plain"), None', 'cost_of("better"), Some(0)'])],
    10: [('crates/store/tests/released_migrations.rs',
          'no_operational_migration_changes_once_a_store_may_have_applied_it',
          ['holds_to(Schema::Operational, OPERATIONAL)']),
         ('crates/store/tests/released_migrations.rs',
          'no_evaluation_migration_changes_once_a_store_may_have_applied_it',
          ['holds_to(Schema::Evaluation, EVALUATION)'])],
    11: [('crates/inference/tests/transport_failures.rs',
          'a_connection_lost_once_made_is_not_told_as_never_made',
          ['TransportError::Interrupted(_)']),
         ('crates/inference/tests/transport_failures.rs',
          'a_transports_cause_reaches_the_adapters_error_as_a_network_failure',
          ['Billed::NotSent', 'Billed::Unknown']),
         ('crates/inference/tests/transport_failures.rs',
          'a_call_out_of_time_before_a_connection_took_it_was_never_sent',
          ['"no connection was made within"', 'Billed::NotSent', 'Billed::Unknown']),
         ('crates/inference/tests/openai_plan.rs', 'an_account_without_access_sends_nothing',
          ['outage.billed, Billed::NotSent']),
         ('crates/inference/tests/anthropic_adapter.rs',
          'what_a_failed_call_was_billed_is_known_by_how_far_it_got',
          ['Billed::NotSent', 'Billed::Reported', 'Billed::Unknown', 'Some(120)',
           'could not be read']),
         ('crates/inference/tests/openai_adapter.rs',
          'what_a_failed_call_was_billed_is_known_by_how_far_it_got',
          ['Billed::NotSent', 'Billed::Reported', 'Billed::Unknown']),
         ('crates/inference/tests/compatible_adapter.rs',
          'what_a_failed_call_was_billed_is_known_by_how_far_it_got',
          ['Billed::NotSent', 'Billed::Reported', 'Billed::Unknown', 'Some(50)']),
         ('crates/inference/src/script.rs',
          'a_failure_turn_is_billed_as_reported_unless_it_says_otherwise',
          ['Billed::Reported', '"billed":"UNKNOWN"', '"billed":"NOT_SENT"']),
         ('crates/core/src/inference.rs',
          'a_call_billed_at_most_its_admission_is_charged_the_larger_of_that_and_its_usage',
          ['1_300', 'Some(Billing::Reported)', '"nothing says what it was admitted"']),
         ('crates/core/src/inference.rs', 'a_calls_admitted_spend_prices_every_token_at_its_dearest',
          ['Some(5_265)', '"3.75 micro-units charged as 4"']),
         ('crates/runtime/tests/agent_loop.rs',
          'a_lost_answer_is_charged_what_it_was_admitted_and_its_turn_ends_on_the_limit_it_reaches',
          ['LoopOutcome::BudgetExhausted', '"no retry was made"', 'Billing::AtMost']),
         ('crates/runtime/tests/agent_loop.rs',
          'a_call_answered_with_an_error_or_never_sent_is_charged_nothing',
          ['LoopOutcome::TurnComplete', 'Billing::NotSent', 'Billing::Reported']),
         ('crates/runtime/tests/model_answers.rs', 'a_cancelled_call_is_billed_by_whether_it_was_made',
          ['"the waiting call was never made"', 'Billing::NotSent', 'Billing::AtMost']),
         ('crates/runtime/tests/model_answers.rs',
          'a_prompt_cut_short_without_saying_so_is_charged_what_was_reported',
          ['max_output_tokens: Some(4_096)', 'Billing::Reported']),
         ('crates/runtime/tests/session_waits.rs',
          'a_turn_resumed_after_a_lost_answer_is_still_charged_what_that_call_was_admitted',
          ['admitted[2] <= 100', 'the resumed turn still counts the lost call']),
         ('crates/runtime/src/agents.rs', 'a_ledgers_spend_counts_a_lost_call_at_what_it_was_admitted',
          ['1_000 + 3 * 300', '9_000 + 3 * 1_200']),
         ('crates/runtime/tests/startup_recovery.rs',
          'an_invocation_its_host_stopped_is_unknown_and_billed_at_most_what_it_was_admitted',
          ['Some(oath_core::inference::Billing::AtMost), 1_000']),
         ('crates/runtime/tests/startup_recovery.rs',
          'an_invocation_its_host_stopped_with_no_admission_recorded_charges_nothing',
          ['(None, 0)']),
         ('crates/store/src/migration.rs',
          'migration_0050_adds_an_invocations_admission_and_billing_null_on_every_row_before',
          ['"at most what was never recorded"', '"recorded nothing"']),
         ('crates/store/tests/repository_inference.rs', 'an_invocations_admission_and_billing_round_trip',
          ['"its end leaves its admission alone"', '(read.admitted, read.billing), (None, None)']),
         ('crates/protocol/src/event_body.rs', 'a_calls_frame_says_what_it_was_billed',
          ['"AT_MOST"', 'before["billing"].is_null()'])],
}
RERUN_COUNT = 11


@check('baseline measure',
       (EVC, 'by_tokens > cost', 'by_tokens >= 0'),
       ('crates/telemetry/src/compare.rs', '"answer matching differs"', '"answer matching"'),
       (ECR, 'the hit showed line 3 alone', 'the hit showed it'),
       ('crates/core/src/capability.rs', '!words.contains(variant)', 'words.len() > 0'),
       ('crates/runtime/tests/agent_loop.rs', '"the third was never run"', '"the third ran"'),
       ('crates/telemetry/src/compare.rs', '"turn outcome matching differs"', '"turn outcome matching"'),
       (ELV, 'cost < 100_000', 'cost <= 100_000'),
       ('crates/runtime/tests/agent_loop.rs', '"no retry was made"', '"a retry was made"'),
       ('crates/inference/tests/transport_failures.rs', 'TransportError::Interrupted(_)',
        'TransportError::Read(_)'))
def baseline_measure(t, problems, ok):
    before = len(problems)
    held_criteria(t, problems, 'baseline measure', RERUN_CRITERIA, RERUN_COUNT)
    if len(problems) == before:
        ok(f"{'baseline measure':18} each of its {RERUN_COUNT} criteria held by its "
           f"{sum(len(v) for v in RERUN_CRITERIA.values())} tests")


# A release runs the whole CI gate on its tag before anything is built or
# published, and the gate runs these checks for real, so a failing check stops
# a release. Every job of the release but the tag's own check and the gate
# itself waits on the gate; CI can be called by it; its conformance step runs
# the self-test and the checks, and the full check where docs/ is present, and
# no step or job of CI is let fail without failing the run; and `just
# conformance` runs what CI runs. And, since CI cannot run the checks against
# docs/, the release checks the maintainer's attestation that the full check
# passed on its tree, and nothing is built before that check; CI and `just
# check` run its self-test.
CONFORMANCE_STEP = (
    'python3 scripts/check_public_conformance.py --self-test',
    'python3 scripts/check_public_conformance.py',
    'if [ -d docs ]; then',
    'python3 docs/tools/check_specification_conformance.py',
    'else',
    'echo "::warning::the checks against docs/ did not run: docs/ is absent from this checkout"',
    'echo "Against docs/: NOT RUN, docs/ is absent from this checkout." >> "$GITHUB_STEP_SUMMARY"',
    'fi',
)
CONFORMANCE_RECIPE = (
    '#!/bin/sh',
    'set -e',
    'python3 scripts/check_public_conformance.py --self-test',
    'if [ -d docs ]; then',
    'python3 docs/tools/check_specification_conformance.py',
    'else',
    'python3 scripts/check_public_conformance.py',
    'echo "docs/ is not in this checkout; the checks against it did not run"',
    'fi',
)
ATTESTATION_VERIFY = 'python3 scripts/attest_conformance.py --verify'
ATTESTATION_SELF_TEST = 'python3 scripts/attest_conformance.py --self-test'


@check('release gate',
       ('.github/workflows/release.yml', 'needs: [version, gate]', 'needs: [version]'),
       ('.github/workflows/ci.yml', '      - name: Lint\n', '      - name: Lint\n        continue-on-error: true\n'),
       ('.github/workflows/ci.yml', CONFORMANCE_STEP[0], 'true'),
       ('justfile', CONFORMANCE_RECIPE[2] + '\n', 'true\n'),
       ('justfile', 'exceptions conformance attestation-check test', 'exceptions attestation-check test'),
       ('.github/workflows/release.yml', 'needs: [version, gate, attested]', 'needs: [version, gate]'),
       ('.github/workflows/release.yml', '        run: ' + ATTESTATION_VERIFY + '\n', '        run: true\n'),
       ('.github/workflows/ci.yml', '        run: ' + ATTESTATION_SELF_TEST + '\n', '        run: true\n'),
       ('justfile', 'conformance attestation-check test', 'conformance test'))
def release_gate(t, problems, ok):
    before = len(problems)
    release = workflow_jobs(t.text('.github/workflows/release.yml'))
    gates = [name for name, block in release.items()
             if re.search(r'^    uses: \./\.github/workflows/ci\.yml\s*$', block, re.M)]
    if len(gates) != 1:
        problems.append(f"release gate: {len(gates)} jobs of release.yml run ci.yml, not one")
    else:
        for name, block in release.items():
            if name in (gates[0], 'version'):
                continue
            if gates[0] not in needs(block):
                problems.append(f"release gate: release.yml's {name} does not wait on {gates[0]}, the CI gate")
    ci = t.text('.github/workflows/ci.yml')
    if not re.search(r'^  workflow_call:', ci, re.M):
        problems.append("release gate: ci.yml cannot be called by the release")
    if 'continue-on-error' in ci:
        problems.append("release gate: a step or job of ci.yml may fail without failing the run")
    step = re.search(r'^      - name: Specification conformance\n        run: \|\n((?:          .*\n)+)', ci, re.M)
    lines = [l.strip() for l in step.group(1).splitlines()] if step else []
    if lines != list(CONFORMANCE_STEP):
        problems.append(f"release gate: ci.yml's conformance step runs {lines}, not {list(CONFORMANCE_STEP)}")
    just = t.text('justfile')
    recipe = re.search(r'^conformance:\n((?:    .*\n)+)', just, re.M)
    if not recipe or [l.strip() for l in recipe.group(1).splitlines()] != list(CONFORMANCE_RECIPE):
        problems.append(f"release gate: `just conformance` does not run {list(CONFORMANCE_RECIPE)}")
    checks = re.search(r'^check: (.*)$', just, re.M)
    if not checks or 'conformance' not in checks.group(1).split():
        problems.append("release gate: `just check` does not run `conformance`")
    attesting = [name for name, block in release.items()
                 if re.search(r'^        run: ' + re.escape(ATTESTATION_VERIFY) + r'\s*$', block, re.M)]
    if len(attesting) != 1:
        problems.append(f"release gate: {len(attesting)} jobs of release.yml check the conformance "
                        f"attestation, not one")
    else:
        for name, block in release.items():
            if name in (attesting[0], 'version') + tuple(gates[:1]):
                continue
            if attesting[0] not in needs(block):
                problems.append(f"release gate: release.yml's {name} does not wait on {attesting[0]}, "
                                f"the attestation's check")
    if not re.search(r'^        run: ' + re.escape(ATTESTATION_SELF_TEST) + r'\s*$', ci, re.M):
        problems.append("release gate: ci.yml does not run the attestation's self-test")
    self_test = re.search(r'^attestation-check:\n((?:    .*\n)+)', just, re.M)
    if (not self_test or [l.strip() for l in self_test.group(1).splitlines()] != [ATTESTATION_SELF_TEST]
            or not checks or 'attestation-check' not in checks.group(1).split()):
        problems.append("release gate: `just check` does not run the attestation's self-test")
    if len(problems) == before:
        ok(f"{'release gate':18} a release builds nothing before the CI gate, which runs the "
           f"conformance checks and lets nothing fail unseen, and the maintainer's attestation that "
           f"the full run passed on its tree")


# ── Running them ─────────────────────────────────────────────────────────────

def run(tree=HERE, say=print):
    """Run every check against `tree`, saying what holds; the problems found.
    A check that cannot run, a file gone or a pattern that no longer reads,
    is a problem, never a pass."""
    problems = []
    for name, fn, _ in CHECKS:
        before = len(problems)
        oks = []
        try:
            fn(tree, problems, oks.append)
        except Exception as e:  # noqa: BLE001, a crash is a finding
            del problems[before:]
            problems.append(f"{name}: the check could not run: {type(e).__name__}: {e}")
            continue
        for line in oks:
            say(f"  ok  {line}")
    return problems


def self_test():
    """Each check passes on the tree as it is and fails on each of its
    breaking edits; and each edit's text is where the edit says it is."""
    failures = []
    if not CHECKS:
        failures.append("no checks registered")
    if run(HERE, say=lambda _line: None):
        failures.append("the checks do not pass on the tree as it is; run them without --self-test")
    cases = 0
    for name, fn, breaks in CHECKS:
        if not breaks:
            failures.append(f"{name}: names no edit that breaks it")
        for path, old, new in breaks:
            cases += 1
            text = HERE.text(path)
            if old not in text:
                failures.append(f"{name}: the edit's text is no longer in {path}: {old[:60]!r}")
                continue
            broken = Tree('.', {path: text.replace(old, new)})
            found = []
            try:
                fn(broken, found, lambda _line: None)
            except Exception:  # noqa: BLE001, failing to read is failing
                found.append('crashed')
            if not found:
                failures.append(f"{name}: still passes with {path} edited ({old[:40]!r} -> {new[:40]!r})")
    if failures:
        print(f"check_public_conformance self-test: {len(failures)} FAILURE(S)")
        for f in failures:
            print("  -", f)
        return 1
    print(f"  ok  check_public_conformance self-test, {len(CHECKS)} checks, {cases} breaking edits")
    return 0


def summarize(problems):
    """The job's summary, where CI runs this: what ran publicly, and how it
    ended, so a reader can tell a public check from a private one."""
    summary = os.environ.get('GITHUB_STEP_SUMMARY')
    if not summary:
        return
    with open(summary, 'a') as out:
        out.write("### Public conformance\n\n")
        if problems:
            out.write(f"{len(CHECKS)} checks ran; {len(problems)} problem(s) found.\n\n")
        else:
            out.write(f"{len(CHECKS)} checks ran, every one passed.\n\n")


def main(arguments):
    if arguments == ['--self-test']:
        return self_test()
    if arguments:
        print(f"usage: {sys.argv[0]} [--self-test]", file=sys.stderr)
        return 2
    print(f"public conformance: {len(CHECKS)} checks of the code against what the repository holds")
    problems = run()
    summarize(problems)
    print()
    if problems:
        print(f"{len(problems)} PUBLIC CONFORMANCE PROBLEM(S):")
        for p in problems:
            print("  -", p)
        return 1
    print("the code and the repository's own tables conform")
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
