"""Pin the fixture quarantines and keep test bodies compiled everywhere."""
from pathlib import Path
import re
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
EXPECTED = ['t3_snapshot_catchup_then_consecutive_append', 't1_follower_offline_enrollment_and_reopen', 't2_leader_offline_reads_and_unknown_retry', 'u6_cancelled_callers_keep_engine_permits_until_resolution', 't4_registry_revocation_snapshot_and_prune', 'r6_shutdown_report_cancelled_proposal', 'r6_shutdown_report_store_only', 'r6_shutdown_report_normal_and_reaped_panic']
REASON = 'Windows three-node quarantine: docs/reviews/m3-cluster-third-attempt-owner-disposition.md'
WINDOWS_UNSAMPLED = ['r1_apply_wait_deadline', 'r2_isolated_read_refusal', 'r3_store_wait_deadline_and_heartbeat', 'r4_read_admission_and_caller_abort', 'r5_shutdown_read_owners']
ISSUANCE = ['i1_happy_retry', 'i2_follower_no_append', 'i3_single_consumption_race', 'i4_leadership_loss', 'i5_remove_between_guards', 'i6_actual_post_wait_clock', 'i7_adapter_rejects_forged_shapes_and_mismatches', 'i8_removed_leaf_remains_chain_valid_stale_registry', 'i9_private_material_never_persisted', 'hook_store_identity_and_admission', 'retained_record_is_required_even_while_member_remains_authorized']
ISSUANCE_REQUIRED = ['anchored_single_voter_receipt_replay_and_revocation']
REASON_FIXTURE = 'Windows whole-fixture quarantine: docs/adr/0024-windows-three-node-test-quarantine.md'
PURE = 'read_failure_attribution_covers_all_errors'
TLS_SENDER_MISMATCH = 'authenticated_sender_mismatch_and_assumed_founder_control'
TLS_NON_WINDOWS_REASON = 'intermittent NotLeader quarantine: docs/ROADMAP.md Known issues (Engine fix hold)'
TLS_NON_WINDOWS_GATE = (
    '#[cfg_attr(\n    not(target_os = "windows"),\n    ignore = "'
    + TLS_NON_WINDOWS_REASON + '"\n)]\n'
)
TLS_STORE_LOCK = 'store_lock_wait_does_not_block_runtime'
TLS_STORE_LOCK_MACOS_REASON = (
    'ADR 0056 macOS single-case quarantine: main run 45906354582 attempt 1 '
    '([DIAG-3n] lag=288@738 ticks=10 cand=Cpu)'
)
TLS_STORE_LOCK_MACOS_GATE = (
    '#[cfg_attr(\n    target_os = "macos",\n    ignore = "'
    + TLS_STORE_LOCK_MACOS_REASON + '"\n)]\n'
)
TLS_FIXTURE = ['enrolled_target_binding_revocation_and_stale_acceptance', TLS_SENDER_MISMATCH, TLS_STORE_LOCK]
TLS_REQUIRED = ['live_verifier_does_not_retain_store_and_poison_refuses', 'founder_joiner_mutual_tls_real_identities', 'learner_catch_up_gives_joiner_own_registry']
TLS_PURE = ['tls_single_node_directory_precondition']
MEMBERSHIP_UNSAMPLED = ['interrupted_joint_exact_guarded_flatten']


def assert_membership_contract(source, parent):
    assert_fixture_quarantine(source, ((MEMBERSHIP_UNSAMPLED, REASON_FIXTURE),))
    binding = '#[cfg(test)]\nmod membership_contract_tests;'
    assert parent.count(binding) == 1
    assert parent.count('mod membership_contract_tests;') == 1
    # No parent predicate may silently hide the new module on Unix.
    prefix = parent.split('mod membership_contract_tests;')[0]
    attrs = re.search(r'((?:#\[[^\]]*\]\s*)+)$', prefix)
    assert attrs and attrs[1].strip() == '#[cfg(test)]'
    assert len(EXPECTED) == 8
    assert set(MEMBERSHIP_UNSAMPLED).isdisjoint(EXPECTED + WINDOWS_UNSAMPLED)
    assert len(EXPECTED + WINDOWS_UNSAMPLED + ISSUANCE + TLS_FIXTURE + MEMBERSHIP_UNSAMPLED) == 28


class MembershipQuarantineTests(unittest.TestCase):
    def test_unsampled_membership_contract(self):
        base = ROOT / 'crates/arxd/src/cluster'
        source = (base / 'consensus/membership_contract_tests.rs').read_text(encoding='utf-8')
        parent = (base / 'consensus.rs').read_text(encoding='utf-8')
        assert_membership_contract(source, parent)
        gate = '#[cfg_attr(\n    target_os = "windows",\n    ignore = "' + REASON_FIXTURE + '"\n)]'
        name = MEMBERSHIP_UNSAMPLED[0]
        signature = 'async fn ' + name + '('
        test = '#[tokio::test(flavor = "current_thread")]\n' + gate + '\n' + signature
        mutants = [
            source.replace(gate, ''),
            source.replace(gate, gate.replace('windows', 'linux')),
            source.replace(gate, gate.replace('target_os = "windows"', 'target_family = "unix"')),
            source.replace(gate, gate.replace('target_os = "windows"', 'all()')),
            source.replace(REASON_FIXTURE, 'wrong reason'),
            source.replace(signature, 'async fn renamed('),
            source.replace(test, 'async fn removed('),
            source + '\n' + test + ') {}\n',
            source + '\n#[test]\nfn hidden() {}\n',
            '#![cfg(unix)]\n' + source,
            '#![ignore]\n' + source,
        ]
        for mutant in mutants:
            self.assertNotEqual(source, mutant)
            with self.assertRaises(AssertionError):
                assert_membership_contract(mutant, parent)
        binding = '#[cfg(test)]\nmod membership_contract_tests;'
        for replacement in ['', 'mod membership_contract_tests;', '#[cfg(unix)]\nmod membership_contract_tests;',
                            binding + '\n' + binding, '#[cfg(unix)]\n' + binding]:
            mutant = parent.replace(binding, replacement)
            self.assertNotEqual(parent, mutant)
            with self.assertRaises(AssertionError):
                assert_membership_contract(source, mutant)
        for variable, value in [('MEMBERSHIP_UNSAMPLED', []), ('EXPECTED', EXPECTED + MEMBERSHIP_UNSAMPLED)]:
            with patch(__name__ + '.' + variable, value):
                with self.assertRaises(AssertionError):
                    assert_membership_contract(source, parent)
        # Pin the unchanged sampler selection independently of the Rust guard.
        import windows_diag_sample as sample
        self.assertEqual(set(sample.IDS), set(EXPECTED))
        self.assertEqual(len(sample.IDS), 8)
        self.assertNotIn('membership_contract_tests', sample.FILTER)


def assert_fixture_quarantine(source, groups, pure=(), *, required=()):
    names = [name for group, _ in groups for name in group]
    assert len(names) == len(set(names))
    functions = re.findall(r'^async fn ([a-z0-9_]+)\(', source, re.M)
    attributes = re.findall(r"#\s*!?\s*\[([^\]]*)\]", source)
    # No alternate spelling/predicate can skip Unix coverage or hide a new test.
    allowed = {re.sub(r"\s+", "", 'cfg_attr(target_os="windows",ignore="' + reason + '")')
               for _, reason in groups}
    for attribute in attributes:
        if re.match(r"\s*cfg(?:_attr)?\b", attribute) or re.search(r"\bignore\b", attribute):
            assert re.sub(r"\s+", "", attribute) in allowed
    for group, reason in groups:
        actual = re.findall(
            r'#\[cfg_attr\(\s*target_os\s*=\s*"windows",\s*ignore\s*=\s*"'
            + re.escape(reason) + r'"\s*\)\]\s*async fn ([a-z0-9_]+)\(', source)
        assert sorted(actual) == sorted(group)
    assert source.count('ignore') == len(names)
    for name in names:
        assert functions.count(name) == 1
    tests = re.findall(r'((?:#\[[^\]]*\]\s*)+)(?:async )?fn ([a-z0-9_]+)\(', source)
    actual_tests = []
    for attrs, name in tests:
        if 'tokio::test' in attrs or '#[test]' in attrs:
            actual_tests.append(name)
            if name in pure:
                assert attrs.strip() == '#[test]'
            elif name in required:
                assert 'tokio::test' in attrs
                assert not re.search(r'\bcfg(?:_attr)?\b|\bignore\b', attrs)
            else:
                assert 'tokio::test' in attrs and name in names
    assert sorted(actual_tests) == sorted(names + list(pure) + list(required))
    assert source.count('tokio::test') == len(names) + len(required)


def assert_windows_quarantine(source):
    assert_fixture_quarantine(source, ((EXPECTED, REASON), (WINDOWS_UNSAMPLED, REASON_FIXTURE)), (PURE,))


def assert_issuance_quarantine(source):
    assert_fixture_quarantine(source, ((ISSUANCE, REASON_FIXTURE),), required=ISSUANCE_REQUIRED)


REAL_REQUIRED = ('founder_init(', '.found(', '.enroll(', 'peer_registry()', 'pki::pump(')
REAL_FORBIDDEN = ('assume(', 'test_ticket', 'pki::leaf(', 'pki::registry(',
                  'pki::connections(', 'handshake(', 'Cluster', '[250')


PROOF_TOKENS = {
    'founder_joiner_mutual_tls_real_identities': (REAL_REQUIRED, REAL_FORBIDDEN),
    'learner_catch_up_gives_joiner_own_registry': (
        REAL_REQUIRED + ('add_learner(', 'applied_index_at_least('),
        REAL_FORBIDDEN + ('change_membership', 'initialize(', '.install(', 'AddVoter', 'authenticated'),
    ),
}


def assert_real_identity_body(source):
    segments = re.split(r'(?m)^((?:async )?fn [a-z0-9_]+\()', source)
    for name, (required, forbidden) in PROOF_TOKENS.items():
        bodies = [body for signature, body in zip(segments[1::2], segments[2::2])
                  if signature == 'async fn ' + name + '(']
        assert len(bodies) == 1
        for token in required:
            assert token in bodies[0], (name, token)
        for token in forbidden:
            assert token not in bodies[0], (name, token)


def assert_tls_engine_quarantine(source):
    assert_real_identity_body(source)
    windows_gate = '#[cfg_attr(\n    target_os = "windows",\n    ignore = "' + REASON_FIXTURE + '"\n)]\n'
    windows_binding = windows_gate + 'async fn ' + TLS_SENDER_MISMATCH + '('
    binding = TLS_NON_WINDOWS_GATE + windows_binding
    assert source.count(binding) == 1
    macos_binding = TLS_STORE_LOCK_MACOS_GATE + windows_gate + 'async fn ' + TLS_STORE_LOCK + '('
    assert source.count(TLS_STORE_LOCK_MACOS_GATE) == source.count(macos_binding) == 1
    stripped = source.replace(binding, windows_binding, 1).replace(TLS_STORE_LOCK_MACOS_GATE, '', 1)
    assert_fixture_quarantine(stripped,
                              ((TLS_FIXTURE, REASON_FIXTURE),), TLS_PURE, required=TLS_REQUIRED)
    segments = re.split(r'(?m)^((?:async )?fn [a-z0-9_]+\()', source)
    constructors = []
    for signature, body in zip(segments[1::2], segments[2::2]):
        if re.search(r'Cluster::(?:new|unfounded)\(', body):
            constructors.append(re.search(r'fn ([a-z0-9_]+)', signature)[1])
    assert sorted(constructors) == sorted(TLS_FIXTURE)
    assert source.count('use super::super::three_node::{Cluster, code, mint};') == 1


def assert_issuance_required(source):
    # Both inner and outer attributes are covered. Only cfg(test) is permitted;
    # no conditional predicate may remove or skip issuance coverage.
    for attribute in re.findall(r"#\s*!?\s*\[([^\]]*)\]", source):
        if re.search(r"\bignore\b", attribute):
            raise AssertionError("issuance tests must run on every OS")
        if re.match(r"\s*cfg(?:_attr)?\b", attribute):
            if re.sub(r"\s+", "", attribute) != "cfg(test)":
                raise AssertionError("issuance tests must run on every OS")


def assert_issuance_modules(issue, pki):
    assert_issuance_required(issue)
    assert_issuance_required(pki)
    for source, declaration in [
        (issue, '#[cfg(test)]\n#[path = "issue_tests.rs"]\nmod issue_tests;'),
        (issue, '#[cfg(test)]\n#[path = "tls_engine_tests.rs"]\nmod tls_engine_tests;'),
        (pki, '#[cfg(test)]\nmod tests;'),
        (pki, '#[cfg(test)]\nmod tls_tests;'),
    ]:
        if source.count(declaration) != 1:
            raise AssertionError("issuance test module must retain its binding")


def assert_founder_binding(found):
    assert_issuance_required(found)
    if found.count('#[cfg(test)]\n#[path = "found_tests.rs"]\nmod found_tests;') != 1:
        raise AssertionError("founder test binding required")


def assert_subject_seal(sources):
    issue = sources["consensus/issue.rs"]
    if len(re.findall(r"(?m)^mod sealed\s*\{", issue)) != 1:
        raise AssertionError("private seal required")
    if re.search(r"pub(?:\([^)]*\))?\s+mod sealed", issue):
        raise AssertionError("seal must be private")
    traits = [(p, len(re.findall(r"trait LeafSubject\b", text))) for p, text in sources.items()]
    if [(p,n) for p,n in traits if n] != [("consensus/issue.rs",1)]:
        raise AssertionError("trait must live beside seal")
    impls = sorted((p, subject) for p, text in sources.items()
                   for subject in re.findall(r"impl\s+(?:\w+::)*Sealed\s+for\s+(\w+)", text))
    if impls != [("consensus/found.rs", "FounderTicket"), ("consensus/issue.rs", "IssueTicket")]:
        raise AssertionError("unexpected seal implementation")


class QuarantineTests(unittest.TestCase):
    def test_issuance_required_on_every_os(self):
        base = ROOT / "crates/arxd/src/cluster"
        issue = (base / "consensus/issue.rs").read_text(encoding="utf-8")
        pki = (base / "pki.rs").read_text(encoding="utf-8")
        assert_issuance_modules(issue, pki)
        mutations = [
            '#[ignore]', '#![cfg(unix)]', '#![cfg(not(windows))]',
            '#[cfg(windows)]', '#[cfg(unix)]', '#[cfg(target_os = "linux")]',
            '#[cfg_attr(target_family = "unix", ignore)]',
            '#[cfg_attr(all(), ignore)]', '#[cfg_attr(debug_assertions, ignore)]',
            '#[cfg(any())]', '#[cfg(target_env = "msvc")]',
            '#[cfg(target_vendor = "pc")]', '#[cfg(feature = "hidden")]',
        ]
        for relative in ["consensus/issue_tests.rs", "pki/tests.rs", "consensus/tls_engine_tests.rs", "pki/tls_tests.rs"]:
            source = (base / relative).read_text(encoding="utf-8")
            (assert_issuance_quarantine if relative == "consensus/issue_tests.rs" else assert_tls_engine_quarantine if relative == "consensus/tls_engine_tests.rs" else assert_issuance_required)(source)
            for mutation in mutations:
                with self.subTest(relative=relative, mutation=mutation):
                    with self.assertRaises(AssertionError):
                        (assert_issuance_quarantine if relative == "consensus/issue_tests.rs" else assert_tls_engine_quarantine if relative == "consensus/tls_engine_tests.rs" else assert_issuance_required)(mutation + source)
        for mutation in mutations:
            for parent in ("issue", "pki"):
                with self.subTest(parent=parent, mutation=mutation):
                    with self.assertRaises(AssertionError):
                        assert_issuance_modules(
                            mutation + issue if parent == "issue" else issue,
                            mutation + pki if parent == "pki" else pki,
                        )
        with self.assertRaises(AssertionError):
            assert_issuance_modules(issue.replace('mod issue_tests;', 'mod absent;'), pki)
        with self.assertRaises(AssertionError):
            assert_issuance_modules(issue, pki.replace('mod tests;', 'mod absent;'))

        with self.assertRaises(AssertionError):
            assert_issuance_modules(issue.replace('mod tls_engine_tests;', 'mod absent;'), pki)
        with self.assertRaises(AssertionError):
            assert_issuance_modules(issue, pki.replace('mod tls_tests;', 'mod absent;'))

    def test_founder_binding_and_seal(self):
        base = ROOT / "crates/arxd/src/cluster"
        found = (base / "consensus/found.rs").read_text(encoding="utf-8")
        tests = (base / "consensus/found_tests.rs").read_text(encoding="utf-8")
        assert_founder_binding(found)
        assert_issuance_required(tests)
        for mutation in ['#[ignore]', '#![cfg(unix)]', '#![cfg(not(windows))]',
                         '#[cfg(windows)]', '#[cfg(unix)]', '#[cfg(target_os = "linux")]',
                         '#[cfg_attr(target_family = "unix", ignore)]', '#[cfg_attr(all(), ignore)]',
                         '#[cfg_attr(debug_assertions, ignore)]', '#[cfg(any())]',
                         '#[cfg(target_env = "msvc")]', '#[cfg(target_vendor = "pc")]',
                         '#[cfg(feature = "hidden")]']:
            with self.subTest(mutation=mutation):
                with self.assertRaises(AssertionError):
                    assert_issuance_required(mutation + tests)
                with self.assertRaises(AssertionError):
                    assert_founder_binding(mutation + found)
        with self.assertRaises(AssertionError):
            assert_founder_binding(found.replace('mod found_tests;', 'mod absent;'))
        src = ROOT / "crates/arxd/src"
        sources = {p.relative_to(base).as_posix() if p.is_relative_to(base) else p.relative_to(src).as_posix(): p.read_text(encoding="utf-8") for p in src.rglob("*.rs")}
        assert_subject_seal(sources)
        for visibility in ['pub', 'pub(crate)']:
            mutated = dict(sources)
            mutated['consensus/issue.rs'] = mutated['consensus/issue.rs'].replace('mod sealed', visibility + ' mod sealed')
            with self.assertRaises(AssertionError):
                assert_subject_seal(mutated)
        moved = dict(sources)
        moved['consensus/issue.rs'] = moved['consensus/issue.rs'].replace('trait LeafSubject', 'trait MovedSubject')
        moved['other.rs'] = 'trait LeafSubject {}'
        with self.assertRaises(AssertionError):
            assert_subject_seal(moved)
        extra = dict(sources, **{'other.rs': 'impl issue::sealed::Sealed for Outsider {}'})
        with self.assertRaises(AssertionError):
            assert_subject_seal(extra)

    def test_real_identity_proof_tokens(self):
        source = (ROOT / 'crates/arxd/src/cluster/consensus/tls_engine_tests.rs').read_text(encoding='utf-8')
        assert_real_identity_body(source)
        for name, (required, forbidden) in PROOF_TOKENS.items():
            signature = 'async fn ' + name + '() {'
            prefix, rest = source.split(signature)
            body, separator, suffix = rest.partition('\n#[tokio::test')
            for token in forbidden:
                with self.subTest(name=name, forbidden=token):
                    with self.assertRaises(AssertionError):
                        assert_real_identity_body(prefix + signature + '\n// ' + token + '\n' + rest)
            for token in required:
                with self.subTest(name=name, required=token):
                    with self.assertRaises(AssertionError):
                        assert_real_identity_body(prefix + signature + body.replace(token, 'removed_token') + separator + suffix)

    def test_anchored_single_voter_required(self):
        source = (ROOT / "crates/arxd/src/cluster/consensus/issue_tests.rs").read_text(encoding="utf-8")
        name = ISSUANCE_REQUIRED[0]
        assert ISSUANCE_REQUIRED == ['anchored_single_voter_receipt_replay_and_revocation']
        signature = 'async fn ' + name + '() {'
        body = source.split(signature, 1)[1]
        assert body.count('ConsensusNode::start(') == 1
        for token in ('founder_init(', '.found(', '.enroll('):
            assert token in body
        assert not re.search(r'\bCluster\b', body)
        for mutant in (source.replace(signature, 'async fn renamed() {'),
                       source[:source.rfind('#[tokio::test')],
                       source.replace(signature, '#[ignore]\n' + signature),
                       source.replace(signature, '#[cfg(unix)]\n' + signature)):
            with self.assertRaises(AssertionError):
                assert_issuance_quarantine(mutant)
        with patch(__name__ + '.ISSUANCE_REQUIRED', []):
            with self.assertRaises(AssertionError):
                assert_issuance_quarantine(source)

    def test_exact_non_windows_sender_mismatch_quarantine(self):
        source = (ROOT / 'crates/arxd/src/cluster/consensus/tls_engine_tests.rs').read_text(encoding='utf-8')
        assert_tls_engine_quarantine(source)
        gate = TLS_NON_WINDOWS_GATE
        other = 'async fn store_lock_wait_does_not_block_runtime('
        with_extra_gate = source.replace(other, gate + other)
        mutations = {
            'removed': source.replace(gate, ''),
            'moved to another test': with_extra_gate.replace(gate, '', 1),
            'added to another test': with_extra_gate,
            'broader predicate': source.replace(gate, gate.replace('not(target_os = "windows")', 'all()')),
            'narrower predicate': source.replace(gate, gate.replace('not(target_os = "windows")', 'target_os = "linux"')),
            'missing reason': source.replace(gate, gate.replace(' = "' + TLS_NON_WINDOWS_REASON + '"', '')),
            'wrong reason': source.replace(TLS_NON_WINDOWS_REASON, 'unapproved reason'),
        }
        for label, mutant in mutations.items():
            with self.subTest(mutant=label):
                self.assertNotEqual(mutant, source)
                with self.assertRaises(AssertionError):
                    assert_tls_engine_quarantine(mutant)

    def test_exact_macos_store_lock_quarantine(self):
        source = (ROOT / 'crates/arxd/src/cluster/consensus/tls_engine_tests.rs').read_text(encoding='utf-8')
        assert_tls_engine_quarantine(source)
        gate = TLS_STORE_LOCK_MACOS_GATE
        required = 'async fn ' + TLS_REQUIRED[0] + '('
        extra = source.replace(required, gate + required, 1)
        mutants = [
            source.replace(gate, ''), extra.replace(gate, '', 1), extra,
            source.replace(TLS_STORE_LOCK_MACOS_REASON, 'unapproved reason'),
            source.replace(gate, gate.replace(' = "' + TLS_STORE_LOCK_MACOS_REASON + '"', '')),
        ]
        for predicate in ('target_os = "linux"', 'not(target_os = "linux")',
                          'any(target_os = "macos", target_os = "linux")', 'all()'):
            mutants.append(source.replace(gate, gate.replace('target_os = "macos"', predicate)))
        for mutant in mutants:
            self.assertNotEqual(mutant, source)
            with self.assertRaises(AssertionError):
                assert_tls_engine_quarantine(mutant)

    def test_exact_windows_only_quarantine(self):
        base = ROOT / "crates/arxd/src/cluster/consensus"
        for filename, check, names in (
            ("three_node.rs", assert_windows_quarantine, EXPECTED + WINDOWS_UNSAMPLED),
            ("issue_tests.rs", assert_issuance_quarantine, ISSUANCE),
            ("tls_engine_tests.rs", assert_tls_engine_quarantine, TLS_FIXTURE),
        ):
            source = (base / filename).read_text(encoding="utf-8")
            check(source)
            for name in names:
                reason = REASON if name in EXPECTED else REASON_FIXTURE
                gate = '#[cfg_attr(\n    target_os = "windows",\n    ignore = "' + reason + '"\n)]'
                needle = gate + '\nasync fn ' + name + '('
                mutants = {
                    "removed gate": source.replace(needle, 'async fn ' + name + '('),
                    "wrong OS": source.replace(needle, needle.replace('target_os = "windows"', 'target_os = "linux"')),
                    "Unix family": source.replace(needle, needle.replace('target_os = "windows"', 'target_family = "unix"')),
                    "all OS": source.replace(needle, needle.replace('target_os = "windows"', 'all()')),
                    "wrong reason": source.replace(needle, needle.replace(reason, 'unapproved reason')),
                    "renamed": source.replace('async fn ' + name + '(', 'async fn renamed('),
                    "duplicate": source + '\n' + needle + ') {}\n',
                }
                for label, mutant in mutants.items():
                    with self.subTest(file=filename, test=name, mutant=label):
                        self.assertNotEqual(mutant, source)
                        with self.assertRaises(AssertionError):
                            check(mutant)
            mutants = [
                source + '\n#[tokio::test]\nasync fn extra_fixture() {}\n',
                source + '\n#[test]\nfn extra_fixture() {}\n',
                '#![cfg(unix)]\n' + source,
                source + '\n#[ignore]\nasync fn extra() {}\n',
            ]
            for mutant in mutants:
                with self.subTest(file=filename, mutant=mutant[-65:]):
                    with self.assertRaises(AssertionError):
                        check(mutant)
        tls = (base / "tls_engine_tests.rs").read_text(encoding="utf-8")
        gate = '#[cfg_attr(\n    target_os = "windows",\n    ignore = "' + REASON_FIXTURE + '"\n)]\n'
        for name in TLS_REQUIRED + TLS_PURE:
            signature = ('async fn ' if name in TLS_REQUIRED else 'fn ') + name + '('
            with self.subTest(required_tls=name):
                with self.assertRaises(AssertionError):
                    assert_tls_engine_quarantine(tls.replace(signature, gate + signature))
        signature = 'async fn ' + TLS_REQUIRED[0] + '() {'
        mutant = tls.replace(signature, signature + '\n    Cluster::new(Params::default()).await;')
        self.assertNotEqual(mutant, tls)
        with self.assertRaises(AssertionError):
            assert_tls_engine_quarantine(mutant)
        with self.assertRaises(AssertionError):
            assert_tls_engine_quarantine(tls.replace('use super::super::three_node::{Cluster, code, mint};', ''))
        source = (base / "three_node.rs").read_text(encoding="utf-8")
        with patch(__name__ + '.EXPECTED', EXPECTED + WINDOWS_UNSAMPLED):
            with self.assertRaises(AssertionError):
                assert_windows_quarantine(source)
        for variable, value, check, filename in (
            ('WINDOWS_UNSAMPLED', WINDOWS_UNSAMPLED[:-1], assert_windows_quarantine, 'three_node.rs'),
            ('ISSUANCE', ISSUANCE[:-1], assert_issuance_quarantine, 'issue_tests.rs'),
            ('TLS_FIXTURE', TLS_FIXTURE[:-1], assert_tls_engine_quarantine, 'tls_engine_tests.rs'),
            ('TLS_REQUIRED', TLS_REQUIRED[:-1], assert_tls_engine_quarantine, 'tls_engine_tests.rs'),
        ):
            with self.subTest(inventory_drift=variable):
                with patch(__name__ + '.' + variable, value):
                    with self.assertRaises(AssertionError):
                        check((base / filename).read_text(encoding="utf-8"))
        with self.assertRaises(AssertionError):
            assert_windows_quarantine(source.replace('#[test]', '#[test]\n#[ignore]'))


ANCHORED_JOIN_REQUIRED = ['anchored_preproof_single_voter']


def assert_anchored_preproof(source, parent):
    assert ANCHORED_JOIN_REQUIRED == ['anchored_preproof_single_voter']
    assert_fixture_quarantine(source, (), required=ANCHORED_JOIN_REQUIRED)
    binding = '#[cfg(test)]\nmod anchored_join_tests;'
    assert parent.count(binding) == 1
    assert parent.count('mod anchored_join_tests;') == 1
    prefix = parent.split('mod anchored_join_tests;')[0]
    attrs = re.search(r'((?:#\[[^\]]*\]\s*)+)$', prefix)
    assert attrs and attrs[1].strip() == '#[cfg(test)]'
    assert source.count('ConsensusNode::start(') == 1
    for token in ('founder_init(', '.found(', '.enroll(', 'BoundVoters::observe(',
                  'spawn_blocking(', 'drop(store)', 'exchange(', 'identity_commit',
                  'shutdown()', 'sm_weak.upgrade()', 'log_weak.upgrade()'):
        assert token in source, token
    for token in ('Cluster::', 'test_ticket', 'assume(', 'pki::leaf(', 'seedregistry'):
        assert token not in source, token


class AnchoredPreproofTests(unittest.TestCase):
    def test_required_binding_and_single_start(self):
        base = ROOT / 'crates/arxd/src/cluster'
        source = (base / 'consensus/anchored_join_tests.rs').read_text(encoding='utf-8')
        parent = (base / 'consensus.rs').read_text(encoding='utf-8')
        assert_anchored_preproof(source, parent)
        name = ANCHORED_JOIN_REQUIRED[0]
        for mutant in (source.replace(name, 'renamed'), '', '#![cfg(unix)]\n' + source,
                       source.replace('async fn ' + name, '#[ignore]\nasync fn ' + name),
                       source + '\nfn hidden_helper(){ ConsensusNode::start(); }',
                       source + '\nfn hidden_helper(){ Cluster::new(); }'):
            with self.assertRaises(AssertionError):
                assert_anchored_preproof(mutant, parent)
        binding = '#[cfg(test)]\nmod anchored_join_tests;'
        for replacement in ('', '#[cfg(unix)]\nmod anchored_join_tests;',
                            '#[cfg(unix)]\n' + binding, binding + '\n' + binding):
            with self.assertRaises(AssertionError):
                assert_anchored_preproof(source, parent.replace(binding, replacement))
        with patch(__name__ + '.ANCHORED_JOIN_REQUIRED', []):
            with self.assertRaises(AssertionError):
                assert_anchored_preproof(source, parent)



QUERY_REQUIRED = ['owned_anchor_query_single_voter']
QUERY_LOCAL_REQUIRED = [
    'checked_clock_refusal_has_no_submission_and_malformed_has_no_sample',
    'owned_query_dropped_callers_and_read_admission',
    'owned_query_timeout_shutdown_retains_submitted_resources',
    'owned_query_bounds_poison_and_no_submission',
    'owned_query_consumed_tls_zero_proof',
]


def assert_owned_query(source, module, parent):
    assert QUERY_REQUIRED == ['owned_anchor_query_single_voter']
    assert len(QUERY_LOCAL_REQUIRED) == 5
    assert_fixture_quarantine(source, (), required=QUERY_REQUIRED + QUERY_LOCAL_REQUIRED)
    assert_issuance_required(source)
    assert_issuance_required(parent)
    # All helpers and ancestors participate: no hidden platform predicates.
    assert_issuance_required(module.replace('#[cfg(not(test))]\n            drop(handle);', ''))
    for text, binding in (
        (parent, 'pub(in crate::cluster) mod anchor_query;'),
        (module, '#[cfg(test)]\n#[path = "anchor_query_tests.rs"]\nmod anchor_query_tests;'),
    ):
        assert text.count(binding) == 1
        prefix = text.split(binding)[0]
        assert not re.search(r'#\[[^\]]*\]\s*$', prefix)
    assert module.count('mod anchor_query_tests;') == 1
    assert parent.count('mod anchor_query;') == 1
    assert source.count('ConsensusNode::start(') == 1
    for token in ('Cluster::', 'test_ticket', 'assume(', 'pki::leaf('):
        assert token not in source
    for token in ('.anchor_query(', '.shutdown()', 'EngineEnd::Absent',
                  'M1 post-abort read retention', 'M2 consumed query server plaintext',
                  'is_finished()', 'tls_query(', '.found(', '.enroll('):
        assert token in source


class OwnedQueryTests(unittest.TestCase):
    def test_query_required_inventory_and_helpers(self):
        base = ROOT / 'crates/arxd/src/cluster'
        source = (base / 'consensus/anchor_query_tests.rs').read_text(encoding='utf-8')
        module = (base / 'consensus/anchor_query.rs').read_text(encoding='utf-8')
        parent = (base / 'consensus.rs').read_text(encoding='utf-8')
        assert_owned_query(source, module, parent)
        for name in QUERY_REQUIRED + QUERY_LOCAL_REQUIRED:
            signature = 'async fn ' + name + '('
            for mutation in (
                source.replace(signature, 'async fn renamed('),
                source.replace(signature, '#[ignore]\n' + signature),
                source.replace(signature, '#[cfg(unix)]\n' + signature),
            ):
                with self.assertRaises(AssertionError):
                    assert_owned_query(mutation, module, parent)
        for mutation in ('', '#![cfg(unix)]\n' + source,
                         source + '\nfn hidden(){ ConsensusNode::start(); }',
                         source + '\n#[cfg(unix)]\nfn hidden(){}',
                         source + '\n#[ignore]\nfn hidden(){}'):
            with self.assertRaises(AssertionError):
                assert_owned_query(mutation, module, parent)
        with self.assertRaises(AssertionError):
            assert_owned_query(source, module, '#![cfg(unix)]\n' + parent)
        for text, token, which in (
            (parent, 'pub(in crate::cluster) mod anchor_query;', 'parent'),
            (module, 'mod anchor_query_tests;', 'module'),
        ):
            for replacement in ('', '#[cfg(unix)]\n' + token, token + token):
                changed = text.replace(token, replacement)
                with self.assertRaises(AssertionError):
                    assert_owned_query(source, changed if which == 'module' else module,
                                       changed if which == 'parent' else parent)
        with patch(__name__ + '.QUERY_REQUIRED', []):
            with self.assertRaises(AssertionError):
                assert_owned_query(source, module, parent)


IDENTITY_REQUIRED = ['peer_identity_retains_verified_tuple',
                     'peer_identity_fresh_binding_controls',
                     'peer_identity_assumed_founder_denied']


def assert_identity_inventory(source, tls, pki):
    assert IDENTITY_REQUIRED == ['peer_identity_retains_verified_tuple',
                                 'peer_identity_fresh_binding_controls',
                                 'peer_identity_assumed_founder_denied']
    for text in (source, tls, pki):
        # Fail closed rather than parse nested Rust block comments. These three
        # guarded files currently use line comments only.
        assert "/*" not in text and "*/" not in text
        assert_issuance_required(text)
    functions = re.findall(r'(?m)^fn ([a-z0-9_]+)\(', source)
    assert len(functions) == len(set(functions))
    tests = re.findall(r'(?m)^((?:#\[[^\]]*\]\s*)+)(async )?fn ([a-z0-9_]+)\(', source)
    actual = []
    for attrs, async_prefix, name in tests:
        assert not async_prefix
        if 'test' in attrs:
            assert attrs.strip() == '#[test]'
            actual.append(name)
    assert sorted(actual) == sorted(IDENTITY_REQUIRED)
    assert source.count('#[test]') == 3
    for parent, name, binding in (
        (pki, 'tls_tests', '#[cfg(test)]\nmod tls_tests;'),
        (tls, 'authenticated_identity_tests', '#[cfg(test)]\n#[path = "authenticated_identity_tests.rs"]\nmod authenticated_identity_tests;'),
    ):
        assert parent.count(binding) == 1
        assert len(re.findall(r"(?m)^" + re.escape(binding), parent)) == 1
        assert parent.count('mod ' + name + ';') == 1
        prefix = parent.split('mod ' + name + ';')[0]
        attrs = re.search(r'((?:#\[[^\]]*\]\s*)+)$', prefix)
        assert attrs and attrs[1].strip() == binding.rsplit('\nmod ', 1)[0]


class IdentityInventoryTests(unittest.TestCase):
    def test_exact_plain_tests_and_both_bindings(self):
        base = ROOT / 'crates/arxd/src/cluster'
        source = (base / 'pki/authenticated_identity_tests.rs').read_text(encoding='utf-8')
        tls = (base / 'pki/tls_tests.rs').read_text(encoding='utf-8')
        pki = (base / 'pki.rs').read_text(encoding='utf-8')
        assert_identity_inventory(source, tls, pki)
        mutants = ['', source.replace(IDENTITY_REQUIRED[0], 'renamed'),
                   source.replace('#[test]', '', 1), source + source]
        for mutant in mutants:
            with self.assertRaises(AssertionError):
                assert_identity_inventory(mutant, tls, pki)
        hiding = ['#[ignore]', '#![cfg(unix)]', '#[cfg(not(windows))]',
                  '#[cfg(windows)]', '#[cfg(target_os = "linux")]',
                  '#[cfg_attr(all(), ignore)]', '#[cfg(any())]',
                  '#[cfg(target_env = "msvc")]', '#[cfg(feature = "hidden")]']
        for attr in hiding:
            for index, text in enumerate((source, tls, pki)):
                # Includes helper-level and parent-level hiding, not just tests.
                replacements = [attr + '\n' + text]
                if index == 0:
                    replacements += [text.replace('fn ', attr + '\nfn ', 1),
                                     text.replace('#[test]', attr + '\n#[test]', 1)]
                for replacement in replacements:
                    args = [source, tls, pki]
                    args[index] = replacement
                    with self.assertRaises(AssertionError):
                        assert_identity_inventory(*args)
        for index, name, binding in (
            (1, 'authenticated_identity_tests', '#[cfg(test)]\n#[path = "authenticated_identity_tests.rs"]\nmod authenticated_identity_tests;'),
            (2, 'tls_tests', '#[cfg(test)]\nmod tls_tests;'),
        ):
            original = [source, tls, pki][index]
            for replacement in ('', binding + '\n' + binding,
                                binding.replace(name, 'absent'),
                                '/*\n' + binding + '\n*/',
                                '#[cfg(unix)]\n' + binding,
                                binding.replace('#[cfg(test)]', ''),
                                binding.replace('#[cfg(test)]', '// #[cfg(test)]'),
                                binding.replace('authenticated_identity_tests.rs', 'absent.rs')):
                if replacement == binding:
                    continue
                args = [source, tls, pki]
                args[index] = original.replace(binding, replacement)
                with self.assertRaises(AssertionError):
                    assert_identity_inventory(*args)
        for name in IDENTITY_REQUIRED:
            signature = 'fn ' + name + '('
            for mutation in (source.replace(signature, 'async ' + signature),
                             '/*\n' + source + '\n*/',
                             source.replace('#[test]\n' + signature,
                                            '/* #[test] */\n' + signature)):
                with self.assertRaises(AssertionError):
                    assert_identity_inventory(mutation, tls, pki)
        for weakened in ([], IDENTITY_REQUIRED[:-1], IDENTITY_REQUIRED + [IDENTITY_REQUIRED[0]]):
            with patch(__name__ + '.IDENTITY_REQUIRED', weakened):
                with self.assertRaises(AssertionError):
                    assert_identity_inventory(source, tls, pki)




# Kept in this module because the existing static CI step selects this file.
HEAVY_FILTER = (
    'test(/^service::unix_bridge::tests::e6::/) | '
    'test(/^service::unix_bridge::tests::e7::/) | '
    'test(/^service::executor::tests::/)'
)


C15_FILTER = ('test(=cluster::consensus::bound_start::enrollment_ingress::hosted::'
              'clock_reuse_campaign::retained_issuer_replays_exact_request_and_refuses_controlled_expiry)')
ACCOUNT_TRANSPORT_FILTER = ('test(=service::owner_agreement::account_exchange::'
                            'native_transport::tests::native_process_records_reach_exchange_checks)')


def assert_heavy_service_group(source):
    import tomllib
    # Exact semantic shape forbids retries, timeout/fail-fast/default-slot changes,
    # widened platform scope, extra overrides and accidental extra membership.
    # The two Linux overrides only retain output for C15 and the native account
    # exchange. Windows CI adds a JUnit receipt and inherits execution settings.
    assert tomllib.loads(source) == {
        'test-groups': {'windows-heavy-service': {'max-threads': 2}},
        'profile': {'default': {'overrides': [{
            'platform': 'cfg(windows)',
            'filter': HEAVY_FILTER,
            'test-group': 'windows-heavy-service',
        }, {
            'platform': 'cfg(target_os = "linux")',
            'filter': C15_FILTER,
            'success-output': 'final',
        }, {
            'platform': 'cfg(target_os = "linux")',
            'filter': ACCOUNT_TRANSPORT_FILTER,
            'success-output': 'final',
        }]}, 'windows-ci': {'junit': {
            'path': 'junit.xml',
            'store-success-output': False,
            'store-failure-output': False,
            'report-skipped': 'none',
        }}},
    }


class HeavyServiceGroupTests(unittest.TestCase):
    def test_windows_only_group_contract_and_mutants(self):
        source = (ROOT / '.config/nextest.toml').read_text(encoding='utf-8')
        assert_heavy_service_group(source)
        mutants = [
            '',
            source.replace('windows-heavy-service', 'other-group'),
            source.replace('max-threads = 2', 'max-threads = 1'),
            source.replace('max-threads = 2', 'max-threads = 4'),
            source.replace("platform = 'cfg(windows)'", ''),
            source.replace('cfg(windows)', 'cfg(any(windows, unix))'),
            source.replace('cfg(windows)', 'cfg(unix)'),
            source + '\nretries = 1\n',
            source + '\n[profile.ci]\nretries = 1\n',
            source.replace('[profile.windows-ci.junit]', '[profile.windows-ci]\nretries = 1\n\n[profile.windows-ci.junit]'),
            source.replace('store-success-output = false', 'store-success-output = true'),
            source.replace("[[profile.default.overrides]]",
                           "[profile.default]\nretries = 1\n\n[[profile.default.overrides]]", 1),
            source.replace('success-output = "final"', 'success-output = "immediate"'),
            source.replace('success-output = "final"\n', ''),
            source.replace('success-output = "final"', 'success-output = "final"\nretries = 2'),
            source.replace('success-output = "final"',
                           'success-output = "final"\nslow-timeout = "5m"'),
            source.replace('success-output = "final"',
                           'success-output = "final"\nthreads-required = 2'),
            source.replace('cfg(target_os = "linux")', 'cfg(unix)'),
            source.replace(C15_FILTER, 'test(clock_reuse_campaign)'),
            source.replace(ACCOUNT_TRANSPORT_FILTER, 'test(native_transport)'),
            source.replace(ACCOUNT_TRANSPORT_FILTER, C15_FILTER),
            source.replace(ACCOUNT_TRANSPORT_FILTER + "'", ACCOUNT_TRANSPORT_FILTER + "'\nretries = 1"),
        ]
        filters = HEAVY_FILTER.split(' | ')
        for item in filters:
            mutants.append(source.replace(HEAVY_FILTER,
                                           ' | '.join(f for f in filters if f != item)))
        for mutant in mutants:
            with self.subTest(mutant=mutant):
                with self.assertRaises(AssertionError):
                    assert_heavy_service_group(mutant)


B2_TEST = "b2_snapshot_barrier_races_busy_unpublish_pending_removal_and_old_origin"
B2_TEST_ATTR = "#[tokio::test]"
B2_LIB = Path("crates/arxd/src/lib.rs")
B2_MANIFEST = Path("crates/arxd/Cargo.toml")
B2_VM = Path("crates/arxd/src/mcp/vm.rs")
B2_TESTS = B2_VM.with_suffix("") / "tests.rs"
B2_DECL = "pub(crate) mod tests;"
B2_FRAGMENT = r'::std::include!\("((?:tests/[a-z_]+|vault_test_cases)\.rs)"\);'
# Audited cfg and ignore counts across the fragments.
B2_TOKENS = (24, 0)
B2_DEP_TABLES = ("dependencies", "dev-dependencies", "build-dependencies", "dev_dependencies", "build_dependencies")
_B2_EXTERN_STD = re.compile(
    r"\bextern\s+crate\s+(?:r#)?\w+\s+as\s+(?:r#)?std\b"
    r"|\bextern\s+crate\s+(?:r#)?std\s*;"
    r"|\bextern\s+crate\b[^;]*\$"
)


def _strip_block_comments(text):
    # Join tokens split by comments.
    return re.sub(r"/\*.*?\*/", "", text, flags=re.S)


def _norm(text):
    return re.sub(r"\s+", "", text)


def _assert_no_std_extern_crate(source):
    for join_block in (False, True):
        if _B2_EXTERN_STD.search(_mask_comments(source, join_block=join_block)):
            raise AssertionError("crate root must not shadow ::std via extern crate")


def _assert_no_std_dependency(source):
    import tomllib
    try:
        manifest = tomllib.loads(source)
    except tomllib.TOMLDecodeError as exc:
        raise AssertionError(f"invalid Cargo.toml: {exc}") from exc
    pkg = manifest.get("package")
    if not isinstance(pkg, dict) or pkg.get("name") == "std" or pkg.get("edition") in (None, "2015"):
        raise AssertionError("arxd package name/edition cannot shadow ::std")
    lib = manifest.get("lib")
    if lib is not None and (
        not isinstance(lib, dict) or lib.get("name") == "std" or lib.get("path") not in (None, "src/lib.rs")
    ):
        raise AssertionError("arxd [lib] cannot redirect crate root or shadow ::std")
    tables = [manifest[k] for k in B2_DEP_TABLES if k in manifest]
    target = manifest.get("target")
    if target is not None:
        if not isinstance(target, dict):
            raise AssertionError("arxd [target] must be a table")
        for entry in target.values():
            if not isinstance(entry, dict):
                raise AssertionError("arxd [target.*] must be a table")
            tables.extend(entry[k] for k in B2_DEP_TABLES if k in entry)
    for table in tables:
        if not isinstance(table, dict) or "std" in table:
            raise AssertionError("arxd Cargo.toml defines a std dependency")


def _b2_items(source, pattern):
    masked = _mask_comments(source)
    for item in re.finditer(pattern, masked, re.M):
        start = item.start()
        prefix = masked[:start]
        if sum(prefix.count(c) for c in "({[") == sum(prefix.count(c) for c in ")}]"):
            yield source[_attribute_cut(prefix):start], source[start:item.end()]


def _read_b2_source(path):
    current = ROOT
    for part in path.parts:
        current /= part
        if current.is_symlink() or getattr(current.lstat(), "st_file_attributes", 0) & 0x400:
            raise AssertionError(f"unsafe B2 path: {path}")
    limit = 1 << 20
    if not current.is_file():
        raise AssertionError(f"not a file: {path}")
    with current.open("rb") as source:
        data = source.read(limit + 1)
    if len(data) > limit:
        raise AssertionError(f"B2 source too large: {path}")
    return data.decode("utf-8").replace("\r\n", "\n")


def assert_b2_runs_on_all_platforms(read_source):
    _assert_no_std_extern_crate(read_source(B2_LIB))
    _assert_no_std_dependency(read_source(B2_MANIFEST))

    vm = read_source(B2_VM)
    if "#[path" in vm or "#[path" in _strip_block_comments(vm):
        raise AssertionError("vm.rs path attribute would redirect the tests module")
    bindings = list(_b2_items(vm, r"^" + re.escape(B2_DECL) + r"$"))
    if [_norm(attrs) for attrs, _ in bindings] != ["#[cfg(test)]"]:
        raise AssertionError("vm tests module binding required")

    tests = read_source(B2_TESTS)
    parts = {B2_TESTS: tests}
    # ::std prevents local macros and imports from shadowing include!.
    for attrs, line in _b2_items(tests, r"^[ \t]*(?:::std::)?include\s*!.*$"):
        include = re.fullmatch(B2_FRAGMENT, line.strip())
        if not include or _norm(_mask_comments(attrs)):
            raise AssertionError("expected unconditional ::std::include! of a test fragment")
        fragment = B2_TESTS.parent / include[1]
        if fragment in parts:
            raise AssertionError("duplicate test fragment include")
        parts[fragment] = read_source(fragment)

    sources = "\n".join(parts.values())
    for version in (sources, _strip_block_comments(sources)):
        if (version.count("cfg"), version.count("ignore")) != B2_TOKENS:
            raise AssertionError("tests module cfg or ignore token count drifted")

    signature = "async fn " + B2_TEST + "("
    attributes = [
        _norm(attrs)
        for source in parts.values()
        if signature in source
        for attrs, _ in _b2_items(source, r"^" + re.escape(signature))
    ]
    if attributes != [B2_TEST_ATTR]:
        raise AssertionError("b2 snapshot barrier must stay one unconditional test in mcp::vm::tests")


class B2SnapshotBarrierCoverageTests(unittest.TestCase):
    def test_b2_snapshot_barrier_runs_on_all_platforms(self):
        sources = {}

        def read_source(path):
            if path not in sources:
                sources[path] = _read_b2_source(path)
            return sources[path]

        assert_b2_runs_on_all_platforms(read_source)
        frag = B2_TESTS.parent / "tests/snapshot_protection.rs"
        signature = "async fn " + B2_TEST + "("
        target = B2_TEST_ATTR + "\n" + signature
        other = "async fn stale_copy_cleanup_preserves_committed_static_point_and_active_media("
        include = '::std::include!("tests/snapshot_protection.rs");'
        gate = "#[cfg(not(windows))]\n"
        start = sources[frag].index(target)
        end = sources[frag].index("\n\n" + B2_TEST_ATTR + "\n" + other, start)
        test = sources[frag][start:end]
        cases = [
            ("removed test", frag, test, ""),
            ("renamed test", frag, signature, "async fn renamed("),
            ("test attribute removed", frag, target, signature),
            ("test attribute commented out", frag, target, "// " + target),
            ("nested test", frag, test, "mod nested {\n" + test + "\n}"),
            ("macOS gate restored", frag, target, '#[cfg_attr(target_os = "macos", ignore)]\n' + target),
            ("cfg on test", frag, target, gate + target),
            ("comment cfg on test", frag, target, "#[/* gate */ cfg(not(windows))]\n" + target),
            ("raw cfg on test", frag, target, "#[r#cfg(not(windows))]\n" + target),
            ("cfg on neighbor", frag, other, gate + other),
            ("comment cfg on neighbor", frag, other, "#[/* gate */ cfg(not(windows))]\n" + other),
            ("neighbor ignore", frag, other, "#[ignore]\n" + other),
            ("comment split ignore", frag, other, "#[ig/**/nore]\n" + other),
            ("cfg on module", B2_VM, B2_DECL, gate + B2_DECL),
            ("redirected module", B2_VM, B2_DECL, '#[path = "other.rs"]\n' + B2_DECL),
            ("inner cfg on module", B2_TESTS, "use super::", "#![cfg(not(windows))]\nuse super::"),
            ("macro cfg", B2_TESTS, include,
             "macro_rules! hide { ($i:item) => { #[cfg(not(windows))] $i }; }\n" + include),
            ("removed include", B2_TESTS, include, "// " + include),
            ("gated include", B2_TESTS, include, gate + include),
            ("nested include", B2_TESTS, include, "mod nested {\n" + include + "\n}"),
            ("unsafe include", B2_TESTS, include, '::std::include!("../snapshot_protection.rs");'),
        ]
        redirect = ('macro_rules! include { ("tests/snapshot_protection.rs") => '
                    '{ ::std::include!("tests/snapshot_protection_filtered.rs"); }; '
                    '($path:literal) => { ::std::include!($path); }; }')
        for shadow in (redirect, 'use helper::redirect as include;', 'use helper::include;',
                       '#[macro_use] mod helper;', '#[macro_use] extern crate helper;'):
            cases.append((shadow, B2_TESTS, include, shadow + '\n' + include.removeprefix('::std::')))
        for label, path, old, new in cases:
            with self.subTest(mutant=label):
                mutant = sources[path].replace(old, new, 1)
                self.assertNotEqual(mutant, sources[path])
                with self.assertRaises(AssertionError):
                    assert_b2_runs_on_all_platforms({**sources, path: mutant}.__getitem__)

        lib_src, man_src = sources[B2_LIB], sources[B2_MANIFEST]
        for snippet in (
            "extern crate foo as std;",
            "pub extern crate foo as std;",
            "pub(crate) extern crate foo as std;",
            "#[cfg(test)]\nextern crate foo as std;",
            "#[cfg(not(windows))] pub extern crate foo as std;",
            "extern crate self as std;",
            "extern crate std;",
            "extern crate r#std;",
            "extern crate foo as r#std;",
            "extern crate r#foo as r#std;",
            "extern\n\tcrate\n  foo\n  as\n  std\n;",
            "extern/*a*/crate/*b*/foo/*c*/as/*d*/std;",
            "extern /* a */ crate /* b */ foo /* c */ as /* d */ r#std;",
            "extern // a\ncrate // b\nfoo // c\nas // d\nstd;",
            "ex/**/tern crate foo as std;",
            "extern crate foo as s/**/td;",
            "extern crate foo as r#s/**/td;",
            '/* outer /* inner */ " */\nextern crate foo as std;',
            "const Q: char = '\"';\nextern crate foo as std;",
            'const S: &str = r#"""#;\nextern crate foo as std;',
            "macro_rules! a { () => { extern crate foo as std; }; }",
            "macro_rules! a { ($n:ident) => { extern crate foo as $n; }; }",
            "/* unterminated",
            'const S: &str = "unterminated;',
        ):
            with self.subTest(mutant=snippet):
                with self.assertRaises(AssertionError):
                    assert_b2_runs_on_all_platforms({**sources, B2_LIB: f"{lib_src}\n{snippet}\n"}.__getitem__)
        ins = lambda hdr, line: man_src.replace(hdr + "\n", f"{hdr}\n{line}\n", 1)
        man_mutants = (
            ins("[dependencies]", 'std = "1"'),
            ins("[dev-dependencies]", 'std = "1"'),
            ins("[target.'cfg(windows)'.dependencies]", 'std = "1"'),
            ins("[dependencies]", '"std" = { package = "foo", version = "1" }'),
            ins("[dependencies]", "'std' = { package = \"foo\", version = \"1\" }"),
            ins("[dependencies]", '"\\u0073td" = "1"'),
            ins("[dependencies]", "std.workspace = true"),
            'dependencies.std = "1"\n[package]\nname = "arxd"\nedition.workspace = true\n',
            'build-dependencies.std = "1"\n' + man_src,
            "[dependencies\n",
            man_src.replace('name = "arxd"', 'name = "std"', 1),
            man_src.replace("edition.workspace = true", 'edition = "2015"', 1),
            *(f"{man_src}\n{tail}\n" for tail in (
                '[build-dependencies]\nstd = "1"',
                '[dev_dependencies]\nstd = "1"',
                '[build_dependencies]\nstd = "1"',
                "[target.'cfg(windows)'.dev-dependencies]\nstd = \"1\"",
                "[target.'cfg(windows)'.build-dependencies]\nstd = \"1\"",
                "[target.'cfg(all())']\ndependencies.std = \"1\"",
                '[dependencies.std]\npackage = "foo"\nversion = "1"',
                '[lib]\npath = "src/other.rs"',
                '[lib]\nname = "std"',
            )),
        )
        for mutant in man_mutants:
            with self.subTest(mutant=mutant[:60]):
                self.assertNotEqual(mutant, man_src)
                with self.assertRaises(AssertionError):
                    assert_b2_runs_on_all_platforms({**sources, B2_MANIFEST: mutant}.__getitem__)
        for path, variant in (
            (B2_LIB, lib_src + "\n// extern crate foo as std;\n/* extern crate foo as std; */\n"),
            (B2_LIB, lib_src + '\nconst _N: &str = "extern crate foo as std;";\nextern crate alloc;\n'),
            (B2_MANIFEST, man_src + '\n[lib]\npath = "src/lib.rs"\n'),
        ):
            assert_b2_runs_on_all_platforms({**sources, path: variant}.__getitem__)


# The C11 case must run wherever the Linux-only hosted module is compiled.
C11_TEST = "retained_joiners_promote_and_reconcile"
C11_OLD_GATE = (
    '#[cfg_attr(\n    target_os = "linux",\n'
    '    ignore = "intermittent Linux C11 retained-joiners refusal: docs/ROADMAP.md Known issues"\n)]\n'
)
C11_LIB = "crates/arxd/src/lib.rs"
C11_CLUSTER = "crates/arxd/src/cluster.rs"
C11_CONSENSUS = "crates/arxd/src/cluster/consensus.rs"
C11_BOUND = "crates/arxd/src/cluster/consensus/bound_start.rs"
C11_PARENT = "crates/arxd/src/cluster/consensus/bound_start/enrollment_ingress.rs"
C11_MODULE = "crates/arxd/src/cluster/consensus/bound_start/enrollment_ingress/hosted/promotion_campaign.rs"
C11_HOSTED_DECL = '#[cfg(all(test, target_os = "linux"))]\nmod hosted {'
C11_PROMO_DECL = "    mod promotion_campaign;"
C11_ENROLL_DECL = '#[cfg(target_os = "linux")]\nmod enrollment_ingress;'
C11_INNER_ALLOW = ("#![allow(dead_code)]",)
C11_FILES = (
    (C11_LIB, 2, 0, ()),
    (C11_CLUSTER, 2, 0, ()),
    (C11_CONSENSUS, 63, 0, C11_INNER_ALLOW),
    (C11_BOUND, 130, 0, C11_INNER_ALLOW),
    (C11_PARENT, 14, 0, ()),
    (C11_MODULE, 0, 0, ()),
)
C11_TEST_ATTR = '#[tokio::test(flavor = "current_thread")]'
C11_BLOCK_TEST = _norm(C11_TEST_ATTR)
C11_DECLS = (
    (C11_LIB, "cluster", "", "pubmodcluster;"),
    (C11_CLUSTER, "consensus", "", "pubmodconsensus;"),
    (C11_CONSENSUS, "bound_start", "", "modbound_start;"),
    (C11_BOUND, "enrollment_ingress", '#[cfg(target_os="linux")]', "modenrollment_ingress;"),
    (C11_PARENT, "hosted", '#[cfg(all(test,target_os="linux"))]', "modhosted{"),
    (C11_PARENT, "promotion_campaign", "", "modpromotion_campaign;"),
)
_C11_MOD_LINE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?mod %s\s*(?:;|\{)\s*$")


def _mask_comments(source, *, join_block=False):
    """Blank comments and literals. Indexes and newlines stay put unless join_block."""
    out, i, n = [], 0, len(source)
    while i < n:
        c, nxt = source[i], source[i + 1 : i + 2]
        if c == "/" and nxt == "/":
            while i < n and source[i] != "\n":
                out.append(" ")
                i += 1
        elif c == "/" and nxt == "*":
            depth, start, i = 1, i, i + 2
            while i < n and depth:
                two = source[i : i + 2]
                if two == "/*":
                    depth, i = depth + 1, i + 2
                elif two == "*/":
                    depth, i = depth - 1, i + 2
                else:
                    i += 1
            if depth:
                raise AssertionError("unterminated block comment")
            if not join_block:
                out.extend("\n" if ch == "\n" else " " for ch in source[start:i])
        elif c == "r" and (
            i == 0 or not (source[i - 1] == "_" or source[i - 1].isalnum())
            or (source[i - 1] in "bc" and (i == 1 or not (source[i - 2] == "_" or source[i - 2].isalnum())))
        ):
            j = i + 1
            while j < n and source[j] == "#":
                j += 1
            if j < n and source[j] == '"':
                closing = '"' + "#" * (j - i - 1)
                end = source.find(closing, j + 1)
                if end < 0:
                    raise AssertionError("unterminated raw string")
                out.append(source[i : j + 1])
                out.extend("\n" if ch == "\n" else " " for ch in source[j + 1 : end])
                out.append(closing)
                i = end + len(closing)
            else:
                out.append(c)
                i += 1
        elif c == '"':
            out.append('"')
            i += 1
            while i < n:
                if source[i] == "\\":
                    out.append(" ")
                    i += 1
                    if i >= n:
                        raise AssertionError("unterminated string")
                    out.append("\n" if source[i] == "\n" else " ")
                    i += 1
                elif source[i] == '"':
                    out.append('"')
                    i += 1
                    break
                else:
                    out.append("\n" if source[i] == "\n" else " ")
                    i += 1
            else:
                raise AssertionError("unterminated string")
        elif c == "'" and i + 1 < n and source[i + 1] == "\\":
            start, i = i, i + 3
            while i < n and source[i] not in "'\n":
                i += 1
            if i >= n or source[i] != "'":
                raise AssertionError("unterminated char literal")
            out.append("'" + " " * (i - start - 1) + "'")
            i += 1
        elif c == "'" and i + 2 < n and source[i + 1] not in "'\n" and source[i + 2] == "'":
            out.append("' '")
            i += 3
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _attribute_cut(masked):
    i = len(masked)
    while i > 0:
        j = i - 1
        while j >= 0 and masked[j].isspace():
            j -= 1
        if j < 0:
            return 0
        if masked[j] != "]":
            return j + 1
        depth, k = 1, j - 1
        while k >= 0 and depth:
            depth += (masked[k] == "]") - (masked[k] == "[")
            k -= 1
        if depth:
            return j + 1
        while k >= 0 and masked[k].isspace():
            k -= 1
        if k >= 0 and masked[k] == "!":
            k -= 1
            while k >= 0 and masked[k].isspace():
                k -= 1
        if k >= 0 and masked[k] == "#":
            i = k
            continue
        return j + 1
    return 0


def _bracket_end(masked, open_at):
    depth, i, n = 0, open_at, len(masked)
    while i < n:
        if masked[i] == "[":
            depth += 1
        elif masked[i] == "]":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return -1


def _inner_attributes(source, masked):
    found, i, n = [], 0, len(masked)
    while i < n:
        if masked[i] != "#":
            i += 1
            continue
        j = i + 1
        while j < n and masked[j].isspace():
            j += 1
        if j >= n or masked[j] != "!":
            i += 1
            continue
        j += 1
        while j < n and masked[j].isspace():
            j += 1
        if j >= n or masked[j] != "[":
            i += 1
            continue
        end = _bracket_end(masked, j)
        if end < 0:
            break
        found.append(_norm(source[i:end]))
        i = end
    return tuple(found)


def _reject_c11_counts(path, source, cfg, ignore):
    stripped = _strip_block_comments(source)
    if (source.count("cfg"), source.count("ignore"), stripped.count("cfg"), stripped.count("ignore")) != (cfg, ignore, cfg, ignore):
        raise AssertionError(f"{path}: cfg/ignore count drifted")
    if (source.count("#[path"), stripped.count("#[path")) != (0, 0):
        raise AssertionError(f"{path}: #[path attribute forbidden")


def _reject_c11_decl(path, source, masked, name, block, line):
    pattern = re.compile(_C11_MOD_LINE.pattern % re.escape(name))
    raw_lines, masked_lines = source.split("\n"), masked.split("\n")
    hits = [i for i, item in enumerate(masked_lines) if pattern.match(item)]
    if len(hits) != 1 or _norm(masked_lines[hits[0]]) != line:
        raise AssertionError(f"{path}: mod {name} declaration drifted")
    prefix = "\n".join(raw_lines[: hits[0]])
    if _norm(prefix[_attribute_cut("\n".join(masked_lines[: hits[0]])) :]) != block:
        raise AssertionError(f"{path}: mod {name} attribute block drifted")


def assert_c11_runs_on_linux(files):
    if set(files) != {path for path, *_ in C11_FILES}:
        raise AssertionError("module chain files drifted")
    masked = {}
    for path, cfg, ignore, inners in C11_FILES:
        source = files[path]
        _reject_c11_counts(path, source, cfg, ignore)
        masked[path] = _mask_comments(source)
        if _inner_attributes(source, masked[path]) != inners:
            raise AssertionError(f"{path}: inner attributes drifted")
    for path, name, block, line in C11_DECLS:
        _reject_c11_decl(path, files[path], masked[path], name, block, line)
    module = files[C11_MODULE]
    starts = [m.start() for m in re.finditer(r"^[ \t]*async fn " + C11_TEST + r"\(", masked[C11_MODULE], re.M)]
    if len(starts) != 1 or _norm(module[_attribute_cut(masked[C11_MODULE][: starts[0]]) : starts[0]]) != C11_BLOCK_TEST:
        raise AssertionError(f"{C11_MODULE}: {C11_TEST} definition or attribute drifted")


def _c11_sources():
    return {path: (ROOT / path).read_text(encoding="utf-8") for path, *_ in C11_FILES}


class C11LinuxCoverageTests(unittest.TestCase):
    def test_c11_retained_joiners_runs_on_linux(self):
        files = _c11_sources()
        assert_c11_runs_on_linux(files)
        m, p, b = files[C11_MODULE], files[C11_PARENT], files[C11_BOUND]
        o, t = "async fn close_learner(", C11_TEST_ATTR + "\n"
        dis = "#[cfg(any())] // Fixture is disabled;\n"
        nlx = '#[cfg(not(target_os="linux"))]\n'
        nw = 'not(target_os = "windows")'
        pd, hd, ed = C11_PROMO_DECL, C11_HOSTED_DECL, C11_ENROLL_DECL
        drop = p.replace("    #[cfg(test)]\n    mod durable_join_campaign;", "    mod durable_join_campaign;", 1)
        mutants = (
            (C11_MODULE, m.replace(t, t + C11_OLD_GATE, 1)),
            (C11_MODULE, m.replace(t, t + "#[ignore]\n", 1)),
            (C11_MODULE, m.replace("async fn " + C11_TEST + "(", "async fn renamed(", 1)),
            (C11_MODULE, m.replace(o, "#[ignore]\n" + o, 1)),
            (C11_MODULE, m.replace(t, nlx + t, 1)),
            (C11_MODULE, m.replace(o, nlx + o, 1)),
            (C11_MODULE, "#![cfg(not(windows))]\n" + m),
            (C11_MODULE, m.replace(t, f"#[/* Fixture limitation */ cfg({nw})] // Platform restriction\n" + t, 1)),
            (C11_MODULE, m.replace(o, f"#[/* Fixture limitation */ cfg({nw})]\n" + o, 1)),
            (C11_MODULE, m.replace(t, f"#[r#cfg({nw})] // raw\n" + t, 1)),
            (C11_MODULE, f"macro_rules! hide {{ ($item:item) => {{ #[cfg({nw})] $item }}; }}\n" + m),
            (C11_MODULE, m.replace(o, "#[ig/**/nore]\n" + o, 1)),
            (C11_PARENT, p.replace(pd, '    #[path = "other.rs"]\n' + pd, 1)),
            (C11_PARENT, p.replace(pd, '    #[pa/**/th = "other.rs"]\n' + pd, 1)),
            (C11_PARENT, p.replace(hd, '#[cfg(all(test, unix))]\nmod hosted {', 1)),
            (C11_PARENT, p.replace(pd, "    #[cfg(unix)]\n" + pd, 1)),
            (C11_PARENT, p.replace(hd, '#[/* cfg */ cfg(all(test, target_os = "linux"))]\nmod hosted {', 1)),
            (C11_PARENT, p.replace(pd, "    " + dis + pd, 1)),
            (C11_PARENT, p.replace(hd, dis + hd, 1)),
            (C11_BOUND, b.replace(ed, dis + ed, 1)),
            (C11_PARENT, drop.replace(pd, "    " + dis + pd, 1)),
            (C11_PARENT, p.replace(pd, "//" + pd, 1)),
            (C11_MODULE, m.replace(t, "// " + t, 1)),
            (C11_MODULE, m.replace(t, "", 1)),
            (C11_MODULE, m.replace(t, f"/* {C11_TEST_ATTR} */\n", 1)),
            (C11_MODULE, m.replace(t, '#[tokio::test(flavor = "multi_thread")]\n', 1)),
            (C11_PARENT, drop.replace(pd, "    #[cfg(any())] mod promotion_campaign;", 1)),
            (C11_PARENT, "#![cfg(any())]\n" + drop),
            (C11_PARENT, p.replace(pd, "///" + pd, 1)),
            (C11_PARENT, p.replace(pd, f"/*\n{pd}\n*/", 1)),
        )
        for idx, (path, text) in enumerate(mutants):
            with self.subTest(mutant=idx):
                self.assertNotEqual(text, files[path])
                with self.assertRaises(AssertionError):
                    assert_c11_runs_on_linux({**files, path: text})


if __name__ == "__main__":
    unittest.main()
