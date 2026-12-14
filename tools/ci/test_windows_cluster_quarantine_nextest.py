"""Pin nextest settings outside the size-limited Windows diagnostic inventory."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]

HEAVY_FILTER = (
    'test(/^service::unix_bridge::tests::e6::/) | '
    'test(/^service::unix_bridge::tests::e7::/) | '
    'test(/^service::executor::tests::/)'
)


C15_FILTER = ('test(=cluster::consensus::bound_start::enrollment_ingress::hosted::'
              'clock_reuse_campaign::retained_issuer_replays_exact_request_and_refuses_controlled_expiry)')
TRANSPORT_FILTER = ('test(=service::owner_agreement::account_exchange::'
                    'native_transport::tests::native_process_records_reach_exchange_checks)')
MANAGER_FILTER = ('test(=service::owner_agreement::account_exchange::'
                  'guest_manager::tests::original_handle_and_live_state_are_both_required)')
SECCOMP_FILTER = 'binary_id(arxd::supervisor_seccomp_hosted) & test(=supervisor_seccomp_hosted)'
EXEC_MONITOR_FILTER = 'binary_id(arxd::exec_monitor_hosted) & test(=exec_monitor_hosted)'


def assert_heavy_service_group(source):
    import tomllib
    # Pin every setting. Only the exact Linux evidence tests retain output.
    linux = [
        {'platform': 'cfg(target_os = "linux")', 'filter': name, 'success-output': 'final'}
        for name in (C15_FILTER, TRANSPORT_FILTER, MANAGER_FILTER, SECCOMP_FILTER,
                     EXEC_MONITOR_FILTER)
    ]
    assert tomllib.loads(source) == {
        'test-groups': {'windows-heavy-service': {'max-threads': 2}},
        'profile': {'default': {'overrides': [{
            'platform': 'cfg(windows)',
            'filter': HEAVY_FILTER,
            'test-group': 'windows-heavy-service',
        }, *linux]}, 'windows-ci': {'junit': {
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
        replace = source.replace
        output = 'success-output = "final"'
        mutants = [
            '',
            replace('windows-heavy-service', 'other-group'),
            replace('max-threads = 2', 'max-threads = 1'),
            replace('max-threads = 2', 'max-threads = 4'),
            replace("platform = 'cfg(windows)'", ''),
            replace('cfg(windows)', 'cfg(any(windows, unix))'),
            replace('cfg(windows)', 'cfg(unix)'),
            source + '\nretries = 1\n',
            source + '\n[profile.ci]\nretries = 1\n',
            replace('[profile.windows-ci.junit]', '[profile.windows-ci]\nretries = 1\n\n[profile.windows-ci.junit]'),
            replace('store-success-output = false', 'store-success-output = true'),
            replace("[[profile.default.overrides]]",
                    "[profile.default]\nretries = 1\n\n[[profile.default.overrides]]", 1),
            replace(output, 'success-output = "immediate"'),
            replace(output + '\n', ''),
            *(replace(output, output + '\n' + option)
              for option in ('retries = 2', 'slow-timeout = "5m"', 'threads-required = 2')),
            replace('cfg(target_os = "linux")', 'cfg(unix)'),
            replace(C15_FILTER, 'test(clock_reuse_campaign)'),
            replace(TRANSPORT_FILTER, 'test(native_transport)'),
            replace(TRANSPORT_FILTER, C15_FILTER),
            replace(TRANSPORT_FILTER + "'", TRANSPORT_FILTER + "'\nretries = 1"),
            replace(MANAGER_FILTER, 'test(guest_manager)'),
            replace(MANAGER_FILTER, TRANSPORT_FILTER),
            replace(MANAGER_FILTER + "'", MANAGER_FILTER + "'\nretries = 1"),
            replace(SECCOMP_FILTER, 'test(supervisor_seccomp_hosted)'),
            replace(SECCOMP_FILTER, 'test(=supervisor_seccomp_hosted)'),
            replace(SECCOMP_FILTER, MANAGER_FILTER),
            replace(SECCOMP_FILTER + "'", SECCOMP_FILTER + "'\nretries = 1"),
            replace(EXEC_MONITOR_FILTER, 'test(exec_monitor_hosted)'),
            replace(EXEC_MONITOR_FILTER, 'test(=exec_monitor_hosted)'),
            replace(EXEC_MONITOR_FILTER, SECCOMP_FILTER),
            replace(EXEC_MONITOR_FILTER + "'", EXEC_MONITOR_FILTER + "'\nretries = 1"),
        ]
        filters = HEAVY_FILTER.split(' | ')
        for item in filters:
            mutants.append(replace(HEAVY_FILTER,
                                    ' | '.join(f for f in filters if f != item)))
        for mutant in mutants:
            with self.subTest(mutant=mutant):
                with self.assertRaises(AssertionError):
                    assert_heavy_service_group(mutant)
