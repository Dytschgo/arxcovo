import unittest

from collect_mutants import SCOPES, WINDOWS, canonical_command, in_scope, judge, matrix, pin_report, read_mutant_list

PATH = "crates/arx-guest/src/compose.rs"
SCOPE = "guest-compose-routing-ingress"

# The 49 mutants a local --list on compose.rs puts in this scope, in listing order.
IN_SCOPE = [
    "457:9: replace routing::is_exact_hostname -> bool with true",
    "457:9: replace routing::is_exact_hostname -> bool with false",
    "457:30: replace || with && in routing::is_exact_hostname",
    "457:24: replace > with == in routing::is_exact_hostname",
    "457:24: replace > with < in routing::is_exact_hostname",
    "457:24: replace > with >= in routing::is_exact_hostname",
    "457:33: delete ! in routing::is_exact_hostname",
    "460:12: delete ! in routing::is_exact_hostname",
    "473:17: replace && with || in routing::is_exact_hostname",
    "472:17: replace && with || in routing::is_exact_hostname",
    "471:17: replace && with || in routing::is_exact_hostname",
    "470:17: replace && with || in routing::is_exact_hostname",
    "469:13: delete ! in routing::is_exact_hostname",
    "470:32: replace <= with > in routing::is_exact_hostname",
    "472:38: replace - with + in routing::is_exact_hostname",
    "472:38: replace - with / in routing::is_exact_hostname",
    "475:76: replace || with && in routing::is_exact_hostname",
    "475:54: replace || with && in routing::is_exact_hostname",
    "475:81: replace == with != in routing::is_exact_hostname",
    "481:9: replace routing::in_zone -> bool with true",
    "481:9: replace routing::in_zone -> bool with false",
    "482:13: replace || with && in routing::in_zone",
    "481:14: replace == with != in routing::in_zone",
    "490:9: replace routing::share_enrolled_zone -> bool with true",
    "490:9: replace routing::share_enrolled_zone -> bool with false",
    "494:44: replace && with || in routing::share_enrolled_zone",
    "496:24: replace == with != in routing::share_enrolled_zone",
    "507:52: replace == with != in routing::share_enrolled_zone",
    "508:24: replace += with -= in routing::share_enrolled_zone",
    "508:24: replace += with *= in routing::share_enrolled_zone",
    "513:16: replace >= with < in routing::share_enrolled_zone",
    "517:9: replace routing::is_service_name -> bool with true",
    "517:9: replace routing::is_service_name -> bool with false",
    "522:13: replace && with || in routing::is_service_name",
    "521:13: replace && with || in routing::is_service_name",
    "520:13: replace && with || in routing::is_service_name",
    "519:13: replace && with || in routing::is_service_name",
    "518:9: delete ! in routing::is_service_name",
    "519:28: replace <= with > in routing::is_service_name",
    "521:39: replace != with == in routing::is_service_name",
    "521:34: replace - with + in routing::is_service_name",
    "521:34: replace - with / in routing::is_service_name",
    "524:71: replace || with && in routing::is_service_name",
    "524:49: replace || with && in routing::is_service_name",
    "524:77: replace == with != in routing::is_service_name",
    "584:9: replace routing::apply_nginx_config -> Result<String, NginxError> with Ok(String::new())",
    "584:9: replace routing::apply_nginx_config -> Result<String, NginxError> with Ok(\"xyzzy\".into())",
    "589:12: delete ! in routing::apply_nginx_config",
    "597:12: delete ! in routing::apply_nginx_config",
]
# One label of every other kind compose.rs produces (43 kinds, 60 mutants): routing table
# accessors, route validation, rendering, fixed argv, the loopback bound and Base64 decoding.
OUT_OF_SCOPE = [
    "31:5: replace decode_base64_bounded -> Option<Vec<u8>> with None",
    "31:5: replace decode_base64_bounded -> Option<Vec<u8>> with Some(vec![])",
    "31:5: replace decode_base64_bounded -> Option<Vec<u8>> with Some(vec![0])",
    "31:5: replace decode_base64_bounded -> Option<Vec<u8>> with Some(vec![1])",
    "95:57: replace - with +",
    "95:57: replace - with /",
    "95:49: replace + with -",
    "95:49: replace + with *",
    "95:53: replace * with +",
    "95:53: replace * with /",
    "131:13: replace routing::RouteTarget::probe_path -> String with String::new()",
    "131:13: replace routing::RouteTarget::probe_path -> String with \"xyzzy\".into()",
    "146:13: replace routing::RouteTarget::loopback_port -> u16 with 0",
    "146:13: replace routing::RouteTarget::loopback_port -> u16 with 1",
    "190:13: replace routing::RoutingTable::readiness_host -> &str with \"\"",
    "190:13: replace routing::RoutingTable::readiness_host -> &str with \"xyzzy\"",
    "204:9: replace routing::validate_routes -> Result<(), RoutingError> with Ok(())",
    "207:25: replace > with == in routing::validate_routes",
    "207:25: replace > with < in routing::validate_routes",
    "207:25: replace > with >= in routing::validate_routes",
    "211:13: replace && with || in routing::validate_routes",
    "211:16: delete ! in routing::validate_routes",
    "225:56: replace >= with < in routing::validate_routes",
    "225:42: replace - with + in routing::validate_routes",
    "225:42: replace - with / in routing::validate_routes",
    "236:17: replace || with && in routing::validate_routes",
    "244:29: replace != with == in routing::validate_routes",
    "274:13: replace routing::RoutingTable::zone_name -> Option<&str> with None",
    "274:13: replace routing::RoutingTable::zone_name -> Option<&str> with Some(\"\")",
    "274:13: replace routing::RoutingTable::zone_name -> Option<&str> with Some(\"xyzzy\")",
    "279:13: replace routing::RoutingTable::trusted_peer -> Ipv4Addr with Default::default()",
    "284:13: replace routing::RoutingTable::routes -> &[RouteTarget] with Vec::leak(Vec::new())",
    "284:13: replace routing::RoutingTable::routes -> &[RouteTarget] with Vec::leak(vec![Default::default()])",
    "298:13: replace routing::RoutingTable::render_nginx_config -> String with String::new()",
    "298:13: replace routing::RoutingTable::render_nginx_config -> String with \"xyzzy\".into()",
    "387:9: replace routing::write_host_guard with ()",
    "397:9: replace routing::ip_literal_pattern -> String with String::new()",
    "397:9: replace routing::ip_literal_pattern -> String with \"xyzzy\".into()",
    "421:9: replace routing::write_proxy_directives with ()",
    "530:9: replace routing::nginx_validate_argv -> [&'static str; 4] with [\"\"; 4]",
    "530:9: replace routing::nginx_validate_argv -> [&'static str; 4] with [\"xyzzy\"; 4]",
    "535:9: replace routing::nginx_reload_argv -> [&'static str; 5] with [\"\"; 5]",
    "535:9: replace routing::nginx_reload_argv -> [&'static str; 5] with [\"xyzzy\"; 5]",
]


def mutant(label, package="arx-guest", path=PATH):
    return {"package": package, "file": path, "name": f"{path}:{label}"}


class GuestComposeRoutingIngressScopeTests(unittest.TestCase):
    def test_guest_compose_routing_ingress_is_registered_with_its_own_library_tests(self):
        spec = SCOPES[SCOPE]
        test_filter = "compose::routing::ingress_tests::"
        self.assertEqual(spec["package"], "arx-guest")
        self.assertEqual(spec["files"], [PATH])
        self.assertEqual(judge(spec), ([], test_filter))
        self.assertEqual(pin_report(spec), [])
        self.assertNotIn("exclude_re", spec)
        self.assertEqual(matrix(SCOPE), {
            "scopes": {"include": [{"scope": SCOPE, "shards": 4, "platform": WINDOWS}]},
            "shards": {"include": [
                {"scope": SCOPE, "shard": shard, "shards": 4, "runner": "windows-latest"}
                for shard in range(4)
            ]},
        })
        self.assertTrue(canonical_command(SCOPE).endswith(
            f"--cargo-arg=--lib --cargo-test-arg={test_filter}",
        ))

    def test_guest_compose_routing_ingress_selects_exactly_the_reviewed_inventory(self):
        spec = SCOPES[SCOPE]
        self.assertEqual(len(IN_SCOPE), 49)
        self.assertEqual(len(set(IN_SCOPE)), 49)
        listing = [mutant(label) for label in IN_SCOPE]
        self.assertEqual(read_mutant_list(SCOPE, listing), [f"{PATH}:{label}" for label in IN_SCOPE])
        functions = {label.rsplit(" in ", 1)[1] if " in " in label else label.split(" ")[2] for label in IN_SCOPE}
        self.assertEqual(functions, {
            "routing::is_exact_hostname", "routing::in_zone", "routing::share_enrolled_zone",
            "routing::is_service_name", "routing::apply_nginx_config",
        })
        for label in OUT_OF_SCOPE:
            with self.subTest(label=label):
                self.assertFalse(in_scope(spec, mutant(label)))
        with self.assertRaises(ValueError):
            read_mutant_list(SCOPE, [*listing, mutant(OUT_OF_SCOPE[0])])

    def test_guest_compose_routing_ingress_refuses_lookalike_and_test_only_labels(self):
        spec = SCOPES[SCOPE]
        for label in [
            # Test-only Host, header and range models, and test helpers.
            "1:1: replace == with != in routing::tests::dispatch_host",
            "1:1: replace routing::tests::serve_byte_range -> RangeResponse with Default::default()",
            "1:1: delete ! in routing::ingress_tests::hostname::labels",
            # Unqualified or longer names that merely contain an in-scope name.
            "1:1: replace is_exact_hostname -> bool with true",
            "1:1: replace routing::in_zone_strict -> bool with true",
            "1:1: replace == with != in routing::RoutingTable::new",
            "1:1: replace && with || in routing::validate_routes",
        ]:
            with self.subTest(label=label):
                self.assertFalse(in_scope(spec, mutant(label)))
        for package, path in [
            ("arxd", PATH),
            ("arx-guest", "crates/arx-guest/src/compose/routing/ingress_tests.rs"),
            ("arx-guest", "crates/arx-guest/src/compose/wire.rs"),
        ]:
            with self.subTest(package=package, path=path):
                self.assertFalse(in_scope(spec, mutant(IN_SCOPE[0], package, path)))

    def test_guest_compose_routing_ingress_shares_no_mutant_with_another_guest_scope(self):
        others = {name: spec for name, spec in SCOPES.items()
                  if spec["package"] == "arx-guest" and name != SCOPE}
        self.assertGreaterEqual(len(others), 10)
        for name, spec in others.items():
            self.assertNotIn(PATH, spec["files"])
            for label in IN_SCOPE + OUT_OF_SCOPE:
                with self.subTest(scope=name, label=label):
                    self.assertFalse(in_scope(spec, mutant(label)))


if __name__ == "__main__":
    unittest.main()
