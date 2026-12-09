//! Ingress trust, hostname and zone rules, single-range serving, and the
//! atomic nginx apply/rollback controller. Real nginx process execution and
//! guest socket ACLs are **unverified on real hardware**; these tests drive
//! a recording fake controller.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::tests::{
    EffectiveClientIp, ForwardedHeaders, HeaderTrustError, HostDispatch, dispatch_host,
    format_operational_event, resolve_client_ip, serve_byte_range, validate_upstream_peer,
};
use super::{
    NginxController, NginxError, RouteTarget, RoutingTable, SLIRP_FORWARD_PEER, apply_nginx_config,
    in_zone, is_exact_hostname, is_service_name, nginx_reload_argv, nginx_validate_argv,
    share_enrolled_zone,
};

const READY: &str = "arx-0123456789abcdef0123456789abcdef.invalid";

fn route(hostname: &str, project: &str, service: &str, slot: u8) -> RouteTarget {
    RouteTarget {
        hostname: hostname.into(),
        project_id: project.into(),
        service: service.into(),
        project_slot: slot,
        service_index: 0,
        route_slot: slot,
    }
}

fn table() -> RoutingTable {
    RoutingTable::new(
        READY,
        Some("example.invalid".into()),
        SLIRP_FORWARD_PEER,
        vec![
            route("app.example.invalid", "calm-life", "web", 0),
            route("media.example.invalid", "probe-app", "api", 1),
        ],
    )
    .unwrap()
}

/// `count` dotted copies of `label`, e.g. `("a", 3)` -> `a.a.a`.
fn labels(label: &str, count: usize) -> String {
    vec![label; count].join(".")
}

mod hostname {
    use super::*;

    #[test]
    fn accepts_exact_lowercase_dns_names_with_digits_and_inner_hyphens() {
        for host in [
            "a.b",
            "example.com",
            "app.example.invalid",
            "a-b.c-d.example",
            "0.example.com",
            "9a.b9.c",
            "x1-2y.example.com",
            "a.b-c",
        ] {
            assert!(is_exact_hostname(host), "{host}");
        }
    }

    #[test]
    fn refuses_single_labels_empty_labels_and_edge_dots() {
        for host in [
            "",
            "localhost",
            "a",
            ".",
            "..",
            ".a.b",
            "a.b.",
            "a..b",
            "a.b..",
            ".com",
        ] {
            assert!(!is_exact_hostname(host), "{host:?}");
        }
    }

    #[test]
    fn caps_whole_name_at_253_bytes() {
        // 63 + 1 + 63 + 1 + 63 + 1 + 61 = 253 bytes.
        let at_cap = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        assert_eq!(at_cap.len(), 253);
        assert!(is_exact_hostname(&at_cap));
        let over = format!("{at_cap}d");
        assert_eq!(over.len(), 254);
        assert!(!is_exact_hostname(&over));
        // A long name of short valid labels is refused only by the total cap.
        let short_labels = labels("a", 127);
        assert_eq!(short_labels.len(), 253);
        assert!(is_exact_hostname(&short_labels));
        let short_over = format!("b{short_labels}");
        assert_eq!(short_over.len(), 254);
        assert!(!is_exact_hostname(&short_over));
    }

    #[test]
    fn caps_each_label_at_63_bytes() {
        let at_cap = format!("{}.example.com", "a".repeat(63));
        assert!(is_exact_hostname(&at_cap));
        let over = format!("{}.example.com", "a".repeat(64));
        assert!(!is_exact_hostname(&over));
        let tld_over = format!("example.{}", "a".repeat(64));
        assert!(!is_exact_hostname(&tld_over));
        let tld_cap = format!("example.{}", "a".repeat(63));
        assert!(is_exact_hostname(&tld_cap));
    }

    #[test]
    fn refuses_hyphens_at_label_edges() {
        for host in [
            "-a.example.com",
            "a-.example.com",
            "-.example.com",
            "app.-example.com",
            "app.example-.com",
            "app.example.-com",
            "app.example.com-",
        ] {
            assert!(!is_exact_hostname(host), "{host}");
        }
    }

    #[test]
    fn refuses_uppercase_metacharacters_ports_and_wildcards() {
        for host in [
            "App.example.com",
            "app.Example.com",
            "app.example.COM",
            "a.B",
            "*.example.com",
            "app.example.com:443",
            "app_1.example.com",
            "app.example.com/evil",
            "app example.com",
            "app.example.com;",
            "app.ex$ample.com",
            "app.exämple.com",
            "app.example.com\r\n",
        ] {
            assert!(!is_exact_hostname(host), "{host:?}");
        }
    }

    #[test]
    fn refuses_ip_literals_and_numeric_top_labels() {
        for host in [
            "1.2.3.4",
            "10.0.2.15",
            "127.0.0.1",
            "example.123",
            "example.1com",
            "a.0",
            "[::1]",
            "::1",
        ] {
            assert!(!is_exact_hostname(host), "{host}");
        }
        // A digit is fine inside or at the end of the top label.
        assert!(is_exact_hostname("example.c0"));
        assert!(is_exact_hostname("1.2.3.com"));
    }
}

mod zone {
    use super::*;

    #[test]
    fn in_zone_accepts_the_apex_and_dot_separated_subdomains_only() {
        assert!(in_zone("example.com", "example.com"));
        assert!(in_zone("a.example.com", "example.com"));
        assert!(in_zone("a.b.example.com", "example.com"));
        assert!(in_zone("a.b.example.com", "b.example.com"));
        // Suffix collisions are not subdomains.
        assert!(!in_zone("badexample.com", "example.com"));
        assert!(!in_zone("a.badexample.com", "example.com"));
        assert!(!in_zone("aexample.com", "example.com"));
        // A parent or sibling is not inside a child zone.
        assert!(!in_zone("example.com", "a.example.com"));
        assert!(!in_zone("b.example.com", "a.example.com"));
        assert!(!in_zone("example.org", "example.com"));
        assert!(!in_zone("example.com.evil", "example.com"));
    }

    #[test]
    fn explicit_zone_requires_a_valid_zone_and_every_host_inside_it() {
        let hosts = ["app.example.com", "example.com", "a.b.example.com"];
        assert!(share_enrolled_zone(&hosts, Some("example.com")));
        assert!(share_enrolled_zone(
            &["app.example.com"],
            Some("example.com")
        ));
        assert!(share_enrolled_zone(
            &["a.b.example.com"],
            Some("b.example.com")
        ));
        // One stray host refuses the whole set.
        assert!(!share_enrolled_zone(
            &["app.example.com", "app.badexample.com"],
            Some("example.com")
        ));
        assert!(!share_enrolled_zone(
            &["app.other.com"],
            Some("example.com")
        ));
        assert!(!share_enrolled_zone(
            &["app.example.com", "example.com"],
            Some("app.example.com")
        ));
        // Hosts that are textually inside an invalid zone are still refused.
        assert!(!share_enrolled_zone(
            &["a.Example.com"],
            Some("Example.com")
        ));
        assert!(!share_enrolled_zone(&["a.com"], Some("com")));
        assert!(!share_enrolled_zone(
            &["a.example.com."],
            Some("example.com.")
        ));
    }

    #[test]
    fn empty_host_list_never_shares_a_zone() {
        assert!(!share_enrolled_zone(&[], None));
        assert!(!share_enrolled_zone(&[], Some("example.com")));
    }

    #[test]
    fn single_host_without_zone_is_accepted_only_when_exact() {
        assert!(share_enrolled_zone(&["app.example.com"], None));
        assert!(share_enrolled_zone(&["a.b"], None));
        for host in [
            "App.example.com",
            "localhost",
            "1.2.3.4",
            "a..b",
            "app.example.com.",
        ] {
            assert!(!share_enrolled_zone(&[host], None), "{host}");
        }
    }

    #[test]
    fn several_hosts_without_zone_must_share_at_least_two_trailing_labels() {
        // Exactly two shared labels.
        assert!(share_enrolled_zone(
            &["a.example.com", "b.example.com"],
            None
        ));
        assert!(share_enrolled_zone(&["example.com", "a.example.com"], None));
        // Three shared labels, and three hosts.
        assert!(share_enrolled_zone(
            &["a.x.example.com", "b.x.example.com", "x.example.com"],
            None
        ));
        // Only the top label is shared.
        assert!(!share_enrolled_zone(&["a.com", "b.com"], None));
        assert!(!share_enrolled_zone(&["a.foo.com", "b.bar.com"], None));
        assert!(!share_enrolled_zone(
            &["a.foo.invalid", "b.bar.invalid"],
            None
        ));
        // Nothing shared.
        assert!(!share_enrolled_zone(
            &["a.example.com", "a.example.org"],
            None
        ));
        // The first mismatch ends the shared suffix even if deeper labels agree.
        assert!(!share_enrolled_zone(
            &["a.x.example.com", "a.x.example.org"],
            None
        ));
        assert!(!share_enrolled_zone(
            &["a.example.com", "b.example.com", "c.other.com"],
            None
        ));
        // The third host breaks a two-label suffix the first two share.
        assert!(!share_enrolled_zone(
            &["a.example.com", "b.example.com", "example.net"],
            None
        ));
    }
}

mod service_name {
    use super::*;

    #[test]
    fn accepts_lowercase_names_with_digits_and_inner_hyphens_up_to_16_bytes() {
        for name in ["w", "web", "api", "web-1", "a1-b", "a-1", "z9", "a--b"] {
            assert!(is_service_name(name), "{name}");
        }
        let at_cap = "a".repeat(16);
        assert!(is_service_name(&at_cap));
        assert!(is_service_name("abcdefghijklmn-9"));
    }

    #[test]
    fn refuses_empty_overlong_and_badly_edged_names() {
        assert!(!is_service_name(""));
        assert!(!is_service_name(&"a".repeat(17)));
        assert!(!is_service_name("abcdefghijklmno-9"));
        for name in ["1web", "-web", "web-", "-", "9", "Web", "a-"] {
            assert!(!is_service_name(name), "{name}");
        }
    }

    #[test]
    fn refuses_characters_outside_lowercase_digits_and_hyphen() {
        for name in [
            "we_b", "wEb", "web.1", "web 1", "web/1", "wéb", "web\n", "a:b",
        ] {
            assert!(!is_service_name(name), "{name:?}");
        }
    }
}

mod nginx {
    use super::*;

    /// A controller step the fake can be told to fail.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Step {
        Read,
        Write,
        Validate,
        Activate,
        Reload,
        Restore,
    }

    #[derive(Debug, Default)]
    struct Recording {
        active: Option<String>,
        staging: Option<String>,
        failing: Vec<Step>,
        events: Vec<String>,
        commands: Vec<Vec<String>>,
        restored: Vec<Option<String>>,
    }

    impl Recording {
        fn new(active: Option<&str>) -> Self {
            Self {
                active: active.map(str::to_owned),
                ..Self::default()
            }
        }

        fn fails(&self, step: Step) -> bool {
            self.failing.contains(&step)
        }
    }

    impl NginxController for Recording {
        fn read_active(&self) -> Result<Option<String>, NginxError> {
            if self.fails(Step::Read) {
                return Err(NginxError::ReadActiveFailed);
            }
            Ok(self.active.clone())
        }

        fn write_staging(&mut self, config: &str) -> Result<(), NginxError> {
            self.events.push("write_staging".into());
            if self.fails(Step::Write) {
                // A controller may report any variant; the caller pins it.
                return Err(NginxError::ActivateFailed);
            }
            self.staging = Some(config.to_owned());
            Ok(())
        }

        fn remove_staging(&mut self) {
            self.events.push("remove_staging".into());
            self.staging = None;
        }

        fn run_fixed(&mut self, argv: &[&str]) -> bool {
            self.events.push(format!("run {}", argv.join(" ")));
            self.commands
                .push(argv.iter().map(|arg| (*arg).to_owned()).collect());
            if argv == nginx_validate_argv() {
                !self.fails(Step::Validate)
            } else if argv == nginx_reload_argv() {
                !self.fails(Step::Reload)
            } else {
                false
            }
        }

        fn activate_staging(&mut self) -> Result<(), NginxError> {
            self.events.push("activate_staging".into());
            if self.fails(Step::Activate) {
                return Err(NginxError::ActivateFailed);
            }
            self.active = Some(self.staging.take().ok_or(NginxError::ActivateFailed)?);
            Ok(())
        }

        fn restore_active(&mut self, previous: Option<&str>) -> Result<(), NginxError> {
            self.events.push("restore_active".into());
            self.restored.push(previous.map(str::to_owned));
            if self.fails(Step::Restore) {
                return Err(NginxError::RollbackFailed);
            }
            self.active = previous.map(str::to_owned);
            Ok(())
        }
    }

    fn validate_cmd() -> String {
        format!("run {}", nginx_validate_argv().join(" "))
    }

    fn reload_cmd() -> String {
        format!("run {}", nginx_reload_argv().join(" "))
    }

    #[test]
    fn fixed_argv_validates_staging_and_reloads_active_config() {
        assert_eq!(
            nginx_validate_argv(),
            [
                "/usr/sbin/nginx",
                "-t",
                "-c",
                "/etc/arxcovo/nginx.conf.next"
            ]
        );
        assert_eq!(
            nginx_reload_argv(),
            [
                "/usr/sbin/nginx",
                "-s",
                "reload",
                "-c",
                "/etc/arxcovo/nginx.conf"
            ]
        );
    }

    #[test]
    fn success_stages_validates_activates_then_reloads_and_returns_the_render() {
        let table = table();
        let mut fake = Recording::new(Some("prior-config"));
        let rendered = apply_nginx_config(&table, &mut fake).unwrap();
        assert_eq!(rendered, table.render_nginx_config());
        assert!(rendered.contains("server_name media.example.invalid;"));
        assert_eq!(fake.active.as_deref(), Some(rendered.as_str()));
        assert_eq!(fake.staging, None);
        assert_eq!(
            fake.events,
            [
                "write_staging".to_owned(),
                validate_cmd(),
                "activate_staging".to_owned(),
                reload_cmd(),
            ]
        );
        assert_eq!(
            fake.commands,
            [
                nginx_validate_argv().map(str::to_owned).to_vec(),
                nginx_reload_argv().map(str::to_owned).to_vec(),
            ]
        );
        assert!(fake.restored.is_empty());
    }

    #[test]
    fn first_install_without_prior_config_succeeds() {
        let table = table();
        let mut fake = Recording::new(None);
        let rendered = apply_nginx_config(&table, &mut fake).unwrap();
        assert_eq!(fake.active, Some(rendered));
        assert_eq!(fake.commands.len(), 2);
    }

    #[test]
    fn unreadable_active_config_stops_before_staging_or_commands() {
        let mut fake = Recording::new(Some("prior-config"));
        fake.failing = vec![Step::Read];
        assert_eq!(
            apply_nginx_config(&table(), &mut fake),
            Err(NginxError::ReadActiveFailed)
        );
        assert!(fake.events.is_empty());
        assert_eq!(fake.active.as_deref(), Some("prior-config"));
    }

    #[test]
    fn staging_write_failure_reports_stage_failure_and_runs_nothing() {
        let mut fake = Recording::new(Some("prior-config"));
        fake.failing = vec![Step::Write];
        assert_eq!(
            apply_nginx_config(&table(), &mut fake),
            Err(NginxError::StageWriteFailed)
        );
        assert_eq!(fake.events, ["write_staging"]);
        assert!(fake.commands.is_empty());
        assert_eq!(fake.active.as_deref(), Some("prior-config"));
    }

    #[test]
    fn validation_failure_removes_staging_keeps_active_and_never_reloads() {
        let mut fake = Recording::new(Some("prior-config"));
        fake.failing = vec![Step::Validate];
        assert_eq!(
            apply_nginx_config(&table(), &mut fake),
            Err(NginxError::ValidationFailed)
        );
        assert_eq!(
            fake.events,
            [
                "write_staging".to_owned(),
                validate_cmd(),
                "remove_staging".to_owned()
            ]
        );
        assert_eq!(fake.staging, None);
        assert_eq!(fake.active.as_deref(), Some("prior-config"));
        assert!(fake.restored.is_empty());
    }

    #[test]
    fn activation_failure_removes_staging_and_never_reloads() {
        let mut fake = Recording::new(Some("prior-config"));
        fake.failing = vec![Step::Activate];
        assert_eq!(
            apply_nginx_config(&table(), &mut fake),
            Err(NginxError::ActivateFailed)
        );
        assert_eq!(
            fake.events,
            [
                "write_staging".to_owned(),
                validate_cmd(),
                "activate_staging".to_owned(),
                "remove_staging".to_owned(),
            ]
        );
        assert_eq!(fake.staging, None);
        assert_eq!(fake.active.as_deref(), Some("prior-config"));
        assert!(fake.restored.is_empty());
    }

    #[test]
    fn reload_failure_restores_the_prior_config() {
        let mut fake = Recording::new(Some("prior-config"));
        fake.failing = vec![Step::Reload];
        assert_eq!(
            apply_nginx_config(&table(), &mut fake),
            Err(NginxError::ReloadFailed)
        );
        assert_eq!(
            fake.events,
            [
                "write_staging".to_owned(),
                validate_cmd(),
                "activate_staging".to_owned(),
                reload_cmd(),
                "restore_active".to_owned(),
            ]
        );
        assert_eq!(fake.restored, [Some("prior-config".to_owned())]);
        assert_eq!(fake.active.as_deref(), Some("prior-config"));
    }

    #[test]
    fn reload_failure_on_first_install_restores_absence() {
        let mut fake = Recording::new(None);
        fake.failing = vec![Step::Reload];
        assert_eq!(
            apply_nginx_config(&table(), &mut fake),
            Err(NginxError::ReloadFailed)
        );
        assert_eq!(fake.restored, [None]);
        assert_eq!(fake.active, None);
    }

    #[test]
    fn rollback_failure_after_reload_failure_is_reported_separately() {
        let mut fake = Recording::new(Some("prior-config"));
        fake.failing = vec![Step::Reload, Step::Restore];
        assert_eq!(
            apply_nginx_config(&table(), &mut fake),
            Err(NginxError::RollbackFailed)
        );
        assert_eq!(fake.restored, [Some("prior-config".to_owned())]);
        assert_eq!(
            fake.events.last().map(String::as_str),
            Some("restore_active")
        );
    }

    #[test]
    fn restore_failure_is_irrelevant_when_reload_succeeds() {
        let table = table();
        let mut fake = Recording::new(Some("prior-config"));
        fake.failing = vec![Step::Restore];
        assert_eq!(
            apply_nginx_config(&table, &mut fake),
            Ok(table.render_nginx_config())
        );
        assert!(fake.restored.is_empty());
    }
}

mod host_dispatch {
    use super::*;

    #[test]
    fn readiness_host_and_each_enrolled_host_dispatch_exactly() {
        let table = table();
        assert_eq!(dispatch_host(&table, Some(READY)), HostDispatch::Readiness);
        assert_eq!(
            dispatch_host(&table, Some("app.example.invalid")),
            HostDispatch::Upstream(&table.routes()[0])
        );
        assert_eq!(
            dispatch_host(&table, Some("media.example.invalid")),
            HostDispatch::Upstream(&table.routes()[1])
        );
    }

    #[test]
    fn missing_malformed_ported_cased_and_unknown_hosts_are_rejected() {
        let table = table();
        for host in [
            None,
            Some(""),
            Some("example.invalid"),
            Some("other.example.invalid"),
            Some("app.example.invalid."),
            Some("APP.example.invalid"),
            Some("App.Example.Invalid"),
            Some("app.example.invalid:443"),
            Some(" app.example.invalid"),
            Some("app.example.invalid, media.example.invalid"),
            Some("x.app.example.invalid"),
            Some("10.0.2.15"),
            Some("127.0.0.1"),
            Some("[::1]"),
            Some("arx-0123456789abcdef0123456789abcdef.invalid:443"),
        ] {
            assert_eq!(
                dispatch_host(&table, host),
                HostDispatch::Rejected,
                "{host:?}"
            );
        }
    }
}

mod client_ip {
    use super::*;

    fn trusted() -> IpAddr {
        IpAddr::V4(SLIRP_FORWARD_PEER)
    }

    fn headers(ip: &str) -> ForwardedHeaders {
        ForwardedHeaders {
            x_forwarded_for: ip.into(),
            x_real_ip: ip.into(),
            x_forwarded_proto: "https",
            forwarded: None,
            x_forwarded_host: None,
        }
    }

    #[test]
    fn trusted_peer_single_ip_replaces_every_forwarding_header() {
        assert_eq!(
            resolve_client_ip(trusted(), SLIRP_FORWARD_PEER, Some("203.0.113.9")),
            Ok(headers("203.0.113.9"))
        );
        // IPv6 client addresses are canonicalized.
        assert_eq!(
            resolve_client_ip(trusted(), SLIRP_FORWARD_PEER, Some("2001:DB8:0:0::1")),
            Ok(headers("2001:db8::1"))
        );
        assert_eq!(
            resolve_client_ip(trusted(), SLIRP_FORWARD_PEER, Some("::ffff:203.0.113.9")),
            Ok(headers("::ffff:203.0.113.9"))
        );
    }

    #[test]
    fn any_other_peer_is_untrusted_even_with_a_valid_header() {
        for peer in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(10, 0, 2, 3)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 2, 15)),
            IpAddr::V4(Ipv4Addr::new(172, 17, 0, 2)),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6(Ipv4Addr::new(10, 0, 2, 2).to_ipv6_mapped()),
        ] {
            assert_eq!(
                resolve_client_ip(peer, SLIRP_FORWARD_PEER, Some("203.0.113.9")),
                Err(HeaderTrustError::UntrustedPeer),
                "{peer}"
            );
            // Peer trust is decided before the header is examined.
            assert_eq!(
                resolve_client_ip(peer, SLIRP_FORWARD_PEER, None),
                Err(HeaderTrustError::UntrustedPeer),
                "{peer}"
            );
        }
        // The trusted peer is the configured one, not a fixed address.
        assert_eq!(
            resolve_client_ip(trusted(), Ipv4Addr::new(10, 0, 2, 3), Some("203.0.113.9")),
            Err(HeaderTrustError::UntrustedPeer)
        );
    }

    #[test]
    fn missing_header_from_the_trusted_peer_is_distinct_from_invalid() {
        assert_eq!(
            resolve_client_ip(trusted(), SLIRP_FORWARD_PEER, None),
            Err(HeaderTrustError::MissingClientIp)
        );
    }

    #[test]
    fn lists_whitespace_crlf_ports_and_non_ip_values_are_invalid() {
        for raw in [
            "",
            " ",
            "203.0.113.9,",
            "203.0.113.7,198.51.100.1",
            "203.0.113.7, 198.51.100.1",
            " 203.0.113.9",
            "203.0.113.9 ",
            "203.0.113.9\t",
            "203.0.113.9\r\nX-Injected: 1",
            "203.0.113.9\n",
            "203.0.113.9:443",
            "[2001:db8::1]",
            "[2001:db8::1]:443",
            "203.0.113",
            "203.0.113.256",
            "unknown",
            "app.example.invalid",
        ] {
            assert_eq!(
                resolve_client_ip(trusted(), SLIRP_FORWARD_PEER, Some(raw)),
                Err(HeaderTrustError::InvalidClientIp),
                "{raw:?}"
            );
        }
    }
}

mod upstream_peer {
    use super::*;

    fn nginx() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(172, 18, 0, 1))
    }

    #[test]
    fn dedicated_nginx_peer_with_one_valid_address_is_trusted() {
        assert_eq!(
            validate_upstream_peer(nginx(), nginx(), Some("203.0.113.9")),
            EffectiveClientIp::TrustedForwarded("203.0.113.9".parse().unwrap())
        );
        assert_eq!(
            validate_upstream_peer(nginx(), nginx(), Some("2001:db8::7")),
            EffectiveClientIp::TrustedForwarded("2001:db8::7".parse().unwrap())
        );
        let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
        assert_eq!(
            validate_upstream_peer(loopback, loopback, Some("198.51.100.4")),
            EffectiveClientIp::TrustedForwarded("198.51.100.4".parse().unwrap())
        );
    }

    #[test]
    fn any_other_socket_peer_keeps_its_own_address() {
        for peer in [
            IpAddr::V4(Ipv4Addr::new(172, 18, 0, 9)),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(SLIRP_FORWARD_PEER),
            IpAddr::V6(Ipv4Addr::new(172, 18, 0, 1).to_ipv6_mapped()),
        ] {
            assert_eq!(
                validate_upstream_peer(peer, nginx(), Some("203.0.113.9")),
                EffectiveClientIp::SocketPeer(peer),
                "{peer}"
            );
        }
    }

    #[test]
    fn missing_or_malformed_forwarded_for_falls_back_to_the_socket_peer() {
        for forwarded in [
            None,
            Some(""),
            Some(" "),
            Some("203.0.113.9, 1.2.3.4"),
            Some("203.0.113.9,1.2.3.4"),
            Some(" 203.0.113.9"),
            Some("203.0.113.9\r\n"),
            Some("203.0.113.9:80"),
            Some("not-an-ip"),
        ] {
            assert_eq!(
                validate_upstream_peer(nginx(), nginx(), forwarded),
                EffectiveClientIp::SocketPeer(nginx()),
                "{forwarded:?}"
            );
        }
    }
}

mod operational_event {
    use super::*;

    #[test]
    fn known_methods_are_logged_verbatim_with_slot_and_status() {
        for method in ["GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS"] {
            assert_eq!(
                format_operational_event(3, method, 200),
                format!("route_slot=3 method={method} status=200")
            );
        }
        assert_eq!(
            format_operational_event(0, "GET", 206),
            "route_slot=0 method=GET status=206"
        );
        assert_eq!(
            format_operational_event(u8::MAX, "HEAD", u16::MAX),
            "route_slot=255 method=HEAD status=65535"
        );
        assert_eq!(
            format_operational_event(7, "DELETE", 0),
            "route_slot=7 method=DELETE status=0"
        );
    }

    #[test]
    fn any_other_method_text_is_collapsed_so_nothing_injected_reaches_the_log() {
        for method in [
            "",
            "get",
            "Get",
            "PATCH",
            "TRACE",
            "CONNECT",
            "GET ",
            " GET",
            "GET\r\nAuthorization: Bearer abc",
            "GET /admin?token=abc",
            "Cookie: session=abc",
            "203.0.113.9",
        ] {
            let line = format_operational_event(1, method, 416);
            assert_eq!(line, "route_slot=1 method=OTHER status=416", "{method:?}");
            assert!(!line.contains('\r') && !line.contains('\n'));
        }
    }
}

mod byte_range {
    use super::*;

    const BODY: &[u8] = b"0123456789abcdef0123456789ABCDEF";
    const ETAG: &str = "\"v1-media\"";

    fn assert_full(body: &[u8], range: Option<&str>, if_range: Option<&str>) {
        let response = serve_byte_range(body, ETAG, range, if_range);
        assert_eq!(response.status, 200, "{range:?} {if_range:?}");
        assert_eq!(response.accept_ranges, "bytes");
        assert_eq!(response.content_range, None);
        assert_eq!(response.content_length, body.len());
        assert_eq!(response.body, body);
    }

    fn assert_partial(range: &str, content_range: &str, slice: &[u8]) {
        let response = serve_byte_range(BODY, ETAG, Some(range), None);
        assert_eq!(response.status, 206, "{range}");
        assert_eq!(response.accept_ranges, "bytes");
        assert_eq!(
            response.content_range.as_deref(),
            Some(content_range),
            "{range}"
        );
        assert_eq!(response.content_length, slice.len(), "{range}");
        assert_eq!(response.body, slice, "{range}");
    }

    fn assert_unsatisfiable(body: &[u8], range: &str) {
        let response = serve_byte_range(body, ETAG, Some(range), None);
        assert_eq!(response.status, 416, "{range}");
        assert_eq!(response.accept_ranges, "bytes");
        assert_eq!(
            response.content_range,
            Some(format!("bytes */{}", body.len())),
            "{range}"
        );
        assert_eq!(response.content_length, 0);
        assert!(response.body.is_empty());
    }

    #[test]
    fn no_range_serves_the_full_body() {
        assert_full(BODY, None, None);
        // If-Range alone never narrows the response.
        assert_full(BODY, None, Some(ETAG));
        assert_full(BODY, None, Some("\"old\""));
        assert_full(b"", None, None);
    }

    #[test]
    fn bounded_ranges_return_the_exact_slice() {
        assert_partial("bytes=4-11", "bytes 4-11/32", b"456789ab");
        assert_partial("bytes=0-0", "bytes 0-0/32", b"0");
        assert_partial("bytes=0-31", "bytes 0-31/32", BODY);
        assert_partial("bytes=31-31", "bytes 31-31/32", b"F");
        assert_partial("bytes=10-10", "bytes 10-10/32", b"a");
        assert_partial(" bytes=1-2 ", "bytes 1-2/32", b"12");
    }

    #[test]
    fn end_past_the_body_is_clamped_to_the_last_byte() {
        assert_partial("bytes=30-31", "bytes 30-31/32", b"EF");
        assert_partial("bytes=30-32", "bytes 30-31/32", b"EF");
        assert_partial("bytes=30-1000", "bytes 30-31/32", b"EF");
        assert_partial("bytes=0-99999999", "bytes 0-31/32", BODY);
    }

    #[test]
    fn open_ended_ranges_run_to_the_last_byte() {
        assert_partial("bytes=0-", "bytes 0-31/32", BODY);
        assert_partial("bytes=26-", "bytes 26-31/32", b"ABCDEF");
        assert_partial("bytes=31-", "bytes 31-31/32", b"F");
    }

    #[test]
    fn suffix_ranges_take_the_tail_and_clamp_to_the_whole_body() {
        assert_partial("bytes=-1", "bytes 31-31/32", b"F");
        assert_partial("bytes=-6", "bytes 26-31/32", b"ABCDEF");
        assert_partial("bytes=-31", "bytes 1-31/32", &BODY[1..]);
        assert_partial("bytes=-32", "bytes 0-31/32", BODY);
        assert_partial("bytes=-33", "bytes 0-31/32", BODY);
        assert_partial("bytes=-1000", "bytes 0-31/32", BODY);
        let one = serve_byte_range(b"x", ETAG, Some("bytes=-5"), None);
        assert_eq!(one.status, 206);
        assert_eq!(one.content_range.as_deref(), Some("bytes 0-0/1"));
        assert_eq!(one.body, b"x");
    }

    #[test]
    fn unsatisfiable_offsets_return_416_with_the_full_length() {
        for range in [
            "bytes=32-",
            "bytes=32-40",
            "bytes=33-33",
            "bytes=100-",
            "bytes=10-9",
            "bytes=10-5",
            "bytes=31-30",
            "bytes=-0",
        ] {
            assert_unsatisfiable(BODY, range);
        }
    }

    #[test]
    fn empty_body_refuses_every_well_formed_range() {
        for range in ["bytes=0-", "bytes=0-0", "bytes=-1", "bytes=-0", "bytes=5-1"] {
            assert_unsatisfiable(b"", range);
        }
        // A spec without a dash is not a range at all, even for an empty body.
        assert_full(b"", Some("bytes=0"), None);
    }

    #[test]
    fn non_byte_units_multi_ranges_and_malformed_specs_fall_back_to_full() {
        for range in [
            "",
            "bytes",
            "bytes=",
            "items=0-1",
            "Bytes=0-1",
            "bytes 0-1",
            "bytes=0-1,4-5",
            "bytes=0-1, 4-5",
            "bytes=-5,-2",
            "bytes=5",
            "bytes=a-3",
            "bytes=3-b",
            "bytes=-x",
            "bytes=-",
            "bytes= 0-1",
            "bytes=0 -1",
            "bytes=-1-2",
        ] {
            assert_full(BODY, Some(range), None);
        }
    }

    #[test]
    fn if_range_must_match_the_current_etag_for_a_partial_response() {
        let partial = serve_byte_range(BODY, ETAG, Some("bytes=4-11"), Some(ETAG));
        assert_eq!(partial.status, 206);
        assert_eq!(partial.content_range.as_deref(), Some("bytes 4-11/32"));
        assert_eq!(partial.body, b"456789ab");
        // Surrounding whitespace in If-Range is ignored.
        let padded = serve_byte_range(BODY, ETAG, Some("bytes=4-11"), Some(" \"v1-media\" "));
        assert_eq!(padded.status, 206);
        // A stale tag, a weak tag, an unquoted tag or a date yields the full body.
        for stale in [
            "\"old\"",
            "W/\"v1-media\"",
            "v1-media",
            "\"V1-MEDIA\"",
            "",
            "Sat, 05 Dec 2026 10:00:00 GMT",
        ] {
            assert_full(BODY, Some("bytes=4-11"), Some(stale));
        }
        // A mismatched If-Range wins even over an unsatisfiable range.
        assert_full(BODY, Some("bytes=100-"), Some("\"old\""));
        // A matching If-Range keeps the 416 for an unsatisfiable range.
        let refused = serve_byte_range(BODY, ETAG, Some("bytes=100-"), Some(ETAG));
        assert_eq!(refused.status, 416);
        assert_eq!(refused.content_range.as_deref(), Some("bytes */32"));
    }
}
