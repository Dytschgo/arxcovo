use super::{
    HealthState, NetworkObservation, ObservedContainer, PROJECT_LABEL, ServiceState, ServiceView,
    VOLUME_LABEL, VolumeObservation, find_label, is_container_id, parse_json_objects,
    parse_network_inventory, parse_volume_inventory, to_service_views,
};

const SHORT_ID: &str = "0123456789ab";
const LONG_ID: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
const VOLUME: &str = "arx_demo_data";
const TOKEN: &str = "tok1";

fn object(name: &str, id: &str, labels: &str) -> String {
    serde_json::json!({ "Name": name, "ID": id, "Labels": labels }).to_string()
}

fn inventory(rows: &[String]) -> Vec<u8> {
    rows.join("\n").into_bytes()
}

fn unrelated(count: usize) -> Vec<String> {
    (0..count)
        .map(|index| object(&format!("unrelated_{index}"), SHORT_ID, ""))
        .collect()
}

fn owned_label(project: &str) -> String {
    format!("{PROJECT_LABEL}={project}")
}

fn volume_labels(token: &str) -> String {
    format!("{PROJECT_LABEL}=demo,{VOLUME_LABEL}={token}")
}

fn container(name: &str, state: ServiceState, id: &str) -> ObservedContainer {
    ObservedContainer {
        view: ServiceView {
            name: name.into(),
            state,
            health: HealthState::Healthy,
            revision: Some(3),
        },
        id: Some(id.into()),
    }
}

#[test]
fn accepts_only_lowercase_hex_ids_of_docker_lengths() {
    for id in [SHORT_ID, LONG_ID, &"a".repeat(40)] {
        assert!(is_container_id(id), "{id:?} should be a container id");
    }
    for id in [
        "",
        "0123456789a",
        &format!("{LONG_ID}0"),
        "0123456789AB",
        "0123456789ag",
        "sha256:0123456789ab",
        " 0123456789ab",
    ] {
        assert!(!is_container_id(id), "{id:?} must not be a container id");
    }
}

#[test]
fn finds_the_value_of_the_exact_label_key_only() {
    let labels = format!("{VOLUME_LABEL}=vol,{PROJECT_LABEL}x=evil,{PROJECT_LABEL}=demo");
    assert_eq!(find_label(&labels, PROJECT_LABEL), Some("demo"));
    assert_eq!(find_label(&labels, VOLUME_LABEL), Some("vol"));
    assert_eq!(find_label(&labels, "org.arxcovo.revision"), None);
    assert_eq!(find_label("", PROJECT_LABEL), None);
    assert_eq!(find_label(PROJECT_LABEL, PROJECT_LABEL), None);
    assert_eq!(
        find_label(&format!("bare,{PROJECT_LABEL}=a=b"), PROJECT_LABEL),
        Some("a=b")
    );
}

#[test]
fn parses_line_and_array_inventories_up_to_the_object_bound() {
    for empty in [&b""[..], b" \n\r\n ", b"[]"] {
        assert_eq!(parse_json_objects(empty), Some(Vec::new()), "{empty:?}");
    }
    let rows = unrelated(2);
    let lines = parse_json_objects(&inventory(&rows)).expect("two JSON lines parse");
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[1]["Name"], "unrelated_1");
    let array = format!("[{}]", rows.join(","));
    assert_eq!(parse_json_objects(array.as_bytes()), Some(lines));

    let bound = parse_json_objects(&inventory(&unrelated(64))).expect("64 objects are in bound");
    assert_eq!(bound.len(), 64);
    assert_eq!(parse_json_objects(&inventory(&unrelated(65))), None);
    let over = format!("[{}]", unrelated(65).join(","));
    assert_eq!(parse_json_objects(over.as_bytes()), None);

    for malformed in [&b"{not json}"[..], b"{\"Name\":\"a\"}\n{", b"\xff\xfe"] {
        assert_eq!(parse_json_objects(malformed), None, "{malformed:?}");
    }
}

#[test]
fn classifies_the_owned_project_network_by_exact_name_and_label() {
    let stdout = inventory(&[
        object("bridge", SHORT_ID, ""),
        object("arx_demo_net", LONG_ID, &owned_label("demo")),
    ]);
    assert_eq!(
        parse_network_inventory(&stdout, "demo"),
        NetworkObservation::OwnedPresent(vec![LONG_ID.to_owned()])
    );
}

#[test]
fn reports_a_project_named_network_not_proven_owned_as_a_conflict() {
    for (labels, id) in [
        (String::new(), LONG_ID),
        (owned_label("other"), LONG_ID),
        (owned_label("demo"), "not-a-network-id"),
    ] {
        let stdout = inventory(&[object("arx_demo_net", id, &labels)]);
        assert_eq!(
            parse_network_inventory(&stdout, "demo"),
            NetworkObservation::ForeignConflict,
            "{labels:?} {id:?}"
        );
    }
    let stray = inventory(&[object("arx_demo_old", "short", &owned_label("demo"))]);
    assert_eq!(
        parse_network_inventory(&stray, "demo"),
        NetworkObservation::ForeignConflict
    );
}

#[test]
fn collects_every_owned_network_sorted_and_deduplicated() {
    let stdout = inventory(&[
        object("arx_demo_old", LONG_ID, &owned_label("demo")),
        object("arx_other_net", SHORT_ID, &owned_label("other")),
        object("arx_demo_net", SHORT_ID, &owned_label("demo")),
        object("arx_demo_net", SHORT_ID, &owned_label("demo")),
    ]);
    assert_eq!(
        parse_network_inventory(&stdout, "demo"),
        NetworkObservation::OwnedPresent(vec![SHORT_ID.to_owned(), LONG_ID.to_owned()])
    );
}

#[test]
fn never_confuses_unreadable_network_inventory_with_absence() {
    assert_eq!(
        parse_network_inventory(b"", "demo"),
        NetworkObservation::Absent
    );
    let others = inventory(&[
        object("bridge", SHORT_ID, ""),
        object("arx_other_net", LONG_ID, &owned_label("other")),
    ]);
    assert_eq!(
        parse_network_inventory(&others, "demo"),
        NetworkObservation::Absent
    );
    let nameless = format!(
        "{}\n{}",
        object("bridge", SHORT_ID, ""),
        serde_json::json!({ "ID": SHORT_ID })
    );
    for stdout in [
        nameless.into_bytes(),
        b"garbage".to_vec(),
        inventory(&unrelated(65)),
    ] {
        assert_eq!(
            parse_network_inventory(&stdout, "demo"),
            NetworkObservation::Unavailable
        );
    }
}

#[test]
fn classifies_the_named_volume_by_its_token_label() {
    let owned = inventory(&[
        object("arx_demo_cache", SHORT_ID, &volume_labels("other")),
        object(VOLUME, SHORT_ID, &volume_labels(TOKEN)),
    ]);
    assert_eq!(
        parse_volume_inventory(&owned, VOLUME, TOKEN),
        VolumeObservation::OwnedPresent
    );
    for labels in [volume_labels("tok2"), owned_label("demo"), String::new()] {
        let stdout = inventory(&[object(VOLUME, SHORT_ID, &labels)]);
        assert_eq!(
            parse_volume_inventory(&stdout, VOLUME, TOKEN),
            VolumeObservation::Collision,
            "{labels:?}"
        );
    }
}

#[test]
fn never_confuses_unreadable_volume_inventory_with_absence() {
    let others = inventory(&[object("arx_demo_cache", SHORT_ID, &volume_labels(TOKEN))]);
    assert_eq!(
        parse_volume_inventory(&others, VOLUME, TOKEN),
        VolumeObservation::Absent
    );
    assert_eq!(
        parse_volume_inventory(b"", VOLUME, TOKEN),
        VolumeObservation::Absent
    );
    let duplicate = inventory(&[
        object(VOLUME, SHORT_ID, &volume_labels(TOKEN)),
        object(VOLUME, SHORT_ID, &volume_labels(TOKEN)),
    ]);
    let nameless = format!(
        "{}\n{}",
        object(VOLUME, SHORT_ID, &volume_labels(TOKEN)),
        serde_json::json!({ "Labels": volume_labels(TOKEN) })
    );
    for stdout in [
        duplicate,
        nameless.into_bytes(),
        b"[{".to_vec(),
        inventory(&unrelated(65)),
    ] {
        assert_eq!(
            parse_volume_inventory(&stdout, VOLUME, TOKEN),
            VolumeObservation::Unavailable
        );
    }
}

#[test]
fn keeps_one_view_per_service_sorted_by_name() {
    let containers = [
        container("web", ServiceState::Running, SHORT_ID),
        container("db", ServiceState::Exited, LONG_ID),
    ];
    let views = to_service_views(&containers);
    assert_eq!(
        views,
        vec![containers[1].view.clone(), containers[0].view.clone()]
    );
    assert!(to_service_views(&[]).is_empty());
}

#[test]
fn reports_a_service_with_two_containers_as_unknown() {
    let containers = [
        container("web", ServiceState::Running, SHORT_ID),
        container("db", ServiceState::Running, LONG_ID),
        container("web", ServiceState::Running, LONG_ID),
    ];
    let views = to_service_views(&containers);
    let names: Vec<_> = views.iter().map(|view| view.name.as_str()).collect();
    assert_eq!(names, ["db", "web"]);
    assert_eq!(views[0].state, ServiceState::Running);
    assert_eq!(views[1].state, ServiceState::Unknown);
    assert_eq!(views[1].health, HealthState::Healthy);
    assert_eq!(views[1].revision, Some(3));
}

mod ps_mounts {
    use super::super::{
        ContainerMount, HealthState, ObservedContainer, PROJECT_LABEL, REVISION_LABEL,
        ServiceState, ServiceView, parse_container_mounts, parse_ps, parse_ps_attributed,
    };
    use super::{LONG_ID, SHORT_ID, owned_label};

    const PROJECT: &str = "demo";

    fn ps_row(service: &str, id: &str, state: &str, health: &str, labels: &str) -> String {
        serde_json::json!({
            "Service": service,
            "ID": id,
            "State": state,
            "Health": health,
            "Labels": labels,
        })
        .to_string()
    }

    fn labels(revision: &str) -> String {
        format!("{},{REVISION_LABEL}={revision}", owned_label(PROJECT))
    }

    fn rows(rows: &[String]) -> Vec<u8> {
        rows.join("\n").into_bytes()
    }

    fn observed(
        name: &str,
        state: ServiceState,
        health: HealthState,
        id: &str,
    ) -> ObservedContainer {
        ObservedContainer {
            view: ServiceView {
                name: name.into(),
                state,
                health,
                revision: Some(4),
            },
            id: Some(id.into()),
        }
    }

    fn mount(source: &str, destination: &str, rw: bool) -> serde_json::Value {
        serde_json::json!({
            "Type": "volume",
            "Name": source,
            "Source": source,
            "Destination": destination,
            "Driver": "local",
            "Mode": "z",
            "RW": rw,
            "Propagation": "",
        })
    }

    fn inspect(id: &str, mounts: &str) -> Vec<u8> {
        format!("{id}\n{mounts}\n").into_bytes()
    }

    fn mount_table(count: usize) -> String {
        let mounts: Vec<_> = (0..count)
            .map(|index| {
                mount(
                    &format!("/var/lib/docker/volumes/v{index}"),
                    &format!("/m{index}"),
                    true,
                )
            })
            .collect();
        serde_json::Value::Array(mounts).to_string()
    }

    #[test]
    fn attributes_project_containers_with_state_health_revision_and_id() {
        let stdout = rows(&[
            ps_row("web", LONG_ID, "running", "healthy", &labels("4")),
            ps_row("db", SHORT_ID, "exited", "", &labels("4")),
        ]);
        assert_eq!(
            parse_ps_attributed(&stdout, PROJECT),
            Some(vec![
                observed("db", ServiceState::Exited, HealthState::None, SHORT_ID),
                observed("web", ServiceState::Running, HealthState::Healthy, LONG_ID),
            ])
        );
        let array = format!(
            "[{}]",
            ps_row("web", LONG_ID, "running", "healthy", &labels("4"))
        );
        assert_eq!(
            parse_ps_attributed(array.as_bytes(), PROJECT),
            Some(vec![observed(
                "web",
                ServiceState::Running,
                HealthState::Healthy,
                LONG_ID
            )])
        );
    }

    #[test]
    fn maps_every_docker_state_and_treats_others_as_unknown() {
        for (text, state) in [
            ("created", ServiceState::Created),
            ("running", ServiceState::Running),
            ("restarting", ServiceState::Restarting),
            ("paused", ServiceState::Paused),
            ("exited", ServiceState::Exited),
            ("dead", ServiceState::Dead),
            ("removing", ServiceState::Removing),
            ("", ServiceState::Unknown),
            ("Running", ServiceState::Unknown),
            ("up", ServiceState::Unknown),
        ] {
            let stdout = rows(&[ps_row("web", SHORT_ID, text, "healthy", &labels("4"))]);
            let containers = parse_ps_attributed(&stdout, PROJECT).expect("one container parses");
            assert_eq!(containers.len(), 1, "{text:?}");
            assert_eq!(containers[0].view.state, state, "{text:?}");
        }
        let stateless = serde_json::json!({ "Service": "web", "Labels": labels("4") }).to_string();
        let containers = parse_ps_attributed(stateless.as_bytes(), PROJECT).expect("parses");
        assert_eq!(containers[0].view.state, ServiceState::Unknown);
        assert_eq!(containers[0].view.health, HealthState::None);
        assert_eq!(containers[0].id, None);
    }

    #[test]
    fn maps_health_and_reports_any_other_status_as_unhealthy() {
        for (text, health) in [
            ("", HealthState::None),
            ("starting", HealthState::Starting),
            ("healthy", HealthState::Healthy),
            ("unhealthy", HealthState::Unhealthy),
            ("Healthy", HealthState::Unhealthy),
            ("none", HealthState::Unhealthy),
        ] {
            let stdout = rows(&[ps_row("web", SHORT_ID, "running", text, &labels("4"))]);
            let containers = parse_ps_attributed(&stdout, PROJECT).expect("one container parses");
            assert_eq!(containers[0].view.health, health, "{text:?}");
        }
    }

    #[test]
    fn reads_the_revision_label_and_drops_an_unparseable_one() {
        for (revision, expected) in [
            (labels("7"), Some(7)),
            (labels("18446744073709551615"), Some(u64::MAX)),
            (labels("x"), None),
            (labels("-1"), None),
            (labels(""), None),
            (owned_label(PROJECT), None),
        ] {
            let stdout = rows(&[ps_row("web", SHORT_ID, "running", "", &revision)]);
            let containers = parse_ps_attributed(&stdout, PROJECT).expect("one container parses");
            assert_eq!(containers[0].view.revision, expected, "{revision:?}");
        }
    }

    #[test]
    fn keeps_a_container_but_drops_an_id_that_is_not_a_container_id() {
        for id in ["", "short", "0123456789AB", "sha256:0123456789ab"] {
            let stdout = rows(&[ps_row("web", id, "running", "", &labels("4"))]);
            let containers = parse_ps_attributed(&stdout, PROJECT).expect("one container parses");
            assert_eq!(containers.len(), 1, "{id:?}");
            assert_eq!(containers[0].view.name, "web");
            assert_eq!(containers[0].id, None, "{id:?}");
        }
    }

    #[test]
    fn ignores_containers_not_labelled_for_exactly_this_project() {
        let foreign = [
            String::new(),
            owned_label("other"),
            owned_label("demo2"),
            owned_label("dem"),
            format!("{PROJECT_LABEL}x={PROJECT}"),
            format!("{REVISION_LABEL}=4"),
        ];
        for label in &foreign {
            let stdout = rows(&[ps_row("web", SHORT_ID, "running", "", label)]);
            assert_eq!(
                parse_ps_attributed(&stdout, PROJECT),
                Some(Vec::new()),
                "{label:?}"
            );
            assert_eq!(parse_ps(&stdout, PROJECT), Some(Vec::new()), "{label:?}");
        }
        let unlabelled = serde_json::json!({ "Service": "web", "ID": SHORT_ID }).to_string();
        assert_eq!(
            parse_ps_attributed(unlabelled.as_bytes(), PROJECT),
            Some(Vec::new())
        );
        let mixed = rows(&[
            ps_row("cache", LONG_ID, "running", "", &owned_label("other")),
            ps_row("web", SHORT_ID, "running", "", &labels("4")),
        ]);
        let containers = parse_ps_attributed(&mixed, PROJECT).expect("parses");
        let names: Vec<_> = containers.iter().map(|c| c.view.name.as_str()).collect();
        assert_eq!(names, ["web"]);
    }

    #[test]
    fn sorts_containers_by_service_name_then_id_keeping_duplicates() {
        let stdout = rows(&[
            ps_row("web", LONG_ID, "running", "", &labels("4")),
            ps_row("db", LONG_ID, "running", "", &labels("4")),
            ps_row("web", SHORT_ID, "exited", "", &labels("4")),
            ps_row("web", "", "created", "", &labels("4")),
        ]);
        let containers = parse_ps_attributed(&stdout, PROJECT).expect("parses");
        let keys: Vec<_> = containers
            .iter()
            .map(|c| (c.view.name.as_str(), c.id.as_deref()))
            .collect();
        assert_eq!(
            keys,
            [
                ("db", Some(LONG_ID)),
                ("web", None),
                ("web", Some(SHORT_ID)),
                ("web", Some(LONG_ID)),
            ]
        );
    }

    #[test]
    fn rejects_ps_output_that_is_not_the_compose_shape() {
        let serviceless = serde_json::json!({ "ID": SHORT_ID, "Labels": labels("4") }).to_string();
        let numeric = serde_json::json!({ "Service": 7, "Labels": labels("4") }).to_string();
        let over: Vec<_> = (0..65)
            .map(|index| ps_row(&format!("s{index}"), SHORT_ID, "running", "", &labels("4")))
            .collect();
        for stdout in [
            serviceless.into_bytes(),
            numeric.into_bytes(),
            rows(&[
                ps_row("web", SHORT_ID, "running", "", &labels("4")),
                "{".into(),
            ]),
            b"\xff".to_vec(),
            rows(&over),
        ] {
            assert_eq!(parse_ps_attributed(&stdout, PROJECT), None, "{stdout:?}");
            assert_eq!(parse_ps(&stdout, PROJECT), None, "{stdout:?}");
        }
        assert_eq!(parse_ps_attributed(b"", PROJECT), Some(Vec::new()));
        let bound: Vec<_> = (0..64)
            .map(|index| {
                ps_row(
                    &format!("s{index:02}"),
                    SHORT_ID,
                    "running",
                    "",
                    &labels("4"),
                )
            })
            .collect();
        assert_eq!(
            parse_ps_attributed(&rows(&bound), PROJECT).map(|c| c.len()),
            Some(64)
        );
    }

    #[test]
    fn views_project_services_and_flags_a_doubled_service_as_unknown() {
        let stdout = rows(&[
            ps_row("web", SHORT_ID, "running", "healthy", &labels("4")),
            ps_row("other", SHORT_ID, "running", "", &owned_label("other")),
            ps_row("db", LONG_ID, "exited", "", &labels("4")),
        ]);
        assert_eq!(
            parse_ps(&stdout, PROJECT),
            Some(vec![
                ServiceView {
                    name: "db".into(),
                    state: ServiceState::Exited,
                    health: HealthState::None,
                    revision: Some(4),
                },
                ServiceView {
                    name: "web".into(),
                    state: ServiceState::Running,
                    health: HealthState::Healthy,
                    revision: Some(4),
                },
            ])
        );
        let doubled = rows(&[
            ps_row("web", SHORT_ID, "running", "healthy", &labels("4")),
            ps_row("web", LONG_ID, "running", "healthy", &labels("5")),
        ]);
        assert_eq!(
            parse_ps(&doubled, PROJECT),
            Some(vec![ServiceView {
                name: "web".into(),
                state: ServiceState::Unknown,
                health: HealthState::Healthy,
                revision: Some(4),
            }])
        );
    }

    #[test]
    fn reads_every_mount_field_for_the_exact_container() {
        let table = serde_json::json!([
            mount("/var/lib/docker/volumes/arx_demo_data/_data", "/data", true),
            {
                "Type": "bind",
                "Source": "/srv/arx/demo/config",
                "Destination": "/etc/app",
                "Mode": "ro",
                "RW": false,
                "Propagation": "rprivate",
            },
        ])
        .to_string();
        let expected = vec![
            ContainerMount {
                mount_type: "volume".into(),
                source: "/var/lib/docker/volumes/arx_demo_data/_data".into(),
                destination: "/data".into(),
                rw: true,
            },
            ContainerMount {
                mount_type: "bind".into(),
                source: "/srv/arx/demo/config".into(),
                destination: "/etc/app".into(),
                rw: false,
            },
        ];
        assert_eq!(
            parse_container_mounts(&inspect(LONG_ID, &table), LONG_ID),
            Some(expected.clone())
        );
        let crlf = format!("{LONG_ID}\r\n{table}\r\n");
        assert_eq!(
            parse_container_mounts(crlf.as_bytes(), LONG_ID),
            Some(expected.clone())
        );
        let unterminated = format!(" {LONG_ID} \n {table} ");
        assert_eq!(
            parse_container_mounts(unterminated.as_bytes(), LONG_ID),
            Some(expected)
        );
    }

    #[test]
    fn accepts_a_short_id_only_as_a_prefix_of_the_full_id() {
        let table = mount_table(1);
        let short = &LONG_ID[..12];
        assert_eq!(
            parse_container_mounts(&inspect(LONG_ID, &table), short).map(|m| m.len()),
            Some(1)
        );
        assert_eq!(
            parse_container_mounts(&inspect(SHORT_ID, &table), SHORT_ID).map(|m| m.len()),
            Some(1)
        );
        for expected in [SHORT_ID, &LONG_ID[1..13], "fedcba9876543211"] {
            assert_eq!(
                parse_container_mounts(&inspect(LONG_ID, &table), expected),
                None,
                "{expected:?}"
            );
        }
        assert_eq!(
            parse_container_mounts(&inspect(SHORT_ID, &table), LONG_ID),
            None
        );
    }

    #[test]
    fn rejects_an_inspected_id_line_that_is_not_a_container_id() {
        let table = mount_table(1);
        for id in [
            "0123456789AB",
            "0123456789a",
            "sha256:0123456789ab",
            "web",
            "",
        ] {
            assert_eq!(
                parse_container_mounts(&inspect(id, &table), id),
                None,
                "{id:?}"
            );
        }
    }

    #[test]
    fn reads_null_and_empty_mount_tables_as_no_mounts() {
        for table in ["null", "[]", " null "] {
            assert_eq!(
                parse_container_mounts(&inspect(LONG_ID, table), LONG_ID),
                Some(Vec::new()),
                "{table:?}"
            );
        }
    }

    #[test]
    fn bounds_the_mount_table_at_sixty_four_entries() {
        let bound = parse_container_mounts(&inspect(LONG_ID, &mount_table(64)), LONG_ID)
            .expect("64 mounts are in bound");
        assert_eq!(bound.len(), 64);
        assert_eq!(bound[63].destination, "/m63");
        assert_eq!(
            parse_container_mounts(&inspect(LONG_ID, &mount_table(65)), LONG_ID),
            None
        );
    }

    #[test]
    fn rejects_malformed_mount_inspection_output() {
        let no_rw = serde_json::json!([{
            "Type": "volume",
            "Source": "/v",
            "Destination": "/d",
        }])
        .to_string();
        let string_rw = serde_json::json!([{
            "Type": "volume",
            "Source": "/v",
            "Destination": "/d",
            "RW": "true",
        }])
        .to_string();
        let one_line = LONG_ID.as_bytes().to_vec();
        for stdout in [
            one_line,
            format!("{LONG_ID}\n").into_bytes(),
            inspect(LONG_ID, "{}"),
            inspect(LONG_ID, "[{"),
            inspect(LONG_ID, ""),
            inspect(LONG_ID, &no_rw),
            inspect(LONG_ID, &string_rw),
            inspect(LONG_ID, &format!("{}\n[]", mount_table(1))),
            b"\xff\n[]".to_vec(),
        ] {
            assert_eq!(parse_container_mounts(&stdout, LONG_ID), None, "{stdout:?}");
        }
    }
}
