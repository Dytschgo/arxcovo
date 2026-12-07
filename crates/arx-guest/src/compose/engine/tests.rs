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
