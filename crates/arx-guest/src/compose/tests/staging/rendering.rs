use super::*;

#[test]
fn render_is_canonical_hardened_and_disables_restart() {
    let raw = bytes(&manifest());
    let digest = sha256_hex(&raw);
    let instance = secret_instance(SLOT, &digest, 1, GENERATION);
    let mut instances = BTreeMap::new();
    instances.insert(SLOT.to_owned(), instance.clone());
    let project = Project::parse(&raw).unwrap();
    let yaml = render(&project, 1, 0, &instances);
    assert_eq!(yaml, golden_yaml_for(&instance));
    assert_eq!(
        render(&project, 1, 0, &instances),
        yaml,
        "render is deterministic"
    );
    // Another slot moves only the loopback port.
    assert!(render(&project, 1, 3, &instances).contains("\"127.0.0.1:20012:8080/tcp\""));
    for forbidden in [
        "$",
        "build",
        "privileged: true",
        "host",
        "driver_opts",
        "external: false",
    ] {
        assert!(
            !yaml.contains(forbidden),
            "rendered YAML contains {forbidden}"
        );
    }
}
