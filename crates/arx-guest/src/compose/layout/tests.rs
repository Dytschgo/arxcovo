use super::{LOOPBACK_BASE, compose_project, loopback_port, network_name, volume_name};

#[test]
fn loopback_base_is_fixed() {
    assert_eq!(LOOPBACK_BASE, 20_000);
}

#[test]
fn project_and_network_names_use_their_fixed_formats() {
    for (project, compose, network) in [
        ("demo", "arx-demo", "arx_demo_net"),
        ("demo-blue2", "arx-demo-blue2", "arx_demo-blue2_net"),
    ] {
        assert_eq!(compose_project(project), compose);
        assert_eq!(network_name(project), network);
    }
}

#[test]
fn volume_names_preserve_the_project_volume_boundary() {
    assert_eq!(volume_name("demo-blue", "cache2"), "arx-v_demo-blue_cache2");
    assert_eq!(volume_name("demo", "blue-cache2"), "arx-v_demo_blue-cache2");
}

#[test]
fn loopback_ports_cover_each_project_slot_and_service_index() {
    let ports_by_slot = [
        [20_000, 20_001, 20_002, 20_003],
        [20_004, 20_005, 20_006, 20_007],
        [20_008, 20_009, 20_010, 20_011],
        [20_012, 20_013, 20_014, 20_015],
        [20_016, 20_017, 20_018, 20_019],
        [20_020, 20_021, 20_022, 20_023],
        [20_024, 20_025, 20_026, 20_027],
        [20_028, 20_029, 20_030, 20_031],
    ];
    for (slot, ports) in (0_u8..).zip(ports_by_slot) {
        for (index, expected) in ports.into_iter().enumerate() {
            assert_eq!(
                loopback_port(slot, index),
                expected,
                "slot {slot}, service {index}"
            );
        }
    }
}
