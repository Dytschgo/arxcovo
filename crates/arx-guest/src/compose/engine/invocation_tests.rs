use std::time::Duration;

use super::{
    APPLY_TIMEOUT, DOCKER, ENGINE_CWD, ENGINE_ENV, Invocation, PULL_TIMEOUT, QUERY_TIMEOUT,
    STOP_TIMEOUT, compose, compose_down, compose_ps, compose_recreate, compose_recreate_file,
    compose_stop, compose_up, compose_with_file, container_inspect_mounts, container_rm,
    container_stop, global, image_inspect, image_pull, network_list, network_rm, volume_create,
    volume_label, volume_list, volume_mountpoint,
};

const IMAGE: &str = "registry.example/app@sha256:0123";
const ID: &str = "0123456789abcdef0123456789abcdef";
const VOLUME: &str = "arx-v_demo_data";
const DEMO_R7: &str = "/var/lib/arx-compose/v1/projects/demo/r7";
const ROTATION_FILE: &str = "/var/lib/arx-compose/v1/projects/demo/r7/rot-op1.yaml";

fn strings(args: &[&str]) -> Vec<String> {
    args.iter().map(|arg| (*arg).to_owned()).collect()
}

/// The fixed global prefix followed by `args`.
fn docker(args: &[&str]) -> Vec<String> {
    let mut expected = strings(&["--config", "/var/lib/arx-compose/docker-config"]);
    expected.extend(strings(args));
    expected
}

/// The fixed Compose prefix for project `demo` revision 7 with `file`,
/// followed by `args`.
fn demo_compose(file: &str, args: &[&str]) -> Vec<String> {
    let mut expected = docker(&[
        "compose",
        "--ansi",
        "never",
        "--project-name",
        "arx-demo",
        "--project-directory",
        DEMO_R7,
        "--file",
        file,
        "--env-file",
        "/dev/null",
    ]);
    expected.extend(strings(args));
    expected
}

fn demo_file() -> String {
    format!("{DEMO_R7}/compose.yaml")
}

fn invocation(argv: Vec<String>, timeout: Duration, capture: bool) -> Invocation {
    Invocation {
        argv,
        timeout,
        capture,
    }
}

#[test]
fn runner_contract_is_a_fixed_program_environment_and_directory() {
    assert_eq!(DOCKER, "/usr/bin/docker");
    assert_eq!(ENGINE_CWD, "/var/lib/arx-compose/empty");
    assert_eq!(
        ENGINE_ENV,
        [
            ("HOME", "/var/lib/arx-compose/home"),
            ("LANG", "C"),
            ("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"),
        ]
    );
}

#[test]
fn global_prefixes_the_private_docker_config_and_keeps_argument_order() {
    assert_eq!(
        global(&[]),
        strings(&["--config", "/var/lib/arx-compose/docker-config"])
    );
    assert_eq!(
        global(&["b", "a", "b"]),
        strings(&[
            "--config",
            "/var/lib/arx-compose/docker-config",
            "b",
            "a",
            "b"
        ])
    );
}

#[test]
fn compose_with_file_pins_project_directory_file_and_empty_env_file() {
    assert_eq!(
        compose_with_file("demo", 7, ROTATION_FILE, &["ps", "x"]),
        demo_compose(ROTATION_FILE, &["ps", "x"])
    );
    assert_eq!(
        compose_with_file("other", 12, "/f.yaml", &[]),
        docker(&[
            "compose",
            "--ansi",
            "never",
            "--project-name",
            "arx-other",
            "--project-directory",
            "/var/lib/arx-compose/v1/projects/other/r12",
            "--file",
            "/f.yaml",
            "--env-file",
            "/dev/null",
        ])
    );
}

#[test]
fn compose_uses_the_revision_compose_file() {
    assert_eq!(
        compose("demo", 7, &["up"]),
        demo_compose(&demo_file(), &["up"])
    );
    assert_eq!(
        compose("demo", 8, &[]),
        docker(&[
            "compose",
            "--ansi",
            "never",
            "--project-name",
            "arx-demo",
            "--project-directory",
            "/var/lib/arx-compose/v1/projects/demo/r8",
            "--file",
            "/var/lib/arx-compose/v1/projects/demo/r8/compose.yaml",
            "--env-file",
            "/dev/null",
        ])
    );
}

#[test]
fn image_invocations_inspect_platform_and_pull_amd64_quietly() {
    assert_eq!(
        image_inspect(IMAGE),
        invocation(
            docker(&[
                "image",
                "inspect",
                "--format",
                "{{.Os}}/{{.Architecture}}",
                IMAGE
            ]),
            QUERY_TIMEOUT,
            true,
        )
    );
    assert_eq!(
        image_pull(IMAGE),
        invocation(
            docker(&[
                "image",
                "pull",
                "--platform",
                "linux/amd64",
                "--quiet",
                IMAGE
            ]),
            PULL_TIMEOUT,
            false,
        )
    );
}

#[test]
fn volume_queries_capture_json_inventory_label_and_mountpoint() {
    assert_eq!(
        volume_list(),
        invocation(
            docker(&["volume", "ls", "--format", "json"]),
            QUERY_TIMEOUT,
            true
        )
    );
    assert_eq!(
        volume_label(VOLUME),
        invocation(
            docker(&[
                "volume",
                "inspect",
                "--format",
                "{{index .Labels \"org.arxcovo.volume\"}}",
                VOLUME,
            ]),
            QUERY_TIMEOUT,
            true,
        )
    );
    assert_eq!(
        volume_mountpoint(VOLUME),
        invocation(
            docker(&["volume", "inspect", "--format", "{{.Mountpoint}}", VOLUME]),
            QUERY_TIMEOUT,
            true,
        )
    );
}

#[test]
fn volume_create_labels_a_local_volume_with_its_ownership_token() {
    assert_eq!(
        volume_create(VOLUME, "tok1"),
        invocation(
            docker(&[
                "volume",
                "create",
                "--driver",
                "local",
                "--label",
                "org.arxcovo.volume=tok1",
                VOLUME,
            ]),
            QUERY_TIMEOUT,
            false,
        )
    );
}

#[test]
fn compose_up_starts_detached_without_build_or_pull() {
    assert_eq!(
        compose_up("demo", 7),
        invocation(
            demo_compose(
                &demo_file(),
                &["up", "--detach", "--no-build", "--pull", "never"]
            ),
            APPLY_TIMEOUT,
            false,
        )
    );
}

#[test]
fn compose_recreate_file_force_recreates_only_named_services_from_that_file() {
    let services = ["web".to_owned(), "db".to_owned()];
    assert_eq!(
        compose_recreate_file("demo", 7, ROTATION_FILE, &services),
        invocation(
            demo_compose(
                ROTATION_FILE,
                &[
                    "up",
                    "--detach",
                    "--no-build",
                    "--pull",
                    "never",
                    "--force-recreate",
                    "--no-deps",
                    "web",
                    "db",
                ],
            ),
            APPLY_TIMEOUT,
            false,
        )
    );
    assert_eq!(
        compose_recreate_file("demo", 7, ROTATION_FILE, &[]).argv,
        demo_compose(
            ROTATION_FILE,
            &[
                "up",
                "--detach",
                "--no-build",
                "--pull",
                "never",
                "--force-recreate",
                "--no-deps",
            ],
        )
    );
}

#[test]
fn compose_recreate_uses_the_revision_compose_file() {
    let services = ["worker".to_owned()];
    assert_eq!(
        compose_recreate("demo", 7, &services),
        invocation(
            demo_compose(
                &demo_file(),
                &[
                    "up",
                    "--detach",
                    "--no-build",
                    "--pull",
                    "never",
                    "--force-recreate",
                    "--no-deps",
                    "worker",
                ],
            ),
            APPLY_TIMEOUT,
            false,
        )
    );
}

#[test]
fn compose_stop_down_and_ps_use_fixed_subcommands() {
    assert_eq!(
        compose_stop("demo", 7),
        invocation(demo_compose(&demo_file(), &["stop"]), STOP_TIMEOUT, false)
    );
    assert_eq!(
        compose_down("demo", 7),
        invocation(demo_compose(&demo_file(), &["down"]), STOP_TIMEOUT, false)
    );
    assert_eq!(
        compose_ps("demo", 7),
        invocation(
            demo_compose(&demo_file(), &["ps", "--all", "--format", "json"]),
            QUERY_TIMEOUT,
            true,
        )
    );
}

#[test]
fn container_invocations_target_one_id_without_force_or_volumes() {
    assert_eq!(
        container_stop(ID),
        invocation(docker(&["container", "stop", ID]), STOP_TIMEOUT, false)
    );
    assert_eq!(
        container_rm(ID),
        invocation(docker(&["container", "rm", ID]), STOP_TIMEOUT, false)
    );
    assert_eq!(
        container_inspect_mounts(ID),
        invocation(
            docker(&[
                "container",
                "inspect",
                "--format",
                "{{.Id}}\n{{json .Mounts}}",
                ID
            ]),
            QUERY_TIMEOUT,
            true,
        )
    );
}

#[test]
fn network_invocations_list_full_ids_and_remove_one_id() {
    assert_eq!(
        network_list(),
        invocation(
            docker(&["network", "ls", "--no-trunc", "--format", "json"]),
            QUERY_TIMEOUT,
            true,
        )
    );
    assert_eq!(
        network_rm(ID),
        invocation(docker(&["network", "rm", ID]), STOP_TIMEOUT, false)
    );
}

#[test]
fn no_invocation_passes_a_destructive_or_ambient_flag() {
    let services = ["web".to_owned()];
    let all = [
        image_inspect(IMAGE),
        image_pull(IMAGE),
        volume_list(),
        volume_label(VOLUME),
        volume_mountpoint(VOLUME),
        volume_create(VOLUME, "tok1"),
        compose_up("demo", 7),
        compose_recreate_file("demo", 7, ROTATION_FILE, &services),
        compose_recreate("demo", 7, &services),
        compose_stop("demo", 7),
        compose_down("demo", 7),
        container_stop(ID),
        container_rm(ID),
        container_inspect_mounts(ID),
        network_list(),
        network_rm(ID),
        compose_ps("demo", 7),
    ];
    for item in &all {
        assert_eq!(
            item.argv[..2],
            strings(&["--config", "/var/lib/arx-compose/docker-config"])
        );
        for flag in [
            "--volumes",
            "-v",
            "--force",
            "-f",
            "--rmi",
            "--remove-orphans",
            "--host",
            "-H",
            "--context",
            "--build",
        ] {
            assert!(
                !item.argv.iter().any(|arg| arg == flag),
                "{flag} in {:?}",
                item.argv
            );
        }
        assert!(item.timeout <= PULL_TIMEOUT && !item.timeout.is_zero());
    }
}
