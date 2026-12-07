use super::super::manifest::{EnvVar, Limits, Mount, VolumeSpec};
use super::*;

fn service(name: &str) -> ServiceSpec {
    ServiceSpec {
        name: name.to_owned(),
        image: format!("registry.example.test/app@sha256:{}", "a".repeat(64)),
        platform: "linux/amd64".to_owned(),
        uid: 1200,
        gid: 1300,
        http_port: None,
        health_path: None,
        read_only_rootfs: true,
        environment: Vec::new(),
        mounts: Vec::new(),
        secrets: Vec::new(),
        limits: Limits {
            cpu_millis: 1234,
            memory_mib: 256,
            pids: 60,
        },
    }
}

fn routed_manifest() -> ProjectManifest {
    let mut web = service("web");
    web.http_port = Some(8080);
    web.health_path = Some("/healthz".to_owned());
    web.environment = vec![
        EnvVar {
            name: "MODE".to_owned(),
            value: "active".to_owned(),
        },
        EnvVar {
            name: "BANNER".to_owned(),
            value: "ready: #1".to_owned(),
        },
    ];
    web.mounts.push(Mount {
        volume: "data".to_owned(),
        target: "/srv/data".to_owned(),
        read_only: true,
    });
    web.secrets.push("api_token".to_owned());

    ProjectManifest {
        schema: 1,
        project_id: "demo".to_owned(),
        services: vec![service("worker"), web],
        volumes: vec![VolumeSpec {
            name: "data".to_owned(),
            uid: 1200,
            gid: 1300,
        }],
        secrets: vec!["api_token".to_owned()],
    }
}

#[test]
fn renders_routed_service_and_its_managed_resources() {
    let project = Project::validate(routed_manifest()).unwrap();
    let instances =
        BTreeMap::from([("api_token".to_owned(), "api_token-release-e2-g3".to_owned())]);
    let yaml = render(&project, 17, 3, &instances);

    let (worker, web) = yaml.split_once("  \"web\":\n").unwrap();
    assert!(worker.contains("name: \"arx-demo\"\nservices:\n  \"worker\":\n"));
    assert!(!worker.contains("    ports:\n"));
    assert!(web.contains(concat!(
        "    cpus: \"1.234\"\n",
        "    mem_limit: \"256m\"\n",
        "    pids_limit: 60\n",
        "    environment:\n",
        "      \"BANNER\": \"ready: #1\"\n",
        "      \"MODE\": \"active\"\n",
        "    ports:\n",
        "      - \"127.0.0.1:20013:8080/tcp\"\n",
        "    networks:\n",
        "      - \"arx-project\"\n",
        "    volumes:\n",
        "      - type: \"volume\"\n",
        "        source: \"arx-v_demo_data\"\n",
        "        target: \"/srv/data\"\n",
        "        read_only: true\n",
        "        volume:\n",
        "          nocopy: true\n",
        "    secrets:\n",
        "      - source: \"api_token\"\n",
        "        target: \"/run/secrets/api_token\"\n",
        "    labels:\n",
        "      \"org.arxcovo.project\": \"demo\"\n",
        "      \"org.arxcovo.revision\": \"17\"\n",
        "    logging:\n",
        "      driver: \"none\"\n",
    )));
    assert!(web.ends_with(concat!(
        "networks:\n",
        "  \"arx-project\":\n",
        "    name: \"arx_demo_net\"\n",
        "    driver: \"bridge\"\n",
        "    labels:\n",
        "      \"org.arxcovo.project\": \"demo\"\n",
        "volumes:\n",
        "  \"arx-v_demo_data\":\n",
        "    external: true\n",
        "    name: \"arx-v_demo_data\"\n",
        "secrets:\n",
        "  \"api_token\":\n",
        "    file: \"/run/arx-compose/secrets/demo/api_token-release-e2-g3\"\n",
    )));
}

#[test]
fn omits_empty_sections_and_bounds_logs_for_a_secret_free_service() {
    let project = Project::validate(ProjectManifest {
        schema: 1,
        project_id: "demo".to_owned(),
        services: vec![service("worker")],
        volumes: Vec::new(),
        secrets: Vec::new(),
    })
    .unwrap();
    let yaml = render(&project, 1, 0, &BTreeMap::new());
    for section in ["environment:", "ports:", "volumes:", "secrets:"] {
        assert!(
            !yaml.lines().any(|line| line.trim() == section),
            "unexpected empty section {section}"
        );
    }
    assert!(yaml.contains(concat!(
        "    logging:\n",
        "      driver: \"local\"\n",
        "      options:\n",
        "        max-size: \"1m\"\n",
        "        max-file: \"2\"\n",
    )));
}

#[test]
fn refuses_to_render_a_secret_without_a_pinned_instance() {
    let project = Project::validate(routed_manifest()).unwrap();
    let outcome = std::panic::catch_unwind(|| render(&project, 17, 3, &BTreeMap::new()));
    assert!(outcome.is_err());
}
