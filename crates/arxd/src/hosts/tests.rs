use super::*;

#[test]
fn catalogs_and_operations_have_no_implicit_grants() {
    let settings: Settings = serde_json::from_value(json!({
        "version":1, "builds":{"ci":{"program":"p","cwd":"d"}},
        "services":{"docs":{"program":"p","cwd":"d"}},
        "share":{"desk":{"builds":["ci"]}}
    }))
    .unwrap();
    let grant = &settings.share["desk"];
    assert!(grant.permits(&Request::Inventory));
    assert!(grant.permits(&Request::Build {
        name: "ci".into(),
        timeout_s: 10
    }));
    assert!(!grant.permits(&Request::Build {
        name: "other".into(),
        timeout_s: 10
    }));
    assert!(!grant.permits(&Request::Service {
        name: "docs".into(),
        action: Action::Stop
    }));
    for invalid in [
        "",
        "a/b",
        "a.b",
        "UPPER",
        "2abc",
        "../other",
        "-a",
        "a b",
        "a:stream",
        "~",
        &"a".repeat(33),
    ] {
        assert!(!valid_name(invalid));
    }
    for payload in [
        json!({"kind":"build","name":"ci","timeout_s":5,"args":["extra"]}),
        json!({"kind":"service","name":"ci","target":"other","action":"start"}),
        json!({"kind":"service","name":"ci","action":"delete"}),
        json!({"kind":"link","alias":"controller"}),
    ] {
        assert!(serde_json::from_value::<Request>(payload).is_err());
    }
}

#[test]
fn static_replies_are_reduced_to_known_states() {
    let mut raw = json!({"persistent":true,"configured":true,"state":"running","name":"private","vm_id":"private"});
    let reply = StaticService::status(Action::Status, &raw);
    assert_eq!(json!(reply), json!({"kind":"service","state":"running"}));
    raw["persistent"] = false.into();
    assert_eq!(StaticService::status(Action::Status, &raw), Reply::Unknown);
    for code in [101, 302, 500] {
        assert_eq!(
            StaticService::status(
                Action::Health,
                &json!({"status":"healthy","http_status":code})
            ),
            Reply::Unknown
        );
    }
    assert_eq!(
        StaticService::status(
            Action::Health,
            &json!({"status":"healthy","http_status":204})
        ),
        Reply::Service {
            state: State::Healthy
        }
    );
}

#[test]
fn incorrect_reply_or_timeout_never_becomes_a_success() {
    let query = Request::Build {
        name: "ci".into(),
        timeout_s: 1,
    };
    assert_eq!(
        Reply::Service {
            state: State::Running
        }
        .verified(&query),
        Reply::Unknown
    );
    for seconds in [0, 3601] {
        assert!(
            !Request::Build {
                name: "ci".into(),
                timeout_s: seconds
            }
            .valid()
        );
    }
    let unknown = json!({"kind":"finished","exit_code":0,"output":"foreign"});
    assert!(serde_json::from_value::<Reply>(unknown).is_err());
    assert_eq!(Reply::TimedOut.verified(&query), Reply::TimedOut);
}

#[test]
fn a_private_catalog_never_overwrites_files_or_follows_links() {
    let tmp = crate::service::application::tests::private_temp();
    let path = tmp.path().join("host");
    storage::create_directory(&path).unwrap();
    assert!(storage::create_directory(&path).is_err());
    let file = path.join("fixture.json");
    write_new(&file, b"one").unwrap();
    assert!(write_new(&file, b"two").is_err());
    assert_eq!(read_private(&file).unwrap(), b"one");
    assert!(write_new(&path.join("large"), &vec![0; 16 * 1024 + 1]).is_err());
    assert!(read_private(&path.join("..").join("host").join("fixture.json")).is_err());
    #[cfg(unix)]
    {
        let link = path.join("link");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert!(read_private(&link).is_err());
        assert!(remove_private(&link).is_err());
    }
    assert_eq!(read_private(&file).unwrap(), b"one");
}
