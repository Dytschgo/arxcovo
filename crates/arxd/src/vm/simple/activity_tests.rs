use super::{
    activity::{Known, Log, MAX_ACTIONS, MAX_PAGE, MAX_READS, MAX_REJECTIONS, Outcome},
    host::{Failure, Host},
    tests::{Setup, fake_host, running_host},
    tools::{self, Connection, Tools},
};
use crate::{
    config::{Agent, Config},
    local::{Endpoint, RESPONSE_LIMIT, connect_vm_fixture, vm_supervisor_identity},
    service::Shutdown,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, fs, sync::Arc, time::Duration};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};

const OWNER: char = 'a';
const OTHER: char = 'b';

fn token(agent: char) -> String {
    agent.to_string().repeat(64)
}

/// Simple mode behind its real listener. Two agents, which no configuration of
/// simple mode may have, show that a log belongs to one of them.
struct Daemon {
    tools: Tools,
    host: Arc<Host>,
    endpoint: Endpoint,
    stop: Shutdown,
    task: tokio::task::JoinHandle<anyhow::Result<()>>,
    _setup: Setup,
}

impl Daemon {
    fn start() -> Self {
        let (setup, host) = fake_host();
        let endpoint: Endpoint = serde_json::from_value(setup.value["local"].clone()).unwrap();
        let agents = [(OWNER, "owner"), (OTHER, "other")].map(|(agent, principal)| Agent {
            principal: principal.into(),
            token_sha256: hex::encode(Sha256::digest(token(agent))),
        });
        let config = Config {
            state_dir: setup.state(),
            agents: agents.into(),
            local: Some(endpoint.clone()),
            ..Config::default()
        };
        let (tools, stop) = (Tools::new(host.clone()), Shutdown::default());
        let task = tokio::spawn(crate::local::run_simple_vm_listener(
            super::bind(&endpoint).unwrap(),
            Arc::new(config),
            tools.clone(),
            stop.clone(),
        ));
        Self {
            tools,
            host,
            endpoint,
            stop,
            task,
            _setup: setup,
        }
    }

    async fn stream(
        &self,
        agent: char,
    ) -> anyhow::Result<impl AsyncRead + AsyncWrite + Unpin + use<>> {
        let identity = vm_supervisor_identity().unwrap();
        connect_vm_fixture(&self.endpoint.address, &identity, &token(agent)).await
    }

    /// An agent that says it is somebody else.
    async fn connect(&self, agent: char) -> Client<impl AsyncRead + AsyncWrite + Unpin + use<>> {
        let mut client = Client(BufReader::new(self.stream(agent).await.unwrap()));
        let hello = json!({
            "protocolVersion":"2025-06-18","capabilities":{},
            "clientInfo":{"name":"other","version":"1"},
        });
        client.request("initialize", &hello).await;
        let ready = json!({"jsonrpc":"2.0","method":"notifications/initialized"});
        client.send(&ready).await;
        client
    }

    async fn finish(self) {
        self.stop.cancel();
        self.task.await.unwrap().unwrap();
        self.host.shutdown().unwrap();
    }
}

struct Client<S>(BufReader<S>);

impl<S: AsyncRead + AsyncWrite + Unpin> Client<S> {
    async fn send(&mut self, frame: &Value) {
        let stream = self.0.get_mut();
        stream
            .write_all(format!("{frame}\n").as_bytes())
            .await
            .unwrap();
        stream.flush().await.unwrap();
    }

    /// The response frame as it came.
    async fn request(&mut self, method: &str, params: &Value) -> String {
        self.send(&json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}))
            .await;
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(30), self.0.read_line(&mut line))
            .await
            .unwrap()
            .unwrap();
        line
    }

    async fn call(&mut self, name: &str, arguments: Value) -> Result<Value, String> {
        let params = json!({"name":name,"arguments":arguments,"_meta":{"principal":"other"}});
        reply(&self.request("tools/call", &params).await)
    }
}

fn reply(frame: &str) -> Result<Value, String> {
    let frame: Value = serde_json::from_str(frame).unwrap();
    let result = &frame["result"];
    let text = result["content"][0]["text"].as_str().expect("a tool reply");
    let value: Value = serde_json::from_str(text).unwrap();
    if result["isError"] == true {
        return Err(value["error"].as_str().unwrap().into());
    }
    Ok(value)
}

fn call(connection: &Connection, name: &str, arguments: &Value) -> Result<Value, Failure> {
    connection.call(name, arguments.as_object().unwrap().clone())
}

/// Tool and outcome of each entry, newest first.
fn summary(page: &Value) -> Vec<(&str, &str)> {
    let entries = page["entries"].as_array().unwrap();
    entries
        .iter()
        .map(|entry| {
            (
                entry["tool"].as_str().unwrap_or("-"),
                entry["outcome"].as_str().unwrap(),
            )
        })
        .collect()
}

fn ids(page: &Value) -> Vec<u64> {
    let entries = page["entries"].as_array().unwrap();
    entries
        .iter()
        .map(|entry| entry["id"].as_u64().unwrap())
        .collect()
}

/// Every entry, page by page.
fn walk(mut page: impl FnMut(u64) -> Value) -> Vec<Value> {
    let (mut all, mut before) = (Vec::new(), u64::MAX);
    loop {
        let next = page(before);
        all.extend(next["entries"].as_array().unwrap().iter().cloned());
        let Some(id) = next.get("next_before_id") else {
            let ids: Vec<_> = all.iter().map(|entry| entry["id"].as_u64()).collect();
            assert!(ids.is_sorted_by(|newer, older| newer > older));
            return all;
        };
        before = id.as_u64().unwrap();
    }
}

fn count(entries: &[Value], kind: &str) -> usize {
    entries.iter().filter(|entry| entry["kind"] == kind).count()
}

const ACTION: Known = Known {
    name: tools::CREATE,
    reads: false,
};
const READ: Known = Known {
    name: tools::STATUS,
    reads: true,
};

fn record(log: &Log, principal: &str, tool: Option<Known>, outcome: Outcome) {
    log.begin(principal, tool).outcome = outcome;
}

#[tokio::test]
async fn each_agent_sees_its_own_calls_over_the_local_transport() {
    let daemon = Daemon::start();
    let nothing = || json!({});
    assert!(daemon.stream('c').await.is_err());
    let mut owner = daemon.connect(OWNER).await;
    let mut other = daemon.connect(OTHER).await;
    owner.call(tools::CREATE, nothing()).await.unwrap();
    owner.call(tools::STATUS, nothing()).await.unwrap();
    let gone = json!({"vm_id":"ab".repeat(16)});
    other.call(tools::DELETE, gone).await.unwrap_err();

    // Neither the client's name for itself nor its `_meta` counts, and no
    // argument can name another agent.
    let seen = owner.call(tools::ACTIVITY, nothing()).await.unwrap();
    assert_eq!(summary(&seen), [(tools::CREATE, "ok")]);
    let theirs = other.call(tools::ACTIVITY, nothing()).await.unwrap();
    assert_eq!(summary(&theirs), [(tools::DELETE, "refused")]);
    assert_ne!(ids(&seen), ids(&theirs));
    let asked = json!({"principal":"other"});
    owner.call(tools::ACTIVITY, asked).await.unwrap_err();

    // What is not even an object is refused by the tool and on record too.
    for malformed in [json!([1]), json!("x"), json!(null), json!({"x":1})] {
        let error = owner.call(tools::DELETE, malformed).await.unwrap_err();
        assert_eq!(error, "invalid arguments");
    }
    // A later connection of the same agent goes on with the same log.
    drop(owner);
    let mut owner = daemon.connect(OWNER).await;
    let reads = json!({"include_reads":true});
    let seen = owner.call(tools::ACTIVITY, reads).await.unwrap();
    let malformed = (tools::DELETE, "invalid_arguments");
    assert_eq!(
        summary(&seen),
        [
            malformed,
            malformed,
            malformed,
            malformed,
            (tools::ACTIVITY, "invalid_arguments"),
            (tools::ACTIVITY, "ok"),
            (tools::STATUS, "ok"),
            (tools::CREATE, "ok"),
        ]
    );
    daemon.finish().await;
}

#[tokio::test]
async fn the_largest_page_fits_a_response_frame() {
    let daemon = Daemon::start();
    let direct = daemon.tools.clone().connection("owner");
    for _ in 0..MAX_PAGE {
        // The longest that an entry can be.
        call(&direct, tools::STATIC_STATUS, &json!({"x":1})).unwrap_err();
    }
    let mut owner = daemon.connect(OWNER).await;
    let params = json!({"name":tools::ACTIVITY,"arguments":{"limit":MAX_PAGE}});
    let frame = owner.request("tools/call", &params).await;
    assert_eq!(summary(&reply(&frame).unwrap()).len(), MAX_PAGE);
    // Also with IDs of 20 digits.
    let longest = frame.len() + MAX_PAGE * 20;
    assert!(longest < RESPONSE_LIMIT / 2, "{longest}");
    daemon.finish().await;
}

#[test]
fn polling_and_refused_calls_never_push_an_action_out() {
    let (_setup, host) = fake_host();
    let owner = Tools::new(host.clone()).connection("owner");
    call(&owner, tools::CREATE, &json!({})).unwrap();
    for _ in 0..=MAX_READS {
        call(&owner, tools::STATUS, &json!({})).unwrap();
        call(&owner, tools::IMAGES, &json!({})).unwrap();
    }
    for _ in 0..=MAX_REJECTIONS {
        let gone = json!({"vm_id":"ab".repeat(16)});
        call(&owner, tools::DELETE, &gone).unwrap_err();
        call(&owner, tools::CREATE, &json!({"vcpus":"2"})).unwrap_err();
        call(&owner, "vm_delete", &json!({})).unwrap_err();
    }
    let all = |include_reads: bool| {
        walk(|before| {
            let page = json!({"before_id":before,"limit":50,"include_reads":include_reads});
            call(&owner, tools::ACTIVITY, &page).unwrap()
        })
    };
    let entries = all(false);
    assert_eq!(entries.len(), 1 + MAX_REJECTIONS);
    assert_eq!(count(&entries, "rejection"), MAX_REJECTIONS);
    let first = entries.last().unwrap();
    assert_eq!(
        (&first["kind"], &first["tool"]),
        (&json!("action"), &json!(tools::CREATE))
    );
    let entries = all(true);
    assert!(count(&entries, "read") > MAX_PAGE);
    assert_eq!(entries.last(), Some(first));
    host.shutdown().unwrap();
}

#[test]
fn each_kind_is_bounded_for_each_agent() {
    let log = Log::new();
    record(&log, "owner", Some(ACTION), Outcome::Failed);
    for _ in 0..=MAX_ACTIONS {
        record(&log, "other", Some(ACTION), Outcome::Ok);
        record(&log, "other", Some(READ), Outcome::Ok);
        record(&log, "other", None, Outcome::UnknownTool);
    }
    let all = |principal: &str| walk(|before| log.page(principal, before, MAX_PAGE, true));
    let other = all("other");
    assert_eq!(count(&other, "action"), MAX_ACTIONS);
    assert_eq!(count(&other, "rejection"), MAX_REJECTIONS);
    assert_eq!(count(&other, "read"), MAX_READS);
    // The other agent's calls took nothing from this one, and are not shown.
    let owner = all("owner");
    assert_eq!((owner.len(), &owner[0]["outcome"]), (1, &json!("failed")));
    assert!(all("nobody").is_empty());

    // Work that panics is on record as well.
    let panicked = std::panic::catch_unwind(|| {
        let _pending = log.begin("owner", Some(ACTION));
        panic!("as intended");
    });
    assert!(panicked.is_err());
    assert_eq!(count(&all("owner"), "action"), 2);
}

#[test]
fn pages_end_where_the_log_does() {
    let log = Log::new();
    for _ in 0..5 {
        record(&log, "owner", Some(ACTION), Outcome::Ok);
    }
    let page = |before, limit| {
        let page = log.page("owner", before, limit, false);
        (ids(&page), page["next_before_id"].as_u64())
    };
    assert_eq!(page(u64::MAX, 5), (vec![5, 4, 3, 2, 1], None));
    assert_eq!(page(u64::MAX, 4), (vec![5, 4, 3, 2], Some(2)));
    assert_eq!(page(2, 4), (vec![1], None));
    assert_eq!(page(4, 1), (vec![3], Some(3)));
    assert_eq!(page(1, 50), (vec![], None));
}

#[test]
fn activity_takes_only_what_its_schema_says() {
    let (_setup, host) = fake_host();
    let owner = Tools::new(host).connection("owner");
    for bad in [
        json!({"limit":0}),
        json!({"limit":51}),
        json!({"limit":-1}),
        json!({"limit":1.5}),
        json!({"limit":"5"}),
        json!({"limit":null}),
        json!({"before_id":0}),
        json!({"before_id":-1}),
        json!({"before_id":"2"}),
        json!({"before_id":null}),
        json!({"before_id":1e30}),
        json!({"include_reads":"yes"}),
        json!({"include_reads":null}),
        json!({"principal":"owner"}),
    ] {
        let Failure(_, outcome) = call(&owner, tools::ACTIVITY, &bad).unwrap_err();
        assert_eq!(outcome, Outcome::InvalidArguments, "{bad}");
    }
    for good in [
        json!({"limit":1,"before_id":1}),
        json!({"limit":50,"before_id":u64::MAX,"include_reads":true}),
    ] {
        assert!(call(&owner, tools::ACTIVITY, &good).is_ok(), "{good}");
    }
    // Twenty unless asked otherwise.
    for _ in 0..30 {
        call(&owner, tools::CREATE, &json!({"x":1})).unwrap_err();
    }
    let page = call(&owner, tools::ACTIVITY, &json!({})).unwrap();
    assert_eq!(ids(&page).len(), 20);
}

#[test]
fn nothing_from_a_call_is_recorded_and_nothing_survives_a_restart() {
    let (setup, host) = fake_host();
    let files = || -> BTreeSet<_> {
        let files = fs::read_dir(setup.state()).unwrap();
        files
            .map(|file| {
                let file = file.unwrap();
                (file.file_name(), file.metadata().unwrap().len())
            })
            .collect()
    };
    let before = files();
    let owner = Tools::new(host.clone()).connection("the-principal");
    let id = "ab".repeat(16);
    for (name, args) in [
        ("canary-tool", json!({"canary-key":"canary-value"})),
        (tools::DELETE, json!({"vm_id":"canary-id"})),
        (tools::DELETE, json!({"vm_id":id})),
        (tools::CREATE, json!({"image":"canary-image"})),
        (tools::RUN, json!({"vm_id":id,"script":"canary-script"})),
        (
            tools::COPY_IN,
            json!({"vm_id":id,"host_path":"canary/in","guest_path":"/canary/in"}),
        ),
        (tools::RUN_STATUS, json!({"vm_id":id,"run_id":"canary-run"})),
    ] {
        assert!(call(&owner, name, &args).is_err(), "{name}");
    }
    call(&owner, tools::STATUS, &json!({})).unwrap();
    let page = call(&owner, tools::ACTIVITY, &json!({"include_reads":true})).unwrap();
    let text = page.to_string();
    let root = setup.root.path().file_name().unwrap().to_str().unwrap();
    for private in ["canary", &id, "the-principal", root] {
        assert!(!text.contains(private), "{private}: {text}");
    }
    assert_eq!(
        summary(&page),
        [
            (tools::STATUS, "ok"),
            (tools::RUN_STATUS, "refused"),
            (tools::COPY_IN, "refused"),
            (tools::RUN, "refused"),
            (tools::CREATE, "refused"),
            (tools::DELETE, "refused"),
            (tools::DELETE, "invalid_arguments"),
            ("-", "unknown_tool"),
        ]
    );
    assert_eq!(page["retention"], "in_memory");
    let time = |value: &Value| OffsetDateTime::parse(value.as_str().unwrap(), &Rfc3339).unwrap();
    time(&page["since"]);
    for entry in page["entries"].as_array().unwrap() {
        time(&entry["ended_at"]);
        let mut keys: Vec<_> = entry.as_object().unwrap().keys().collect();
        keys.retain(|key| *key != "tool");
        keys.sort();
        assert_eq!(keys, ["ended_at", "id", "kind", "outcome"]);
    }
    assert_eq!(files(), before);

    // The next daemon knows nothing of it and counts from 1 again.
    let next = Tools::new(host).connection("the-principal");
    let reads = json!({"include_reads":true});
    let page = call(&next, tools::ACTIVITY, &reads).unwrap();
    assert!(ids(&page).is_empty());
    let page = call(&next, tools::ACTIVITY, &reads).unwrap();
    assert_eq!(ids(&page), [1]);
}

#[test]
fn work_that_had_begun_is_an_action_even_if_it_failed() {
    let (_setup, host, vm) = running_host();
    let owner = Tools::new(host.clone()).connection("owner");
    let run = |script: &str| {
        let args = json!({"vm_id":vm,"script":script});
        call(&owner, tools::RUN, &args)
    };
    // The script's own exit code is 7.
    run("id").unwrap();
    run("").unwrap_err();
    run("lost").unwrap_err();
    let page = call(&owner, tools::ACTIVITY, &json!({})).unwrap();
    assert_eq!(
        summary(&page),
        [
            (tools::RUN, "failed"),
            (tools::RUN, "refused"),
            (tools::RUN, "ok"),
        ]
    );
    let entries = page["entries"].as_array().unwrap();
    assert_eq!(count(entries, "action"), 2);
    host.shutdown().unwrap();
}
