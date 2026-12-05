#[cfg(all(windows, target_arch = "x86_64"))]
use super::store::repository_name;
use super::store::{Limits, MANIFEST_MEDIA, StoreRefusal};
use super::*;
use std::{
    fmt::Write as _,
    fs,
    io::{Read, Write},
    net::TcpStream,
    path::Path,
    sync::Mutex,
};

const LAYER_MEDIA: &str = "application/vnd.oci.image.layer.v1.tar";

/// Creates a fixture under a resolved temporary root. On macOS the
/// temporary root can run through /var, a symlink the custody walk refuses.
fn fixture_dir() -> tempfile::TempDir {
    tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap()
}

/// One OCI image layout on disk: a config, one layer larger than a stream
/// chunk, and the manifest naming both.
struct Layout {
    dir: tempfile::TempDir,
    manifest: Digest,
    manifest_bytes: Vec<u8>,
    config: (Digest, Vec<u8>),
    layer: (Digest, Vec<u8>),
}

fn descriptor(media: &str, bytes: &[u8]) -> serde_json::Value {
    serde_json::json!({
        "mediaType": media,
        "digest": Digest::of(bytes).to_string(),
        "size": bytes.len(),
    })
}

fn write_blob(dir: &Path, bytes: &[u8]) -> Digest {
    let digest = Digest::of(bytes);
    fs::write(dir.join("blobs/sha256").join(digest.hex()), bytes).unwrap();
    digest
}

fn layout_with(manifest: impl FnOnce(serde_json::Value) -> serde_json::Value) -> Layout {
    let dir = fixture_dir();
    fs::create_dir_all(dir.path().join("blobs/sha256")).unwrap();
    fs::write(
        dir.path().join("oci-layout"),
        br#"{"imageLayoutVersion":"1.0.0"}"#,
    )
    .unwrap();
    let config = br#"{"architecture":"amd64","os":"linux"}"#.to_vec();
    let layer: Vec<u8> = (0..200_000_u32)
        .map(|i| u8::try_from(i * 31 % 251).unwrap())
        .collect();
    let config_digest = write_blob(dir.path(), &config);
    let layer_digest = write_blob(dir.path(), &layer);
    let manifest_bytes = serde_json::to_vec(&manifest(serde_json::json!({
        "schemaVersion": 2,
        "mediaType": MANIFEST_MEDIA,
        "config": descriptor("application/vnd.oci.image.config.v1+json", &config),
        "layers": [descriptor(LAYER_MEDIA, &layer)],
    })))
    .unwrap();
    let manifest = write_blob(dir.path(), &manifest_bytes);
    fs::write(
        dir.path().join("index.json"),
        serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "manifests": [descriptor(MANIFEST_MEDIA, &manifest_bytes)],
        }))
        .unwrap(),
    )
    .unwrap();
    Layout {
        dir,
        manifest,
        manifest_bytes,
        config: (config_digest, config),
        layer: (layer_digest, layer),
    }
}

fn layout() -> Layout {
    layout_with(|manifest| manifest)
}

/// Every file under `root` with its bytes, sorted by path.
fn tree(root: &Path) -> Vec<(String, Vec<u8>)> {
    let mut files = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else {
                let name = path.strip_prefix(root).unwrap().display().to_string();
                files.push((name, fs::read(path).unwrap()));
            }
        }
    }
    files.sort();
    files
}

/// Creates a store with `source` enrolled under `repository`. Uses the real
/// import on the Windows VM host and writes the same tree elsewhere.
fn staged_store(source: &Layout, repository: &str) -> tempfile::TempDir {
    let store = fixture_dir();

    #[cfg(all(windows, target_arch = "x86_64"))]
    import_layout(store.path(), source.dir.path(), repository, source.manifest).unwrap();
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    {
        let blobs = store.path().join("blobs/sha256");
        fs::create_dir_all(&blobs).unwrap();
        for (digest, bytes) in [
            (source.manifest, &source.manifest_bytes),
            (source.config.0, &source.config.1),
            (source.layer.0, &source.layer.1),
        ] {
            fs::write(blobs.join(digest.hex()), bytes).unwrap();
        }
        let images = store.path().join("repositories").join(repository);
        fs::create_dir_all(&images).unwrap();
        fs::write(images.join(source.manifest.hex()), b"").unwrap();
    }
    store
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
#[test]
fn import_writes_only_on_the_windows_vm_host() {
    let source = layout();
    let store = fixture_dir();
    assert_eq!(
        import_layout(store.path(), source.dir.path(), "calm", source.manifest),
        Err(StoreRefusal::Unsupported)
    );
    assert!(tree(store.path()).is_empty());
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn import_by_digest_round_trips_through_the_held_store() {
    let source = layout();
    let store = fixture_dir();
    let imported = import_layout(
        store.path(),
        source.dir.path(),
        "fixture-app",
        source.manifest,
    )
    .unwrap();
    assert_eq!(imported.repository, "fixture-app");
    assert_eq!(imported.manifest, source.manifest);
    assert_eq!(
        imported.bytes,
        (source.manifest_bytes.len() + source.config.1.len() + source.layer.1.len()) as u64
    );
    let first = tree(store.path());
    // Importing again is idempotent and adds nothing.
    import_layout(
        store.path(),
        source.dir.path(),
        "fixture-app",
        source.manifest,
    )
    .unwrap();
    assert_eq!(tree(store.path()), first);
    assert!(first.iter().all(|(name, _)| !name.contains(".import-")));

    let held = HeldImages::hold(store.path()).unwrap();
    assert_eq!(held.images(), 1);
    assert_eq!(
        held.manifest("fixture-app", source.manifest).as_deref(),
        Some(source.manifest_bytes.as_slice())
    );
    for (digest, bytes) in [&source.config, &source.layer] {
        let blob = held.blob_for("fixture-app", *digest).unwrap();
        assert_eq!(blob.size(), bytes.len() as u64);
        assert_eq!(blob.read_at(0, bytes.len()).unwrap(), *bytes);
        assert!(blob.read_at(1, bytes.len()).is_err());
    }
    // Content is scoped to its repository and to the blobs its manifests
    // name: the manifest is not a blob, and another name sees nothing.
    assert!(held.blob_for("fixture-app", source.manifest).is_none());
    assert!(held.blob_for("other", source.layer.0).is_none());
    assert!(held.manifest("other", source.manifest).is_none());
    assert_eq!(HeldImages::hold(fixture_dir().path()).unwrap().images(), 0);
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn import_refuses_names_layouts_and_manifests_outside_the_contract() {
    let source = layout();
    let store = fixture_dir();
    for name in [
        "",
        "Calm",
        "calm/life",
        "../x",
        "-calm",
        "calm-",
        "a..b",
        "a".repeat(65).as_str(),
    ] {
        assert!(!repository_name(name), "{name}");
        assert_eq!(
            import_layout(store.path(), source.dir.path(), name, source.manifest),
            Err(StoreRefusal::Repository)
        );
    }
    assert!(repository_name("fixture-app.v2_x"));
    // A digest the index does not list.
    assert_eq!(
        import_layout(store.path(), source.dir.path(), "calm", source.layer.0),
        Err(StoreRefusal::Layout)
    );
    let refused = |manifest: fn(serde_json::Value) -> serde_json::Value, expected| {
        let source = layout_with(manifest);
        let store = fixture_dir();
        assert_eq!(
            import_layout(store.path(), source.dir.path(), "calm", source.manifest),
            Err(expected)
        );
        assert!(
            tree(store.path())
                .iter()
                .all(|(name, _)| !name.contains("repositories"))
        );
    };
    refused(
        |mut m| {
            m["layers"][0]["urls"] = serde_json::json!(["https://example.test/layer"]);
            m
        },
        StoreRefusal::Manifest,
    );
    refused(
        |mut m| {
            m["mediaType"] = "application/vnd.oci.image.index.v1+json".into();
            m
        },
        StoreRefusal::Manifest,
    );
    refused(
        |mut m| {
            m["layers"][0]["mediaType"] =
                "application/vnd.docker.image.rootfs.foreign.diff.tar.gzip".into();
            m
        },
        StoreRefusal::Manifest,
    );
    refused(
        |mut m| {
            m["layers"][0]["size"] = (5_u64 << 30).into();
            m
        },
        StoreRefusal::Bounds,
    );
    refused(
        |mut m| {
            m["config"]["digest"] = format!("sha256:{}", "AB".repeat(32)).into();
            m
        },
        StoreRefusal::Manifest,
    );
    // A layer whose bytes no longer match its descriptor is not enrolled.
    let tampered = layout();
    let mut bytes = tampered.layer.1.clone();
    bytes[7] ^= 1;
    fs::write(
        tampered
            .dir
            .path()
            .join("blobs/sha256")
            .join(tampered.layer.0.hex()),
        bytes,
    )
    .unwrap();
    let store = fixture_dir();
    assert_eq!(
        import_layout(store.path(), tampered.dir.path(), "calm", tampered.manifest),
        Err(StoreRefusal::Digest)
    );
    assert_eq!(HeldImages::hold(store.path()).unwrap().images(), 0);
    // A missing layout marker.
    let unmarked = layout();
    fs::remove_file(unmarked.dir.path().join("oci-layout")).unwrap();
    assert_eq!(
        import_layout(store.path(), unmarked.dir.path(), "calm", unmarked.manifest),
        Err(StoreRefusal::Custody)
    );
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn import_never_replaces_a_store_file() {
    let source = layout();
    let store = fixture_dir();
    // A wrong file already published under a digest name stays untouched.
    let blobs = store.path().join("blobs/sha256");
    fs::create_dir_all(&blobs).unwrap();
    fs::write(blobs.join(source.layer.0.hex()), b"not the layer").unwrap();
    assert_eq!(
        import_layout(store.path(), source.dir.path(), "calm", source.manifest),
        Err(StoreRefusal::Digest)
    );
    assert_eq!(
        fs::read(blobs.join(source.layer.0.hex())).unwrap(),
        b"not the layer"
    );
    // The refused import left no staging file behind.
    assert!(
        tree(store.path())
            .iter()
            .all(|(name, _)| !name.contains(".import-"))
    );
}

#[test]
fn hold_refuses_tampered_or_malformed_stores() {
    let source = layout();
    let store = staged_store(&source, "calm");
    let layer = store.path().join("blobs/sha256").join(source.layer.0.hex());
    let mut bytes = fs::read(&layer).unwrap();
    bytes[0] ^= 1;
    // Overwrite in place: an imported file keeps the staging file's hidden
    // attribute, which a truncating create refuses on Windows.
    fs::OpenOptions::new()
        .write(true)
        .open(&layer)
        .unwrap()
        .write_all(&bytes)
        .unwrap();
    assert_eq!(
        HeldImages::hold(store.path()).err(),
        Some(StoreRefusal::Digest)
    );
    fs::remove_file(&layer).unwrap();
    assert_eq!(
        HeldImages::hold(store.path()).err(),
        Some(StoreRefusal::Custody)
    );
    // A marker that is not an empty file named by a digest.
    let store = staged_store(&source, "calm");
    fs::write(store.path().join("repositories/calm/nonsense"), b"").unwrap();
    assert_eq!(
        HeldImages::hold(store.path()).err(),
        Some(StoreRefusal::Custody)
    );
}

#[derive(Clone, Copy, Debug)]
enum Mode {
    Own,
    Missing,
    Foreign,
    Wildcard,
    Unreadable,
}

/// A scripted listener table around one port.
struct Table {
    port: u16,
    mode: Mutex<Mode>,
}

impl Table {
    fn set(&self, mode: Mode) {
        *self.mode.lock().unwrap() = mode;
    }
}

impl ListenerTable for Table {
    fn listeners(&self) -> io::Result<Vec<ListenerRow>> {
        let row = |ip: Ipv4Addr, pid| ListenerRow {
            address: SocketAddr::from((ip, self.port)),
            pid,
        };
        let me = std::process::id();
        let other = ListenerRow {
            address: SocketAddr::from((Ipv4Addr::LOCALHOST, 1)),
            pid: 4,
        };
        Ok(match *self.mode.lock().unwrap() {
            Mode::Own => vec![other, row(Ipv4Addr::LOCALHOST, me)],
            Mode::Missing => vec![other],
            Mode::Foreign => vec![row(Ipv4Addr::LOCALHOST, me + 1)],
            Mode::Wildcard => vec![row(Ipv4Addr::LOCALHOST, me), row(Ipv4Addr::UNSPECIFIED, 4)],
            Mode::Unreadable => return Err(io::ErrorKind::InvalidData.into()),
        })
    }
}

/// A loopback port that the registry's exclusive bind accepts right now.
/// A plain bind can be handed a port that a closed connection of a
/// concurrent test left in `TIME_WAIT`, which Windows refuses to an
/// `SO_EXCLUSIVEADDRUSE` bind, so each candidate is probed with that bind.
fn free_port() -> u16 {
    loop {
        let port = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let exclusive = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .build()
                .unwrap()
                .block_on(async { exclusive_listener(port).is_ok() })
        })
        .join()
        .unwrap();
        if exclusive {
            return port;
        }
    }
}

fn held(source: &Layout) -> (tempfile::TempDir, HeldImages) {
    let store = staged_store(source, "fixture-app");
    let images = HeldImages::hold(store.path()).unwrap();
    (store, images)
}

/// A registry over a scripted table. Fields drop in order, so the held
/// handles close before the store directory is removed.
struct Scripted {
    registry: HostRegistry,
    table: Arc<Table>,
    _store: tempfile::TempDir,
}

/// Binds a registry over an owning scripted table on a free port. A
/// concurrent test can take the probed port before this bind, so a
/// foreign-port refusal retries with another port.
fn bind_owned(images: impl Fn() -> HeldImages, watch: Duration) -> (HostRegistry, Arc<Table>) {
    for _ in 0..32 {
        let table = Arc::new(Table {
            port: free_port(),
            mode: Mutex::new(Mode::Own),
        });
        match HostRegistry::bind_with(table.port, images(), table.clone(), watch) {
            Ok(registry) => return (registry, table),
            Err(EgressRefusal::HostPortForeign) => {}
            Err(refusal) => panic!("registry bind refused: {refusal:?}"),
        }
    }
    panic!("no free exclusive loopback port");
}

fn scripted(source: &Layout, watch: Duration) -> Scripted {
    let store = staged_store(source, "fixture-app");
    let (registry, table) = bind_owned(|| HeldImages::hold(store.path()).unwrap(), watch);
    Scripted {
        registry,
        table,
        _store: store,
    }
}

fn wait_lost(registry: &HostRegistry) {
    let lost = registry.lost();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !lost.is_cancelled() {
        assert!(std::time::Instant::now() < deadline, "registry not lost");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The Docker pull-by-digest conversation, end to end over loopback.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn endpoint_serves_exactly_a_pull_by_digest() {
    let source = layout();
    let fixture = scripted(&source, Duration::from_mins(1));
    let registry = &fixture.registry;
    let base = format!("http://127.0.0.1:{}", registry.port());
    let client = reqwest::Client::new();
    let version = |response: &reqwest::Response| {
        response.headers()["docker-distribution-api-version"].clone()
    };

    let response = client.get(format!("{base}/v2/")).send().await.unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(version(&response), "registry/2.0");
    assert_eq!(response.text().await.unwrap(), "{}");

    let manifest = format!("{base}/v2/fixture-app/manifests/{}", source.manifest);
    let head = client.head(&manifest).send().await.unwrap();
    assert_eq!(head.status(), 200);
    assert_eq!(head.headers()["content-type"], MANIFEST_MEDIA);
    assert_eq!(
        head.headers()["docker-content-digest"],
        source.manifest.to_string()
    );
    assert_eq!(
        head.headers()["content-length"],
        source.manifest_bytes.len().to_string()
    );
    assert!(head.bytes().await.unwrap().is_empty());
    let got = client
        .get(&manifest)
        .header("accept", MANIFEST_MEDIA)
        .send()
        .await
        .unwrap();
    assert_eq!(got.status(), 200);
    assert_eq!(got.bytes().await.unwrap(), source.manifest_bytes);

    for (digest, bytes) in [&source.config, &source.layer] {
        let url = format!("{base}/v2/fixture-app/blobs/{digest}");
        let head = client.head(&url).send().await.unwrap();
        assert_eq!(head.status(), 200);
        assert_eq!(head.headers()["content-length"], bytes.len().to_string());
        assert_eq!(head.headers()["docker-content-digest"], digest.to_string());
        let body = client
            .get(&url)
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        assert_eq!(Digest::of(&body), *digest);
    }

    // Tags, the catalog, tag lists, other names, cross-repository blobs,
    // non-canonical digests and unknown endpoints are not found.
    for path in [
        "/v2/fixture-app/manifests/latest".to_owned(),
        "/v2/_catalog".to_owned(),
        "/v2/fixture-app/tags/list".to_owned(),
        format!("/v2/other/manifests/{}", source.manifest),
        format!("/v2/other/blobs/{}", source.layer.0),
        format!("/v2/fixture-app/blobs/{}", source.manifest),
        format!(
            "/v2/fixture-app/manifests/sha256:{}",
            source.manifest.hex().to_uppercase()
        ),
        format!("/v2/library/fixture-app/manifests/{}", source.manifest),
        format!("/v2/fixture-app/blobs/sha256:{}", "00".repeat(32)),
        "/v2".to_owned(),
        "/".to_owned(),
    ] {
        let response = client.get(format!("{base}{path}")).send().await.unwrap();
        assert_eq!(response.status(), 404, "{path}");
        assert_eq!(version(&response), "registry/2.0");
    }
    drop(fixture);
}

/// Every write is refused before any body is read, and the store is never
/// written: there is no push, upload, mount, delete or tag endpoint.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn endpoint_refuses_every_push_and_write() {
    let source = layout();
    let store = staged_store(&source, "fixture-app");
    let before = tree(store.path());
    let (registry, _table) = bind_owned(
        || HeldImages::hold(store.path()).unwrap(),
        Duration::from_mins(1),
    );
    let base = format!("http://127.0.0.1:{}", registry.port());
    let client = reqwest::Client::new();
    let manifest = format!("/v2/fixture-app/manifests/{}", source.manifest);
    let blob = format!("/v2/fixture-app/blobs/{}", source.layer.0);
    let writes = [
        (reqwest::Method::PUT, manifest.clone()),
        (
            reqwest::Method::PUT,
            "/v2/fixture-app/manifests/latest".to_owned(),
        ),
        (reqwest::Method::DELETE, manifest.clone()),
        (reqwest::Method::DELETE, blob.clone()),
        (
            reqwest::Method::POST,
            "/v2/fixture-app/blobs/uploads/".to_owned(),
        ),
        (
            reqwest::Method::POST,
            format!(
                "/v2/fixture-app/blobs/uploads/?mount={}&from=x",
                source.layer.0
            ),
        ),
        (
            reqwest::Method::PATCH,
            "/v2/fixture-app/blobs/uploads/1".to_owned(),
        ),
        (
            reqwest::Method::PUT,
            format!("/v2/fixture-app/blobs/uploads/1?digest={}", source.layer.0),
        ),
        (reqwest::Method::OPTIONS, "/v2/".to_owned()),
    ];
    for (method, path) in writes {
        let response = client
            .request(method.clone(), format!("{base}{path}"))
            .body(source.manifest_bytes.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 405, "{method} {path}");
        assert_eq!(response.headers()["allow"], "GET, HEAD");
        assert_eq!(response.headers()["connection"], "close");
    }
    // A read that carries a body or a query is refused too.
    let with_body = client
        .get(format!("{base}{manifest}"))
        .body("x")
        .send()
        .await
        .unwrap();
    assert_eq!(with_body.status(), 400);
    let with_query = client.get(format!("{base}/v2/?n=1")).send().await.unwrap();
    assert_eq!(with_query.status(), 400);
    drop(registry);
    assert_eq!(tree(store.path()), before);
}

/// Request heads and concurrent connections are bounded.
#[test]
fn endpoint_bounds_heads_and_connections() {
    let source = layout();
    let fixture = scripted(&source, Duration::from_mins(1));
    let registry = &fixture.registry;
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, registry.port()));
    let host = format!("Host: 127.0.0.1:{}\r\n", registry.port());
    let exchange = |request: &[u8]| {
        let mut stream = TcpStream::connect(address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(15)))
            .unwrap();
        let _ = stream.write_all(request);
        let mut response = Vec::new();
        let _ = stream.read_to_end(&mut response);
        String::from_utf8_lossy(&response).into_owned()
    };
    let get = format!("GET /v2/ HTTP/1.1\r\n{host}Connection: close\r\n\r\n");
    let ok = exchange(get.as_bytes());
    assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
    let oversize = format!(
        "GET /v2/ HTTP/1.1\r\n{host}X-Pad: {}\r\nConnection: close\r\n\r\n",
        "a".repeat(http::MAX_HEAD + 1)
    );
    let refused = exchange(oversize.as_bytes());
    assert!(!refused.starts_with("HTTP/1.1 200"), "{refused}");
    let mut many = format!("GET /v2/ HTTP/1.1\r\n{host}");
    for i in 0..40 {
        write!(many, "X-{i}: 1\r\n").unwrap();
    }
    many.push_str("Connection: close\r\n\r\n");
    let refused = exchange(many.as_bytes());
    assert!(!refused.starts_with("HTTP/1.1 200"), "{refused}");

    // Idle connections occupy every slot; one more is closed unanswered.
    let idle: Vec<_> = (0..http::CONNECTIONS)
        .map(|_| TcpStream::connect(address).unwrap())
        .collect();
    std::thread::sleep(Duration::from_millis(300));
    let mut extra = TcpStream::connect(address).unwrap();
    extra
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let _ = extra.write_all(get.as_bytes());
    let mut byte = [0; 1];
    assert!(matches!(extra.read(&mut byte), Ok(0) | Err(_)));
    drop(idle);
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let again = exchange(get.as_bytes());
        if again.starts_with("HTTP/1.1 200") {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "slots not released");
        std::thread::sleep(Duration::from_millis(50));
    }
    drop(fixture);
}

#[test]
fn listener_tables_decode_both_families() {
    let ipv4 = [
        2,
        u32::from_ne_bytes([127, 0, 0, 1]),
        u32::from(5000_u16.to_be()),
        0,
        0,
        41,
    ];
    let mut ipv6 = [0_u32; 14];
    ipv6[3] = u32::from_ne_bytes([0, 0, 0, 1]);
    ipv6[5] = u32::from(5000_u16.to_be());
    ipv6[13] = 42;
    assert_eq!(
        table_rows(&ipv4, &ipv6),
        [
            ListenerRow {
                address: "127.0.0.1:5000".parse().unwrap(),
                pid: 41
            },
            ListenerRow {
                address: "[::1]:5000".parse().unwrap(),
                pid: 42
            },
        ]
    );
    assert!(table_rows(&ipv4[..5], &ipv6[..13]).is_empty());
}

#[test]
fn ownership_requires_the_one_listener_to_be_our_exclusive_loopback_socket() {
    let row = |address: &str, pid| ListenerRow {
        address: address.parse().unwrap(),
        pid,
    };
    let unrelated = row("0.0.0.0:445", 4);
    let held = row("127.0.0.1:5000", 9);
    assert_eq!(exclusive_owner(&[unrelated, held], 5000, 9), Ok(()));
    assert_eq!(
        exclusive_owner(&[unrelated], 5000, 9),
        Err(EgressRefusal::HostPortLost)
    );
    for foreign in [
        vec![row("127.0.0.1:5000", 10)],
        vec![row("0.0.0.0:5000", 9)],
        vec![row("127.0.0.2:5000", 9)],
        vec![held, row("0.0.0.0:5000", 10)],
        vec![held, row("[::]:5000", 10)],
        vec![held, row("[::1]:5000", 9)],
        vec![row("[::1]:5000", 9)],
    ] {
        assert_eq!(
            exclusive_owner(&foreign, 5000, 9),
            Err(EgressRefusal::HostPortForeign),
            "{foreign:?}"
        );
    }
}

/// The registry's own check: held passes; not held, foreign, mismatched,
/// unreadable and lost fail closed, and a watchdog failure is permanent.
#[test]
fn registry_check_fails_closed_and_loss_is_permanent() {
    let source = layout();
    let fixture = scripted(&source, Duration::from_millis(50));
    let (registry, table) = (&fixture.registry, &fixture.table);
    let port = registry.port();
    assert_eq!(registry.verify(port), Ok(()));
    assert_eq!(
        registry.verify(port + 1),
        Err(EgressRefusal::HostPortMismatch)
    );
    table.set(Mode::Unreadable);
    assert_eq!(registry.verify(port), Err(EgressRefusal::HostPortUnheld));
    table.set(Mode::Own);
    assert_eq!(registry.verify(port), Ok(()));
    assert!(!registry.lost().is_cancelled());

    // A foreign listener appearing mid-life: the watchdog marks the
    // registry lost and closes the listener, and it never recovers.
    table.set(Mode::Wildcard);
    wait_lost(registry);
    table.set(Mode::Own);
    assert_eq!(registry.verify(port), Err(EgressRefusal::HostPortLost));
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let served = TcpStream::connect_timeout(&address, Duration::from_secs(3)).and_then(|mut s| {
        s.set_read_timeout(Some(Duration::from_secs(3)))?;
        s.write_all(format!("GET /v2/ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").as_bytes())?;
        let mut byte = [0; 1];
        s.read(&mut byte)
    });
    assert!(
        !matches!(served, Ok(n) if n > 0),
        "lost registry still served"
    );

    for mode in [Mode::Missing, Mode::Foreign, Mode::Unreadable] {
        let fixture = scripted(&source, Duration::from_millis(50));
        fixture.table.set(mode);
        wait_lost(&fixture.registry);
        assert_eq!(
            fixture.registry.verify(fixture.registry.port()),
            Err(EgressRefusal::HostPortLost)
        );
    }
    // Binding refuses a table that does not show the new listener as ours.
    let table = Arc::new(Table {
        port: free_port(),
        mode: Mutex::new(Mode::Foreign),
    });
    let (_store, images) = held(&source);
    assert_eq!(
        HostRegistry::bind_with(table.port, images, table.clone(), WATCH).err(),
        Some(EgressRefusal::HostPortForeign)
    );
    // Only an enrollable port can be bound in production.
    for port in [80, 49152, 49215] {
        assert_eq!(
            HostRegistry::bind(port, HeldImages::default()).err(),
            Some(EgressRefusal::HostPortMismatch)
        );
    }
    // Dropping a live registry ends it.
    let live = scripted(&source, Duration::from_mins(1));
    let lost = live.registry.lost();
    assert!(!lost.is_cancelled());
    drop(live);
    assert!(lost.is_cancelled());
    drop(fixture);
}

/// Binding must keep the table's own refusal when the watchdog ticks before
/// `verify`. The interval's first tick completes immediately, so the serving
/// thread can cancel `lost` before the caller checks and report
/// `HostPortLost` for a foreign or unreadable table. That flake was hosted
/// macOS run `47284273195`, job `144877072245`.
#[test]
fn bind_refusal_stays_typed_when_verify_waits_for_the_watchdog() {
    let source = layout();
    let cases = [
        (Mode::Foreign, WATCH, EgressRefusal::HostPortForeign),
        (
            Mode::Foreign,
            Duration::from_millis(1),
            EgressRefusal::HostPortForeign,
        ),
        (
            Mode::Wildcard,
            Duration::from_millis(1),
            EgressRefusal::HostPortForeign,
        ),
        (
            Mode::Missing,
            Duration::from_millis(1),
            EgressRefusal::HostPortLost,
        ),
        (
            Mode::Unreadable,
            Duration::from_millis(1),
            EgressRefusal::HostPortUnheld,
        ),
    ];
    for (mode, watch, expected) in cases {
        let table = Arc::new(Table {
            port: free_port(),
            mode: Mutex::new(mode),
        });
        let (_store, images) = held(&source);
        HOLD_VERIFY_UNTIL_LOSS.with(|hold| hold.set(true));
        assert_eq!(
            HostRegistry::bind_with(table.port, images, table, watch).err(),
            Some(expected),
            "{mode:?} every {watch:?}"
        );
    }
}

/// An enrollable loopback port that is free right now.
#[cfg(windows)]
fn enrollable_port() -> u16 {
    loop {
        let port = free_port();
        if host_port_enrollable(port) {
            return port;
        }
    }
}

#[cfg(windows)]
fn policy_with_port(port: u16) -> crate::vm::public_egress::PublicEgressPolicy {
    let body = format!(
        "version=2\nmode=open\ninterface_index=7\ninterface_luid=8\n\
         source=10.8.0.4\ngateway=10.8.0.1\nhost_port={port}\ndeny=10.8.0.4/32\n"
    );
    let text = format!(
        "{body}fingerprint={}\n",
        hex::encode(crate::vm::qualification_record::digest(body.as_bytes()))
    );
    crate::vm::public_egress::PublicEgressPolicy::parse(text.as_bytes()).unwrap()
}

/// Native: the registry's bind is exclusive and its check reads the real
/// listener tables. The production gate opens for exactly its port while
/// it is held, and a pre-existing foreign listener refuses the bind.
#[cfg(windows)]
#[test]
fn native_exclusive_bind_opens_the_production_gate_only_while_held() {
    use crate::vm::public_egress::{EgressMode, production_policy};
    let source = layout();
    let port = enrollable_port();

    // The registry refuses to start while a wildcard listener holds the port.
    let wildcard = std::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, port)).unwrap();
    assert_eq!(
        HostRegistry::bind(port, HeldImages::default()).err(),
        Some(EgressRefusal::HostPortForeign)
    );
    drop(wildcard);

    let (_store, images) = held(&source);
    let registry = HostRegistry::bind(port, images).unwrap();
    assert_eq!(registry.verify(port), Ok(()));
    let policy = policy_with_port(port);
    assert_eq!(
        production_policy(EgressMode::Open, &policy, Some(&registry)),
        Ok(())
    );
    assert_eq!(
        production_policy(EgressMode::Open, &policy, None),
        Err(EgressRefusal::HostPortUnheld)
    );
    let elsewhere = policy_with_port(if port == 60_000 { 60_001 } else { 60_000 });
    assert_eq!(
        production_policy(EgressMode::Open, &elsewhere, Some(&registry)),
        Err(EgressRefusal::HostPortMismatch)
    );
    // The registry owns the specific loopback address and port.
    assert!(std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_err());
    assert_eq!(
        HostRegistry::bind(port, HeldImages::default()).err(),
        Some(EgressRefusal::HostPortForeign)
    );
    assert_eq!(registry.verify(port), Ok(()));

    // A later wildcard bind covers the other interfaces. Check it last
    // because the watchdog can permanently mark the registry lost.
    let _wildcard = std::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, port)).unwrap();
    let result = registry.verify(port);
    assert!(
        matches!(
            result,
            Err(EgressRefusal::HostPortForeign | EgressRefusal::HostPortLost)
        ),
        "wildcard listener must refuse registry custody, got {result:?}"
    );
}

/// A host-port boot's origin retires when its registry is lost, like a
/// route change; a boot without a registry ignores registry signals.
#[tokio::test]
async fn registry_loss_retires_the_boot_origin() {
    use crate::vm::runtime::publication::Retirement;
    let route = Shutdown::default();
    let registry = Shutdown::default();
    let retired = Retirement::on_route(route.clone()).with_registry(Some(registry.clone()));
    let unrelated = Retirement::on_route(route.clone()).with_registry(None);
    assert!(!retired.is_retired());
    registry.cancel();
    assert!(retired.is_retired());
    tokio::time::timeout(Duration::from_secs(5), retired.cancelled())
        .await
        .unwrap();
    assert!(!unrelated.is_retired());
    route.cancel();
    assert!(unrelated.is_retired());
}

/// One raw HTTP/1.1 exchange with the registry on `port`.
fn raw(port: u16, request: &str) -> String {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let _ = stream.write_all(request.as_bytes());
    let mut response = Vec::new();
    let _ = stream.read_to_end(&mut response);
    String::from_utf8_lossy(&response).into_owned()
}

/// Review finding 4: the endpoint answers only `10.0.2.2:<port>`, which a
/// guest's Docker sends through slirp, and `127.0.0.1:<port>`. DNS
/// rebinding names, other spellings, a missing or duplicate Host and an
/// absolute-form target are refused without content.
#[test]
fn endpoint_answers_only_its_literal_authorities() {
    let source = layout();
    let fixture = scripted(&source, Duration::from_mins(1));
    let port = fixture.registry.port();
    let manifest = format!("/v2/fixture-app/manifests/{}", source.manifest);
    let request = |target: &str, hosts: &[String]| {
        let mut head = format!("GET {target} HTTP/1.1\r\n");
        for host in hosts {
            write!(head, "Host: {host}\r\n").unwrap();
        }
        head + "Connection: close\r\n\r\n"
    };
    for host in [format!("10.0.2.2:{port}"), format!("127.0.0.1:{port}")] {
        let response = raw(port, &request(&manifest, std::slice::from_ref(&host)));
        assert!(response.starts_with("HTTP/1.1 200"), "{host}: {response}");
    }
    let refused = |response: String, label: &str| {
        assert!(response.starts_with("HTTP/1.1 4"), "{label}: {response}");
        assert!(!response.contains("schemaVersion"), "{label}: {response}");
    };
    let other = port.wrapping_add(1);
    for hosts in [
        vec![],
        vec![format!("localhost:{port}")],
        vec![format!("rebind.example.test:{port}")],
        vec![format!("127.0.0.1.nip.io:{port}")],
        vec!["127.0.0.1".to_owned()],
        vec!["10.0.2.2".to_owned()],
        vec![format!("127.0.0.1:{other}")],
        vec![format!("127.000.0.1:{port}")],
        vec![format!("10.0.2.2:0{port}")],
        vec![format!("[::1]:{port}")],
        vec![format!("10.0.2.2:{port}"), format!("10.0.2.2:{port}")],
        vec![
            format!("127.0.0.1:{port}"),
            format!("rebind.example.test:{port}"),
        ],
    ] {
        refused(
            raw(port, &request(&manifest, &hosts)),
            &format!("{hosts:?}"),
        );
    }
    for target in [
        format!("http://rebind.example.test:{port}{manifest}"),
        format!("http://10.0.2.2:{port}{manifest}"),
    ] {
        refused(
            raw(port, &request(&target, &[format!("10.0.2.2:{port}")])),
            &target,
        );
    }
    let without_host = raw(port, &format!("GET {manifest} HTTP/1.0\r\n\r\n"));
    assert!(!without_host.contains(" 200 "), "{without_host}");
    drop(fixture);
}

/// Review finding 1: a lost registry never releases its port while a boot
/// may still reach it. The socket stays bound in a refusing state after the
/// serving loop fails, and after the registry itself ends, until the last
/// boot lease is released.
#[test]
fn lost_registry_keeps_its_port_bound_until_every_lease_ends() {
    let source = layout();
    let fixture = scripted(&source, Duration::from_millis(50));
    let port = fixture.registry.port();
    let lease = fixture.registry.lease(port).unwrap();
    assert_eq!(
        fixture.registry.lease(port.wrapping_add(1)).err(),
        Some(EgressRefusal::HostPortMismatch)
    );
    let rebind = || std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port));
    assert!(rebind().is_err());
    // The serving loop fails: the watchdog sees another listener.
    fixture.table.set(Mode::Foreign);
    wait_lost(&fixture.registry);
    assert_eq!(
        fixture.registry.lease(port).err(),
        Some(EgressRefusal::HostPortLost)
    );
    std::thread::sleep(Duration::from_millis(200));
    assert!(rebind().is_err(), "a lost registry released its port");
    // The registry ends while the boot still holds its lease.
    drop(fixture);
    std::thread::sleep(Duration::from_millis(200));
    assert!(rebind().is_err(), "the port outlived no lease");
    // Only the last lease, settled by a confirmed stop, releases the port.
    lease.settle(crate::vm::runtime::StopDisposition::CleanRelease);
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while rebind().is_err() {
        assert!(std::time::Instant::now() < deadline, "port never released");
        std::thread::sleep(Duration::from_millis(50));
    }
    // Without leases, the registry's own end releases the port.
    let fixture = scripted(&source, Duration::from_mins(1));
    let port = fixture.registry.port();
    drop(fixture);
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_err() {
        assert!(std::time::Instant::now() < deadline, "port never released");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Review finding 3: the hold enforces the same limits import checks.
#[test]
fn hold_enforces_the_shared_store_limits() {
    let source = layout();
    let store = staged_store(&source, "calm");
    let total = (source.manifest_bytes.len() + source.config.1.len() + source.layer.1.len()) as u64;
    let exact = Limits {
        repositories: 1,
        images: 1,
        held_bytes: total,
        ..Limits::STORE
    };
    assert_eq!(
        HeldImages::hold_with(store.path(), exact).unwrap().images(),
        1
    );
    for tight in [
        Limits {
            held_bytes: total - 1,
            ..exact
        },
        Limits { images: 0, ..exact },
        Limits {
            repositories: 0,
            ..exact
        },
        // The blob inventory limits import checks apply at startup too.
        Limits {
            store_files: 2,
            ..exact
        },
        Limits {
            store_bytes: total - 1,
            ..exact
        },
    ] {
        assert_eq!(
            HeldImages::hold_with(store.path(), tight).err(),
            Some(StoreRefusal::Bounds)
        );
    }
}

/// Creates an NTFS junction, which needs no privilege.
#[cfg(all(windows, target_arch = "x86_64"))]
fn junction(link: &Path, target: &Path) {
    let link = link.to_str().unwrap().replace('/', "\\");
    let target = target.to_str().unwrap().replace('/', "\\");
    // The junction helper supplies the NT path prefix for its target.
    let target = target.strip_prefix(r"\\?\").unwrap_or(&target);
    crate::vm::windows::fixture_junction(&link, target);
    assert_eq!(
        fs::canonicalize(&link).unwrap(),
        fs::canonicalize(target).unwrap()
    );
}

/// Review finding 2: import never writes through a junction, whether it is
/// a store directory, a repository directory or an ancestor of the store.
#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn import_never_writes_through_a_link_or_junction() {
    let source = layout();
    let outside = fixture_dir();
    let untouched = |label: &str| {
        assert!(tree(outside.path()).is_empty(), "{label} wrote outside");
    };
    let store = fixture_dir();
    junction(&store.path().join("blobs"), outside.path());
    {
        // Exercise the handle check directly because inventory preflight
        // also refuses this path before the import reaches its write step.
        let root = crate::vm::public_egress::custody::directory(store.path()).unwrap();
        assert_eq!(
            super::import::store_directory(&root, "blobs").err(),
            Some(StoreRefusal::Custody),
            "the import destination handle must refuse the junction"
        );
    }
    assert_eq!(
        import_layout(store.path(), source.dir.path(), "calm", source.manifest),
        Err(StoreRefusal::Custody)
    );
    untouched("blobs junction");

    let store = fixture_dir();
    fs::create_dir_all(store.path().join("blobs/sha256")).unwrap();
    fs::create_dir(store.path().join("repositories")).unwrap();
    junction(&store.path().join("repositories/calm"), outside.path());
    assert_eq!(
        import_layout(store.path(), source.dir.path(), "calm", source.manifest),
        Err(StoreRefusal::Custody)
    );
    untouched("repository junction");

    let base = fixture_dir();
    junction(&base.path().join("via"), outside.path());
    let through = base.path().join("via");
    assert_eq!(
        import_layout(&through, source.dir.path(), "calm", source.manifest),
        Err(StoreRefusal::Custody)
    );
    untouched("ancestor junction");
    assert!(tree(&through).is_empty());
}

/// Review finding 3: import refuses, before writing anything, an image that
/// would exceed the enrolled counts, the startup hashing budget or the
/// store's capacity, so a successful import never makes the store
/// unholdable. Imports are serialized by the store's lock.
#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn import_checks_the_shared_limits_before_writing() {
    use super::import::import_layout as import_with;
    let first = layout();
    // Same config and layer, a distinct manifest.
    let second = layout_with(|mut manifest| {
        manifest["annotations"] = serde_json::json!({"revision": "2"});
        manifest
    });
    let store = fixture_dir();
    let import = |repository, image: &Layout, limits| {
        import_with(
            store.path(),
            image.dir.path(),
            repository,
            image.manifest,
            limits,
        )
    };
    let total = (first.manifest_bytes.len() + first.config.1.len() + first.layer.1.len()) as u64;
    let added = second.manifest_bytes.len() as u64;
    let limits = Limits {
        repositories: 1,
        images: 1,
        held_bytes: total,
        store_bytes: total,
        store_files: 4,
    };
    import("calm", &first, limits).unwrap();
    assert_eq!(
        HeldImages::hold_with(store.path(), limits)
            .unwrap()
            .images(),
        1
    );
    let before = tree(store.path());
    let roomy = Limits {
        repositories: 4,
        images: 4,
        held_bytes: total + added,
        store_bytes: total + added,
        store_files: 5,
    };
    for (label, repository, image, tight) in [
        ("repositories", "other", &first, limits),
        ("images", "calm", &second, Limits { images: 1, ..roomy }),
        (
            "startup budget",
            "calm",
            &second,
            Limits {
                held_bytes: total + added - 1,
                ..roomy
            },
        ),
        (
            "store bytes",
            "calm",
            &second,
            Limits {
                store_bytes: total + added - 1,
                ..roomy
            },
        ),
        (
            "store files",
            "calm",
            &second,
            Limits {
                store_files: 4,
                ..roomy
            },
        ),
    ] {
        assert_eq!(
            import(repository, image, tight),
            Err(StoreRefusal::Bounds),
            "{label}"
        );
        assert_eq!(tree(store.path()), before, "{label} wrote");
    }
    // A concurrent import is refused while another holds the lock.
    let root = crate::vm::public_egress::custody::directory(store.path()).unwrap();
    let lock = crate::vm::windows::qualification::open_exclusive(&root, "import.lock").unwrap();
    assert_eq!(import("calm", &second, roomy), Err(StoreRefusal::Busy));
    drop((lock, root));
    assert_eq!(tree(store.path()), before);
    // Within its limits the import succeeds, and the store still holds.
    import("calm", &second, roomy).unwrap();
    assert_eq!(
        HeldImages::hold_with(store.path(), roomy).unwrap().images(),
        2
    );
}

/// Re-review finding 1: a boot's lease releases the registry port only when
/// its checked stop confirmed the QEMU exit. An unconfirmed stop, and a lease
/// dropped without any checked stop (a cancelled boot or an unwind), retain
/// the port after the registry itself ends.
#[test]
fn an_unconfirmed_stop_retains_the_registry_port() {
    use crate::vm::runtime::StopDisposition;
    let source = layout();
    let bound = |port: u16| std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_err();
    let released = |port: u16| {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while bound(port) {
            assert!(std::time::Instant::now() < deadline, "port never released");
            std::thread::sleep(Duration::from_millis(50));
        }
    };
    for disposition in [StopDisposition::CleanRelease, StopDisposition::DirtyRelease] {
        let fixture = scripted(&source, Duration::from_mins(1));
        let port = fixture.registry.port();
        fixture.registry.lease(port).unwrap().settle(disposition);
        drop(fixture);
        released(port);
    }
    let fixture = scripted(&source, Duration::from_mins(1));
    let port = fixture.registry.port();
    fixture
        .registry
        .lease(port)
        .unwrap()
        .settle(StopDisposition::ChargedQuarantine);
    drop(fixture);
    std::thread::sleep(Duration::from_millis(300));
    assert!(bound(port), "an unconfirmed stop released the port");
    let fixture = scripted(&source, Duration::from_mins(1));
    let port = fixture.registry.port();
    drop(fixture.registry.lease(port).unwrap());
    drop(fixture);
    std::thread::sleep(Duration::from_millis(300));
    assert!(bound(port), "a dropped lease released the port");
}

/// Re-review finding 2: an import interrupted at the store's file limit,
/// here while its marker was staged, leaves an abandoned staging file. The
/// next hold still holds the store, and an exact retry disposes of the
/// abandoned file under the import lock and succeeds.
#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn an_interrupted_import_at_the_file_limit_completes_on_retry() {
    use super::import::import_layout as import_with;
    let source = layout();
    let store = fixture_dir();
    let total = (source.manifest_bytes.len() + source.config.1.len() + source.layer.1.len()) as u64;
    // Three blobs plus the one staging slot fill the store.
    let limits = Limits {
        held_bytes: total,
        store_bytes: total + 64,
        store_files: 4,
        ..Limits::STORE
    };
    import_with(
        store.path(),
        source.dir.path(),
        "calm",
        source.manifest,
        limits,
    )
    .unwrap();
    // Interrupted after every blob was published, while the marker was
    // staged: no marker, one abandoned staging file.
    fs::remove_dir_all(store.path().join("repositories")).unwrap();
    let abandoned = store
        .path()
        .join("blobs/sha256")
        .join(format!(".import-{}", "0f".repeat(16)));
    fs::write(&abandoned, b"").unwrap();
    assert_eq!(
        HeldImages::hold_with(store.path(), limits)
            .unwrap()
            .images(),
        0
    );
    import_with(
        store.path(),
        source.dir.path(),
        "calm",
        source.manifest,
        limits,
    )
    .unwrap();
    assert!(!abandoned.exists());
    assert_eq!(
        HeldImages::hold_with(store.path(), limits)
            .unwrap()
            .images(),
        1
    );
    // A partial staging copy left mid-blob is disposed of the same way.
    let partial = store
        .path()
        .join("blobs/sha256")
        .join(format!(".import-{}", "a1".repeat(16)));
    fs::write(&partial, &source.layer.1[..64]).unwrap();
    import_with(
        store.path(),
        source.dir.path(),
        "calm",
        source.manifest,
        limits,
    )
    .unwrap();
    assert!(!partial.exists());
    // A refused import on a fresh store writes nothing but the lock.
    let fresh = fixture_dir();
    assert_eq!(
        import_with(
            fresh.path(),
            source.dir.path(),
            "calm",
            source.manifest,
            Limits {
                store_files: 3,
                ..limits
            },
        ),
        Err(StoreRefusal::Bounds)
    );
    assert_eq!(
        tree(fresh.path())
            .into_iter()
            .map(|(name, _)| name)
            .collect::<Vec<_>>(),
        ["import.lock"]
    );
}
