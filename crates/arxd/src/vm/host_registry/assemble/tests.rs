use super::super::{HeldImages, HostRegistry, ListenerRow, ListenerTable};
use super::*;
use std::{fs, net::Ipv4Addr, sync::Arc, time::Duration};

const PORT: u16 = 5000;
const EPOCH: u64 = 1_795_000_000;
const CREATED: &str = "2026-11-18T11:06:40Z";

/// The manifest digest of the fixture image. Every platform must produce
/// exactly these bytes: no host path, mtime, user or build time enters them.
const GOLDEN_MANIFEST: &str =
    "sha256:508f4c1259e91fe0dac935beeb08ce202221ac86dccf9793a2bcfd2e5a4b28db";

/// A fixture directory under a resolved temporary root (macOS runs its
/// temporary root through a symlink that the custody walk refuses).
fn fixture_dir() -> tempfile::TempDir {
    tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap()
}

fn put(root: &Path, relative: &str, bytes: &[u8]) {
    let path = root.join(relative);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, bytes).unwrap();
}

/// A small, valid base layer: one ustar file and the end marker.
fn base_tar() -> Vec<u8> {
    let data = b"3.24.4\n";
    let mut tar = header("etc/alpine-release", false, data.len() as u64, 0, 1)
        .unwrap()
        .to_vec();
    tar.extend_from_slice(data);
    tar.resize(1024 + 1024, 0);
    tar
}

fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::GzBuilder::new()
        .mtime(0)
        .write(Vec::new(), flate2::Compression::new(6));
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

/// A base image directory: `blobs/sha256` with one layer, a node-like
/// config whose `DiffID` is the layer's uncompressed digest, and the manifest
/// naming both.
struct BaseFixture {
    dir: tempfile::TempDir,
    manifest: Digest,
    config: Digest,
    layer: Digest,
}

/// The base layer as stored, its media type and its `DiffID`.
struct BaseLayerFixture {
    bytes: Vec<u8>,
    media: &'static str,
    diff_id: Digest,
}

fn gzip_layer() -> BaseLayerFixture {
    let tar = base_tar();
    BaseLayerFixture {
        bytes: gzip(&tar),
        media: LAYER_MEDIA[1],
        diff_id: Digest::of(&tar),
    }
}

fn base_from(
    layer: &BaseLayerFixture,
    config: impl FnOnce(&mut Value),
    manifest: impl FnOnce(&mut Value),
) -> BaseFixture {
    let dir = fixture_dir();
    let blobs = dir.path().join("blobs/sha256");
    fs::create_dir_all(&blobs).unwrap();
    let write = |bytes: &[u8]| {
        let digest = Digest::of(bytes);
        fs::write(blobs.join(digest.hex()), bytes).unwrap();
        digest
    };
    let layer_digest = write(&layer.bytes);
    let mut config_value = json!({
        "architecture": "amd64",
        "os": "linux",
        "config": {
            "Env": ["PATH=/usr/local/bin:/usr/bin:/bin", "PORT=1", "NODE_VERSION=24.22.3"],
            "Entrypoint": ["docker-entrypoint.sh"],
            "Cmd": ["node"],
            "WorkingDir": "/",
        },
        "created": "2026-11-11T20:16:40.615693014Z",
        "history": [{"created": "2026-11-05T18:00:28Z", "created_by": "ADD rootfs / # buildkit"}],
        "rootfs": {"type": "layers", "diff_ids": [layer.diff_id.to_string()]},
    });
    config(&mut config_value);
    // Canonical bytes, so the golden digest is independent of map order.
    let config_bytes = canonical(&config_value).unwrap();
    let config = write(&config_bytes);
    let mut manifest_value = json!({
        "schemaVersion": 2,
        "mediaType": MANIFEST_MEDIA,
        "config": descriptor(CONFIG_MEDIA, config, config_bytes.len() as u64),
        "layers": [descriptor(layer.media, layer_digest, layer.bytes.len() as u64)],
        "annotations": {"org.opencontainers.image.version": "24-alpine"},
    });
    manifest(&mut manifest_value);
    let manifest = write(&canonical(&manifest_value).unwrap());
    BaseFixture {
        dir,
        manifest,
        config,
        layer: layer_digest,
    }
}

fn base_with(config: impl FnOnce(&mut Value), manifest: impl FnOnce(&mut Value)) -> BaseFixture {
    base_from(&gzip_layer(), config, manifest)
}

fn base() -> BaseFixture {
    base_with(|_| {}, |_| {})
}

/// A Calm Life checkout with a built `dist/`, a test file the
/// `.dockerignore` excludes and files outside the copied paths.
fn context() -> tempfile::TempDir {
    let dir = fixture_dir();
    let root = dir.path();
    put(
        root,
        "package.json",
        br#"{"name":"calm-life","type":"module"}"#,
    );
    put(
        root,
        "src/telemetry-catalog.ts",
        b"export const catalog = [];\n",
    );
    put(
        root,
        "src/game.ts",
        b"excluded: not copied by the Dockerfile\n",
    );
    put(root, "README.md", b"excluded\n");
    put(root, "node_modules/vite/index.js", b"excluded\n");
    put(root, "server/index.mjs", b"import './db.mjs';\n");
    put(root, "server/db.mjs", b"export const db = 1;\n");
    put(
        root,
        "server/db.test.mjs",
        b"excluded by server/**/*.test.*\n",
    );
    put(
        root,
        "server/dashboard/app.js",
        b"console.log('dashboard');\n",
    );
    put(root, "server/dashboard/fixtures.test.d/x.js", b"excluded\n");
    put(
        root,
        "dist/index.html",
        b"<!doctype html><title>Calm Life</title>\n",
    );
    put(root, "dist/sw.js", b"const CACHE = 'calm-life-1';\n");
    let video: Vec<u8> = (0..150_000_u32)
        .map(|i| u8::try_from(i % 241).unwrap())
        .collect();
    put(root, "dist/cinematics/intro.mp4", &video);
    put(root, "dist/assets/index-0f3c.js", b"");
    // Longer than the 100-byte ustar name: stored through the prefix field.
    put(
        root,
        &format!("dist/assets/{}/chunk.js", "deep-directory-name".repeat(5)),
        b"export {};\n",
    );
    dir
}

/// Inputs over a base, a context and an empty registry store.
struct Fixture {
    base: BaseFixture,
    context: tempfile::TempDir,
    store: tempfile::TempDir,
    outputs: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        Self::with(base())
    }

    fn with(base: BaseFixture) -> Self {
        Self {
            base,
            context: context(),
            store: fixture_dir(),
            outputs: fixture_dir(),
        }
    }

    fn inputs(&self) -> Inputs {
        self.inputs_for(self.context.path())
    }

    fn inputs_for(&self, context: &Path) -> Inputs {
        Inputs {
            base: self.base.dir.path().to_path_buf(),
            base_manifest: self.base.manifest,
            context: context.to_path_buf(),
            context_inventory: inventory(context, self.store.path()).unwrap().digest,
            epoch: EPOCH,
            port: PORT,
            store: self.store.path().to_path_buf(),
        }
    }

    fn out(&self, name: &str) -> PathBuf {
        self.outputs.path().join(name)
    }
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
                let name = path
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                files.push((name, fs::read(path).unwrap()));
            }
        }
    }
    files.sort();
    files
}

fn copy_tree(from: &Path, to: &Path) {
    for (name, bytes) in tree(from) {
        put(to, &name, &bytes);
    }
}

/// A refused assembly left none of its files: the output either was never
/// created or holds only directories.
fn no_files(out: &Path) -> bool {
    !out.exists() || tree(out).is_empty()
}

/// One parsed ustar entry.
#[derive(Debug, Eq, PartialEq)]
struct TarEntry {
    name: String,
    kind: u8,
    mode: u64,
    uid: u64,
    gid: u64,
    mtime: u64,
    data: Vec<u8>,
}

fn field(block: &[u8], range: std::ops::Range<usize>) -> &str {
    let bytes = &block[range];
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    std::str::from_utf8(&bytes[..end]).unwrap()
}

fn untar(bytes: &[u8]) -> Vec<TarEntry> {
    assert_eq!(bytes.len() % 512, 0);
    let mut entries = Vec::new();
    let mut offset = 0;
    loop {
        let block = &bytes[offset..offset + 512];
        if block.iter().all(|b| *b == 0) {
            assert!(bytes[offset..].iter().all(|b| *b == 0), "data after end");
            assert_eq!(bytes.len() - offset, 1024, "exactly the end marker");
            return entries;
        }
        let number = |range| u64::from_str_radix(field(block, range), 8).unwrap();
        let mut sum_block = block.to_vec();
        sum_block[148..156].fill(b' ');
        let sum: u64 = sum_block.iter().map(|b| u64::from(*b)).sum();
        assert_eq!(number(148..155), sum, "checksum");
        assert_eq!(&block[257..265], b"ustar\x0000");
        assert_eq!(field(block, 265..297), "", "no user name");
        assert_eq!(field(block, 297..329), "", "no group name");
        let prefix = field(block, 345..500);
        let name = if prefix.is_empty() {
            field(block, 0..100).to_owned()
        } else {
            format!("{prefix}/{}", field(block, 0..100))
        };
        let size = usize::try_from(number(124..136)).unwrap();
        let data = bytes[offset + 512..offset + 512 + size].to_vec();
        entries.push(TarEntry {
            name,
            kind: block[156],
            mode: number(100..108),
            uid: number(108..116),
            gid: number(116..124),
            mtime: number(136..148),
            data,
        });
        offset += 512 + size.next_multiple_of(512);
    }
}

fn blob(layout: &Path, digest: &str) -> Vec<u8> {
    fs::read(
        layout
            .join("blobs/sha256")
            .join(digest.strip_prefix("sha256:").unwrap()),
    )
    .unwrap()
}

fn json_blob(layout: &Path, digest: &str) -> Value {
    serde_json::from_slice(&blob(layout, digest)).unwrap()
}

/// The same pinned inputs give byte-identical layouts and digests, whatever
/// the output path, the context's location or its files' mtimes.
#[test]
fn same_inputs_assemble_byte_identical_layouts() {
    let fixture = Fixture::new();
    let inputs = fixture.inputs();
    let first = assemble(&inputs, &fixture.out("first")).unwrap();
    let second = assemble(&inputs, &fixture.out("second")).unwrap();
    assert_eq!(first, second);
    let first_tree = tree(&fixture.out("first"));
    assert_eq!(first_tree, tree(&fixture.out("second")));

    // A copy of the context elsewhere, with every mtime moved, still pins
    // and assembles to the same bytes.
    let moved = fixture_dir();
    copy_tree(fixture.context.path(), moved.path());
    for (name, _) in tree(moved.path()) {
        fs::File::options()
            .write(true)
            .open(moved.path().join(&name))
            .unwrap()
            .set_modified(std::time::UNIX_EPOCH + Duration::from_secs(1_000_000))
            .unwrap();
    }
    let third = assemble(&fixture.inputs_for(moved.path()), &fixture.out("third")).unwrap();
    assert_eq!(third, first);
    assert_eq!(tree(&fixture.out("third")), first_tree);

    // The port enters only the reference, never the image bytes.
    let other_port = assemble(
        &Inputs {
            port: 5001,
            ..inputs.clone()
        },
        &fixture.out("port"),
    )
    .unwrap();
    assert_eq!(other_port.manifest, first.manifest);
    assert_eq!(tree(&fixture.out("port")), first_tree);

    // The epoch is a pin: another epoch is another image.
    let later = assemble(
        &Inputs {
            epoch: EPOCH + 1,
            ..inputs.clone()
        },
        &fixture.out("later"),
    )
    .unwrap();
    assert_ne!(later.manifest, first.manifest);
    assert_ne!(later.layer, first.layer);

    assert_eq!(first.manifest.to_string(), GOLDEN_MANIFEST);
}

/// The manifest and config are the Calm Life Dockerfile's image.
#[test]
fn the_config_is_the_dockerfile_config() {
    let fixture = Fixture::new();
    let layout = fixture.out("image");
    let inputs = fixture.inputs();
    let image = assemble(&inputs, &layout).unwrap();

    let index: Value =
        serde_json::from_slice(&fs::read(layout.join("index.json")).unwrap()).unwrap();
    assert_eq!(index["manifests"].as_array().unwrap().len(), 1);
    assert_eq!(index["manifests"][0]["digest"], image.manifest.to_string());
    let manifest = json_blob(&layout, &image.manifest.to_string());
    assert_eq!(manifest["mediaType"], MANIFEST_MEDIA);
    assert_eq!(
        manifest["annotations"],
        json!({
            "org.opencontainers.image.base.digest": fixture.base.manifest.to_string(),
            "org.opencontainers.image.created": CREATED,
            "org.arxcovo.calm-life.context-inventory": inputs.context_inventory.to_string(),
        })
    );
    let layers = manifest["layers"].as_array().unwrap();
    assert_eq!(layers.len(), 2);
    assert_eq!(layers[0]["digest"], fixture.base.layer.to_string());
    assert_eq!(layers[0]["mediaType"], LAYER_MEDIA[1]);
    assert_eq!(layers[1]["digest"], image.layer.to_string());
    assert_eq!(layers[1]["mediaType"], LAYER_MEDIA[0]);
    assert_ne!(
        manifest["config"]["digest"],
        fixture.base.config.to_string()
    );

    let config = json_blob(&layout, manifest["config"]["digest"].as_str().unwrap());
    let runtime = &config["config"];
    assert_eq!(
        runtime["Env"],
        json!([
            "PATH=/usr/local/bin:/usr/bin:/bin",
            "PORT=8080",
            "NODE_VERSION=24.22.3",
            "NODE_ENV=production",
            "HOST=0.0.0.0",
            "DIST_DIR=/app/dist",
            "DATA_DIR=/data",
            "RETENTION_DAYS=365",
        ])
    );
    assert_eq!(runtime["WorkingDir"], "/app");
    assert_eq!(runtime["User"], "node");
    assert_eq!(runtime["ExposedPorts"], json!({"8080/tcp": {}}));
    assert_eq!(runtime["Volumes"], json!({"/data": {}}));
    assert_eq!(runtime["Entrypoint"], json!(["docker-entrypoint.sh"]));
    assert_eq!(runtime["Cmd"], json!(["node", "server/index.mjs"]));
    assert_eq!(
        runtime["Healthcheck"],
        json!({
            "Test": ["CMD-SHELL", "wget -qO- \"http://127.0.0.1:${PORT}/api/health\" >/dev/null || exit 1"],
            "Interval": 30_000_000_000_u64,
            "Timeout": 5_000_000_000_u64,
            "StartPeriod": 10_000_000_000_u64,
            "Retries": 3,
        })
    );
    assert_eq!(config["created"], CREATED);
    assert_eq!(config["architecture"], "amd64");
    assert_eq!(config["os"], "linux");
    let diff_ids = config["rootfs"]["diff_ids"].as_array().unwrap();
    assert_eq!(diff_ids.len(), 2);
    assert_eq!(diff_ids[0], gzip_layer().diff_id.to_string());
    assert_eq!(diff_ids[1], image.layer.to_string());
    assert_eq!(config["history"].as_array().unwrap().len(), 2);
    assert_eq!(config["history"][1]["created"], CREATED);
}

/// The app layer holds exactly the Dockerfile's copied paths with fixed
/// modes, owners and mtimes, and `/data` owned by `node`.
#[test]
fn the_layer_is_the_dockerfile_filesystem() {
    let fixture = Fixture::new();
    let layout = fixture.out("image");
    let image = assemble(&fixture.inputs(), &layout).unwrap();
    let layer = blob(&layout, &image.layer.to_string());
    assert_eq!(Digest::of(&layer), image.layer);
    let entries = untar(&layer);
    let long_dir = format!("app/dist/assets/{}/", "deep-directory-name".repeat(5));
    let expected: Vec<(String, u8, u64, u64)> = [
        ("app/", b'5', 0o755, 0),
        ("app/dist/", b'5', 0o755, 0),
        ("app/dist/assets/", b'5', 0o755, 0),
        (long_dir.as_str(), b'5', 0o755, 0),
        (&format!("{long_dir}chunk.js"), b'0', 0o644, 0),
        ("app/dist/assets/index-0f3c.js", b'0', 0o644, 0),
        ("app/dist/cinematics/", b'5', 0o755, 0),
        ("app/dist/cinematics/intro.mp4", b'0', 0o644, 0),
        ("app/dist/index.html", b'0', 0o644, 0),
        ("app/dist/sw.js", b'0', 0o644, 0),
        ("app/package.json", b'0', 0o644, 0),
        ("app/server/", b'5', 0o755, 0),
        ("app/server/dashboard/", b'5', 0o755, 0),
        ("app/server/dashboard/app.js", b'0', 0o644, 0),
        ("app/server/db.mjs", b'0', 0o644, 0),
        ("app/server/index.mjs", b'0', 0o644, 0),
        ("app/src/", b'5', 0o755, 0),
        ("app/src/telemetry-catalog.ts", b'0', 0o644, 0),
        ("data/", b'5', 0o755, 1000),
    ]
    .into_iter()
    .map(|(name, kind, mode, owner)| (name.to_owned(), kind, mode, owner))
    .collect();
    let actual: Vec<(String, u8, u64, u64)> = entries
        .iter()
        .map(|entry| {
            assert_eq!(entry.uid, entry.gid);
            assert_eq!(entry.mtime, EPOCH);
            (entry.name.clone(), entry.kind, entry.mode, entry.uid)
        })
        .collect();
    assert_eq!(actual, expected);
    for entry in entries.iter().filter(|entry| entry.kind == b'0') {
        let source = fixture
            .context
            .path()
            .join(entry.name.strip_prefix("app/").unwrap());
        assert_eq!(entry.data, fs::read(source).unwrap(), "{}", entry.name);
    }
}

/// Every pin is checked, and a refusal leaves none of its files behind.
#[test]
fn pin_mismatches_refuse_and_leave_nothing() {
    let fixture = Fixture::new();
    let good = fixture.inputs();
    let mut run = 0;
    let mut refused = |inputs: &Inputs, expected: AssembleRefusal| {
        run += 1;
        let out = fixture.out(&format!("out-{run}"));
        assert_eq!(assemble(inputs, &out), Err(expected));
        assert!(no_files(&out), "{expected:?} left files");
    };

    refused(
        &Inputs {
            base_manifest: Digest::of(b"another base"),
            ..good.clone()
        },
        AssembleRefusal::BasePin,
    );
    refused(
        &Inputs {
            context_inventory: Digest::of(b"another build"),
            ..good.clone()
        },
        AssembleRefusal::ContextPin,
    );

    // A context file changed after its inventory was pinned.
    let changed = fixture_dir();
    copy_tree(fixture.context.path(), changed.path());
    put(
        changed.path(),
        "dist/sw.js",
        b"const CACHE = 'calm-life-2';\n",
    );
    refused(
        &Inputs {
            context: changed.path().to_path_buf(),
            ..good.clone()
        },
        AssembleRefusal::ContextPin,
    );
    // So does a new file in a copied tree, and an excluded test file does
    // not count.
    let added = fixture_dir();
    copy_tree(fixture.context.path(), added.path());
    put(added.path(), "server/extra.mjs", b"export {};\n");
    refused(
        &Inputs {
            context: added.path().to_path_buf(),
            ..good.clone()
        },
        AssembleRefusal::ContextPin,
    );
    fs::remove_file(added.path().join("server/extra.mjs")).unwrap();
    put(added.path(), "server/extra.test.mjs", b"excluded\n");
    assert_eq!(
        inventory(added.path(), fixture.store.path())
            .unwrap()
            .digest,
        good.context_inventory
    );

    // A base layer or config whose bytes no longer match the pinned manifest.
    let blobs = fixture.base.dir.path().join("blobs/sha256");
    let layer_path = blobs.join(fixture.base.layer.hex());
    let original = fs::read(&layer_path).unwrap();
    let mut tampered = original.clone();
    tampered[20] ^= 1;
    fs::write(&layer_path, &tampered).unwrap();
    refused(&good, AssembleRefusal::Digest);
    fs::write(&layer_path, &original[..10]).unwrap();
    refused(&good, AssembleRefusal::Digest);
    fs::remove_file(&layer_path).unwrap();
    refused(&good, AssembleRefusal::Digest);
    fs::write(&layer_path, &original).unwrap();
    let config_path = blobs.join(fixture.base.config.hex());
    let config = fs::read(&config_path).unwrap();
    let mut tampered = config.clone();
    tampered[2] ^= 1;
    fs::write(&config_path, &tampered).unwrap();
    refused(&good, AssembleRefusal::Digest);
    fs::write(&config_path, &config).unwrap();
    assert!(assemble(&good, &fixture.out("restored")).is_ok());
}

/// Review blocker 3: the base must be one linux/amd64 OCI image manifest
/// whose layers Docker can unpack: plain or gzip OCI layers whose
/// uncompressed bytes match the config's `DiffID`s.
#[test]
fn bases_docker_cannot_unpack_are_refused() {
    let tar = base_tar();
    let refused = |base: BaseFixture, expected: AssembleRefusal, label: &str| {
        let fixture = Fixture::with(base);
        let out = fixture.out("out");
        assert_eq!(assemble(&fixture.inputs(), &out), Err(expected), "{label}");
        assert!(no_files(&out), "{label}");
    };
    let layer = |bytes: Vec<u8>, media: &'static str, diff_id: Digest| {
        base_from(
            &BaseLayerFixture {
                bytes,
                media,
                diff_id,
            },
            |_| {},
            |_| {},
        )
    };
    // The DiffID names other uncompressed bytes than the layer holds.
    refused(
        layer(gzip(&tar), LAYER_MEDIA[1], Digest::of(b"another layer")),
        AssembleRefusal::Digest,
        "gzip DiffID",
    );
    // Bytes labeled gzip that are not a gzip stream.
    refused(
        layer(tar.clone(), LAYER_MEDIA[1], Digest::of(&tar)),
        AssembleRefusal::BaseImage,
        "not gzip",
    );
    // A gzip stream followed by bytes that belong to no stream.
    let mut trailing = gzip(&tar);
    trailing.extend_from_slice(b"trailing");
    refused(
        layer(trailing, LAYER_MEDIA[1], Digest::of(&tar)),
        AssembleRefusal::BaseImage,
        "trailing bytes",
    );
    // A plain layer's DiffID is its own digest.
    refused(
        layer(tar.clone(), LAYER_MEDIA[0], Digest::of(b"another layer")),
        AssembleRefusal::Digest,
        "plain DiffID",
    );
    // zstd layers cannot be verified here, so they are refused.
    refused(
        layer(tar.clone(), LAYER_MEDIA[2], Digest::of(&tar)),
        AssembleRefusal::BaseImage,
        "zstd",
    );
    // A plain layer with its true DiffID is accepted.
    let plain = Fixture::with(layer(tar.clone(), LAYER_MEDIA[0], Digest::of(&tar)));
    assert!(assemble(&plain.inputs(), &plain.out("plain")).is_ok());

    for (label, base) in [
        (
            "arm64",
            base_with(|c| c["architecture"] = "arm64".into(), |_| {}),
        ),
        ("windows", base_with(|c| c["os"] = "windows".into(), |_| {})),
        ("variant", base_with(|c| c["variant"] = "v8".into(), |_| {})),
        (
            "diff ids",
            base_with(|c| c["rootfs"]["diff_ids"] = json!([]), |_| {}),
        ),
        (
            "docker media",
            base_with(
                |_| {},
                |m| {
                    m["layers"][0]["mediaType"] =
                        "application/vnd.docker.image.rootfs.diff.tar.gzip".into();
                },
            ),
        ),
        (
            "index",
            base_with(
                |_| {},
                |m| m["mediaType"] = "application/vnd.oci.image.index.v1+json".into(),
            ),
        ),
        (
            "foreign urls",
            base_with(
                |_| {},
                |m| m["layers"][0]["urls"] = json!(["https://example.test/layer"]),
            ),
        ),
    ] {
        refused(base, AssembleRefusal::BaseImage, label);
    }
}

/// Review blocker 4: OCI whiteout names are deletion markers, so a context
/// file or directory carrying the prefix is refused, as are other unsafe
/// names and incomplete builds.
#[test]
fn whiteouts_unsafe_names_and_incomplete_builds_are_refused() {
    let fixture = Fixture::new();
    let store = fixture.store.path();
    for name in [
        "dist/.wh.index.html",
        "server/.wh..wh..opq",
        "dist/.wh.assets/x.js",
    ] {
        let whiteout = fixture_dir();
        copy_tree(fixture.context.path(), whiteout.path());
        put(whiteout.path(), name, b"");
        assert_eq!(
            inventory(whiteout.path(), store),
            Err(AssembleRefusal::Path),
            "{name}"
        );
        let out = fixture.out("whiteout");
        assert_eq!(
            assemble(
                &Inputs {
                    context: whiteout.path().to_path_buf(),
                    ..fixture.inputs()
                },
                &out,
            ),
            Err(AssembleRefusal::Path),
            "{name}"
        );
        assert!(!out.exists(), "{name}");
    }

    for missing in ["dist/sw.js", "dist/cinematics/intro.mp4", "package.json"] {
        let incomplete = fixture_dir();
        copy_tree(fixture.context.path(), incomplete.path());
        fs::remove_file(incomplete.path().join(missing)).unwrap();
        assert_eq!(
            inventory(incomplete.path(), store),
            Err(AssembleRefusal::Context),
            "{missing}"
        );
    }

    // A name that does not fit the ustar name and prefix fields is refused
    // before any output exists.
    let long = fixture_dir();
    copy_tree(fixture.context.path(), long.path());
    put(long.path(), &format!("dist/{}.js", "x".repeat(101)), b"");
    let out = fixture.out("long");
    assert_eq!(
        assemble(&fixture.inputs_for(long.path()), &out),
        Err(AssembleRefusal::Path)
    );
    assert!(!out.exists());

    #[cfg(unix)]
    {
        let control = fixture_dir();
        copy_tree(fixture.context.path(), control.path());
        put(control.path(), "dist/bad\nname.js", b"");
        assert_eq!(inventory(control.path(), store), Err(AssembleRefusal::Path));
    }
    assert_eq!(
        inventory(Path::new("relative/context"), store),
        Err(AssembleRefusal::Path)
    );
}

/// Points `link` at the directory `target`: a junction on Windows, a
/// symlink elsewhere.
fn link(link: &Path, target: &Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, link).unwrap();
    #[cfg(windows)]
    {
        let target = target.to_str().unwrap();
        crate::vm::windows::fixture_junction(
            link.to_str().unwrap(),
            target.strip_prefix(r"\\?\").unwrap_or(target),
        );
    }
}

/// Review blocker 2: inputs are read only through held directories. A link
/// inside the context or at an ancestor of an input is refused, never
/// followed, and on the Windows VM host no held context directory can be
/// renamed or replaced while the assembly reads it.
#[test]
fn reads_never_leave_the_held_inputs() {
    let fixture = Fixture::new();
    let store = fixture.store.path();
    let elsewhere = fixture_dir();
    put(elsewhere.path(), "secret.txt", b"outside the context\n");

    let inner = fixture_dir();
    copy_tree(fixture.context.path(), inner.path());
    link(&inner.path().join("dist/linked"), elsewhere.path());
    assert_eq!(inventory(inner.path(), store), Err(AssembleRefusal::Path));
    assert_eq!(
        assemble(
            &Inputs {
                context: inner.path().to_path_buf(),
                ..fixture.inputs()
            },
            &fixture.out("inner")
        ),
        Err(AssembleRefusal::Path)
    );

    // The context and the base reached through a linked ancestor.
    let parent = fixture_dir();
    copy_tree(fixture.context.path(), &parent.path().join("calm-life"));
    let hop = fixture_dir();
    link(&hop.path().join("via"), parent.path());
    let through = hop.path().join("via").join("calm-life");
    assert_eq!(inventory(&through, store), Err(AssembleRefusal::Path));
    let base_through = hop.path().join("base");
    link(&base_through, fixture.base.dir.path());
    assert_eq!(
        assemble(
            &Inputs {
                base: base_through,
                ..fixture.inputs()
            },
            &fixture.out("base-link")
        ),
        Err(AssembleRefusal::Path)
    );

    // While the context is held, its directories cannot be renamed away and
    // replaced by a junction to other content.
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        let context = fixture.context.path().to_path_buf();
        let mut attempts = Vec::new();
        let image = assemble_with(
            &fixture.inputs(),
            &fixture.out("held"),
            Caps::STORE,
            &mut |stage, _| {
                if stage == Stage::Scanned {
                    for name in ["dist", "server", "src"] {
                        let moved = fs::rename(context.join(name), context.join("moved"));
                        attempts.push(moved.is_err());
                    }
                    attempts.push(fs::rename(&context, context.with_extension("moved")).is_err());
                }
            },
        )
        .unwrap();
        assert_eq!(attempts, [true; 4], "a held directory was renamed");
        let again = assemble(&fixture.inputs(), &fixture.out("again")).unwrap();
        assert_eq!(image.manifest, again.manifest);
    }
}

/// Review blocker 1: a refused assembly disposes of exactly the files it
/// created, through their own handles. It never deletes another entry, even
/// one added to its own output directory during the run, and never deletes
/// a directory. On the Windows VM host the output cannot be renamed or
/// replaced while the assembly writes it.
const FOREIGN: &[u8] = b"not the assembler's\n";
const REPLACEMENT: &[u8] = b"foreign replacement\n";

#[test]
fn refusals_discard_only_what_they_created() {
    let fixture = Fixture::new();
    let out = fixture.out("out");
    let replaced = format!("blobs/sha256/{}", fixture.base.layer.hex());
    let mut held = Vec::new();
    let refused = assemble_with(
        &Inputs {
            context_inventory: Digest::of(b"another build"),
            ..fixture.inputs()
        },
        &out,
        Caps::STORE,
        &mut |stage, out| {
            if stage == Stage::Written {
                put(out, "blobs/sha256/owner.bin", FOREIGN);
                put(out, "owner.txt", FOREIGN);
                // A file the assembler created is taken over by a foreign
                // file of the same name. The held backend refuses that.
                let ours = out.join(&replaced);
                let taken = fs::remove_file(&ours).is_ok();
                if taken {
                    fs::write(&ours, REPLACEMENT).unwrap();
                }
                held.push(!taken);
                #[cfg(all(windows, target_arch = "x86_64"))]
                held.push(fs::rename(out, out.with_extension("moved")).is_err());
            }
        },
    );
    assert_eq!(refused, Err(AssembleRefusal::ContextPin));
    let mut expected = vec![
        ("blobs/sha256/owner.bin".to_owned(), FOREIGN.to_vec()),
        ("owner.txt".to_owned(), FOREIGN.to_vec()),
    ];
    if cfg!(all(windows, target_arch = "x86_64")) {
        assert_eq!(held, [true, true], "a held output file or directory moved");
    } else {
        // The portable test backend holds nothing, so the name was taken;
        // the foreign replacement survives cleanup.
        assert_eq!(held, [false]);
        expected.push((replaced.clone(), REPLACEMENT.to_vec()));
        expected.sort();
    }
    assert_eq!(tree(&out), expected);
    assert!(out.join("blobs/sha256").is_dir());

    // An existing output, or one that is not empty, is never reused.
    let existing = fixture.out("existing");
    fs::create_dir(&existing).unwrap();
    put(&existing, "keep.txt", b"owner file\n");
    assert_eq!(
        assemble(&fixture.inputs(), &existing),
        Err(AssembleRefusal::Output)
    );
    assert_eq!(
        tree(&existing),
        [("keep.txt".to_owned(), b"owner file\n".to_vec())]
    );
}

/// Review blocker 7: the exact image size, including the generated config
/// and manifest, is checked against the limit before any output exists.
#[test]
fn the_exact_size_is_bounded_before_writing() {
    let fixture = Fixture::new();
    let inputs = fixture.inputs();
    let layout = fixture.out("sized");
    let image = assemble(&inputs, &layout).unwrap();
    let manifest = blob(&layout, &image.manifest.to_string());
    let config_size = json_blob(&layout, &image.manifest.to_string())["config"]["size"]
        .as_u64()
        .unwrap();
    // The layers alone fit a cap of `bytes - 1`, so a preflight that left out
    // the generated config and manifest would have admitted this image.
    let layers_only = image.bytes - config_size - manifest.len() as u64;
    assert!(layers_only < image.bytes);
    for (caps, label) in [
        (
            Caps {
                image: image.bytes - 1,
                ..Caps::STORE
            },
            "one byte over the image limit",
        ),
        (
            Caps {
                blob: 150_000,
                ..Caps::STORE
            },
            "the app layer over the blob limit",
        ),
        (
            Caps {
                files: 5,
                ..Caps::STORE
            },
            "too many files",
        ),
    ] {
        let out = fixture.out("bounded");
        assert_eq!(
            assemble_with(&inputs, &out, caps, &mut |_, _| {}),
            Err(AssembleRefusal::Bounds),
            "{label}"
        );
        assert!(!out.exists(), "{label}");
    }
    let exact = Caps {
        image: image.bytes,
        ..Caps::STORE
    };
    let fits = assemble_with(&inputs, &fixture.out("exact"), exact, &mut |_, _| {}).unwrap();
    assert_eq!(fits.bytes, image.bytes);

    for (port, epoch) in [
        (443, EPOCH),
        (49_152, EPOCH),
        (PORT, 0),
        (PORT, MAX_EPOCH + 1),
    ] {
        let out = fixture.out("argument");
        assert_eq!(
            assemble(
                &Inputs {
                    epoch,
                    port,
                    ..inputs.clone()
                },
                &out
            ),
            Err(AssembleRefusal::Argument)
        );
        assert!(!out.exists());
    }
}

/// Records an assembled image in a store as the registry holds it.
fn record(store: &Path, layout: &Path, manifest: Digest) {
    let bytes = blob(layout, &manifest.to_string());
    put(store, &format!("blobs/sha256/{}", manifest.hex()), &bytes);
    put(
        store,
        &format!("repositories/{REPOSITORY}/{}", manifest.hex()),
        b"",
    );
}

/// Review blocker 5: a new build's epoch must be later than every imported
/// one, and an imported build keeps its recorded epoch. A changed file of
/// the same size therefore never keeps an earlier `ETag`.
#[test]
fn epochs_follow_the_store_history() {
    let fixture = Fixture::new();
    let store = fixture.store.path();
    let first = fixture.inputs();
    let built = inventory(fixture.context.path(), store).unwrap();
    assert_eq!(built.epoch, built.newest_mtime, "an empty store");
    let image = assemble(&first, &fixture.out("first")).unwrap();
    record(store, &fixture.out("first"), image.manifest);

    // The imported build keeps its recorded epoch.
    assert_eq!(
        inventory(fixture.context.path(), store).unwrap().epoch,
        EPOCH
    );
    let rebuilt = assemble(&first, &fixture.out("rebuilt")).unwrap();
    assert_eq!(rebuilt.manifest, image.manifest);
    assert_eq!(
        assemble(
            &Inputs {
                epoch: EPOCH + 5,
                ..first.clone()
            },
            &fixture.out("moved-epoch")
        ),
        Err(AssembleRefusal::Epoch)
    );

    // A new build with a same-size `sw.js` needs a later epoch.
    let changed = fixture_dir();
    copy_tree(fixture.context.path(), changed.path());
    put(
        changed.path(),
        "dist/sw.js",
        b"const CACHE = 'calm-life-2';\n",
    );
    let mut second = fixture.inputs_for(changed.path());
    for stale in [EPOCH - 1, EPOCH] {
        second.epoch = stale;
        let out = fixture.out("stale");
        assert_eq!(assemble(&second, &out), Err(AssembleRefusal::Epoch));
        assert!(!out.exists());
    }
    let suggested = inventory(changed.path(), store).unwrap();
    assert!(suggested.epoch > EPOCH);
    second.epoch = suggested.epoch;
    let next = assemble(&second, &fixture.out("second")).unwrap();
    let sw = |layout: &Path, layer: Digest| {
        untar(&blob(layout, &layer.to_string()))
            .into_iter()
            .find(|entry| entry.name == "app/dist/sw.js")
            .unwrap()
    };
    let old = sw(&fixture.out("first"), image.layer);
    let new = sw(&fixture.out("second"), next.layer);
    assert_eq!(old.data.len(), new.data.len());
    assert_ne!(old.data, new.data);
    assert!(new.mtime > old.mtime, "the validator must change");

    // An unreadable history refuses.
    put(
        store,
        &format!("repositories/{REPOSITORY}/{}", "ab".repeat(32)),
        b"",
    );
    assert_eq!(
        inventory(fixture.context.path(), store),
        Err(AssembleRefusal::Store)
    );
}

/// Review blocker 6: the runbook verifies the base manifest against its pin
/// before parsing it, validates every digest before naming a file after it,
/// verifies every blob, and pins the reference only after a successful
/// import.
#[test]
fn the_runbook_verifies_downloads_and_import_before_pinning() {
    let runbook = include_str!("../../../../../../docs/static-vm-acceptance.md");
    let section = &runbook[runbook
        .find("## Build and import the Calm Life image")
        .unwrap()
        ..runbook.find("## G3 Calm Life release draft").unwrap()];
    let at = |needle: &str| {
        section
            .find(needle)
            .unwrap_or_else(|| panic!("runbook lacks {needle:?}"))
    };
    assert!(at("-cnotmatch '^sha256:[0-9a-f]{64}$'") < at("Invoke-WebRequest $url"));
    assert!(at("(Get-FileHash $partial).Hash.ToLower() -ne $hex") < at("Move-Item"));
    assert!(at("Get-PinnedBlob \"$hub/manifests/$base\"") < at("ConvertFrom-Json"));
    assert!(at("--store $store") < at("registry-import"));
    assert!(at("--epoch $inventory.epoch") > 0);
    assert!(at("registry-import") < at("if ($LASTEXITCODE) { throw 'import' }"));
    assert!(at("if ($LASTEXITCODE) { throw 'import' }") < at("Pin `$image.reference`"));
    assert!(at("-Recurse -File -Force") > 0);
}

/// A scripted listener table in which this process holds exactly one
/// IPv4 loopback listener on every port. The registry binds
/// `127.0.0.1:0`, so the test never races other tests for a port.
struct Owned;

impl ListenerTable for Owned {
    fn listeners(&self) -> io::Result<Vec<ListenerRow>> {
        Ok((1..=u16::MAX)
            .map(|port| ListenerRow {
                address: std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
                pid: std::process::id(),
            })
            .collect())
    }
}

/// Enrolls the assembled layout in a store: the real `registry-import` on
/// the Windows VM host, the same tree elsewhere after the import's reader
/// accepted the layout.
fn enrolled(layout: &Path, manifest: Digest) -> tempfile::TempDir {
    let store = fixture_dir();
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        let imported =
            super::super::import_layout(store.path(), layout, REPOSITORY, manifest).unwrap();
        assert_eq!(imported.manifest, manifest);
        assert_eq!(imported.repository, REPOSITORY);
    }
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    {
        let source = store::SourceImage::read(layout, manifest).unwrap();
        let blobs = store.path().join("blobs/sha256");
        fs::create_dir_all(&blobs).unwrap();
        for (digest, _) in source.all_blobs() {
            fs::copy(
                layout.join("blobs/sha256").join(digest.hex()),
                blobs.join(digest.hex()),
            )
            .unwrap();
        }
        let images = store.path().join("repositories").join(REPOSITORY);
        fs::create_dir_all(&images).unwrap();
        fs::write(images.join(manifest.hex()), b"").unwrap();
    }
    store
}

/// The assembled layout is imported and then served by digest over the
/// registry's loopback endpoint. A guest pull through slirp is unverified
/// on real hardware.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_layout_is_imported_and_served_by_digest() {
    let fixture = Fixture::new();
    let layout = fixture.out("image");
    let image = assemble(&fixture.inputs(), &layout).unwrap();
    let store = enrolled(&layout, image.manifest);
    // The imported store is a valid history for the next assembly.
    assert_eq!(
        inventory(fixture.context.path(), store.path())
            .unwrap()
            .epoch,
        EPOCH
    );
    let images = HeldImages::hold(store.path()).unwrap();
    assert_eq!(images.images(), 1);
    let registry =
        HostRegistry::bind_with(0, images, Arc::new(Owned), Duration::from_mins(1)).unwrap();
    let port = registry.port();
    assert_ne!(port, 0);
    let base_url = format!("http://127.0.0.1:{port}/v2/{REPOSITORY}");
    let client = reqwest::Client::new();

    let response = client
        .get(format!("{base_url}/manifests/{}", image.manifest))
        .header("accept", MANIFEST_MEDIA)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["content-type"], MANIFEST_MEDIA);
    assert_eq!(
        response.headers()["docker-content-digest"],
        image.manifest.to_string()
    );
    let manifest_bytes = response.bytes().await.unwrap();
    assert_eq!(Digest::of(&manifest_bytes), image.manifest);
    let manifest: Value = serde_json::from_slice(&manifest_bytes).unwrap();
    let mut served = 0_u64;
    for descriptor in
        std::iter::once(&manifest["config"]).chain(manifest["layers"].as_array().unwrap())
    {
        let digest = descriptor["digest"].as_str().unwrap();
        let body = client
            .get(format!("{base_url}/blobs/{digest}"))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        assert_eq!(Digest::of(&body).to_string(), digest);
        assert_eq!(body.len() as u64, descriptor["size"].as_u64().unwrap());
        served += body.len() as u64;
    }
    assert_eq!(served + manifest_bytes.len() as u64, image.bytes);
    drop(registry);
}

/// The printed reference is the one the PR 3 release guard admits for the
/// enrolled port, and only for that port.
#[test]
fn the_reference_passes_the_release_guard_for_its_port() {
    let fixture = Fixture::new();
    let image = assemble(&fixture.inputs(), &fixture.out("image")).unwrap();
    assert_eq!(
        image.reference,
        format!("10.0.2.2:{PORT}/calm-life@{}", image.manifest)
    );
    assert_eq!(
        compose_registry::admit(&image.reference, Some(PORT)),
        Ok(())
    );
    assert!(compose_registry::admit(&image.reference, Some(PORT + 1)).is_err());
    assert!(compose_registry::admit(&image.reference, None).is_err());
    let release: crate::vm::compose::ReleaseInput = serde_json::from_value(json!({
        "vm_id": "11".repeat(16),
        "release_id": "22".repeat(16),
        "manifest": {
            "schema": arx_guest::compose::MANIFEST_SCHEMA,
            "project_id": "calm-life",
            "volumes": [{"name": "data", "uid": 1000, "gid": 1000}],
            "secrets": [],
            "services": [{
                "name": "calm-life",
                "image": image.reference,
                "platform": arx_guest::compose::PLATFORM,
                "uid": 1000, "gid": 1000,
                "http_port": 8080, "health_path": "/api/health",
                "read_only_rootfs": true,
                "environment": [], "secrets": [],
                "mounts": [{"volume": "data", "target": "/data", "read_only": false}],
                "limits": {"cpu_millis": 250, "memory_mib": 256, "pids": 64}
            }],
        },
    }))
    .unwrap();
    let enrolled = release.enroll_for(Some(PORT)).unwrap();
    assert_eq!(enrolled.project.images(), [image.reference]);
}

/// The command line round-trips on the Windows VM host and refuses
/// elsewhere.
#[test]
fn the_command_line_assembles_with_explicit_pins() {
    let fixture = Fixture::new();
    let out = fixture.out("cli");
    let os = |text: &str| OsString::from(text);
    let pinned = inventory(fixture.context.path(), fixture.store.path()).unwrap();
    assert_eq!(pinned.files, 10);
    assert_eq!(calm_life_image_cli(&[]), 2);
    assert_eq!(calm_life_image_cli(&[os("inventory")]), 2);
    let inventory_args = [
        os("inventory"),
        os("--context"),
        fixture.context.path().into(),
        os("--store"),
        fixture.store.path().into(),
    ];
    let mut args = vec![
        os("assemble"),
        os("--base"),
        fixture.base.dir.path().into(),
        os("--base-manifest"),
        os(&fixture.base.manifest.to_string()),
        os("--context"),
        fixture.context.path().into(),
        os("--context-inventory"),
        os(&pinned.digest.to_string()),
        os("--epoch"),
        os(&EPOCH.to_string()),
        os("--port"),
        os(&PORT.to_string()),
        os("--store"),
        fixture.store.path().into(),
        os("--out"),
        out.clone().into(),
    ];
    // A repeated, unknown or malformed flag is a usage error.
    let mut repeated = args.clone();
    repeated[3] = os("--base");
    assert_eq!(calm_life_image_cli(&repeated), 2);
    let mut padded_port = args.clone();
    padded_port[12] = os("05000");
    assert_eq!(calm_life_image_cli(&padded_port), 2);
    let mut upper = args.clone();
    upper[4] = os(&fixture.base.manifest.to_string().to_uppercase());
    assert_eq!(calm_life_image_cli(&upper), 2);
    assert!(!out.exists());
    if cfg!(all(windows, target_arch = "x86_64")) {
        assert_eq!(calm_life_image_cli(&inventory_args), 0);
        assert_eq!(calm_life_image_cli(&args), 0);
        assert!(out.join("index.json").is_file());
        // A second run refuses the existing output.
        assert_eq!(calm_life_image_cli(&args), 1);
    } else {
        assert_eq!(calm_life_image_cli(&inventory_args), 1);
        assert_eq!(calm_life_image_cli(&args), 1);
        assert!(!out.exists());
    }
    args.truncate(13);
    assert_eq!(calm_life_image_cli(&args), 2);
}

/// One raw tar header with any type, name, link and magic, and its
/// checksum.
fn raw_header(name: &str, kind: u8, size: u64, link: &str, magic: [u8; 8]) -> [u8; 512] {
    let mut block = [0_u8; 512];
    block[..name.len()].copy_from_slice(name.as_bytes());
    block[100..108].copy_from_slice(b"0000644\0");
    block[108..116].copy_from_slice(b"0000000\0");
    block[116..124].copy_from_slice(b"0000000\0");
    block[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
    block[136..148].copy_from_slice(b"00000000001\0");
    block[156] = kind;
    block[157..157 + link.len()].copy_from_slice(link.as_bytes());
    block[257..265].copy_from_slice(&magic);
    block[148..156].fill(b' ');
    let sum: u64 = block.iter().map(|byte| u64::from(*byte)).sum();
    block[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    block
}

const USTAR: [u8; 8] = *b"ustar\x0000";
const GNU: [u8; 8] = *b"ustar  \0";

/// One tar entry with its data padded to a block.
fn entry(header: &[u8; 512], data: &[u8]) -> Vec<u8> {
    let mut bytes = header.to_vec();
    bytes.extend_from_slice(data);
    bytes.resize(512 + data.len().next_multiple_of(512), 0);
    bytes
}

/// A PAX extended record setting the next entry's `path`.
fn pax_path(path: &str) -> Vec<u8> {
    let body = format!(" path={path}\n");
    let mut length = body.len() + 1;
    while format!("{length}{body}").len() != length {
        length += 1;
    }
    let record = format!("{length}{body}");
    entry(
        &raw_header("PaxHeaders/x", b'x', record.len() as u64, "", USTAR),
        record.as_bytes(),
    )
}

/// A label, an archive's entries and its end.
type Case = (&'static str, Vec<Vec<u8>>, Vec<u8>);

fn checked_tar(parts: &[Vec<u8>], end: &[u8]) -> Result<(), AssembleRefusal> {
    let mut check = tar_check::TarCheck::new();
    for part in parts {
        check.write_all(part).unwrap();
    }
    check.write_all(end).unwrap();
    check.finish()
}

/// Re-review blocker 4: a base layer's uncompressed bytes must be a tar
/// archive Docker can apply, whatever its digests say.
#[test]
fn base_layers_must_be_well_formed_tar_archives() {
    let long = format!("usr/lib/{}/libnode.so", "x".repeat(120));
    let valid = vec![
        entry(&raw_header("./", b'5', 0, "", USTAR), b""),
        entry(&raw_header("usr/", b'5', 0, "", USTAR), b""),
        entry(&raw_header("usr/bin/node", b'0', 5, "", USTAR), b"node\n"),
        pax_path(&long),
        entry(&raw_header("ignored", b'0', 3, "", USTAR), b"so\n"),
        entry(
            &raw_header("././@LongLink", b'L', 13, "", GNU),
            b"usr/bin/npm2\0",
        ),
        entry(&raw_header("ignored", b'0', 0, "", GNU), b""),
        entry(
            &raw_header("usr/bin/npm", b'2', 0, "/usr/lib/npm/cli.js", USTAR),
            b"",
        ),
        entry(
            &raw_header("usr/bin/nodejs", b'1', 0, "usr/bin/node", USTAR),
            b"",
        ),
        entry(&raw_header("dev/null", b'3', 0, "", USTAR), b""),
        entry(&raw_header("run/fifo", b'6', 0, "", USTAR), b""),
        entry(&raw_header("etc/.wh.motd", b'0', 0, "", USTAR), b""),
    ];
    let end = [0_u8; 512 * 4];
    assert_eq!(checked_tar(&valid, &end), Ok(()));

    let mut bad_checksum = raw_header("etc/hosts", b'0', 0, "", USTAR);
    bad_checksum[0] = b'E';
    let cases: Vec<Case> = vec![
        ("not a tar", vec![vec![b'A'; 1024]], end.to_vec()),
        (
            "bad checksum",
            vec![entry(&bad_checksum, b"")],
            end.to_vec(),
        ),
        (
            "no magic",
            vec![entry(&raw_header("etc/hosts", b'0', 0, "", [0; 8]), b"")],
            end.to_vec(),
        ),
        (
            "parent component",
            vec![entry(&raw_header("../etc/passwd", b'0', 0, "", USTAR), b"")],
            end.to_vec(),
        ),
        (
            "absolute name",
            vec![entry(&raw_header("/etc/passwd", b'0', 0, "", USTAR), b"")],
            end.to_vec(),
        ),
        (
            "hard link escaping the root",
            vec![entry(
                &raw_header("etc/shadow", b'1', 0, "../shadow", USTAR),
                b"",
            )],
            end.to_vec(),
        ),
        (
            "sparse entry",
            vec![entry(&raw_header("var/sparse", b'S', 0, "", USTAR), b"")],
            end.to_vec(),
        ),
        (
            "data on a symlink",
            vec![entry(
                &raw_header("usr/bin/npm", b'2', 4, "npm2", USTAR),
                b"data",
            )],
            end.to_vec(),
        ),
        (
            "truncated data",
            vec![raw_header("usr/bin/node", b'0', 4096, "", USTAR).to_vec()],
            Vec::new(),
        ),
        ("one end block", valid.clone(), vec![0; 512]),
        ("no end marker", valid.clone(), Vec::new()),
        (
            "trailing garbage",
            valid.clone(),
            [&end[..], b"garbage"].concat(),
        ),
        ("dangling PAX record", vec![pax_path("usr/a")], end.to_vec()),
    ];
    for (label, parts, end) in cases {
        assert_eq!(
            checked_tar(&parts, &end),
            Err(AssembleRefusal::BaseImage),
            "{label}"
        );
    }
}

/// Re-review blocker 4, end to end: digests and `DiffID`s that match bytes
/// which are no tar archive are refused before any output file remains.
#[test]
fn matching_digests_over_malformed_tar_are_refused() {
    let garbage = vec![b'A'; 2048];
    for (bytes, media) in [
        (garbage.clone(), LAYER_MEDIA[0]),
        (gzip(&garbage), LAYER_MEDIA[1]),
    ] {
        let fixture = Fixture::with(base_from(
            &BaseLayerFixture {
                bytes,
                media,
                diff_id: Digest::of(&garbage),
            },
            |_| {},
            |_| {},
        ));
        let out = fixture.out("garbage");
        assert_eq!(
            assemble(&fixture.inputs(), &out),
            Err(AssembleRefusal::BaseImage),
            "{media}"
        );
        assert!(no_files(&out));
    }
}

/// Re-review blocker 3: a hard link would let a held name alias a file
/// outside the held tree, so every context, base and store input must be
/// its file's only name.
#[test]
fn hard_linked_inputs_are_refused() {
    let fixture = Fixture::new();
    let outside = fixture_dir();
    put(outside.path(), "secret.js", b"outside the context\n");

    let context = fixture_dir();
    copy_tree(fixture.context.path(), context.path());
    fs::hard_link(
        outside.path().join("secret.js"),
        context.path().join("dist/alias.js"),
    )
    .unwrap();
    assert_eq!(
        inventory(context.path(), fixture.store.path()),
        Err(AssembleRefusal::Path)
    );

    let base_layer = fixture
        .base
        .dir
        .path()
        .join("blobs/sha256")
        .join(fixture.base.layer.hex());
    let alias = outside.path().join("layer-alias");
    fs::hard_link(&base_layer, &alias).unwrap();
    let out = fixture.out("base-link");
    assert_eq!(
        assemble(&fixture.inputs(), &out),
        Err(AssembleRefusal::Path)
    );
    assert!(!out.exists());
    fs::remove_file(&alias).unwrap();

    let image = assemble(&fixture.inputs(), &fixture.out("first")).unwrap();
    record(fixture.store.path(), &fixture.out("first"), image.manifest);
    let manifest = fixture
        .store
        .path()
        .join("blobs/sha256")
        .join(image.manifest.hex());
    fs::hard_link(&manifest, outside.path().join("manifest-alias")).unwrap();
    assert_eq!(
        inventory(fixture.context.path(), fixture.store.path()),
        Err(AssembleRefusal::Store)
    );
}

/// Re-review blocker 2: two creators racing for one output name never both
/// win. The output is created with one create-only open and held from
/// creation, never adopted.
#[test]
fn competing_creators_never_share_an_output() {
    let parent = fixture_dir();
    for round in 0..64 {
        let name = format!("out-{round}");
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let winners: Vec<bool> = (0..2)
            .map(|_| {
                let barrier = barrier.clone();
                let parent = parent.path().to_path_buf();
                let name = name.clone();
                std::thread::spawn(move || {
                    let held = held::HeldDir::open(&parent).unwrap();
                    barrier.wait();
                    held.create_child(&name).is_ok()
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect();
        assert_eq!(
            winners.iter().filter(|won| **won).count(),
            1,
            "round {round}"
        );
    }
    // An existing directory, empty or not, is never adopted.
    fs::create_dir(parent.path().join("empty")).unwrap();
    let held = held::HeldDir::open(parent.path()).unwrap();
    assert!(held.create_child("empty").is_err());
}

/// Re-review blocker 5: two prepared layouts with different inventories
/// cannot both publish one epoch. The import checks the history under its
/// lock, immediately before it writes.
#[test]
fn imports_never_publish_one_epoch_twice() {
    let fixture = Fixture::new();
    let changed = fixture_dir();
    copy_tree(fixture.context.path(), changed.path());
    put(
        changed.path(),
        "dist/sw.js",
        b"const CACHE = 'calm-life-2';\n",
    );
    // Both are assembled against the same empty store with the same epoch.
    let first = assemble(&fixture.inputs(), &fixture.out("first")).unwrap();
    let second = assemble(&fixture.inputs_for(changed.path()), &fixture.out("second")).unwrap();
    let manifest =
        |name: &str, image: &Assembled| blob(&fixture.out(name), &image.manifest.to_string());
    let store = fixture.store.path();

    assert_eq!(admit_import(store, &manifest("first", &first)), Ok(()));
    record(store, &fixture.out("first"), first.manifest);
    assert_eq!(
        admit_import(store, &manifest("second", &second)),
        Err(StoreRefusal::History)
    );
    // Re-importing the enrolled image stays idempotent.
    assert_eq!(admit_import(store, &manifest("first", &first)), Ok(()));
    // A manifest without a recorded inventory is refused under calm-life.
    let foreign = br#"{"schemaVersion":2}"#;
    assert_eq!(admit_import(store, foreign), Err(StoreRefusal::History));

    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        let registry = fixture_dir();
        let import = |name: &str, image: &Assembled| {
            super::super::import_layout(
                registry.path(),
                &fixture.out(name),
                REPOSITORY,
                image.manifest,
            )
        };
        assert!(import("first", &first).is_ok());
        assert_eq!(import("second", &second), Err(StoreRefusal::History));
        assert!(import("first", &first).is_ok());
    }
}

/// Re-review blocker 6: the history fails closed. It survives the loss of
/// the membership tree, refuses non-empty markers, markers without a Calm
/// Life manifest, malformed manifests that claim a record and inconsistent
/// histories, and only an empty store is a first build.
#[test]
fn missing_or_corrupt_history_fails_closed() {
    let fixture = Fixture::new();
    let store = fixture.store.path();
    let image = assemble(&fixture.inputs(), &fixture.out("first")).unwrap();
    record(store, &fixture.out("first"), image.manifest);
    let changed = fixture_dir();
    copy_tree(fixture.context.path(), changed.path());
    put(
        changed.path(),
        "dist/sw.js",
        b"const CACHE = 'calm-life-2';\n",
    );
    let stale = Inputs {
        epoch: EPOCH,
        ..fixture.inputs_for(changed.path())
    };

    // Losing the membership tree does not reset the epoch floor.
    fs::remove_dir_all(store.join("repositories")).unwrap();
    assert_eq!(
        assemble(&stale, &fixture.out("stale")),
        Err(AssembleRefusal::Epoch)
    );
    assert!(inventory(changed.path(), store).unwrap().epoch > EPOCH);

    let marker = store.join(format!(
        "repositories/{REPOSITORY}/{}",
        image.manifest.hex()
    ));
    put(
        store,
        &format!("repositories/{REPOSITORY}/{}", image.manifest.hex()),
        b"x",
    );
    assert_eq!(
        inventory(fixture.context.path(), store),
        Err(AssembleRefusal::Store),
        "non-empty marker"
    );
    fs::write(&marker, b"").unwrap();
    assert!(inventory(fixture.context.path(), store).is_ok());

    // A marker whose manifest records no Calm Life build.
    let other = br#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json"}"#;
    let other_digest = Digest::of(other);
    put(
        store,
        &format!("blobs/sha256/{}", other_digest.hex()),
        other,
    );
    put(
        store,
        &format!("repositories/{REPOSITORY}/{}", other_digest.hex()),
        b"",
    );
    assert_eq!(
        inventory(fixture.context.path(), store),
        Err(AssembleRefusal::Store),
        "foreign marker"
    );
    fs::remove_file(store.join(format!("repositories/{REPOSITORY}/{}", other_digest.hex())))
        .unwrap();

    // A blob that claims a record but is no valid OCI image manifest.
    let claim = serde_json::to_vec(&json!({
        "mediaType": MANIFEST_MEDIA,
        "annotations": {
            INVENTORY_ANNOTATION: Digest::of(b"x").to_string(),
            CREATED_ANNOTATION: CREATED,
        },
    }))
    .unwrap();
    let claim_path = store.join(format!("blobs/sha256/{}", Digest::of(&claim).hex()));
    fs::write(&claim_path, &claim).unwrap();
    assert_eq!(
        inventory(fixture.context.path(), store),
        Err(AssembleRefusal::Store),
        "malformed claim"
    );
    fs::remove_file(&claim_path).unwrap();

    // Two inventories recorded at one epoch are an inconsistent history.
    let vanished = fixture_dir().path().to_path_buf();
    let second = assemble(
        &Inputs {
            store: vanished,
            ..fixture.inputs_for(changed.path())
        },
        &fixture.out("conflict"),
    );
    assert_eq!(second, Err(AssembleRefusal::Store), "a store that vanished");
    let empty = fixture_dir();
    let conflicting = assemble(
        &Inputs {
            store: empty.path().to_path_buf(),
            ..fixture.inputs_for(changed.path())
        },
        &fixture.out("conflict"),
    )
    .unwrap();
    record(store, &fixture.out("conflict"), conflicting.manifest);
    assert_eq!(
        inventory(fixture.context.path(), store),
        Err(AssembleRefusal::Store),
        "conflicting epochs"
    );
}

/// Re-review blocker 7: the output may not lie inside the registry store,
/// the context or the base, so it can never invalidate the store.
#[test]
fn the_output_never_lies_inside_an_input() {
    let fixture = Fixture::new();
    let image = assemble(&fixture.inputs(), &fixture.out("first")).unwrap();
    record(fixture.store.path(), &fixture.out("first"), image.manifest);
    let before = tree(fixture.store.path());
    let membership = fixture.store.path().join("repositories").join(REPOSITORY);
    for out in [
        membership.join("layout"),
        fixture.store.path().join("layout"),
        fixture.store.path().join("blobs/sha256/layout"),
        fixture.context.path().join("dist/layout"),
        fixture.base.dir.path().join("blobs/layout"),
    ] {
        assert_eq!(
            assemble(&fixture.inputs(), &out),
            Err(AssembleRefusal::Output),
            "{}",
            out.display()
        );
        assert!(!out.exists(), "{}", out.display());
    }
    assert_eq!(tree(fixture.store.path()), before);
    assert!(inventory(fixture.context.path(), fixture.store.path()).is_ok());
}
