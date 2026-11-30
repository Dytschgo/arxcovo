use super::super::{HeldImages, HostRegistry, ListenerRow, ListenerTable};
use super::*;
use std::{net::Ipv4Addr, sync::Arc, time::Duration};

const PORT: u16 = 5000;
const EPOCH: u64 = 1_795_000_000;

/// The manifest digest of the fixture image. Every platform must produce
/// exactly these bytes: no host path, mtime, user or build time enters them.
const GOLDEN_MANIFEST: &str =
    "sha256:5814801a7e5bbd7c7ba515b230429d70ebbabde1f3148e0ab72561403f745411";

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

/// A base image directory: `blobs/sha256` with one layer, a node-like
/// config and the manifest naming both.
struct BaseFixture {
    dir: tempfile::TempDir,
    manifest: Digest,
    config: Digest,
    layer: Digest,
}

fn base_with(config: impl FnOnce(&mut Value), manifest: impl FnOnce(&mut Value)) -> BaseFixture {
    let dir = fixture_dir();
    let blobs = dir.path().join("blobs/sha256");
    fs::create_dir_all(&blobs).unwrap();
    let write = |bytes: &[u8]| {
        let digest = Digest::of(bytes);
        fs::write(blobs.join(digest.hex()), bytes).unwrap();
        digest
    };
    let layer_bytes: Vec<u8> = (0..70_000_u32)
        .map(|i| u8::try_from(i * 7 % 253).unwrap())
        .collect();
    let layer = write(&layer_bytes);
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
        "rootfs": {"type": "layers", "diff_ids": [format!("sha256:{}", "ab".repeat(32))]},
    });
    config(&mut config_value);
    let config_bytes = canonical(&config_value).unwrap();
    let config = write(&config_bytes);
    let mut manifest_value = json!({
        "schemaVersion": 2,
        "mediaType": MANIFEST_MEDIA,
        "config": descriptor(CONFIG_MEDIA, config, config_bytes.len() as u64),
        "layers": [descriptor(LAYER_MEDIA[1], layer, layer_bytes.len() as u64)],
        "annotations": {"org.opencontainers.image.version": "24-alpine"},
    });
    manifest(&mut manifest_value);
    // Canonical bytes, so the golden digest is independent of map order.
    let manifest = write(&canonical(&manifest_value).unwrap());
    BaseFixture {
        dir,
        manifest,
        config,
        layer,
    }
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

fn inputs(base: &BaseFixture, context: &Path) -> Inputs {
    Inputs {
        base: base.dir.path().to_path_buf(),
        base_manifest: base.manifest,
        context: context.to_path_buf(),
        context_inventory: inventory(context).unwrap().digest,
        epoch: EPOCH,
        port: PORT,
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
    let base = base();
    let context = context();
    let inputs = inputs(&base, context.path());
    let outputs = fixture_dir();
    let first = assemble(&inputs, &outputs.path().join("first")).unwrap();
    let second = assemble(&inputs, &outputs.path().join("second")).unwrap();
    assert_eq!(first, second);
    let first_tree = tree(&outputs.path().join("first"));
    assert_eq!(first_tree, tree(&outputs.path().join("second")));

    // A copy of the context elsewhere, with every mtime moved, still pins
    // and assembles to the same bytes.
    let moved = fixture_dir();
    copy_tree(context.path(), moved.path());
    for (name, _) in tree(moved.path()) {
        fs::File::options()
            .write(true)
            .open(moved.path().join(&name))
            .unwrap()
            .set_modified(std::time::UNIX_EPOCH + Duration::from_secs(1_000_000))
            .unwrap();
    }
    assert_eq!(
        inventory(moved.path()).unwrap().digest,
        inputs.context_inventory
    );
    let third = assemble(
        &Inputs {
            context: moved.path().to_path_buf(),
            ..inputs.clone()
        },
        &outputs.path().join("third"),
    )
    .unwrap();
    assert_eq!(third, first);
    assert_eq!(tree(&outputs.path().join("third")), first_tree);

    // The port enters only the reference, never the image bytes.
    let other_port = assemble(
        &Inputs {
            port: 5001,
            ..inputs.clone()
        },
        &outputs.path().join("port"),
    )
    .unwrap();
    assert_eq!(other_port.manifest, first.manifest);
    assert_eq!(tree(&outputs.path().join("port")), first_tree);

    // The epoch is a pin: another epoch is another image.
    let later = assemble(
        &Inputs {
            epoch: EPOCH + 1,
            ..inputs.clone()
        },
        &outputs.path().join("later"),
    )
    .unwrap();
    assert_ne!(later.manifest, first.manifest);
    assert_ne!(later.layer, first.layer);

    assert_eq!(first.manifest.to_string(), GOLDEN_MANIFEST);
}

/// The manifest and config are the Calm Life Dockerfile's image.
#[test]
fn the_config_is_the_dockerfile_config() {
    let base = base();
    let context = context();
    let outputs = fixture_dir();
    let layout = outputs.path().join("image");
    let image = assemble(&inputs(&base, context.path()), &layout).unwrap();

    let index: Value =
        serde_json::from_slice(&fs::read(layout.join("index.json")).unwrap()).unwrap();
    assert_eq!(index["manifests"].as_array().unwrap().len(), 1);
    assert_eq!(index["manifests"][0]["digest"], image.manifest.to_string());
    let manifest = json_blob(&layout, &image.manifest.to_string());
    assert_eq!(manifest["mediaType"], MANIFEST_MEDIA);
    assert_eq!(
        manifest["annotations"]["org.opencontainers.image.base.digest"],
        base.manifest.to_string()
    );
    let layers = manifest["layers"].as_array().unwrap();
    assert_eq!(layers.len(), 2);
    assert_eq!(layers[0]["digest"], base.layer.to_string());
    assert_eq!(layers[0]["mediaType"], LAYER_MEDIA[1]);
    assert_eq!(layers[1]["digest"], image.layer.to_string());
    assert_eq!(layers[1]["mediaType"], LAYER_MEDIA[0]);
    assert_ne!(manifest["config"]["digest"], base.config.to_string());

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
    assert_eq!(config["created"], "2026-11-18T11:06:40Z");
    assert_eq!(config["architecture"], "amd64");
    assert_eq!(config["os"], "linux");
    let diff_ids = config["rootfs"]["diff_ids"].as_array().unwrap();
    assert_eq!(diff_ids.len(), 2);
    assert_eq!(diff_ids[1], image.layer.to_string());
    assert_eq!(config["history"].as_array().unwrap().len(), 2);
    assert_eq!(config["history"][1]["created"], "2026-11-18T11:06:40Z");
}

/// The app layer holds exactly the Dockerfile's copied paths with fixed
/// modes, owners and mtimes, and `/data` owned by `node`.
#[test]
fn the_layer_is_the_dockerfile_filesystem() {
    let base = base();
    let context = context();
    let outputs = fixture_dir();
    let layout = outputs.path().join("image");
    let image = assemble(&inputs(&base, context.path()), &layout).unwrap();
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
        let source = context
            .path()
            .join(entry.name.strip_prefix("app/").unwrap());
        assert_eq!(entry.data, fs::read(source).unwrap(), "{}", entry.name);
    }
}

/// Every pin is checked, and a refusal leaves no output behind.
#[test]
fn pin_mismatches_refuse_and_leave_nothing() {
    let base = base();
    let context = context();
    let good = inputs(&base, context.path());
    let outputs = fixture_dir();
    let refused = |inputs: &Inputs, expected: AssembleRefusal| {
        let out = outputs.path().join("out");
        assert_eq!(assemble(inputs, &out), Err(expected));
        assert!(!out.exists(), "{expected:?} left output");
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
    copy_tree(context.path(), changed.path());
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
    copy_tree(context.path(), added.path());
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
        inventory(added.path()).unwrap().digest,
        good.context_inventory
    );

    // A base layer or config whose bytes no longer match the pinned manifest.
    let layer_path = base.dir.path().join("blobs/sha256").join(base.layer.hex());
    let original = fs::read(&layer_path).unwrap();
    let mut tampered = original.clone();
    tampered[1000] ^= 1;
    fs::write(&layer_path, &tampered).unwrap();
    refused(&good, AssembleRefusal::Digest);
    fs::write(&layer_path, &original[..100]).unwrap();
    refused(&good, AssembleRefusal::Digest);
    fs::remove_file(&layer_path).unwrap();
    refused(&good, AssembleRefusal::Digest);
    fs::write(&layer_path, &original).unwrap();
    let config_path = base.dir.path().join("blobs/sha256").join(base.config.hex());
    let config = fs::read(&config_path).unwrap();
    let mut tampered = config.clone();
    tampered[2] ^= 1;
    fs::write(&config_path, &tampered).unwrap();
    refused(&good, AssembleRefusal::Digest);
    fs::write(&config_path, &config).unwrap();
    assert!(assemble(&good, &outputs.path().join("restored")).is_ok());
}

/// The base must be one linux/amd64 OCI image manifest with plain OCI
/// layers and consistent diff IDs.
#[test]
fn foreign_bases_are_refused() {
    let context = context();
    let outputs = fixture_dir();
    let cases: [(&str, BaseFixture); 7] = [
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
    ];
    for (label, base) in &cases {
        let out = outputs.path().join("out");
        assert_eq!(
            assemble(&inputs(base, context.path()), &out),
            Err(AssembleRefusal::BaseImage),
            "{label}"
        );
        assert!(!out.exists(), "{label}");
    }
}

/// Unsafe paths and incomplete builds refuse before any output is
/// published.
#[test]
fn unsafe_paths_and_incomplete_builds_fail_closed() {
    let base = base();
    let context = context();
    let good = inputs(&base, context.path());
    let outputs = fixture_dir();
    let out = outputs.path().join("out");

    for missing in ["dist/sw.js", "dist/cinematics/intro.mp4", "package.json"] {
        let incomplete = fixture_dir();
        copy_tree(context.path(), incomplete.path());
        fs::remove_file(incomplete.path().join(missing)).unwrap();
        assert_eq!(
            inventory(incomplete.path()),
            Err(AssembleRefusal::Context),
            "{missing}"
        );
    }

    // A name that does not fit the ustar name and prefix fields.
    let long = fixture_dir();
    copy_tree(context.path(), long.path());
    put(long.path(), &format!("dist/{}.js", "x".repeat(101)), b"");
    let long_inputs = Inputs {
        context: long.path().to_path_buf(),
        context_inventory: inventory(long.path()).unwrap().digest,
        ..good.clone()
    };
    assert_eq!(assemble(&long_inputs, &out), Err(AssembleRefusal::Path));
    assert!(!out.exists());

    // A link inside a copied tree is refused, never followed.
    let linked = fixture_dir();
    copy_tree(context.path(), linked.path());
    let elsewhere = fixture_dir();
    put(elsewhere.path(), "secret.txt", b"outside the context\n");
    #[cfg(unix)]
    std::os::unix::fs::symlink(elsewhere.path(), linked.path().join("dist/linked")).unwrap();
    #[cfg(all(windows, target_arch = "x86_64"))]
    crate::vm::windows::fixture_junction(
        linked.path().join("dist/linked").to_str().unwrap(),
        elsewhere
            .path()
            .to_str()
            .unwrap()
            .strip_prefix(r"\\?\")
            .unwrap_or(elsewhere.path().to_str().unwrap()),
    );
    #[cfg(any(unix, all(windows, target_arch = "x86_64")))]
    {
        assert_eq!(inventory(linked.path()), Err(AssembleRefusal::Path));
        assert_eq!(
            assemble(
                &Inputs {
                    context: linked.path().to_path_buf(),
                    ..good.clone()
                },
                &out
            ),
            Err(AssembleRefusal::Path)
        );
        assert!(!out.exists());
    }
    #[cfg(unix)]
    {
        let control = fixture_dir();
        copy_tree(context.path(), control.path());
        put(control.path(), "dist/bad\nname.js", b"");
        assert_eq!(inventory(control.path()), Err(AssembleRefusal::Path));
    }

    // Relative paths are refused.
    assert_eq!(
        inventory(Path::new("relative/context")),
        Err(AssembleRefusal::Path)
    );
}

/// Arguments outside their ranges, the store limits and an existing output
/// refuse before any output is published.
#[test]
fn arguments_and_oversize_fail_closed() {
    let base = base();
    let context = context();
    let good = inputs(&base, context.path());
    let outputs = fixture_dir();
    let out = outputs.path().join("out");

    for (port, epoch) in [
        (443, EPOCH),
        (49_152, EPOCH),
        (PORT, 0),
        (PORT, MAX_EPOCH + 1),
    ] {
        assert_eq!(
            assemble(
                &Inputs {
                    epoch,
                    port,
                    ..good.clone()
                },
                &out
            ),
            Err(AssembleRefusal::Argument)
        );
    }

    // The store limits, scaled down: a layer over the blob limit, an image
    // over the image limit and too many files all refuse before writing.
    let layer_bytes = 150_000;
    for caps in [
        Caps {
            blob: layer_bytes,
            ..Caps::STORE
        },
        Caps {
            image: 200_000,
            ..Caps::STORE
        },
        Caps {
            files: 5,
            ..Caps::STORE
        },
    ] {
        assert_eq!(
            assemble_with(&good, &out, caps),
            Err(AssembleRefusal::Bounds),
            "{caps:?}"
        );
        assert!(!out.exists());
    }

    // An existing output is never reused or overwritten.
    fs::create_dir(&out).unwrap();
    put(&out, "keep.txt", b"owner file\n");
    assert_eq!(assemble(&good, &out), Err(AssembleRefusal::Output));
    assert_eq!(fs::read(out.join("keep.txt")).unwrap(), b"owner file\n");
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
    let base = base();
    let context = context();
    let outputs = fixture_dir();
    let layout = outputs.path().join("image");
    let image = assemble(&inputs(&base, context.path()), &layout).unwrap();
    let store = enrolled(&layout, image.manifest);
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
    let base = base();
    let context = context();
    let outputs = fixture_dir();
    let image = assemble(
        &inputs(&base, context.path()),
        &outputs.path().join("image"),
    )
    .unwrap();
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

/// The command line round-trips: inventory, then assemble with that pin.
#[test]
fn the_command_line_assembles_with_explicit_pins() {
    let base = base();
    let context = context();
    let outputs = fixture_dir();
    let out = outputs.path().join("cli");
    let os = |text: &str| OsString::from(text);
    assert_eq!(calm_life_image_cli(&[]), 2);
    assert_eq!(calm_life_image_cli(&[os("inventory")]), 2);
    assert_eq!(
        calm_life_image_cli(&[os("inventory"), os("--context"), context.path().into()]),
        0
    );
    let pinned = inventory(context.path()).unwrap();
    assert_eq!(pinned.files, 10);
    let mut args = vec![
        os("assemble"),
        os("--base"),
        base.dir.path().into(),
        os("--base-manifest"),
        os(&base.manifest.to_string()),
        os("--context"),
        context.path().into(),
        os("--context-inventory"),
        os(&pinned.digest.to_string()),
        os("--epoch"),
        os(&EPOCH.to_string()),
        os("--port"),
        os(&PORT.to_string()),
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
    upper[4] = os(&base.manifest.to_string().to_uppercase());
    assert_eq!(calm_life_image_cli(&upper), 2);
    assert!(!out.exists());
    assert_eq!(calm_life_image_cli(&args), 0);
    assert!(out.join("index.json").is_file());
    // A second run refuses the existing output.
    assert_eq!(calm_life_image_cli(&args), 1);
    args.truncate(13);
    assert_eq!(calm_life_image_cli(&args), 2);
}
