//! Base images that the owner has pinned by name, and the list of them that a
//! caller chooses from. The part about the static VM's own disk is in
//! `static_tests.rs`.
use super::{
    Caps, IMAGE_SHA256,
    config::{self, MAX_TOOLS, Settings},
    host::{DISK_BYTES, GIB, Host},
    image::{Images, virtual_bytes},
    launcher,
    tests::{Setup, call, os, plenty, real, with_fake_qemu, write},
    tools,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

/// The start of a qcow2 image, which is all that is looked at here.
pub(super) fn qcow2(virtual_bytes: u64) -> Vec<u8> {
    let mut image = super::scratch::empty_overlay(DISK_BYTES);
    image[24..32].copy_from_slice(&virtual_bytes.to_be_bytes());
    image
}

/// Write `bytes` as an image and pin it under `name`. Returns its digest.
pub(super) fn pin(setup: &mut Setup, name: &str, bytes: &[u8]) -> String {
    let path = real(setup.root.path()).join(format!("{name}.qcow2"));
    write(&path, bytes, 0o600);
    let sha256 = hex::encode(Sha256::digest(bytes));
    setup.value["simple_vm_mode"]["images"][name] = json!({"path": path, "sha256": sha256});
    sha256
}

/// As a start of `arxd`. A process that another test is starting right now can
/// hold a copy of the last one's lock for a moment.
pub(super) fn take(setup: &Setup) -> Result<Arc<Host>, String> {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        match Host::take(&setup.state(), setup.settings(), |_| Ok(plenty())) {
            Ok(host) => return Ok(host),
            Err(error)
                if error.to_string().contains("another arxd") && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(error) => return Err(format!("{error:#}")),
        }
    }
}

fn refused(setup: &Setup) -> String {
    let refused = take(setup).err().expect("refused");
    // Neither a disk nor a directory for one was made.
    assert!(!setup.state().join("vms").exists() && !setup.state().join("static").exists());
    refused
}

/// No spelling of the directory that every fixture's files are in.
fn assert_no_path(setup: &Setup, text: &str) {
    let root = setup.root.path().file_name().unwrap().to_str().unwrap();
    assert!(!text.contains(root) && !text.contains(".qcow2"), "{text}");
}

#[test]
fn without_images_nothing_is_different() {
    let setup = Setup::new();
    let settings = setup.settings();
    assert!(settings.images.is_empty() && config::check_images(&settings).is_ok());
    let images = Images::open(&settings).unwrap();
    let default = images.named(None).unwrap();
    assert_eq!(
        (&default.path, default.sha256.as_str(), &default.name),
        (&settings.image, IMAGE_SHA256, &None)
    );
    // The default image is still checked, and by its own digest alone.
    let error = Host::open(&setup.state(), settings).err().unwrap();
    assert!(error.to_string().contains("not the pinned Ubuntu image"));

    with_fake_qemu(&setup);
    let host = take(&setup).unwrap();
    let none = call(&host, tools::STATUS, &json!({})).unwrap();
    assert_eq!(none, json!({"state": "none"}));
    let created = call(&host, tools::CREATE, &json!({"image": null})).unwrap();
    assert!(created.get("image").is_none(), "{created}");
    let unknown = call(&host, tools::CREATE, &json!({"image": "other"})).unwrap_err();
    assert!(unknown.contains("none is configured"), "{unknown}");
    host.shutdown().unwrap();
}

fn checked(images: &Value) -> Result<(), String> {
    let mut setup = Setup::new();
    setup.value["simple_vm_mode"]["images"] = images.clone();
    let settings: Settings = serde_json::from_value(setup.value["simple_vm_mode"].clone())
        .map_err(|error| error.to_string())?;
    config::check_images(&settings).map_err(|error| error.to_string())
}

#[test]
fn image_names_and_digests_have_one_form() {
    let entry = |sha256: &str| json!({"path": "/images/a", "sha256": sha256});
    let digest = "0123456789abcdef".repeat(4);
    let longest = "a".repeat(32);
    for name in ["a", "0", "t3os", "my-image-2", &longest] {
        assert_eq!(checked(&json!({name: entry(&digest)})), Ok(()), "{name}");
    }
    let long = "a".repeat(33);
    for name in [
        "", "-a", "a-", "-", "../a", "a/b", "a.b", "A", "a_b", "a b", "\u{e9}", "a\n", &long,
    ] {
        let refused = checked(&json!({name: entry(&digest)})).unwrap_err();
        assert!(refused.contains("a name must be"), "{name:?}: {refused}");
    }
    let refused = checked(&json!({"default": entry(&digest)})).unwrap_err();
    assert!(refused.contains("default is reserved"), "{refused}");

    for sha256 in [
        "",
        &digest[1..],
        &format!("{digest}0"),
        &digest.to_uppercase(),
        &digest.replace('0', "g"),
        &format!("{}\n", &digest[1..]),
    ] {
        let refused = checked(&json!({"t3os": entry(sha256)})).unwrap_err();
        assert!(refused.contains("sha256 of t3os"), "{sha256:?}: {refused}");
    }
    for value in [
        json!({"path": "/images/a"}),
        json!({"sha256": digest}),
        json!({"path": "/images/a", "sha256": digest, "length": 3}),
    ] {
        assert!(checked(&json!({"t3os": value})).is_err(), "{value}");
    }

    let many = |count: usize| -> Value {
        let images = (0..count).map(|at| (format!("image-{at}"), entry(&digest)));
        Value::Object(images.collect())
    };
    assert_eq!(checked(&many(8)), Ok(()));
    assert!(checked(&many(9)).unwrap_err().contains("more than 8"));
}

#[test]
fn declared_tools_are_a_short_list_of_plain_names() {
    let with = |tools: &Value| {
        let digest = "0123456789abcdef".repeat(4);
        checked(&json!({"t3os": {"path": "/images/a", "sha256": digest, "tools": tools}}))
    };
    let many = |count: usize| -> Value { (0..count).map(|at| format!("tool-{at}")).collect() };
    let longest = "a".repeat(32);
    for tools in [
        json!(null),
        json!(["git"]),
        json!(["g++", "python3.12", "clang-18", "libssl_dev", "x", longest]),
        many(MAX_TOOLS),
    ] {
        assert_eq!(with(&tools), Ok(()), "{tools}");
    }

    for tools in [json!([]), many(MAX_TOOLS + 1)] {
        let refused = with(&tools).unwrap_err();
        assert!(
            refused.contains("tools of t3os must be 1 to 32"),
            "{refused}"
        );
    }
    let long = "a".repeat(33);
    for name in [
        "",
        " ",
        "Git",
        "-git",
        ".git",
        "7z",
        "a b",
        "git\n",
        "a,b",
        "a\"b",
        "\u{e9}",
        "a\u{e9}",
        "/usr/bin/git",
        "bin/git",
        "c:\\git",
        "..",
        "192.168.1.5",
        "fd00::1",
        &long,
    ] {
        // Also behind a good one.
        let refused = with(&json!(["git", name])).unwrap_err();
        assert!(
            refused.contains("a tool of t3os must be"),
            "{name:?}: {refused}"
        );
        assert!(name.len() < 5 || !refused.contains(name), "{refused}");
    }
    let refused = with(&json!(["git", "node", "git"])).unwrap_err();
    assert!(refused.contains("listed twice"), "{refused}");

    for tools in [
        json!("git"),
        json!(1),
        json!(true),
        json!({"git": "2.43"}),
        json!([1]),
        json!([null]),
        json!([["git"]]),
        json!([{"name": "git"}]),
    ] {
        assert!(with(&tools).is_err(), "{tools}");
    }
    let digest = "0123456789abcdef".repeat(4);
    for key in ["tool", "Tools", "system", "description"] {
        let mut image = json!({"path": "/images/a", "sha256": digest});
        image[key] = json!(["git"]);
        let refused = checked(&json!({"t3os": image})).unwrap_err();
        assert!(refused.contains("unknown field"), "{key}: {refused}");
    }
}

/// On Windows the whole of `static_vm` is refused before this.
#[test]
fn a_static_vm_takes_only_a_configured_image() {
    let mut setup = Setup::new();
    pin(&mut setup, "t3os", &qcow2(GIB));
    for (image, ok) in [
        (json!(null), true),
        (json!("t3os"), true),
        (json!("other"), false),
        (json!("default"), false),
        (json!(""), false),
    ] {
        setup.value["simple_vm_mode"]["static_vm"] = json!({"name": "apps", "image": image});
        let checked = config::check_images(&setup.settings());
        assert_eq!(checked.is_ok(), ok, "{image}");
        if let Err(refused) = checked {
            assert!(refused.to_string().contains("static_vm.image"));
        }
    }
}

#[test]
fn a_configured_image_is_a_plain_file_out_of_an_agents_reach() {
    if config::privileged().unwrap() {
        return;
    }
    let mut setup = Setup::new();
    pin(&mut setup, "t3os", &qcow2(GIB));
    let loaded = config::load(&setup.file()).unwrap();
    assert_eq!(loaded.settings.images.len(), 1);
    drop(loaded);

    let root = real(setup.root.path());
    os::symlink("t3os.qcow2", root.join("link"));
    fs::create_dir(root.join("files")).unwrap();
    os::private(&root.join("files"));
    fs::copy(root.join("t3os.qcow2"), root.join("files/t3os.qcow2")).unwrap();
    let image = |setup: &mut Setup, path: &Path| {
        setup.value["simple_vm_mode"]["images"]["t3os"]["path"] = json!(path);
    };
    for path in ["link", "missing", "files", "files/../t3os.qcow2"] {
        image(&mut setup, &root.join(path));
        setup.refused();
    }
    image(&mut setup, Path::new("t3os.qcow2"));
    setup.refused();

    // Outside of a transfer directory it is fine, and inside it is not.
    image(&mut setup, &root.join("files").join("t3os.qcow2"));
    assert!(config::load(&setup.file()).is_ok());
    setup.value["simple_vm_mode"]["transfer_dir"] = json!(root.join("files"));
    let error = setup.refused();
    assert!(error.contains("which arxd uses"), "{error}");
    image(&mut setup, &root.join("t3os.qcow2"));
    assert!(config::load(&setup.file()).is_ok());
}

#[test]
fn a_header_is_that_of_one_whole_image() {
    let check = |at: usize, bytes: &[u8]| {
        let mut header: [u8; 80] = qcow2(64 * GIB)[..80].try_into().unwrap();
        header[at..at + bytes.len()].copy_from_slice(bytes);
        virtual_bytes(&header).map_err(|error| error.to_string())
    };
    assert_eq!(check(0, b"QFI\xfb"), Ok(64 * GIB));
    for size in [1, 100 * GIB] {
        assert_eq!(check(24, &size.to_be_bytes()), Ok(size));
    }
    // zstd and extended L2 entries, which QEMU reads by itself.
    assert_eq!(check(79, &[0b1_1000]), Ok(64 * GIB));
    for (at, bytes, reason) in [
        (0, &b"QFI\xfa"[..], "not a qcow2"),
        (4, &[0, 0, 0, 2], "not a version 3"),
        (4, &[1, 0, 0, 3], "not a version 3"),
        (15, &[1], "backing file"),
        (8, &[1], "backing file"),
        (35, &[1], "encrypted"),
        (79, &[1], "damaged"),
        (79, &[2], "damaged"),
        (79, &[4], "another file"),
        (79, &[32], "unknown feature"),
        (72, &[1], "unknown feature"),
        (24, &0_u64.to_be_bytes(), "empty"),
        (24, &(100 * GIB + 1).to_be_bytes(), "larger than 100 GiB"),
        (24, &u64::MAX.to_be_bytes(), "larger than 100 GiB"),
    ] {
        let refused = check(at, bytes).unwrap_err();
        assert!(refused.contains(reason), "{at} {bytes:?}: {refused}");
    }
}

#[test]
fn an_image_that_is_not_the_pinned_one_stops_the_start() {
    let mut setup = Setup::new();
    let good = qcow2(GIB);
    pin(&mut setup, "good", &good);
    for (bytes, reason) in [
        (&b""[..], "not a qcow2"),
        (b"QFI\xfb", "not a qcow2"),
        (&[b'x'; 4096], "not a qcow2"),
        (&qcow2(101 * GIB), "larger than 100 GiB"),
    ] {
        pin(&mut setup, "t3os", bytes);
        let error = refused(&setup);
        assert!(error.contains("images: t3os refused"), "{error}");
        assert!(error.contains(reason), "{error}");
        assert_no_path(&setup, &error);
    }

    pin(&mut setup, "t3os", &good);
    let path = setup.root.path().join("t3os.qcow2");
    let mut changed = good.clone();
    *changed.last_mut().unwrap() ^= 1;
    for swapped in [
        &changed[..],
        &good[..good.len() - 1],
        &[&good[..], b"x"].concat(),
    ] {
        write(&path, swapped, 0o600);
        let error = refused(&setup);
        assert!(error.contains("t3os refused: it does not have the configured sha256"));
        assert_no_path(&setup, &error);
    }
    fs::remove_file(&path).unwrap();
    assert_no_path(&setup, &refused(&setup));
    write(&path, &good, 0o600);
    take(&setup).unwrap();
}

/// Like [`with_fake_qemu`], but QEMU's arguments are also written to a file.
fn with_recorded_qemu(setup: &Setup) {
    with_fake_qemu(setup);
    let qemu = setup.root.path().join(os::QEMU);
    let argv = real(setup.root.path()).join("argv");
    let program = fs::read_to_string(&qemu).unwrap();
    let program = if cfg!(windows) {
        format!("@>\"{}\" echo %*\r\n{program}", argv.display())
    } else {
        let record = format!("#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\n", argv.display());
        program.replacen("#!/bin/sh\n", &record, 1)
    };
    write(&qemu, program, 0o700);
}

#[test]
fn a_caller_selects_an_image_by_its_name_alone() {
    let mut setup = Setup::new();
    pin(&mut setup, "t3os", &qcow2(DISK_BYTES));
    pin(&mut setup, "big", &qcow2(DISK_BYTES + 1));
    with_recorded_qemu(&setup);
    let host = take(&setup).unwrap();
    let create = |args: &Value| call(&host, tools::CREATE, args);
    let listed = call(&host, tools::STATUS, &json!({})).unwrap();
    assert_eq!(listed, json!({"state": "none", "images": ["big", "t3os"]}));

    // A path is just an unknown name, even that of a configured image.
    let path = real(setup.root.path()).join("t3os.qcow2");
    for image in [
        "other",
        "default",
        "",
        "T3OS",
        "../t3os",
        path.to_str().unwrap(),
    ] {
        let refused = create(&json!({"image": image})).unwrap_err();
        assert!(refused.contains("configured are big, t3os"), "{refused}");
        assert_no_path(&setup, &refused);
    }
    // Its end would be missing in the VM.
    let refused = create(&json!({"image": "big"})).unwrap_err();
    assert_eq!(
        refused,
        "image big needs a disk of 21 GiB, and this VM's has 20 GiB"
    );
    for args in [json!({"image": 1}), json!({"image": {"path": path}})] {
        assert_eq!(create(&args).unwrap_err(), "invalid arguments");
    }
    assert_eq!(call(&host, tools::STATUS, &json!({})).unwrap(), listed);
    assert!(!setup.root.path().join("argv").exists());

    for (args, name, other) in [
        (json!({"image": "t3os"}), "t3os.qcow2", "image\\\""),
        (json!({}), "image", "t3os.qcow2"),
    ] {
        let created = create(&args).unwrap();
        assert_eq!(created.get("image"), args.get("image"));
        let running = call(&host, tools::STATUS, &json!({"wait_seconds": 30})).unwrap();
        assert_eq!(running["state"], "running", "{running}");
        assert_eq!(running.get("image"), args.get("image"));
        assert_no_path(&setup, &running.to_string());
        let argv = fs::read_to_string(setup.root.path().join("argv")).unwrap();
        assert!(argv.contains(name) && !argv.contains(other), "{argv}");
        let id = json!({"vm_id": created["vm_id"]});
        call(&host, tools::DELETE, &id).unwrap();
    }
    host.shutdown().unwrap();
}

#[test]
fn a_named_image_takes_the_place_of_the_default_one_and_nothing_else() {
    let settings = Setup::new().settings();
    let nodes = |image: &str| -> Vec<Value> {
        launcher::arguments(&settings, Path::new(image), Caps::DEFAULT, "0a")
            .unwrap()
            .into_iter()
            .map(|arg| arg.into_string().unwrap())
            .map(|arg| serde_json::from_str(&arg).unwrap_or(Value::String(arg)))
            .collect()
    };
    let (default, mut named) = (nodes("/images/ubuntu"), nodes("/images/t3os,x=y"));
    let base = named
        .iter_mut()
        .find(|node| node["node-name"] == "base")
        .unwrap();
    assert_eq!(
        *base,
        json!({
            "node-name": "base", "driver": "qcow2", "read-only": true,
            "file": {"driver": "file", "filename": "/images/t3os,x=y", "read-only": true},
        })
    );
    base["file"]["filename"] = "/images/ubuntu".into();
    assert_eq!(named, default);
}

/// QEMU names its files in its own messages.
#[test]
fn what_qemu_says_about_an_image_stays_out_of_every_reply() {
    let mut setup = Setup::new();
    pin(&mut setup, "t3os", &qcow2(GIB));
    with_fake_qemu(&setup);
    let qemu = setup.root.path().join(os::QEMU);
    let path = real(setup.root.path()).join("t3os.qcow2");
    let program = fs::read_to_string(&qemu).unwrap();
    let program = if cfg!(windows) {
        format!("@echo Could not open {} 1>&2\r\n{program}", path.display())
    } else {
        let says = format!("#!/bin/sh\necho 'Could not open {}' >&2\n", path.display());
        program.replacen("#!/bin/sh\n", &says, 1)
    };
    write(&qemu, program, 0o700);
    let host = take(&setup).unwrap();
    let vm = call(&host, tools::CREATE, &json!({"image": "t3os"})).unwrap()["vm_id"].clone();
    let status = || call(&host, tools::STATUS, &json!({"wait_seconds": 30})).unwrap();
    assert_eq!(status()["state"], "running");
    let lost = call(&host, tools::RUN, &json!({"vm_id": vm, "script": "lost"})).unwrap_err();
    assert_no_path(&setup, &lost);
    let deadline = Instant::now() + Duration::from_secs(20);
    while status()["state"] != "removed" {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(20));
    }
    let ended = status();
    assert!(ended["console"].is_string(), "{ended}");
    assert_no_path(&setup, &ended.to_string());
    host.shutdown().unwrap();
}

#[test]
fn a_configuration_without_images_lists_only_the_default_one() {
    let setup = Setup::new();
    let host = take(&setup).unwrap();
    assert_eq!(
        call(&host, tools::IMAGES, &json!({})).unwrap(),
        json!({
            "vm_architecture": "x86_64",
            "throwaway_disk_gib": 20,
            "images": [{
                "default": true, "system": "Ubuntu 24.04", "create_arguments": {},
                "fits_throwaway_vm": true, "tools_source": "not_declared",
            }],
        })
    );
    host.shutdown().unwrap();
}

/// Everything below `dir`.
fn tree(dir: &Path) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(tree(&path));
        }
        found.push(path);
    }
    found.sort();
    found
}

#[test]
fn the_list_of_images_tells_what_a_create_would_do() {
    let mut setup = Setup::new();
    pin(&mut setup, "big", &qcow2(DISK_BYTES + 1));
    pin(&mut setup, "exact", &qcow2(DISK_BYTES));
    pin(&mut setup, "small", &qcow2(1));
    let images = &mut setup.value["simple_vm_mode"]["images"];
    images["big"]["tools"] = json!(["cargo"]);
    images["exact"]["tools"] = json!(["node", "git"]);
    with_recorded_qemu(&setup);
    let host = take(&setup).unwrap();

    let before = tree(&setup.state());
    let listed = call(&host, tools::IMAGES, &json!({})).unwrap();
    assert_eq!(
        listed["images"],
        json!([
            {
                "default": true, "system": "Ubuntu 24.04", "create_arguments": {},
                "fits_throwaway_vm": true, "tools_source": "not_declared",
            },
            // One byte too many, so there is nothing to pass on.
            {
                "default": false, "name": "big", "disk_gib": 21,
                "fits_throwaway_vm": false,
                "tools_source": "owner_declared", "tools": ["cargo"],
            },
            {
                "default": false, "name": "exact", "disk_gib": 20,
                "create_arguments": {"image": "exact"}, "fits_throwaway_vm": true,
                "tools_source": "owner_declared", "tools": ["node", "git"],
            },
            {
                "default": false, "name": "small", "disk_gib": 1,
                "create_arguments": {"image": "small"}, "fits_throwaway_vm": true,
                "tools_source": "not_declared",
            },
        ])
    );
    assert_no_path(&setup, &listed.to_string());
    for image in ["big", "exact", "small"] {
        let digest = &setup.value["simple_vm_mode"]["images"][image]["sha256"];
        assert!(!listed.to_string().contains(digest.as_str().unwrap()));
    }
    for args in [
        json!({"image": "exact"}),
        json!({"wait_seconds": 0}),
        json!({"": null}),
    ] {
        let refused = call(&host, tools::IMAGES, &args).unwrap_err();
        assert_eq!(refused, "invalid arguments");
    }

    // No VM came of it, and the status has the shape it had without tools.
    assert_eq!(
        call(&host, tools::STATUS, &json!({})).unwrap(),
        json!({"state": "none", "images": ["big", "exact", "small"]})
    );
    assert_eq!(tree(&setup.state()), before);
    assert!(!setup.root.path().join("argv").exists());

    let mut created = 0;
    for image in listed["images"].as_array().unwrap() {
        let Some(args) = image.get("create_arguments") else {
            let refused = call(&host, tools::CREATE, &json!({"image": image["name"]}));
            assert!(refused.unwrap_err().contains("needs a disk of 21 GiB"));
            continue;
        };
        let vm = call(&host, tools::CREATE, args).unwrap();
        assert_eq!(vm.get("image"), image.get("name"));
        let running = call(&host, tools::STATUS, &json!({"wait_seconds": 30})).unwrap();
        assert_eq!(running["state"], "running", "{running}");
        // The list is the same beside a VM.
        assert_eq!(call(&host, tools::IMAGES, &json!({})).unwrap(), listed);
        call(&host, tools::DELETE, &json!({"vm_id": vm["vm_id"]})).unwrap();
        created += 1;
    }
    assert_eq!(created, 3);
    host.shutdown().unwrap();
}

#[test]
fn the_list_of_images_reads_no_file() {
    let mut setup = Setup::new();
    pin(&mut setup, "t3os", &qcow2(GIB));
    let host = take(&setup).unwrap();
    let listed = call(&host, tools::IMAGES, &json!({})).unwrap();
    for asset in ["image", "t3os.qcow2", os::QEMU] {
        fs::remove_file(setup.root.path().join(asset)).unwrap();
    }
    assert_eq!(call(&host, tools::IMAGES, &json!({})).unwrap(), listed);
    host.shutdown().unwrap();
}

#[test]
fn the_longest_list_of_images_fits_one_response_frame() {
    let mut setup = Setup::new();
    for at in 0..8 {
        let name = format!("{at}{}", "i".repeat(31));
        pin(&mut setup, &name, &qcow2(20 * GIB));
        setup.value["simple_vm_mode"]["images"][&name]["tools"] = (0..MAX_TOOLS)
            .map(|tool| format!("t{tool:02}{}", "+".repeat(29)))
            .collect();
    }
    config::check_images(&setup.settings()).unwrap();
    let host = take(&setup).unwrap();
    let listed = call(&host, tools::IMAGES, &json!({})).unwrap();
    let images = listed["images"].as_array().unwrap();
    assert_eq!(images.len(), 9);
    for image in &images[1..] {
        assert_eq!(image["name"].as_str().unwrap().len(), 32);
        assert_eq!(image["create_arguments"]["image"], image["name"]);
        assert_eq!(image["tools"].as_array().unwrap().len(), MAX_TOOLS);
        assert_eq!(image["tools"][0].as_str().unwrap().len(), 32);
    }
    // As `Tools` sends it: JSON inside a JSON text block.
    let reply = json!({
        "jsonrpc": "2.0", "id": 1,
        "result": {"content": [{"type": "text", "text": listed.to_string()}], "isError": false},
    });
    // Even if the caller's own ID fills a whole request.
    let length = reply.to_string().len() + crate::local::FRAME_LIMIT;
    assert!(length < crate::local::RESPONSE_LIMIT, "{length}");
    host.shutdown().unwrap();
}

#[test]
fn a_caller_finds_the_list_of_images_in_the_tools() {
    let tools = serde_json::to_value(tools::schema()).unwrap();
    let find = |name: &str| {
        let mut found = tools.as_array().unwrap().iter();
        found.find(|tool| tool["name"] == name).unwrap()
    };
    let images = find(tools::IMAGES);
    assert_eq!(
        images["inputSchema"],
        json!({"type": "object", "properties": {}, "required": [], "additionalProperties": false})
    );
    assert_eq!(images["annotations"], json!({"readOnlyHint": true}));
    let description = images["description"].as_str().unwrap();
    for part in [tools::CREATE, "create_arguments", "not checked by arxd"] {
        assert!(description.contains(part), "{part}");
    }
    let image = &find(tools::CREATE)["inputSchema"]["properties"]["image"];
    assert!(
        image["description"]
            .as_str()
            .unwrap()
            .contains(tools::IMAGES)
    );
}
