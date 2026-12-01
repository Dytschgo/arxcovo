//! ADR 0064 and ADR 0087: the static egress policy's pure decisions that the
//! fence tests in `vm_public_egress.rs` do not reach: per-VM mode binding,
//! the production host-port gate, binary qualification, the public-only
//! qualifier, grammar bounds, CIDR accessors, the compiled reviewed digests
//! and single uplink drifts. Pure fixtures only; no QEMU, network or
//! elevation. Real egress is **unverified on real hardware**.

use arxd::vm::public_egress::{
    BoundEgress, E1A_EGRESS_BUILD, EgressBinaryPin, EgressMode, EgressRefusal, EgressSelection,
    FROZEN_DENY, FlowRefusal, GuestFlow, HeldExecutable, HostPortCustody, Ipv4Cidr,
    MODES_EGRESS_BUILD, POLICY_VERSION, POLICY_VERSION_MODES, PublicEgressPolicy,
    REVIEWED_EGRESS_BUILDS, RecipeNetwork, ReviewedEgressBuild, RouteObservation, STOCK_QEMU_1113,
    STOCK_RECEIPT_1113_SHA256, Transport, VmEgress, production_policy, public_only_qualification,
};
use arxd::vm::{
    paths::ArtifactPin,
    public_egress::EGRESS_MANIFEST,
    qualification_record::{AggregateBackingCap, DockerDependencies, DockerRecipe, HostDependency},
};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::net::{Ipv4Addr, SocketAddrV4};

const LUID: u64 = 1_689_399_632_478_208;
const PUBLIC: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);

fn route() -> RouteObservation {
    RouteObservation {
        interface_index: 12,
        interface_luid: LUID,
        source: Ipv4Addr::new(192, 168, 1, 20),
        gateway: Ipv4Addr::new(192, 168, 1, 1),
        default_route: true,
    }
}

/// Header lines then deny lines, sealed with the byte fingerprint.
fn seal(head: &str, deny: &[&str]) -> String {
    let mut text = head.to_owned();
    for entry in deny {
        text.push_str("deny=");
        text.push_str(entry);
        text.push('\n');
    }
    let digest = hex::encode(Sha256::digest(text.as_bytes()));
    text + &format!("fingerprint={digest}\n")
}

const HEAD: &str = "version=1\ninterface_index=12\ninterface_luid=1689399632478208\nsource=192.168.1.20\ngateway=192.168.1.1\n";
const SITE: [&str; 2] = ["45.12.8.0/24", "45.12.9.7/32"];
const HEAD_OPEN: &str = "version=2\nmode=open\ninterface_index=12\ninterface_luid=1689399632478208\nsource=192.168.1.20\ngateway=192.168.1.1\nhost_port=5000\n";
const HOST_DENY: [&str; 2] = ["192.168.1.20/32", "45.12.9.7/32"];

fn policy() -> PublicEgressPolicy {
    PublicEgressPolicy::parse(seal(HEAD, &SITE).as_bytes()).unwrap()
}

fn open_policy() -> PublicEgressPolicy {
    PublicEgressPolicy::parse(seal(HEAD_OPEN, &HOST_DENY).as_bytes()).unwrap()
}

fn tcp(address: Ipv4Addr, port: u16) -> GuestFlow {
    GuestFlow {
        transport: Transport::Tcp,
        destination: SocketAddrV4::new(address, port),
    }
}

/// The uplink fields accept their full canonical range: the widest index
/// (10 digits) and LUID (20 digits) parse and round-trip.
#[test]
fn policy_grammar_accepts_the_widest_canonical_uplink_identity() {
    let head = HEAD
        .replacen("interface_index=12", "interface_index=4294967295", 1)
        .replacen(
            "interface_luid=1689399632478208",
            "interface_luid=18446744073709551615",
            1,
        );
    let parsed = PublicEgressPolicy::parse(seal(&head, &SITE).as_bytes()).unwrap();
    assert_eq!(parsed.uplink().interface_index, u32::MAX);
    assert_eq!(parsed.uplink().interface_luid, u64::MAX);
    for (field, empty) in [
        ("interface_index=12", "interface_index="),
        ("interface_luid=1689399632478208", "interface_luid="),
    ] {
        assert_eq!(
            PublicEgressPolicy::parse(seal(&HEAD.replacen(field, empty, 1), &SITE).as_bytes()),
            Err(EgressRefusal::PolicyMalformed),
            "{empty}"
        );
    }
}

/// The CIDR accessors report the canonical network, prefix and last
/// address that the deny matcher uses.
#[test]
fn cidr_accessors_report_the_canonical_network_bounds() {
    for (text, network, prefix, last) in [
        ("100.64.0.0/10", [100, 64, 0, 0], 10, [100, 127, 255, 255]),
        ("45.12.9.7/32", [45, 12, 9, 7], 32, [45, 12, 9, 7]),
        ("128.0.0.0/1", [128, 0, 0, 0], 1, [255, 255, 255, 255]),
        ("0.0.0.0/0", [0, 0, 0, 0], 0, [255, 255, 255, 255]),
    ] {
        let cidr = Ipv4Cidr::parse(text).unwrap();
        assert_eq!(
            (cidr.network(), cidr.prefix(), cidr.last()),
            (Ipv4Addr::from(network), prefix, Ipv4Addr::from(last)),
            "{text}"
        );
        assert_eq!(cidr.to_string(), text);
    }
    let frozen: Vec<_> = FROZEN_DENY.iter().map(|cidr| cidr.prefix()).collect();
    assert_eq!(
        frozen,
        [8, 8, 10, 8, 16, 12, 24, 24, 24, 16, 15, 24, 24, 4, 4, 32]
    );
}

/// The compiled reviewed pins decode to exactly the reviewed digests; a
/// decoding slip would silently move every pin together.
#[test]
fn compiled_pins_decode_to_their_reviewed_digests() {
    for (pin, reviewed) in [
        (
            STOCK_QEMU_1113.sha256,
            "0eff2d9977e8c8a6963d099ec3d2ebdae999b351c55d59c5ed3abcf97b0535f5",
        ),
        (
            STOCK_RECEIPT_1113_SHA256,
            "e0e33d3fb433c467f5f530bcb8cc8ce41bb8c3b10133bd54718915b7357b852e",
        ),
        (
            E1A_EGRESS_BUILD.qemu.sha256,
            "8a9ba75905f7026003a4c4bf87cfb70a5099f18500969f185590e742b367b0ee",
        ),
        (
            E1A_EGRESS_BUILD.receipt.sha256,
            "68cbd5c35db0f270b82808ed7167920823e7d678667cefe9357191f0eded5402",
        ),
        (
            MODES_EGRESS_BUILD.qemu.sha256,
            "8d0dd48b9cbdc85776b593732ff3e5dcf1126ed6aca46b4fb87d0ca5a8050e9f",
        ),
        (
            MODES_EGRESS_BUILD.receipt.sha256,
            "80a24b234c1795469e7d1210b26b89883c0de11b1275e4e25329b4395d6b6860",
        ),
    ] {
        assert_eq!(hex::encode(pin), reviewed);
    }
}

/// An open policy's per-flow route check pins each uplink field on its own:
/// the interface index, the LUID and the source must each match, while an
/// on-link LAN route need not be the default route or use the router.
#[test]
fn open_mode_flows_refuse_each_single_uplink_drift() {
    let policy = open_policy();
    let lan = tcp(Ipv4Addr::new(10, 1, 2, 3), 445);
    let on_link = RouteObservation {
        default_route: false,
        gateway: Ipv4Addr::new(192, 168, 1, 30),
        ..route()
    };
    assert_eq!(
        policy.admit_flow(lan, Some, Some(&on_link)),
        Ok(SocketAddrV4::new(Ipv4Addr::new(10, 1, 2, 3), 445))
    );
    for (drift, label) in [
        (
            RouteObservation {
                interface_index: 13,
                ..on_link
            },
            "index",
        ),
        (
            RouteObservation {
                interface_luid: LUID + 1,
                ..on_link
            },
            "luid",
        ),
        (
            RouteObservation {
                source: Ipv4Addr::new(192, 168, 1, 21),
                ..on_link
            },
            "source",
        ),
    ] {
        for flow in [lan, tcp(PUBLIC, 443)] {
            assert_eq!(
                policy.admit_flow(flow, Some, Some(&drift)),
                Err(FlowRefusal::RouteMismatch),
                "{label}: {flow:?}"
            );
        }
    }
}

fn locked_port_policy() -> PublicEgressPolicy {
    let locked = HEAD_OPEN.replacen("mode=open", "mode=public_only", 1);
    PublicEgressPolicy::parse(seal(&locked, &SITE).as_bytes()).unwrap()
}

fn open_no_port_policy() -> PublicEgressPolicy {
    let head = HEAD_OPEN.replacen("host_port=5000\n", "", 1);
    PublicEgressPolicy::parse(seal(&head, &HOST_DENY).as_bytes()).unwrap()
}

/// ADR 0087: each static VM binds its own enrolled mode against what its
/// recipe can run; a selection the recipe cannot honour is refused, never
/// replaced, and one VM's entry never leaks onto another.
#[test]
fn each_static_vm_binds_only_its_own_egress_selection() {
    use BoundEgress::{Policy, Restricted};
    use RecipeNetwork as R;
    let (open_vm, locked_vm, web_vm, unlisted) = ([0xaa; 16], [0xbb; 16], [0xcc; 16], [0xdd; 16]);
    let selection: EgressSelection = serde_json::from_value(json!([
        {"vm_id": "aa".repeat(16), "mode": "open"},
        {"vm_id": "bb".repeat(16), "mode": "public_only"},
        {"vm_id": "cc".repeat(16), "mode": "restricted"},
    ]))
    .unwrap();
    assert_eq!(selection.validate(), Ok(()));
    assert_eq!(selection.selected(open_vm), Some(VmEgress::Open));
    assert_eq!(selection.selected(locked_vm), Some(VmEgress::PublicOnly));
    assert_eq!(selection.selected(web_vm), Some(VmEgress::Restricted));
    assert_eq!(selection.selected(unlisted), None);
    let recipe = Err(EgressRefusal::RecipeEgress);
    for (vm, network, expected, label) in [
        (
            open_vm,
            R::Policy,
            Ok(Policy(EgressMode::Open)),
            "open Compose VM",
        ),
        (
            locked_vm,
            R::Policy,
            Ok(Policy(EgressMode::PublicOnly)),
            "locked Compose VM",
        ),
        (
            unlisted,
            R::Policy,
            Ok(Policy(EgressMode::Open)),
            "unlisted Compose VM",
        ),
        (web_vm, R::Policy, recipe, "Compose cannot run restricted"),
        (web_vm, R::Restricted, Ok(Restricted), "restricted Web VM"),
        (unlisted, R::Restricted, Ok(Restricted), "unlisted Web VM"),
        (open_vm, R::Restricted, recipe, "Web cannot honour open"),
        (
            locked_vm,
            R::Restricted,
            recipe,
            "Web cannot honour public_only",
        ),
    ] {
        assert_eq!(selection.bind(vm, network), expected, "{label}");
    }
    let duplicate: EgressSelection = serde_json::from_value(json!([
        {"vm_id": "aa".repeat(16), "mode": "open"},
        {"vm_id": "aa".repeat(16), "mode": "public_only"},
    ]))
    .unwrap();
    assert_eq!(duplicate.validate(), Err(EgressRefusal::SelectionMalformed));
    assert_eq!(EgressSelection::default().validate(), Ok(()));
    assert_eq!(
        EgressSelection::default().bind(locked_vm, R::Policy),
        Ok(Policy(EgressMode::Open))
    );
}

/// A scripted registry listener check that records the ports it was asked
/// about.
struct Registry(Result<(), EgressRefusal>, std::cell::RefCell<Vec<u16>>);

impl Registry {
    fn new(result: Result<(), EgressRefusal>) -> Self {
        Self(result, std::cell::RefCell::default())
    }
}

impl HostPortCustody for Registry {
    fn verify(&self, port: u16) -> Result<(), EgressRefusal> {
        self.1.borrow_mut().push(port);
        self.0
    }
}

/// ADR 0087 PR 4: the production gate binds the VM's own mode first, then
/// opens an enrolled host port only through the held registry's check on
/// exactly that port. A policy without a host port never consults it.
#[test]
fn production_binds_the_vm_mode_then_the_registry_check_on_the_enrolled_port() {
    for (policy, mode, other) in [
        (open_policy(), EgressMode::Open, EgressMode::PublicOnly),
        (
            locked_port_policy(),
            EgressMode::PublicOnly,
            EgressMode::Open,
        ),
    ] {
        assert_eq!(
            production_policy(mode, &policy, None),
            Err(EgressRefusal::HostPortUnheld)
        );
        let held = Registry::new(Ok(()));
        assert_eq!(production_policy(mode, &policy, Some(&held)), Ok(()));
        assert_eq!(*held.1.borrow(), [5000]);
        for refusal in [EgressRefusal::HostPortForeign, EgressRefusal::HostPortLost] {
            assert_eq!(
                production_policy(mode, &policy, Some(&Registry::new(Err(refusal)))),
                Err(refusal)
            );
        }
        let unused = Registry::new(Ok(()));
        assert_eq!(
            production_policy(other, &policy, Some(&unused)),
            Err(EgressRefusal::ModeUnqualified)
        );
        assert!(unused.1.borrow().is_empty(), "mode is checked first");
    }
    for (policy, mode) in [
        (policy(), EgressMode::PublicOnly),
        (open_no_port_policy(), EgressMode::Open),
    ] {
        let refusing = Registry::new(Err(EgressRefusal::HostPortLost));
        assert_eq!(production_policy(mode, &policy, Some(&refusing)), Ok(()));
        assert_eq!(production_policy(mode, &policy, None), Ok(()));
        assert!(refusing.1.borrow().is_empty());
    }
    assert_eq!(
        production_policy(EgressMode::Open, &policy(), None),
        Err(EgressRefusal::ModeUnqualified)
    );
}

fn pair(build: &ReviewedEgressBuild) -> EgressBinaryPin {
    EgressBinaryPin {
        qemu: build.qemu,
        receipt: build.receipt,
    }
}

/// A configured pin qualifies only as the exact executable and receipt pair
/// of one reviewed build, never stock bytes or a mixed pair, and inherits
/// that build's highest policy version.
#[test]
fn only_a_reviewed_pair_qualifies_and_carries_its_policy_version() {
    let (v1, v2) = (policy(), open_policy());
    let e1a = pair(&E1A_EGRESS_BUILD).qualify().unwrap();
    assert_eq!(e1a.pin(), pair(&E1A_EGRESS_BUILD));
    assert_eq!(e1a.supports(&v1), Ok(()));
    assert_eq!(e1a.supports(&v2), Err(EgressRefusal::PolicyUnsupported));
    assert_eq!(
        e1a.supports(&locked_port_policy()),
        Err(EgressRefusal::PolicyUnsupported)
    );
    let modes = pair(&MODES_EGRESS_BUILD).qualify().unwrap();
    assert_eq!(modes.pin(), pair(&MODES_EGRESS_BUILD));
    assert_eq!(modes.supports(&v1), Ok(()));
    assert_eq!(modes.supports(&v2), Ok(()));
    let versions: Vec<_> = REVIEWED_EGRESS_BUILDS
        .iter()
        .map(|build| build.max_policy_version)
        .collect();
    assert_eq!(versions, [POLICY_VERSION, POLICY_VERSION_MODES]);

    let stock_receipt = ArtifactPin {
        size: 4_000,
        sha256: STOCK_RECEIPT_1113_SHA256,
    };
    let modes_pin = pair(&MODES_EGRESS_BUILD);
    let missing = ArtifactPin {
        size: 0,
        ..modes_pin.qemu
    };
    for (pin, expected, label) in [
        (
            EgressBinaryPin {
                qemu: missing,
                ..modes_pin
            },
            EgressRefusal::BinaryMissing,
            "empty executable",
        ),
        (
            EgressBinaryPin {
                receipt: missing,
                ..modes_pin
            },
            EgressRefusal::BinaryMissing,
            "empty receipt",
        ),
        (
            EgressBinaryPin {
                qemu: STOCK_QEMU_1113,
                ..modes_pin
            },
            EgressRefusal::BinaryStock,
            "stock executable",
        ),
        (
            EgressBinaryPin {
                receipt: STOCK_QEMU_1113,
                ..modes_pin
            },
            EgressRefusal::BinaryStock,
            "stock executable bytes as the receipt",
        ),
        (
            EgressBinaryPin {
                qemu: stock_receipt,
                ..modes_pin
            },
            EgressRefusal::BinaryStock,
            "stock receipt bytes as the executable",
        ),
        (
            EgressBinaryPin {
                receipt: stock_receipt,
                ..modes_pin
            },
            EgressRefusal::BinaryStock,
            "stock receipt",
        ),
        (
            EgressBinaryPin {
                qemu: E1A_EGRESS_BUILD.qemu,
                ..modes_pin
            },
            EgressRefusal::BinaryUnqualified,
            "E1a executable with the v2 receipt",
        ),
        (
            EgressBinaryPin {
                receipt: E1A_EGRESS_BUILD.receipt,
                ..modes_pin
            },
            EgressRefusal::BinaryUnqualified,
            "v2 executable with the E1a receipt",
        ),
    ] {
        assert_eq!(pin.qualify(), Err(expected), "{label}");
    }
}

/// The legacy ADR 0064 qualification matrix accepts only a public-only
/// policy without a host port that the build implements.
#[test]
fn the_public_only_qualifier_refuses_open_host_port_and_unsupported_policies() {
    let e1a = pair(&E1A_EGRESS_BUILD).qualify().unwrap();
    let modes = pair(&MODES_EGRESS_BUILD).qualify().unwrap();
    let unsupported = Err(EgressRefusal::PolicyUnsupported);
    let locked_no_port = {
        let head = HEAD_OPEN
            .replacen("mode=open", "mode=public_only", 1)
            .replacen("host_port=5000\n", "", 1);
        PublicEgressPolicy::parse(seal(&head, &SITE).as_bytes()).unwrap()
    };
    for (policy, binary, expected, label) in [
        (policy(), e1a, Ok(()), "public-only v1"),
        (policy(), modes, Ok(()), "v1 on the v2 build"),
        (
            locked_no_port.clone(),
            modes,
            Ok(()),
            "public-only v2 without a port",
        ),
        (locked_no_port, e1a, unsupported, "v2 on the E1a build"),
        (open_no_port_policy(), modes, unsupported, "open"),
        (open_policy(), modes, unsupported, "open with a host port"),
        (
            locked_port_policy(),
            modes,
            unsupported,
            "public-only with a host port",
        ),
    ] {
        assert_eq!(
            public_only_qualification(&policy, binary),
            expected,
            "{label}"
        );
    }
}

/// The held dependency inventory a reviewed build vouches for, derived from
/// the documented projection: tag, manifest ID, manifest and receipt pins,
/// payload count and the four execution roles.
fn inventory(build: &ReviewedEgressBuild) -> [u8; 32] {
    let pin = |pin: ArtifactPin| (pin.size, pin.sha256);
    Sha256::digest(
        serde_json::to_vec(&(
            "arx-egress-held-inventory-v1",
            EGRESS_MANIFEST,
            pin(build.manifest),
            pin(build.receipt),
            build.payload_count,
            [
                ("qemu-system-x86_64.exe", pin(build.qemu)),
                ("qemu-img.exe", pin(build.qemu_img)),
                ("share/edk2-x86_64-code.fd", pin(build.firmware_code)),
                ("share/edk2-i386-vars.fd", pin(build.firmware_vars)),
            ],
        ))
        .unwrap(),
    )
    .into()
}

fn docker(build: &ReviewedEgressBuild, loaded_artifacts: [u8; 32]) -> DockerDependencies {
    DockerDependencies {
        aggregate_backing_cap_bytes: AggregateBackingCap::M4,
        test_seal: [1; 32],
        supervisor_image: [2; 32],
        qualifier_image: [3; 32],
        host: HostDependency {
            windows_build: 26_100,
            windows_revision: 1,
            machine: [4; 16],
        },
        owner_logon: [5; 32],
        production_store: [6; 32],
        disposable_store: [7; 32],
        profile: [8; 32],
        installer: [9; 32],
        guest: [10; 32],
        firmware: [11; 32],
        stock_inventory: [12; 32],
        network_fixture: [13; 32],
        signed_inputs: [14; 32],
        recipe: DockerRecipe {
            identity: DockerRecipe::identity([15; 32]),
            web: [16; 32],
            closure: [15; 32],
            medium: [17; 32],
        },
        compose_protocol: arx_guest::compose::COMPOSE_PROTOCOL_VERSION,
        origin_profile: [18; 32],
        manifest: build.manifest.sha256,
        executable: build.qemu.sha256,
        receipt: build.receipt.sha256,
        loaded_artifacts,
        policy: [19; 32],
        topology: [20; 32],
    }
}

/// Docker qualification evidence keys only when its loaded-artifact digest
/// is the reviewed build's held inventory, pinned here to its reviewed
/// value; any other inventory, including another build's, keys nothing.
#[test]
fn docker_evidence_keys_only_the_reviewed_held_inventory() {
    let scope = [21; 32];
    let mut keys = Vec::new();
    for (build, reviewed) in [
        (
            &E1A_EGRESS_BUILD,
            "a95b069c3ca0850c2840de1422c1b90c8d4508982bf1fdcdb1cffee350cdff5c",
        ),
        (
            &MODES_EGRESS_BUILD,
            "cdbbf3fa5f7d1583a3d6de496450f39bb0e7c155fb8763aaf3b7e4c1ba60d291",
        ),
    ] {
        let held = inventory(build);
        assert_eq!(hex::encode(held), reviewed);
        keys.push(
            docker(build, held)
                .key(scope)
                .expect("reviewed inventory keys"),
        );
        for other in [
            [0; 32],
            [1; 32],
            inventory(&E1A_EGRESS_BUILD),
            inventory(&MODES_EGRESS_BUILD),
        ] {
            if other != held {
                assert_eq!(docker(build, other).key(scope), None, "{other:02x?}");
            }
        }
    }
    assert_ne!(keys[0], keys[1]);
}

/// A plain temporary directory under a normalized local path.
fn plain_dir() -> tempfile::TempDir {
    let root = std::env::temp_dir().canonicalize().unwrap();
    #[cfg(windows)]
    let root = std::path::PathBuf::from(root.to_str().unwrap().strip_prefix(r"\\?\").unwrap());
    tempfile::tempdir_in(root).unwrap()
}

/// The executable's name must be an absolute normalized path to the held
/// single-link file, at open and again at every verification; its debug
/// form shows the pin and identity, never the host path.
#[test]
fn the_held_executable_refuses_unnormalized_names_and_a_link_added_while_held() {
    let dir = plain_dir();
    let body = b"patched qemu bytes";
    let path = dir.path().join("qemu.exe");
    std::fs::write(&path, body).unwrap();
    std::fs::create_dir(dir.path().join("sub")).unwrap();
    let pin = ArtifactPin {
        size: body.len() as u64,
        sha256: Sha256::digest(body).into(),
    };
    let dotted = dir.path().join("sub").join("..").join("qemu.exe");
    assert_eq!(
        HeldExecutable::open(&dotted, pin).unwrap_err(),
        EgressRefusal::BinaryCustody
    );
    let held = HeldExecutable::open(&path, pin).unwrap();
    assert_eq!(held.verify(), Ok(()));
    let debug = format!("{held:?}");
    assert!(debug.starts_with("HeldExecutable {"), "{debug}");
    assert!(
        debug.contains("identity") && !debug.contains("qemu.exe"),
        "{debug}"
    );
    std::fs::hard_link(&path, dir.path().join("alias.exe")).unwrap();
    assert_eq!(held.verify(), Err(EgressRefusal::BinaryCustody));
}
