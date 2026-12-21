use super::*;
use crate::protocol::{CLOCK_MONOTONIC, launch_closure};

/// A manager message of `kind` for `serial` with `fields` beyond the reply serial.
fn message(kind: u8, serial: u32, signature: &str, body: &[u8], fds: u32) -> Vec<u8> {
    let mut out = Out(vec![b'l', kind, 0, 1]);
    out.u32(u32::try_from(body.len()).unwrap());
    out.u32(99);
    out.u32(0);
    let start = out.0.len();
    out.field(FIELD_REPLY_SERIAL, "u", |o| o.u32(serial));
    out.field(FIELD_SENDER, "s", |o| o.string(":1.0"));
    if !signature.is_empty() {
        out.field(FIELD_SIGNATURE, "g", |o| o.signature(signature));
    }
    if fds > 0 {
        out.field(FIELD_UNIX_FDS, "u", |o| o.u32(fds));
    }
    let fields = u32::try_from(out.0.len() - start).unwrap();
    out.0[12..16].copy_from_slice(&fields.to_le_bytes());
    out.align(8);
    out.0.extend_from_slice(body);
    out.0
}

fn body(write: impl FnOnce(&mut Out)) -> Vec<u8> {
    let mut out = Out(Vec::new());
    write(&mut out);
    out.0
}

fn unit_body(path: &str, id: &str, invocation: &[u8]) -> Vec<u8> {
    body(|o| {
        o.string(path);
        o.string(id);
        o.u32(u32::try_from(invocation.len()).unwrap());
        o.0.extend_from_slice(invocation);
    })
}

#[test]
fn authentication_is_sasl_external_for_root_with_an_exact_guid() {
    assert_eq!(auth_request(0), b"\0AUTH EXTERNAL 30\r\n");
    assert_eq!(auth_request(1000), b"\0AUTH EXTERNAL 31303030\r\n");
    assert!(auth_ok(b"OK 0123456789abcdef0123456789abcdef\r\n"));
    for bad in [
        &b"OK 0123456789ABCDEF0123456789abcdef\r\n"[..],
        b"OK 0123456789abcdef0123456789abcde\r\n",
        b"OK 0123456789abcdef0123456789abcdef\n",
        b"REJECTED EXTERNAL\r\n",
        b"",
    ] {
        assert!(!auth_ok(bad), "{bad:?}");
    }
}

#[test]
fn a_call_is_a_well_formed_little_endian_method_call_with_its_descriptor() {
    let bytes = call(3, MANAGER_OBJECT, MANAGER, "GetUnitByPIDFD", &[Arg::Fd(0)]);
    assert_eq!(&bytes[..4], &[b'l', METHOD_CALL, 0, 1]);
    assert_eq!(le32(&bytes, 4), Some(4), "one u32 descriptor index");
    assert_eq!(le32(&bytes, 8), Some(3));
    assert_eq!(message_len(&bytes), Some(bytes.len()));
    assert_eq!(bytes.len() % 8, 4, "8-aligned header, then the 4-byte body");
    assert_eq!(&bytes[bytes.len() - 4..], &[0, 0, 0, 0]);
    assert_eq!(parse(&bytes), None, "the manager never calls a client");
    let text = String::from_utf8_lossy(&bytes);
    for needle in [MANAGER_OBJECT, MANAGER, "GetUnitByPIDFD"] {
        assert!(text.contains(needle), "{needle}");
    }

    let get = call(
        4,
        UNIT_OBJECT,
        PROPERTIES,
        "Get",
        &[Arg::Str(UNIT), Arg::Str("x")],
    );
    assert_eq!(message_len(&get), Some(get.len()));
    assert_eq!(parse(&get), None);
    let text = String::from_utf8_lossy(&get);
    assert!(text.contains("\u{8}\u{1}g\0\u{2}ss\0"), "signature ss");
    assert!(!text.contains("\u{9}\u{1}u\0"), "no descriptors");
}

#[test]
fn replies_errors_and_signals_parse_and_everything_else_refuses() {
    let unit = unit_body(UNIT_OBJECT, SERVICE, &[7; 16]);
    let ok = message(METHOD_RETURN, 5, "osay", &unit, 0);
    let Some(Reply::Return {
        serial,
        signature,
        body,
    }) = parse(&ok)
    else {
        panic!("return");
    };
    assert_eq!((serial, signature.as_str()), (5, "osay"));
    assert_eq!(
        unit_of(&body),
        Some((UNIT_OBJECT.to_owned(), SERVICE.to_owned(), vec![7; 16]))
    );
    assert_eq!(
        parse(&message(ERROR, 6, "s", &body_of_string("no"), 0)),
        Some(Reply::Error { serial: 6 })
    );
    assert_eq!(
        parse(&signal(UNIT_OBJECT, UNIT, "Changed")),
        Some(Reply::Other)
    );

    // A reply carrying descriptors, a big-endian or truncated message, nonzero padding and
    // an unknown message type all refuse.
    assert_eq!(parse(&message(METHOD_RETURN, 5, "osay", &unit, 1)), None);
    let mut big = ok.clone();
    big[0] = b'B';
    assert_eq!(parse(&big), None);
    assert_eq!(parse(&ok[..ok.len() - 1]), None);
    let mut kind = ok.clone();
    kind[1] = 9;
    assert_eq!(parse(&kind), None);
    let mut padded = ok.clone();
    let fields = usize::try_from(le32(&ok, 12).unwrap()).unwrap();
    let pad = 16 + fields;
    if pad % 8 != 0 {
        padded[pad] = 1;
        assert_eq!(parse(&padded), None, "nonzero header padding");
    }
    // An unknown header field type refuses.
    let mut unknown = ok;
    // The first field: code 5 at 16, then its one-character signature.
    let at = 17;
    assert_eq!(&unknown[at - 1..at + 3], b"\x05\x01u\0");
    unknown[at + 1] = b'x';
    assert_eq!(parse(&unknown), None);
    // Oversized messages refuse before any read of their body.
    let mut huge = vec![b'l', METHOD_RETURN, 0, 1];
    huge.extend_from_slice(&u32::try_from(MESSAGE_MAX).unwrap().to_le_bytes());
    huge.extend_from_slice(&[0; 8]);
    assert_eq!(message_len(&huge), None);
}

/// A signal with exactly these string header fields.
fn signal_with(fields: &[(u8, &str)]) -> Vec<u8> {
    let mut out = Out(vec![b'l', SIGNAL, 0, 1]);
    out.u32(0);
    out.u32(9);
    out.u32(0);
    let start = out.0.len();
    for &(code, value) in fields {
        let signature = if code == FIELD_PATH { "o" } else { "s" };
        out.field(code, signature, |o| o.string(value));
    }
    let length = u32::try_from(out.0.len() - start).unwrap();
    out.0[12..16].copy_from_slice(&length.to_le_bytes());
    out.align(8);
    out.0
}

fn signal(path: &str, interface: &str, member: &str) -> Vec<u8> {
    signal_with(&[
        (FIELD_PATH, path),
        (FIELD_INTERFACE, interface),
        (FIELD_MEMBER, member),
        (FIELD_SENDER, ":1.0"),
    ])
}

#[test]
fn only_a_signal_with_a_valid_path_interface_and_member_may_be_skipped() {
    let parsed = |path, interface, member| parse(&signal(path, interface, member));
    let longest = "b".repeat(255);
    for (path, interface, member) in [
        (UNIT_OBJECT, PROPERTIES, "PropertiesChanged"),
        (MANAGER_OBJECT, MANAGER, "UnitNew"),
        ("/", "a._b2", "_C3"),
        ("/", UNIT, &longest),
    ] {
        assert_eq!(parsed(path, interface, member), Some(Reply::Other));
    }
    let (interface_256, member_256) = (format!("a.{}", &longest[1..]), "b".repeat(256));
    for (path, interface, member) in [
        ("", UNIT, "X"),
        ("org", UNIT, "X"),
        ("/org/", UNIT, "X"),
        ("//org", UNIT, "X"),
        ("/org-x", UNIT, "X"),
        ("/", "", "X"),
        ("/", "nodots", "X"),
        ("/", "a..b", "X"),
        ("/", "a.2b", "X"),
        ("/", ".a.b", "X"),
        ("/", "a.b-c", "X"),
        ("/", &interface_256, "X"),
        ("/", UNIT, ""),
        ("/", UNIT, "2X"),
        ("/", UNIT, "X.Y"),
        ("/", UNIT, &member_256),
    ] {
        assert_eq!(
            parsed(path, interface, member),
            None,
            "{path:?} {interface:?} {member:?}"
        );
    }

    let fields = [
        (FIELD_PATH, UNIT_OBJECT),
        (FIELD_INTERFACE, UNIT),
        (FIELD_MEMBER, "Changed"),
    ];
    assert_eq!(parse(&signal_with(&fields)), Some(Reply::Other));
    for field in fields {
        let missing: Vec<_> = fields.into_iter().filter(|f| *f != field).collect();
        assert_eq!(parse(&signal_with(&missing)), None, "missing {}", field.0);
        let twice = [&fields[..], &[field]].concat();
        assert_eq!(parse(&signal_with(&twice)), None, "twice {}", field.0);
    }
    assert_eq!(parse(&message(SIGNAL, 0, "", &[], 0)), None, "none at all");
    // The same fields in a method call are never skipped.
    let mut call = signal_with(&fields);
    call[1] = METHOD_CALL;
    assert_eq!(parse(&call), None);
}

/// A valid signal's fields, then each of `signatures`, then `body`.
fn signal_framing(signatures: &[&str], body: &[u8]) -> Vec<u8> {
    let mut out = Out(signal("/", "a.b", "Changed"));
    let mut fields = le32(&out.0, 12).unwrap();
    for signature in signatures {
        out.field(FIELD_SIGNATURE, "g", |o| o.signature(signature));
        fields = u32::try_from(out.0.len() - 16).unwrap();
    }
    out.0[12..16].copy_from_slice(&fields.to_le_bytes());
    out.0[4..8].copy_from_slice(&u32::try_from(body.len()).unwrap().to_le_bytes());
    out.align(8);
    out.0.extend_from_slice(body);
    out.0
}

#[test]
fn a_skipped_signal_has_a_serial_and_a_signature_that_frames_its_body() {
    let nested = |arrays: usize, structs: usize| {
        let (a, open, close) = ("a".repeat(arrays), "(".repeat(structs), ")".repeat(structs));
        format!("{a}{open}y{close}")
    };
    let (deepest, arrays, structs) = (nested(32, 32), nested(33, 0), nested(0, 33));
    for (signatures, body) in [
        (&[][..], &b""[..]),
        (&[""], b""),
        (&["y"], b"\x07"),
        (&["sa{sv}as(oa(yb))"], b"\0"),
        (&["v"], b"\x01y\0\x07"),
        (&[&deepest], b"\0"),
    ] {
        let good = signal_framing(signatures, body);
        assert_eq!(parse(&good), Some(Reply::Other), "{signatures:?}");
        // The same signal with a zero serial, with or without a body.
        let mut zero = good;
        zero[8..12].fill(0);
        assert_eq!(parse(&zero), None, "{signatures:?}: zero serial");
    }
    for (signatures, body) in [
        // A body without a signature, and a signature without a body.
        (&[][..], &b"\0"[..]),
        (&[""], b"\0"),
        (&["y"], b""),
        // Two signatures, even equal or empty ones.
        (&["y", "y"], b"\0"),
        (&["", ""], b""),
        (&["", "y"], b"\0"),
        // Not a sequence of complete types.
        (&["z"], b"\0"),
        (&["a"], b"\0"),
        (&["()"], b"\0"),
        (&["(y"], b"\0"),
        (&["y)"], b"\0"),
        (&["{sv}"], b"\0"),
        (&["a{vs}"], b"\0"),
        (&["a{s}"], b"\0"),
        (&["a{svs}"], b"\0"),
        (&["a{sv"], b"\0"),
        (&[&arrays], b"\0"),
        (&[&structs], b"\0"),
    ] {
        let bad = signal_framing(signatures, body);
        assert_eq!(message_len(&bad), Some(bad.len()));
        assert_eq!(parse(&bad), None, "{signatures:?} {body:?}");
    }
    // No reply may carry a zero serial or a second signature either.
    let mut zero = message(METHOD_RETURN, 5, "s", &body_of_string("x"), 0);
    assert!(parse(&zero).is_some());
    zero[8..12].fill(0);
    assert_eq!(parse(&zero), None);
}

fn body_of_string(value: &str) -> Vec<u8> {
    body(|o| o.string(value))
}

#[test]
fn variants_decode_exactly_and_refuse_trailing_or_unknown_values() {
    let variant_of = |signature: &str, write: &dyn Fn(&mut Out)| {
        body(|o| {
            o.signature(signature);
            write(o);
        })
    };
    assert_eq!(
        variant(&variant_of("u", &|o| o.u32(42))),
        Some(Value::U32(42))
    );
    assert_eq!(
        variant(&variant_of("b", &|o| o.u32(0))),
        Some(Value::Bool(false))
    );
    assert_eq!(variant(&variant_of("b", &|o| o.u32(2))), None);
    assert_eq!(
        variant(&variant_of("s", &|o| o.string(UNIT_PATH))),
        Some(Value::Str(UNIT_PATH.to_owned()))
    );
    assert_eq!(
        variant(&variant_of("ay", &|o| {
            o.u32(2);
            o.0.extend_from_slice(&[1, 2]);
        })),
        Some(Value::Bytes(vec![1, 2]))
    );
    let strs = variant_of("as", &|o| {
        let mut items = Out(Vec::new());
        // Array content alignment is relative to the message; here the length ends 8-aligned.
        items.string("/a");
        items.string("/bc");
        o.u32(u32::try_from(items.0.len()).unwrap());
        o.0.extend_from_slice(&items.0);
    });
    assert_eq!(
        variant(&strs),
        Some(Value::Strs(vec!["/a".into(), "/bc".into()]))
    );
    let mut trailing = variant_of("u", &|o| o.u32(1));
    trailing.push(0);
    assert_eq!(variant(&trailing), None);
    assert_eq!(variant(&variant_of("t", &|o| o.u32(1))), None);
    assert_eq!(variant(&variant_of("s", &|o| o.string("a\0b"))), None);
}

fn activation() -> Activation {
    let (b1, arxd) = ([0xb1; 32], [0xad; 32]);
    Activation {
        launch_id: [0x1d; 16],
        invocation: [0x1a; 16],
        boot: [0xb0; 16],
        installation: [0x15; 16],
        release: [0x5e; 32],
        unit_definition: [0x0d; 32],
        arxd,
        b1,
        closure: launch_closure(&b1, &arxd),
        owner: (1000, 1001),
        supervisor_pid: 50,
        child_pid: 100,
        clock: CLOCK_MONOTONIC,
        supervisor_start: 77,
        deadline_ms: 9_000,
        supervisor_image: (3, 33),
        namespaces: [(4, 40), (4, 41), (4, 42), (4, 43)],
        leaf: (5, 6, 60),
    }
}

const UNIT_CGROUP: &str = "/system.slice/arxd.service";

fn facts() -> Facts {
    let unit = (
        UNIT_OBJECT.to_owned(),
        SERVICE.to_owned(),
        activation().invocation.to_vec(),
    );
    Facts {
        supervisor: unit.clone(),
        actor: unit,
        properties: [
            Value::U32(50),
            Value::Bytes(activation().invocation.to_vec()),
            Value::Str(UNIT_PATH.to_owned()),
            Value::Strs(vec![DROPIN_PATH.to_owned()]),
            Value::Bool(false),
            Value::Str(UNIT_CGROUP.to_owned()),
        ],
    }
}

type Mutation = Box<dyn Fn(&mut Facts)>;

#[test]
fn the_manager_must_name_one_unit_invocation_main_and_definition_for_both_tasks() {
    let a = activation();
    assert!(facts_match(&facts(), &a, 100, UNIT_CGROUP));
    let mismatches: [(&str, Mutation); 12] = [
        (
            "sibling unit",
            Box::new(|f| f.actor.0 = "/org/freedesktop/systemd1/unit/other_2eservice".into()),
        ),
        (
            "supervisor elsewhere",
            Box::new(|f| f.supervisor.1 = "other.service".into()),
        ),
        ("actor invocation", Box::new(|f| f.actor.2 = vec![9; 16])),
        (
            "both on another invocation",
            Box::new(|f| {
                f.actor.2 = vec![9; 16];
                f.supervisor.2 = vec![9; 16];
            }),
        ),
        (
            "B1 is MainPID",
            Box::new(|f| f.properties[0] = Value::U32(100)),
        ),
        (
            "another MainPID",
            Box::new(|f| f.properties[0] = Value::U32(51)),
        ),
        (
            "unit invocation",
            Box::new(|f| f.properties[1] = Value::Bytes(vec![9; 16])),
        ),
        (
            "fragment",
            Box::new(|f| f.properties[2] = Value::Str("/run/systemd/system/arxd.service".into())),
        ),
        (
            "extra drop-in",
            Box::new(|f| {
                f.properties[3] = Value::Strs(vec![
                    DROPIN_PATH.into(),
                    "/run/systemd/system/arxd.service.d/x.conf".into(),
                ]);
            }),
        ),
        (
            "no drop-in",
            Box::new(|f| f.properties[3] = Value::Strs(Vec::new())),
        ),
        (
            "pending reload",
            Box::new(|f| f.properties[4] = Value::Bool(true)),
        ),
        (
            "control group",
            Box::new(|f| f.properties[5] = Value::Str("/system.slice/x.service".into())),
        ),
    ];
    for (name, mutate) in mismatches {
        let mut f = facts();
        mutate(&mut f);
        assert!(!facts_match(&f, &a, 100, UNIT_CGROUP), "{name}");
    }
    // The supervisor itself as the asking task, or a wrong-typed answer, refuses.
    assert!(!facts_match(&facts(), &a, 50, UNIT_CGROUP));
    let mut typed = facts();
    typed.properties[0] = Value::Str("50".into());
    assert!(!facts_match(&typed, &a, 100, UNIT_CGROUP));
}

#[test]
fn the_actor_unit_is_the_arxd_service_above_the_process_leaf() {
    assert_eq!(
        actor_unit("/system.slice/arxd.service/actor/process"),
        Some("/system.slice/arxd.service")
    );
    assert_eq!(actor_unit("/system.slice/arxd.service/supervisor"), None);
    assert_eq!(
        actor_unit("/system.slice/other.service/actor/process"),
        None
    );
    assert_eq!(
        actor_unit("/system.slice/arxd.service/actor/process/x"),
        None
    );
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// The privileged CI harness's fake PID 1 (`tools/ci/b1_refusals/wire.py`) speaks exactly
/// this wire: its encodings of B1's calls and of every reply shape parse here.
#[test]
fn the_harness_manager_wire_is_byte_compatible() {
    assert_eq!(
        call(3, MANAGER_OBJECT, MANAGER, "GetUnitByPIDFD", &[Arg::Fd(0)]),
        unhex(
            "6c01000104000000030000008000000001016f00190000002f6f72672f667265656465736b746f702f73797374656d64310000000000000002017300200000006f72672e667265656465736b746f702e73797374656d64312e4d616e616765720000000000000000030173000e000000476574556e69744279504944464400000801670001680000090175000100000000000000"
        )
    );
    assert_eq!(
        call(
            4,
            UNIT_OBJECT,
            PROPERTIES,
            "Get",
            &[Arg::Str(UNIT), Arg::Str("InvocationID")]
        ),
        unhex(
            "6c01000135000000040000007800000001016f002d0000002f6f72672f667265656465736b746f702f73797374656d64312f756e69742f617278645f326573657276696365000000020173001f0000006f72672e667265656465736b746f702e444275732e50726f70657274696573000301730003000000476574000000000008016700027373001d0000006f72672e667265656465736b746f702e73797374656d64312e556e69740000000c000000496e766f636174696f6e494400"
        )
    );
    let reply = |hex: &str| {
        let bytes = unhex(hex);
        assert_eq!(message_len(&bytes), Some(bytes.len()));
        parse(&bytes)
    };
    let Some(Reply::Return {
        serial: 1,
        signature,
        body,
    }) = reply(
        "6c0200015c000000e903000012000000050175000100000008016700046f736179000000000000002d0000002f6f72672f667265656465736b746f702f73797374656d64312f756e69742f617278645f3265736572766963650000000c000000617278642e736572766963650000000010000000000102030405060708090a0b0c0d0e0f",
    )
    else {
        panic!("osay return");
    };
    assert_eq!(signature, "osay");
    assert_eq!(
        unit_of(&body),
        Some((
            UNIT_OBJECT.to_owned(),
            SERVICE.to_owned(),
            (0..16).collect::<Vec<u8>>()
        ))
    );
    for (hex, serial, value) in [
        (
            "6c0200014f000000ec0300000f000000050175000400000008016700017600000261730047000000420000002f6574632f73797374656d642f73797374656d2f617278642e736572766963652e642f35302d617278636f766f2d7374616e646172642d7269676874732e636f6e6600",
            4,
            Value::Strs(vec![DROPIN_PATH.to_owned()]),
        ),
        (
            "6c02000108000000ea0300000f00000005017500020000000801670001760000017500004d000000",
            2,
            Value::U32(77),
        ),
        (
            "6c02000108000000eb0300000f000000050175000300000008016700017600000162000000000000",
            3,
            Value::Bool(false),
        ),
    ] {
        let Some(Reply::Return {
            serial: got,
            signature,
            body,
        }) = reply(hex)
        else {
            panic!("variant return {serial}");
        };
        assert_eq!((got, signature.as_str()), (serial, "v"));
        assert_eq!(variant(&body), Some(value));
    }
    assert_eq!(
        reply(
            "6c03000100000000ed0300003800000004017300210000006f72672e667265656465736b746f702e444275732e4572726f722e4661696c6564000000000000000501750005000000"
        ),
        Some(Reply::Error { serial: 5 })
    );
}
