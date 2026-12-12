use super::*;

#[test]
fn canonical_nonzero_bus_and_pidfd_ids_only() {
    for (name, valid) in [
        ("00112233445566778899aabbccddeeff", true),
        ("00112233445566778899AABBCCDDEEFF", false),
        ("00000000000000000000000000000000", false),
        ("00112233445566778899aabbccddee", false),
        ("00112233445566778899aabbccddeexx", false),
    ] {
        let mut body = Vec::new();
        string(&mut body, name);
        assert_eq!(bus_id(&body).is_ok(), valid);
    }
    let mut reply = b"\x02\0\0\0/u\0\0\x01\0\0\0a\0\0\0\x10\0\0\0".to_vec();
    reply.extend([9; 16]);
    assert_eq!(invocation(&reply, "/u", "a").unwrap(), [9; 16]);
    assert!(invocation(&reply, "/v", "a").is_err());
    assert!(invocation(&reply, "/u", "b").is_err());
    for offset in [7, 14, 16] {
        let mut malformed = reply.clone();
        malformed[offset] ^= 1;
        assert!(invocation(&malformed, "/u", "a").is_err());
    }
    assert!(invocation(&reply[..35], "/u", "a").is_err());
    reply[20..].fill(0);
    assert!(invocation(&reply, "/u", "a").is_err());
    reply[20] = 1;
    reply.push(0);
    assert!(invocation(&reply, "/u", "a").is_err());
}

// Hand-written Properties.Get reply, independent of the sender's encoder.
const REPLY: &[u8] = b"l\x02\x01\x01\x08\0\0\0\x01\0\0\0\x2f\0\0\0\
    \x05\x01u\0\x03\0\0\0\
    \x06\x01s\0\x04\0\0\0:1.7\0\0\0\0\
    \x07\x01s\0\x04\0\0\0:1.0\0\0\0\0\
    \x08\x01g\0\x01v\0\0\
    \x01u\0\0\x2a\0\0\0";

fn reply(bytes: &[u8]) -> Observation<&[u8]> {
    decode(
        bytes,
        ":1.7",
        Expected::Reply {
            serial: 3,
            sender: ":1.0",
            signature: "v",
        },
    )
}

#[test]
fn strict_header_and_correlation() {
    assert_eq!(reply(REPLY).unwrap(), b"\x01u\0\0\x2a\0\0\0");
    for n in 0..REPLY.len() {
        assert!(reply(&REPLY[..n]).is_err());
    }
    let mut extra = REPLY.to_vec();
    extra.push(0);
    assert!(reply(&extra).is_err());
    for (index, bad) in [
        (0, b'B'),
        (1, 3),
        (2, 128),
        (3, 0),
        (7, 255),
        (8, 0),
        (15, 255),
        (16, 9),
        (18, b's'),
        (20, 4),
        (24, 5),
        (31, 255),
        (35, b'8'),
        (36, 1),
        (38, 1),
        (40, 6),
        (51, b'1'),
        (61, b's'),
        (63, 1),
    ] {
        let mut bytes = REPLY.to_vec();
        bytes[index] = bad;
        assert!(reply(&bytes).is_err(), "offset {index}");
    }
}

#[test]
fn typed_handle_and_no_auto_start() {
    let get = Method {
        destination: ":1.0",
        path: "/u",
        interface: "a.b",
        member: "X",
        input: "h",
        output: "osay",
    };
    let bytes = get.encode(7, &[0; 4]);
    assert_eq!(
        bytes,
        b"l\x01\x02\x01\x04\0\0\0\x07\0\0\0\x50\0\0\0\
        \x01\x01o\0\x02\0\0\0/u\0\0\0\0\0\0\
        \x02\x01s\0\x03\0\0\0a.b\0\0\0\0\0\
        \x03\x01s\0\x01\0\0\0X\0\0\0\0\0\0\0\
        \x06\x01s\0\x04\0\0\0:1.0\0\0\0\0\
        \x08\x01g\0\x01h\0\0\x09\x01u\0\x01\0\0\0\
        \0\0\0\0"
    );
}

#[test]
fn directed_signal_is_not_a_reply_or_general_signal_handler() {
    let mut packet = vec![0; 16];
    packet[..4].copy_from_slice(&[b'l', 4, 1, 1]);
    text_field(&mut packet, 1, DRIVER_PATH);
    text_field(&mut packet, 2, DRIVER);
    text_field(&mut packet, 3, "NameAcquired");
    text_field(&mut packet, 6, ":1.7");
    text_field(&mut packet, 7, DRIVER);
    text_field(&mut packet, 8, "s");
    let mut body = Vec::new();
    string(&mut body, ":1.7");
    let signal = finish(packet, 1, &body);
    assert!(decode(&signal, ":1.7", Expected::Acquired).is_ok());
    assert!(decode(&signal, ":1.8", Expected::Acquired).is_err());
    assert!(reply(&signal).is_err());
    assert!(decode(REPLY, ":1.7", Expected::Acquired).is_err());
}
