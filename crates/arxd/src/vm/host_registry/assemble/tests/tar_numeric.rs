use super::*;

const FIELDS: [(&str, std::ops::Range<usize>); 7] = [
    ("mode", 100..108),
    ("uid", 108..116),
    ("gid", 116..124),
    ("size", 124..136),
    ("mtime", 136..148),
    ("devmajor", 329..337),
    ("devminor", 337..345),
];

#[test]
fn malformed_numeric_fields_are_refused_with_a_valid_checksum() {
    let end = [0; 1024];
    for magic in [USTAR, GNU] {
        let valid = raw_header("fixture.txt", b'0', 0, "", magic);
        assert_eq!(checked_tar(&[entry(&valid, b"")], &end), Ok(()));
        for (name, field) in FIELDS {
            let mut invalid = valid;
            invalid[field.start] = b'8';
            set_tar_checksum(&mut invalid);
            assert_eq!(
                checked_tar(&[entry(&invalid, b"")], &end),
                Err(AssembleRefusal::BaseImage),
                "{name}, magic {magic:?}"
            );
        }
    }
}

#[test]
fn octal_numeric_fields_stop_at_the_first_nul_after_trimming() {
    let end = [0; 1024];
    for magic in [USTAR, GNU] {
        let mut header = raw_header("fixture.txt", b'0', 3, "", magic);
        header[100..108].copy_from_slice(b"0644\0xyz");
        header[124..136].copy_from_slice(b"\0 3\0\xffjunk\0  ");
        set_tar_checksum(&mut header);
        assert_eq!(checked_tar(&[entry(&header, b"abc")], &end), Ok(()));

        // The bytes after the numeric terminator still count toward the checksum.
        header[107] = b'w';
        assert_eq!(
            checked_tar(&[entry(&header, b"abc")], &end),
            Err(AssembleRefusal::BaseImage)
        );
    }
}

#[test]
fn numeric_fields_accept_padded_octal_and_signed_binary() {
    let end = [0; 1024];
    for magic in [USTAR, GNU] {
        let mut octal = raw_header("fixture.txt", b'0', 3, "", magic);
        octal[100..108].copy_from_slice(b" 00644\0 ");
        octal[108..116].copy_from_slice(b" 00001  ");
        octal[116..124].copy_from_slice(b"\0 0002 \0");
        octal[124..136].copy_from_slice(b" 000000003\0 ");
        octal[329..337].fill(b' ');
        set_tar_checksum(&mut octal);
        assert_eq!(checked_tar(&[entry(&octal, b"abc")], &end), Ok(()));

        let mut binary = raw_header("fixture.txt", b'0', 0, "", magic);
        for (name, field) in FIELDS {
            let value: i64 = match name {
                "mode" => 0o644,
                "size" => 3,
                "mtime" => i64::MIN,
                _ => 70_000,
            };
            let bytes = value.to_be_bytes();
            let field = &mut binary[field];
            let copied = bytes.len().min(field.len());
            let prefix = field.len() - copied;
            field[..prefix].fill(if value.is_negative() { 0xff } else { 0 });
            field[prefix..].copy_from_slice(&bytes[bytes.len() - copied..]);
            field[0] |= 0x80;
        }
        set_tar_checksum(&mut binary);
        assert_eq!(checked_tar(&[entry(&binary, b"abc")], &end), Ok(()));
    }
}

#[test]
fn binary_overflow_negative_sizes_and_invalid_octal_prefixes_are_refused() {
    let end = [0; 1024];
    let valid = raw_header("fixture.txt", b'0', 0, "", GNU);
    for (field, bytes) in [
        (124..136, &[0xff; 12][..]),
        (124..136, &[0x81, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        (136..148, &[0xfe, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        (100..108, b"0648\0xyz"),
        (100..108, b"+644\0xyz"),
    ] {
        let mut invalid = valid;
        invalid[field].copy_from_slice(bytes);
        set_tar_checksum(&mut invalid);
        assert_eq!(
            checked_tar(&[entry(&invalid, b"")], &end),
            Err(AssembleRefusal::BaseImage)
        );
    }
}
