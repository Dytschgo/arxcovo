use super::*;

const END: [u8; 1024] = [0; 1024];

fn file(size: u64, data: &[u8]) -> Vec<u8> {
    entry(&raw_header("notes.txt", b'0', size, "", USTAR), data)
}

fn hard_link() -> Vec<u8> {
    entry(&raw_header("copy.txt", b'1', 0, "notes.txt", USTAR), b"")
}

fn gnu_name(kind: u8, name: &str) -> Vec<u8> {
    let data = format!("{name}\0");
    entry(
        &raw_header("././@LongLink", kind, data.len() as u64, "", GNU),
        data.as_bytes(),
    )
}

#[test]
fn pax_numeric_overrides_use_signed_decimal_and_fractional_times() {
    let values = [
        ("uid", "+42", "4.2", "9223372036854775808"),
        ("gid", "-42", " 42", "-9223372036854775809"),
        ("mtime", "-1.12345678901", "1.2.3", "9223372036854775808"),
        ("atime", "-0.5", ".5", "-9223372036854775809"),
        ("ctime", "+1.", "1.x", "9223372036854775808"),
        ("size", "+0", "-1", "9223372036854775808"),
    ];
    for (key, valid, invalid, overflow) in values {
        for value in [valid, ""] {
            assert_eq!(
                checked_tar(&[pax_header(b'x', &[(key, value)]), file(0, b"")], &END),
                Ok(()),
                "{key}={value}"
            );
        }
        for value in [invalid, overflow] {
            assert_eq!(
                checked_tar(&[pax_header(b'x', &[(key, value)]), file(0, b"")], &END),
                Err(AssembleRefusal::BaseImage),
                "{key}={value}"
            );
        }
    }
}

#[test]
fn pax_merges_last_values_and_leaves_fixed_fields_for_empty_values() {
    let parts = [
        pax_header(b'x', &[("size", "1"), ("uid", "draft")]),
        pax_header(
            b'x',
            &[
                ("gid", "draft"),
                ("gid", "12"),
                ("path", "draft.txt"),
                ("path", ""),
                ("linkpath", ""),
            ],
        ),
        hard_link(),
        file(2, b"ok"),
    ];
    assert_eq!(checked_tar(&parts, &END), Ok(()));
    assert_eq!(
        checked_tar(
            &[
                pax_header(b'x', &[("size", "2")]),
                file(0, b"ok"),
                hard_link()
            ],
            &END,
        ),
        Ok(())
    );
}

/// Exercise assembly, including digest verification and cleanup, with either
/// supported encoding of the same synthetic tar.
fn assert_base_layer(parts: &[Vec<u8>], expected: Result<(), AssembleRefusal>, label: &str) {
    let mut tar = parts.concat();
    tar.extend_from_slice(&END);
    let diff_id = Digest::of(&tar);
    let compressed = gzip(&tar);
    for (bytes, media) in [(tar, LAYER_MEDIA[0]), (compressed, LAYER_MEDIA[1])] {
        let fixture = Fixture::with(base_from(
            &BaseLayerFixture {
                bytes,
                media,
                diff_id,
            },
            |_| {},
            |_| {},
        ));
        let out = fixture.out("pax");
        assert_eq!(
            assemble(&fixture.inputs(), &out).map(|_| ()),
            expected,
            "{label}, {media}"
        );
        if expected.is_err() {
            assert!(no_files(&out), "{label}, {media}");
        }
    }
}

#[test]
fn plain_and_gzip_layers_apply_pax_numbers() {
    let metadata = [
        ("uid", "42"),
        ("gid", "17"),
        ("mtime", "-1.25"),
        ("size", "2"),
    ];
    assert_base_layer(
        &[pax_header(b'x', &metadata), file(0, b"ok")],
        Ok(()),
        "valid numeric fields",
    );
    for index in 0..metadata.len() {
        let mut fields = metadata;
        fields[index].1 = "draft";
        assert_base_layer(
            &[pax_header(b'x', &fields), file(0, b"ok")],
            Err(AssembleRefusal::BaseImage),
            fields[index].0,
        );
    }
}

#[test]
fn plain_and_gzip_layers_accept_textual_pax_owner_metadata() {
    assert_base_layer(
        &[
            pax_header(b'x', &[("uname", "editor"), ("gname", "contributors")]),
            file(0, b""),
        ],
        Ok(()),
        "textual owner metadata",
    );
}

#[test]
fn plain_and_gzip_layers_check_effective_gnu_names_in_either_order() {
    for (kind, key) in [(b'L', "path"), (b'K', "linkpath")] {
        // A root marker is a directory name, never a file or hard-link target.
        for (pax, gnu, expected) in [
            (".", "notes.txt", Ok(())),
            ("notes.txt", ".", Err(AssembleRefusal::BaseImage)),
        ] {
            let mut headers = [pax_header(b'x', &[(key, pax)]), gnu_name(kind, gnu)];
            for _ in 0..2 {
                let destination = if kind == b'K' {
                    hard_link()
                } else {
                    file(0, b"")
                };
                assert_base_layer(
                    &[
                        file(0, b""),
                        headers[0].clone(),
                        headers[1].clone(),
                        destination,
                    ],
                    expected,
                    key,
                );
                headers.swap(0, 1);
            }
        }
    }
}

#[test]
fn global_headers_end_the_pending_local_metadata() {
    assert_eq!(
        checked_tar(
            &[
                pax_header(b'x', &[("size", "2")]),
                gnu_name(b'L', "chapter.txt"),
                pax_header(b'g', &[("comment", "fixture")]),
            ],
            &END,
        ),
        Ok(())
    );
}
