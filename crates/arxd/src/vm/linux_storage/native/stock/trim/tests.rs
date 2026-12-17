#![forbid(unsafe_code)]

use super::*;

#[test]
fn needs_a_matching_digest_and_an_unambiguous_mount_nodiscard_option() {
    let valid =
        b"[Unit]\nDescription=TEST mount\n[Mount]\nWhat=/dev/loop9\nOptions=nodev,nodiscard\n";
    let digest = |bytes: &[u8]| <[u8; 32]>::from(Sha256::digest(bytes));
    assert!(validate_unit(valid, digest(valid)).is_ok());
    assert!(validate_unit(valid, [0; 32]).is_err());
    for text in [
        "[Mount]\nOptions=rw\n",
        "[Mount]\nOptions=rw,nodev,nosuid,noexec,grpquota\n",
        "[Mount]\nOptions=discard,nodiscard\n",
        "[Mount]\nOptions=nodiscard,discard=async\n",
        "[Mount]\nOptions=nodiscard, discard\n",
        "[Mount]\nOptions=nodiscard\\\n,discard\n",
        "[Mount]\nOptions=nodiscard\nOptions=discard\n",
        "[Mount]\n# Options=nodiscard\n",
        "[Unit]\nOptions=nodiscard\n[Mount]\n",
        "[Mount]\nOptions=\"nodiscard\"\n",
        "[Mount]\nOptions=nodiscard,\n",
    ] {
        let bytes = text.as_bytes();
        assert!(validate_unit(bytes, digest(bytes)).is_err(), "{text}");
    }
}
