use super::user_scope_dpapi;

fn header(version: u32, provider: [u8; 16], flags: u32) -> Vec<u8> {
    let mut blob = version.to_le_bytes().to_vec();
    blob.extend_from_slice(&provider);
    blob.extend_from_slice(&1u32.to_le_bytes());
    blob.extend_from_slice(&[7; 16]);
    blob.extend_from_slice(&flags.to_le_bytes());
    blob.extend_from_slice(&[0; 32]);
    blob
}

const PROVIDER: [u8; 16] = [
    0xd0, 0x8c, 0x9d, 0xdf, 0x01, 0x15, 0xd1, 0x11, 0x8c, 0x7a, 0x00, 0xc0, 0x4f, 0xc2, 0x97, 0xeb,
];

#[test]
fn dpapi_scope_accepts_only_user_scope_version_one_blobs() {
    assert!(user_scope_dpapi(&header(1, PROVIDER, 0x1)));
    assert!(!user_scope_dpapi(&header(1, PROVIDER, 0x4)));
    assert!(!user_scope_dpapi(&header(1, PROVIDER, 0x5)));
    assert!(!user_scope_dpapi(&header(2, PROVIDER, 0)));
    assert!(!user_scope_dpapi(&header(1, [0; 16], 0)));
    assert!(!user_scope_dpapi(&header(1, PROVIDER, 0)[..43]));
    assert!(!user_scope_dpapi(&[]));
}

/// DPAPI output for `value` under the current login.
#[cfg(all(windows, target_arch = "x86_64"))]
fn protect(value: &[u8], flags: u32) -> Vec<u8> {
    use std::ptr::null;
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::Cryptography::{CRYPT_INTEGER_BLOB, CryptProtectData},
    };
    let mut value = value.to_vec();
    let input = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(value.len()).unwrap(),
        pbData: value.as_mut_ptr(),
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    // DPAPI allocates the output; it is copied out and then released.
    unsafe {
        assert_ne!(
            CryptProtectData(
                &raw const input,
                null(),
                null(),
                null(),
                null(),
                flags,
                &raw mut output
            ),
            0
        );
        let blob = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
        LocalFree(output.pbData.cast());
        blob
    }
}

/// Real DPAPI output under the current login, in both scopes.
#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn dpapi_scope_matches_real_protected_blobs() {
    use windows_sys::Win32::Security::Cryptography::{
        CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN,
    };
    let mut user = protect(b"synthetic scope probe", CRYPTPROTECT_UI_FORBIDDEN);
    let mut machine = protect(
        b"synthetic scope probe",
        CRYPTPROTECT_UI_FORBIDDEN | CRYPTPROTECT_LOCAL_MACHINE,
    );
    assert!(user_scope_dpapi(&user));
    assert!(!user_scope_dpapi(&machine));
    assert_eq!(
        super::unprotect_current_user(&mut user, 64)
            .unwrap()
            .as_slice(),
        b"synthetic scope probe"
    );
    assert!(super::unprotect_current_user(&mut machine, 64).is_err());
}

/// The decrypted credential is bounded by `max` inclusively, never empty, and
/// a user-scope blob that fails DPAPI's integrity check is refused.
#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn unprotect_bounds_the_plaintext_and_refuses_empty_or_corrupt_blobs() {
    use windows_sys::Win32::Security::Cryptography::CRYPTPROTECT_UI_FORBIDDEN;
    let probe = b"synthetic scope probe";
    let user = protect(probe, CRYPTPROTECT_UI_FORBIDDEN);
    let unprotect = |blob: &[u8], max| super::unprotect_current_user(&mut blob.to_vec(), max);
    assert_eq!(
        unprotect(&user, probe.len()).unwrap().as_slice(),
        probe,
        "a plaintext exactly at the bound"
    );
    let over = unprotect(&user, probe.len() - 1).unwrap_err();
    assert_eq!(over.to_string(), "publication credential unavailable");
    assert!(unprotect(&user, 0).is_err(), "a zero bound admits nothing");
    let empty = protect(b"", CRYPTPROTECT_UI_FORBIDDEN);
    assert!(user_scope_dpapi(&empty));
    assert!(unprotect(&empty, 64).is_err(), "an empty credential");
    let mut corrupt = user.clone();
    *corrupt.last_mut().unwrap() ^= 0x01;
    assert!(
        user_scope_dpapi(&corrupt),
        "the header still reads user scope"
    );
    assert!(
        unprotect(&corrupt, 64).is_err(),
        "a failed DPAPI integrity check"
    );
    // A refused header never reaches DPAPI, even for a well-formed tail.
    let mut machine_flagged = user.clone();
    machine_flagged[40] |= 0x4;
    assert!(unprotect(&machine_flagged, 64).is_err());
}

/// Windows owner-only check. Files get exact DACLs from SDDL through the
/// crate's safe Win32 wrappers, so these fixtures add no `unsafe`.
#[cfg(windows)]
mod windows {
    use super::super::private;
    use crate::win32::{LocalSecurity, current_process_token, open_file, token_data};
    use std::path::{Path, PathBuf};
    use windows_sys::Win32::{
        Security::{TOKEN_QUERY, TokenUser},
        Storage::FileSystem::{CREATE_NEW, FILE_GENERIC_READ},
    };

    /// The current login's SID in string form, for SDDL. `token_data` holds
    /// the `TOKEN_USER` and the SID it points to in one aligned buffer, so the
    /// SID is read from the buffer's bytes at the pointer's offset.
    fn me() -> String {
        let data = token_data(&current_process_token(TOKEN_QUERY).unwrap(), TokenUser).unwrap();
        let bytes: Vec<u8> = data.iter().flat_map(|word| word.to_ne_bytes()).collect();
        // `TOKEN_USER.User.Sid` is the buffer's first word.
        let offset = data[0]
            .checked_sub(data.as_ptr().addr())
            .expect("the SID lies inside the token buffer");
        let sid = &bytes[offset..];
        assert_eq!(sid[0], 1, "SID revision");
        let authority = sid[2..8]
            .iter()
            .fold(0u64, |value, &byte| (value << 8) | u64::from(byte));
        let parts: Vec<String> = sid[8..8 + 4 * usize::from(sid[1])]
            .chunks_exact(4)
            .map(|part| u32::from_le_bytes(part.try_into().unwrap()).to_string())
            .collect();
        let text = format!("S-1-{authority}-{}", parts.join("-"));
        LocalSecurity::sid(&text).expect("a well-formed SID string");
        text
    }

    /// Create the file `path` with exactly the security descriptor `sddl`; the
    /// owner defaults to the current login.
    fn create(path: &Path, sddl: &str) -> PathBuf {
        let descriptor =
            LocalSecurity::parse(sddl).unwrap_or_else(|error| panic!("{sddl}: {error}"));
        open_file(path, FILE_GENERIC_READ, 0, CREATE_NEW, Some(&descriptor))
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        path.to_path_buf()
    }

    fn refusal(path: &Path) -> String {
        private(path).unwrap_err().to_string()
    }

    #[test]
    fn private_admits_only_the_current_user_system_and_administrators() {
        let dir = tempfile::tempdir().unwrap();
        let me = me();
        let file = |name: &str, sddl: &str| create(&dir.path().join(name), sddl);
        for (name, sddl) in [
            ("owner", format!("D:P(A;;FA;;;{me})")),
            ("system", format!("D:P(A;;FA;;;{me})(A;;FA;;;SY)")),
            ("admins", format!("D:P(A;;FA;;;{me})(A;;FA;;;BA)")),
            (
                "all-three",
                format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{me})"),
            ),
            // A deny ACE grants nothing, whoever it names.
            ("deny", format!("D:P(D;;FA;;;WD)(A;;FA;;;{me})(D;;FW;;;BU)")),
            // An empty DACL grants nothing; the owner can still read it.
            ("empty", "D:P".to_string()),
            (
                "inherit-only-admins",
                format!("D:P(A;;FA;;;{me})(A;OICIIO;FA;;;BA)"),
            ),
        ] {
            let path = file(name, &sddl);
            assert!(private(&path).is_ok(), "{name}: {sddl}");
        }
        for (name, sddl) in [
            ("everyone", format!("D:P(A;;FA;;;{me})(A;;FR;;;WD)")),
            ("users", format!("D:P(A;;FA;;;{me})(A;;0x1;;;BU)")),
            ("authenticated", format!("D:P(A;;FA;;;AU)(A;;FA;;;{me})")),
            (
                "network",
                format!("D:P(A;;FA;;;{me})(A;;FA;;;SY)(A;;FR;;;NU)"),
            ),
            ("only-other", "D:P(A;;FA;;;WD)".to_string()),
            // An inherit-only grant still names a recipient, so it is checked too.
            (
                "inherit-only-everyone",
                format!("D:P(A;;FA;;;{me})(A;OICIIO;FR;;;WD)"),
            ),
        ] {
            let path = file(name, &sddl);
            assert_eq!(
                refusal(&path),
                "private owner-only permissions required",
                "{name}: {sddl}"
            );
        }
    }

    #[test]
    fn private_refuses_open_unsupported_or_missing_dacls() {
        let dir = tempfile::tempdir().unwrap();
        let me = me();
        // A null DACL grants everyone everything.
        let open = create(&dir.path().join("open"), "D:NO_ACCESS_CONTROL");
        assert_eq!(refusal(&open), "private DACL required");
        // Only basic allow and deny ACEs are understood; an object ACE is refused.
        let object = create(
            &dir.path().join("object"),
            &format!("D:P(A;;FA;;;{me})(OA;;FR;00000000-0000-0000-0000-000000000001;;{me})"),
        );
        assert_eq!(refusal(&object), "unsupported private DACL entry");
        let missing = dir.path().join("missing");
        assert_eq!(refusal(&missing), "cannot inspect private permissions");
    }
}
