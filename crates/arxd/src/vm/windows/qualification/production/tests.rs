use super::*;
use crate::vm::{
    paths::{Artifact, ArtifactPin, ArtifactRole, FileIdentity, LocalPath},
    qemu_args::{
        BootPurpose, BootRecipe, SerialName, StaticNetwork, golden_info, qualifier_create,
    },
    runtime::InstallerPhase,
    static_web::OriginPortLease,
};
use std::os::windows::ffi::OsStrExt;
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
};

#[path = "custody_tests.rs"]
pub(in crate::vm::windows::qualification) mod custody;

mod inspection_release;
mod launch_validation;
mod start_refusal;
mod workspace_custody;

fn identity(id: u8) -> FileIdentity {
    FileIdentity {
        volume: 1,
        file: [id; 16],
    }
}

fn workspace() -> WorkspaceBinding {
    WorkspaceBinding {
        generation: [1; 16],
        production: identity(1),
        workspace: identity(2),
        lease: identity(3),
    }
}

fn pair(generation: Id) -> PairSlots {
    PairSlots {
        disk: ArtifactSlot {
            generation,
            role: "disk",
            key: [1; 16],
        },
        vars: ArtifactSlot {
            generation,
            role: "vars",
            key: [2; 16],
        },
    }
}

fn current_user_sid() -> (Vec<usize>, String) {
    let token = process_token(unsafe { GetCurrentProcess() }, TOKEN_QUERY).unwrap();
    let data = token_data(&token, TokenUser).unwrap();
    let sid = unsafe { (*data.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let mut text = null_mut();
    assert_ne!(unsafe { ConvertSidToStringSidW(sid, &raw mut text) }, 0);
    let len = (0..).take_while(|&i| unsafe { *text.add(i) } != 0).count();
    let string = String::from_utf16(unsafe { std::slice::from_raw_parts(text, len) }).unwrap();
    unsafe { LocalFree(text.cast()) };
    (data, string)
}

pub(super) fn sid_ptr(data: &[usize]) -> PSID {
    unsafe { (*data.as_ptr().cast::<TOKEN_USER>()).User.Sid }
}

pub(super) fn create_dir_sddl(parent: &Path, name: &str, sddl: &str) -> LocalPath {
    let path = parent.join(name);
    let mut descriptor = null_mut();
    let wide_sddl: Vec<u16> = OsStr::new(sddl).encode_wide().chain(Some(0)).collect();
    assert_ne!(
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide_sddl.as_ptr(),
                1,
                &raw mut descriptor,
                null_mut(),
            )
        },
        0
    );
    let attributes = SECURITY_ATTRIBUTES {
        nLength: struct_size_u32::<SECURITY_ATTRIBUTES>(),
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    let ok = unsafe { CreateDirectoryW(wide(&path).as_ptr(), &raw const attributes) };
    unsafe { LocalFree(descriptor) };
    assert_ne!(ok, 0, "{}", io::Error::last_os_error());
    LocalPath::parse(path.to_str().unwrap()).unwrap()
}

fn create_file_sddl(parent: &LocalPath, name: &str, sddl: &str) -> LocalPath {
    let path = parent.join(name).unwrap();
    let mut descriptor = null_mut();
    let wide_sddl: Vec<u16> = OsStr::new(sddl).encode_wide().chain(Some(0)).collect();
    assert_ne!(
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide_sddl.as_ptr(),
                1,
                &raw mut descriptor,
                null_mut(),
            )
        },
        0
    );
    let attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).expect("size fits in u32"),
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    let handle = unsafe {
        CreateFileW(
            wide(path.as_str()).as_ptr(),
            FILE_GENERIC_WRITE,
            FILE_SHARE_READ,
            &raw const attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    unsafe { LocalFree(descriptor) };
    let file = File::from(unsafe { owned(handle) }.unwrap());
    drop(file);
    path
}

fn private_dir(parent: &Path, name: &str) -> (Vec<usize>, String, LocalPath) {
    let (data, text) = current_user_sid();
    let path = create_dir_sddl(parent, name, &format!("O:{text}D:P(A;OICI;FA;;;{text})"));
    (data, text, path)
}

pub(in crate::vm::windows::qualification) fn unbacked_qcow2_header(virtual_size: u64) -> Vec<u8> {
    let mut cluster = vec![0u8; 65_536];
    cluster[..4].copy_from_slice(b"QFI\xfb");
    cluster[4..8].copy_from_slice(&3u32.to_be_bytes());
    cluster[20..24].copy_from_slice(&16u32.to_be_bytes());
    cluster[24..32].copy_from_slice(&virtual_size.to_be_bytes());
    cluster[96..100].copy_from_slice(&4u32.to_be_bytes());
    cluster[100..104].copy_from_slice(&104u32.to_be_bytes());
    cluster
}

fn pin_for(bytes: &[u8]) -> ArtifactPin {
    ArtifactPin {
        size: bytes.len() as u64,
        sha256: crate::vm::qualification_record::digest(bytes),
    }
}

fn slot_path(root: &LocalPath, slot: ArtifactSlot) -> LocalPath {
    root.join(&format!("{}-{}", slot.role, hex::encode(slot.key)))
        .unwrap()
}

fn synthetic_artifact(role: ArtifactRole, path: LocalPath, id: u8) -> Artifact {
    Artifact::new(role, path)
        .unwrap()
        .with_identity(identity(id))
        .with_pin(ArtifactPin {
            size: 64,
            sha256: [id; 32],
        })
}

pub(in crate::vm::windows::qualification) fn held_test_workspace(
    temp: &Path,
    generation: Id,
) -> (PathPin, ProductionWorkspace, Vec<usize>, String) {
    let (owner_data, owner_text, production_path) = private_dir(temp, "production");
    let workspace_path = create_dir_sddl(
        Path::new(production_path.as_str()),
        &hex::encode(generation),
        &format!("O:{owner_text}D:P(A;OICI;FA;;;{owner_text})"),
    );
    let lease = create_file_sddl(
        &workspace_path,
        GENERATION_LEASE,
        &format!("O:{owner_text}D:P(A;;FA;;;{owner_text})"),
    );
    let production = PathPin::open(&production_path, true, false).unwrap();
    let expected = fixture_binding(&production, generation, &workspace_path, &lease);
    let ws = hold_workspace_under(&production, sid_ptr(&owner_data), expected).unwrap();
    (production, ws, owner_data, owner_text)
}

fn fixture_binding(
    production: &PathPin,
    generation: Id,
    directory: &LocalPath,
    lease: &LocalPath,
) -> WorkspaceBinding {
    WorkspaceBinding {
        production: production.identity,
        generation,
        workspace: PathPin::open(directory, true, false).unwrap().identity,
        lease: file_identity(&File::open(lease.as_str()).unwrap(), false)
            .unwrap()
            .0,
    }
}

fn start_pair_at(
    workspace: &ProductionWorkspace,
    slots: PairSlots,
    bytes: &[u8],
) -> (StartPair, [LocalPath; 2]) {
    use sha2::{Digest, Sha256};
    let paths = [slots.disk, slots.vars].map(|slot| slot_path(&workspace.root.path, slot));
    let evidence = paths.each_ref().map(|path| {
        std::fs::write(path.as_str(), bytes).unwrap();
        ArtifactEvidence {
            identity: PathPin::open(path, false, false).unwrap().identity,
            directory: workspace.binding().workspace.file,
            pin: ArtifactPin {
                size: bytes.len() as u64,
                sha256: Sha256::digest(bytes).into(),
            },
        }
    });
    (StartPair { slots, evidence }, paths)
}

fn start_pair(workspace: &ProductionWorkspace) -> (StartPair, [LocalPath; 2]) {
    let slots = pair(workspace.binding().generation);
    start_pair_at(workspace, slots, b"stopped synthetic bytes")
}

fn refused_child() -> Child {
    match crate::vm::windows::tests::fixture_launch(0) {
        Some((child, _stdio)) => child,
        // Runners that deny nested Jobs still exercise the refusal with an
        // empty Job and a synthetic signaled exit handle.
        None => Child {
            job: Job::new(256 * 1024 * 1024, None).unwrap(),
            process: unsafe { owned(CreateEventW(null(), 1, 1, null())) }.unwrap(),
            suspended: None,
            _desktop: None,
        },
    }
}

fn struct_size_u32<T>() -> u32 {
    u32::try_from(std::mem::size_of::<T>()).expect("size fits in u32")
}
