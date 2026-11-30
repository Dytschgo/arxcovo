//! Read-only native measurement and exclusive publication of an enrollment pin.

use super::{reviewed_network, route_watch};
use crate::{
    vm::{
        paths::{ArtifactPin, LocalPath},
        public_egress::{MAX_POLICY_BYTES, PublicEgressPolicy},
        qualification_record::digest,
        runtime::NativeRefusal,
        windows::{
            PathPin,
            qualification::{
                MAX_ENROLLMENT_BYTES, local, read_bounded, require_held_private, sink,
            },
            require_unimpersonated,
        },
    },
    win32::{current_process_token, token_data},
};
use std::io;
use windows_sys::Win32::Security::{TOKEN_QUERY, TokenElevation};

const PATH: NativeRefusal = NativeRefusal::PathCustodyUnverified;

/// Measure the Windows IPv4 topology under the given policy and fixture
/// profile. Publish the exact hashed bytes and return their enrollment pin.
///
/// # Errors
///
/// Refuses elevated execution, invalid inputs, an unverified topology, or
/// an output that cannot be published as a fresh file on D:.
pub fn measure_topology(
    policy: &str,
    profile: &str,
    output: &str,
) -> Result<ArtifactPin, NativeRefusal> {
    let identity = NativeRefusal::IdentityUnverified;
    require_unimpersonated().map_err(|_| identity)?;
    let token = current_process_token(TOKEN_QUERY).map_err(|_| identity)?;
    if token_data(&token, TokenElevation)
        .map_err(|_| identity)?
        .first()
        != Some(&0)
    {
        return Err(identity);
    }

    let output = output_path(output)?;
    let (dir, name) = output_parent(&output)?;
    require_held_private(&dir.leaf).map_err(|_| PATH)?;

    let policy = PublicEgressPolicy::parse(&read_input(policy, MAX_POLICY_BYTES)?)?;
    let (targets, open) =
        reviewed_network::profile(&read_input(profile, MAX_ENROLLMENT_BYTES)?, &policy)?;
    let watch = route_watch::RouteWatch::arm(&policy, open)?;
    let (_, bytes) = watch.sample(&policy, &targets.addresses(), std::convert::identity)?;
    let pin = ArtifactPin {
        size: bytes.len() as u64,
        sha256: digest(&bytes),
    };
    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).map_err(|_| PATH)?;
    let temporary = format!(".arx-topology-{}.partial", hex::encode(nonce));
    let committed = sink::commit_new(&dir.leaf, &temporary, name, &bytes, || {
        watch
            .require_current()
            .map_err(|_| io::Error::other("route watch retired"))
    });
    if committed.is_err() {
        watch.require_current()?;
        return Err(PATH);
    }
    Ok(pin)
}

fn output_path(raw: &str) -> Result<LocalPath, NativeRefusal> {
    let path = local(raw)?;
    if !path.as_str().as_bytes()[0].eq_ignore_ascii_case(&b'D') || path.is_drive_root() {
        return Err(PATH);
    }
    Ok(path)
}

fn output_parent(output: &LocalPath) -> Result<(PathPin, &str), NativeRefusal> {
    let (parent, name) = output.as_str().rsplit_once('\\').ok_or(PATH)?;
    // The kernel opens the rename destination directory for write.
    Ok((PathPin::open(&local(parent)?, true, true)?, name))
}

fn read_input(raw: &str, max: u64) -> Result<Vec<u8>, NativeRefusal> {
    let pin = PathPin::open(&local(raw)?, false, false)?;
    read_bounded(&pin.leaf, max).map_err(|_| PATH)
}

#[cfg(test)]
#[test]
fn topology_pin_refuses_non_d_and_unsafe_output_spellings() {
    for path in [
        r"C:\pins\topology.json",
        r"D:topology.json",
        r"D:\",
        r"D:\pins\..\topology.json",
        r"D:\pins\topology.json:stream",
        r"\\?\D:\pins\topology.json",
    ] {
        assert!(matches!(output_path(path), Err(PATH)), "{path}");
    }
    assert_eq!(
        output_path("d:/pins/topology.json").unwrap().as_str(),
        r"d:\pins\topology.json"
    );
    let volume_root_output = output_path(r"D:\topology.json").unwrap();
    assert!(matches!(output_parent(&volume_root_output), Err(PATH)));
}

#[cfg(test)]
#[test]
fn topology_pin_publishes_and_refuses_overwrite_through_the_held_parent() {
    use crate::vm::windows::tests::fixture_root;

    let (scratch, root) = fixture_root();
    let output = local(&format!(r"{root}\topology.json")).unwrap();
    let (dir, name) = output_parent(&output).unwrap();
    let stage = ".topology.partial";
    let publish = |bytes: &[u8]| sink::commit_new(&dir.leaf, stage, name, bytes, || Ok(()));

    publish(b"original topology").unwrap();
    assert_eq!(
        publish(b"different topology").unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    assert_eq!(
        std::fs::read(output.as_str()).unwrap(),
        b"original topology"
    );
    assert!(!scratch.path().join(stage).exists());
}

#[cfg(test)]
#[test]
fn topology_pin_refuses_a_junction_parent() {
    use crate::vm::windows::tests::{fixture_junction, fixture_root};

    let (_scratch, root) = fixture_root();
    let target = format!(r"{root}\target");
    std::fs::create_dir(&target).unwrap();
    let junction = format!(r"{root}\junction");
    fixture_junction(&junction, &target);
    let output = local(&format!(r"{junction}\topology.json")).unwrap();

    assert!(matches!(output_parent(&output), Err(PATH)));
    assert!(std::fs::read_dir(&target).unwrap().next().is_none());
    std::fs::remove_dir(junction).unwrap();
}
