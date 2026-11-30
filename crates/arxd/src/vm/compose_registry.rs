//! Host-side release validation of Compose image registries (ADR 0087 PR 3).
//!
//! The recipe's Docker daemon marks slirp's host alias `10.0.2.2/32` as a
//! plain-HTTP registry for any port, so the recipe digest stays independent
//! of the site. Release validation narrows that allowance to the single host
//! port that the VM's held egress policy enrolls. It refuses every other
//! private, loopback, single-label or numeric registry host by name. That
//! refusal guards against mistakes and is not a security boundary: in `open`
//! mode a public-looking name may resolve to a LAN registry, and pulls follow
//! the VM's egress policy (ADR 0087, "Pull destinations in open mode").
//! Digest pinning fixes image identity whatever the source.
//!
//! This check grants no network access. A production boot of a host-port
//! policy still requires arxd's held registry to pass its listener-ownership
//! check (`vm::host_registry`, ADR 0087 PR 4a). A name that resolves to a host-denied address at pull time is
//! refused by the egress fence, which admits only `10.0.2.2:<enrolled port>`
//! on the host. Only `10.0.2.2/32` and Docker's built-in loopback ranges may
//! use plain HTTP, and loopback names are refused here.

use super::public_egress::{HOST_ALIAS, host_port_enrollable};
use arx_guest::compose::is_image_ref;
use std::net::Ipv4Addr;

/// Name suffixes that never denote a public registry.
const PRIVATE_SUFFIXES: [&str; 5] = ["localhost", "local", "internal", "lan", "arpa"];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RegistryRefusal {
    /// Not a canonical, lowercase, digest-pinned reference. This covers tags,
    /// userinfo, IPv6 literals, schemes and uppercase.
    Malformed,
    /// A host-alias reference that does not name exactly the enrolled host
    /// port in canonical decimal, or a VM whose policy enrolls none.
    HostPort,
    /// A private, loopback, single-label or numeric registry host.
    Private,
}

/// Admit one release image for a VM whose held egress policy enrolls
/// `host_port`. Docker Hub references (no registry component) and public
/// registry names pass unchanged.
pub(crate) fn admit(image: &str, host_port: Option<u16>) -> Result<(), RegistryRefusal> {
    if !is_image_ref(image) {
        return Err(RegistryRefusal::Malformed);
    }
    let Some(registry) = registry(image) else {
        return Ok(());
    };
    let (host, port) = match registry.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (registry, None),
    };
    // The strict parser takes exactly four decimal octets without leading
    // zeros, so only the canonical spelling names the alias. Other spellings
    // are refused below as numeric hosts.
    if host.parse::<Ipv4Addr>() == Ok(HOST_ALIAS) {
        let enrolled = host_port
            .filter(|port| host_port_enrollable(*port))
            .ok_or(RegistryRefusal::HostPort)?;
        // `is_image_ref` admitted only a decimal port of at most five digits.
        let exact =
            port.is_some_and(|port| !port.starts_with('0') && port.parse::<u16>() == Ok(enrolled));
        return if exact {
            Ok(())
        } else {
            Err(RegistryRefusal::HostPort)
        };
    }
    if private_host(host) {
        return Err(RegistryRefusal::Private);
    }
    Ok(())
}

/// The registry component under Docker's rule: the first of several path
/// components when it contains `.` or `:` or is `localhost`.
fn registry(image: &str) -> Option<&str> {
    let name = image.split_once('@').map_or(image, |(name, _)| name);
    let (first, _) = name.split_once('/')?;
    (first.contains('.') || first.contains(':') || first == "localhost").then_some(first)
}

/// `is_image_ref` has already admitted only nonempty lowercase labels.
fn private_host(host: &str) -> bool {
    let labels: Vec<&str> = host.split('.').collect();
    let numeric = |label: &&str| label.bytes().all(|byte| byte.is_ascii_digit());
    // A single label resolves through the guest's search domains.
    labels.len() < 2
        // No top-level domain starts with a digit. This refuses IPv4 literals
        // in every resolver form, including `010.0.2.2` and `0x0a.0.2.2`.
        || labels
            .last()
            .is_some_and(|label| label.as_bytes()[0].is_ascii_digit())
        // An embedded dotted quad, as wildcard DNS such as `10.0.2.2.nip.io`.
        || labels.windows(4).any(|quad| quad.iter().all(numeric))
        || PRIVATE_SUFFIXES.iter().any(|suffix| {
            host == *suffix
                || host
                    .strip_suffix(suffix)
                    .is_some_and(|rest| rest.ends_with('.'))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use RegistryRefusal::{HostPort, Malformed, Private};

    const PORT: u16 = 5000;

    fn image(name: &str) -> String {
        format!("{name}@sha256:{}", "ab".repeat(32))
    }

    #[test]
    fn the_host_alias_admits_exactly_the_enrolled_port() {
        let alias = image("10.0.2.2:5000/calm-life");
        assert_eq!(admit(&alias, Some(PORT)), Ok(()));
        assert_eq!(
            admit(&image("10.0.2.2:5000/owner/calm-life"), Some(PORT)),
            Ok(())
        );
        for (name, enrolled, label) in [
            ("10.0.2.2:5000/calm-life", None, "no host port enrolled"),
            ("10.0.2.2:5000/calm-life", Some(5001), "another port"),
            ("10.0.2.2:5001/calm-life", Some(PORT), "wrong port"),
            ("10.0.2.2:05000/calm-life", Some(PORT), "non-canonical port"),
            ("10.0.2.2/calm-life", Some(PORT), "implicit port"),
            ("10.0.2.2:443/calm-life", Some(443), "privileged port"),
            (
                "10.0.2.2:49152/calm-life",
                Some(49152),
                "origin forward port",
            ),
        ] {
            assert_eq!(admit(&image(name), enrolled), Err(HostPort), "{label}");
        }
    }

    #[test]
    fn every_other_private_or_numeric_registry_is_refused() {
        for name in [
            "10.0.2.3:5000/calm-life",
            "10.0.2.15:5000/calm-life",
            "127.0.0.1:5000/calm-life",
            "192.168.1.20:5000/calm-life",
            "172.16.0.1/calm-life",
            "100.64.0.1/calm-life",
            "169.254.1.1/calm-life",
            "8.8.8.8:5000/calm-life",
            "010.0.2.2:5000/calm-life",
            "10.0.2.02:5000/calm-life",
            "0x0a.0.2.2:5000/calm-life",
            "10.0.514:5000/calm-life",
            "10.0.2.2.nip.io:5000/calm-life",
            "app.10.0.2.2.sslip.io/calm-life",
            "localhost/calm-life",
            "localhost:5000/calm-life",
            "registry.localhost:5000/calm-life",
            "registry:5000/calm-life",
            "0x0a000202:5000/calm-life",
            "nas.local/calm-life",
            "build.internal/calm-life",
            "nas.lan:5000/calm-life",
            "registry.home.arpa/calm-life",
            "2.0.2.10.in-addr.arpa/calm-life",
        ] {
            for enrolled in [None, Some(PORT)] {
                assert_eq!(admit(&image(name), enrolled), Err(Private), "{name}");
            }
        }
    }

    #[test]
    fn tags_userinfo_ipv6_and_uppercase_are_malformed() {
        let digest = "ab".repeat(32);
        for reference in [
            "10.0.2.2:5000/calm-life:latest".to_owned(),
            "10.0.2.2:5000/calm-life".to_owned(),
            image("10.0.2.2:5000/calm-life:v1"),
            format!("owner@10.0.2.2:5000/calm-life@sha256:{digest}"),
            format!("owner:secret@10.0.2.2:5000/calm-life@sha256:{digest}"),
            image("[::ffff:10.0.2.2]:5000/calm-life"),
            image("[fd00::2]:5000/calm-life"),
            image("http://10.0.2.2:5000/calm-life"),
            image("10.0.2.2:5000/Calm-Life"),
            image("LOCALHOST:5000/calm-life"),
            image("Registry.Example.Test/calm-life"),
            format!("10.0.2.2:5000/calm-life@sha256:{}", "AB".repeat(32)),
            format!("10.0.2.2:5000/calm-life@sha256:{}", "a".repeat(63)),
            format!("10.0.2.2:5000/calm-life@sha512:{digest}"),
            image("10.0.2.2.:5000/calm-life"),
            image("10.0.2.2:5000//calm-life"),
            image("10.0.2.2:65536/calm-life"),
            image("10.0.2.2:5000"),
        ] {
            for enrolled in [None, Some(PORT)] {
                assert_eq!(admit(&reference, enrolled), Err(Malformed), "{reference}");
            }
        }
    }

    #[test]
    fn public_registries_pass_with_or_without_a_host_port() {
        for name in [
            "calm/web",
            "web",
            "docker.io/library/ubuntu",
            "ghcr.io/owner/app",
            "registry.example.test/calm/web",
            "registry.example.test:443/calm/web",
            "example.invalid/api",
            "10-0-2-2.example.test/app",
        ] {
            for enrolled in [None, Some(PORT)] {
                assert_eq!(admit(&image(name), enrolled), Ok(()), "{name}");
            }
        }
    }

    #[test]
    fn release_enrollment_applies_the_held_host_port() {
        let release = |name: &str| -> crate::vm::compose::ReleaseInput {
            serde_json::from_value(serde_json::json!({
                "vm_id": "11".repeat(16),
                "release_id": "22".repeat(16),
                "manifest": {
                    "schema": arx_guest::compose::MANIFEST_SCHEMA,
                    "project_id": "fixture",
                    "volumes": [], "secrets": [],
                    "services": [{
                        "name": "api",
                        "image": image(name),
                        "platform": arx_guest::compose::PLATFORM,
                        "uid": 10001, "gid": 10001, "read_only_rootfs": true,
                        "environment": [], "mounts": [], "secrets": [],
                        "limits": {"cpu_millis": 500, "memory_mib": 512, "pids": 32}
                    }],
                },
            }))
            .unwrap()
        };
        let alias = "10.0.2.2:5000/calm-life";
        assert!(release(alias).enroll().is_err(), "no host port enrolled");
        assert!(release(alias).enroll_for(Some(5001)).is_err());
        let enrolled = release(alias).enroll_for(Some(PORT)).unwrap();
        assert_eq!(enrolled.project.images(), [image(alias)]);
        assert!(
            release("192.168.1.20:5000/calm-life")
                .enroll_for(Some(PORT))
                .is_err()
        );
        assert!(release("registry.example.test/calm/web").enroll().is_ok());
    }
}
