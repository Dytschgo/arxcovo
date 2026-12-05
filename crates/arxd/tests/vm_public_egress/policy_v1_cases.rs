use arxd::vm::public_egress::{
    EgressRefusal::{self, *},
    MAX_POLICY_BYTES,
};

use super::{HEAD, SITE, seal};

type PolicyParseCase = (String, EgressRefusal, &'static str);

pub(super) fn malformed_cases(text: &str, digest: &str) -> impl Iterator<Item = PolicyParseCase> {
    version_and_interface_cases()
        .into_iter()
        .chain(address_and_deny_cases())
        .chain(wire_format_cases(text, digest))
}

fn head(replace: &str, with: &str) -> String {
    HEAD.replacen(replace, with, 1)
}

fn version_and_interface_cases() -> [PolicyParseCase; 12] {
    [
        (
            seal(&head("version=1", "version=2"), &SITE),
            PolicyMalformed,
            "v2 without its mode line",
        ),
        (
            seal(&head("version=1", "version=3"), &SITE),
            PolicyVersion,
            "v3",
        ),
        (
            seal(
                &head(
                    "gateway=192.168.1.1\n",
                    "gateway=192.168.1.1\nhost_port=5000\n",
                ),
                &SITE,
            ),
            PolicyMalformed,
            "host port in a v1 policy",
        ),
        (
            seal(&head("version=1\n", ""), &SITE),
            PolicyVersion,
            "no version",
        ),
        (
            seal(&head("version=1", "version=01"), &SITE),
            PolicyVersion,
            "padded version",
        ),
        (
            seal(&head("interface_index=12", "interface_index=012"), &SITE),
            PolicyMalformed,
            "leading zero",
        ),
        (
            seal(&head("interface_index=12", "interface_index=0"), &SITE),
            PolicyMalformed,
            "zero index",
        ),
        (
            seal(
                &head("interface_index=12", "interface_index=4294967296"),
                &SITE,
            ),
            PolicyMalformed,
            "index overflow",
        ),
        (
            seal(&head("interface_luid=1689399632478208\n", ""), &SITE),
            PolicyMalformed,
            "missing luid",
        ),
        (
            seal(
                &head("interface_luid=1689399632478208", "interface_luid=0"),
                &SITE,
            ),
            PolicyMalformed,
            "zero luid",
        ),
        (
            seal(
                &head(
                    "interface_luid=1689399632478208",
                    "interface_luid=18446744073709551616",
                ),
                &SITE,
            ),
            PolicyMalformed,
            "luid overflow",
        ),
        (
            seal(
                "version=1\ninterface_luid=1689399632478208\ninterface_index=12\nsource=192.168.1.20\ngateway=192.168.1.1\n",
                &SITE,
            ),
            PolicyMalformed,
            "reordered",
        ),
    ]
}

fn address_and_deny_cases() -> [PolicyParseCase; 17] {
    [
        (
            seal(&head("source=192.168.1.20", "source=192.168.01.20"), &SITE),
            PolicyMalformed,
            "octet zero",
        ),
        (
            seal(&head("source=192.168.1.20", "source=192.168.1.256"), &SITE),
            PolicyMalformed,
            "octet range",
        ),
        (
            seal(&head("gateway=192.168.1.1", "gateway=192.168.1"), &SITE),
            PolicyMalformed,
            "short address",
        ),
        (
            seal(
                &head("gateway=192.168.1.1", "gateway=192.168.1.1/32"),
                &SITE,
            ),
            PolicyMalformed,
            "gateway cidr",
        ),
        (
            seal(&head("gateway=", "router="), &SITE),
            PolicyMalformed,
            "unknown field",
        ),
        (seal(HEAD, &["45.12.8.0/0"]), PolicyMalformed, "prefix 0"),
        (seal(HEAD, &["45.12.8.0/33"]), PolicyMalformed, "prefix 33"),
        (seal(HEAD, &["45.12.8.1/24"]), PolicyMalformed, "host bits"),
        (
            seal(HEAD, &["45.12.8.0/024"]),
            PolicyMalformed,
            "padded prefix",
        ),
        (seal(HEAD, &["45.12.8.0"]), PolicyMalformed, "no prefix"),
        (
            seal(HEAD, &["45.12.8.0/24", "45.12.8.0/24"]),
            PolicyMalformed,
            "duplicate",
        ),
        (seal(HEAD, &[" 45.12.8.0/24"]), PolicyMalformed, "space"),
        (
            seal(&head("source=192.168.1.20", "source=0.0.0.0"), &SITE),
            PolicyMalformed,
            "unspecified source",
        ),
        (
            seal(&head("gateway=192.168.1.1", "gateway=0.0.0.0"), &SITE),
            PolicyMalformed,
            "unspecified gateway",
        ),
        (
            seal(&head("gateway=192.168.1.1", "gateway=192.168.1.20"), &SITE),
            PolicyIncomplete,
            "gateway is source",
        ),
        (
            seal(&head("source=192.168.1.20", "source=45.13.0.20"), &SITE),
            PolicyIncomplete,
            "unenrolled public source",
        ),
        (
            seal(&head("gateway=192.168.1.1", "gateway=45.13.0.1"), &SITE),
            PolicyIncomplete,
            "unenrolled public gateway",
        ),
    ]
}

fn wire_format_cases(text: &str, digest: &str) -> [PolicyParseCase; 12] {
    [
        (text.replace('\n', "\r\n"), PolicyMalformed, "CRLF"),
        (
            text.trim_end_matches('\n').to_owned(),
            PolicyMalformed,
            "no final LF",
        ),
        (format!("{text}\n"), PolicyMalformed, "blank tail"),
        (
            format!("{text}deny=45.12.10.0/24\n"),
            PolicyMalformed,
            "line after fingerprint",
        ),
        (
            text.replacen("deny=45.12.8.0/24\n", "", 1),
            PolicyFingerprint,
            "dropped line",
        ),
        (
            text.replacen("45.12.9.7/32", "45.12.9.8/32", 1),
            PolicyFingerprint,
            "edited line",
        ),
        (
            format!("{}{}\n", &text[..text.len() - 65], digest.to_uppercase()),
            PolicyMalformed,
            "uppercase digest",
        ),
        (
            format!("{}{}\n", &text[..text.len() - 65], &digest[..63]),
            PolicyMalformed,
            "short digest",
        ),
        (
            seal(HEAD, &SITE).replacen("fingerprint=", "digest=", 1),
            PolicyMalformed,
            "no fingerprint",
        ),
        (String::new(), PolicyMalformed, "empty"),
        (
            format!(
                "{text}{}",
                "x".repeat(usize::try_from(MAX_POLICY_BYTES).expect("policy bound fits in usize"))
            ),
            PolicyMalformed,
            "oversized",
        ),
        ("{\"version\":1}".to_owned(), PolicyMalformed, "json"),
    ]
}
