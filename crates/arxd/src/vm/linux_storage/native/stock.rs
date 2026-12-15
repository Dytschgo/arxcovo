//! Stock-Arch storage evidence for the installed TEST custody.
#![forbid(unsafe_code)]

pub(super) mod allocator;
pub(super) mod quota;
pub(super) mod trim;

fn status_field<'a>(status: &'a str, label: &str) -> Option<&'a str> {
    let mut fields = status.lines().filter_map(|line| line.strip_prefix(label));
    let value = fields.next()?.trim_ascii();
    fields.next().is_none().then_some(value)
}

fn confined_status(status: &str) -> bool {
    capability_profile(status, 0)
}

fn capability_profile(status: &str, bounding: u64) -> bool {
    status_field(status, "NoNewPrivs:") == Some("1")
        && capability(status, "CapBnd:") == Some(bounding)
        && capability(status, "CapInh:") == Some(0)
        && capability(status, "CapAmb:") == Some(0)
        && ["CapEff:", "CapPrm:"]
            .iter()
            .all(|label| capability(status, label).is_some_and(|mask| mask & !bounding == 0))
}

fn capability(status: &str, label: &str) -> Option<u64> {
    let value = status_field(status, label)?;
    (value.len() == 16 && value.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| u64::from_str_radix(value, 16).ok())
        .flatten()
}
