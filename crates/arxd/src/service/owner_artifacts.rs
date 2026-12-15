//! Fixed systemd artifacts shared by owner operations and lookup enrollment.

pub const UNIT: &[u8] = include_bytes!("../../../../packaging/linux/arxd.service");
pub const DROPIN: &[u8] =
    include_bytes!("../../../../packaging/linux/50-arxcovo-standard-rights.conf");
/// The static `arx-lookup` account policy (lookup identity option 1).
pub const LOOKUP_SYSUSERS: &[u8] =
    include_bytes!("../../../../packaging/linux/arx-lookup.sysusers.conf");
pub const LOOKUP_SYSUSERS_PATH: &str = "/etc/sysusers.d/arx-lookup.conf";
pub const DROPIN_PATH: &str = "/etc/systemd/system/arxd.service.d/50-arxcovo-standard-rights.conf";
pub const UNIT_PATH: &str = "/etc/systemd/system/arxd.service";
pub const LOOKUP_UNIT_PATH: &str = "/etc/systemd/system/arx-lookup.service";
