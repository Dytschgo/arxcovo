#![forbid(unsafe_code)]

use super::*;

#[test]
fn ioctl_requests_keep_the_linux_direction_bits() {
    let bytes = request(0xC020_660B).to_le_bytes();
    assert_eq!(&bytes[..4], &0xC020_660B_u32.to_le_bytes());
    assert_eq!(std::mem::size_of::<Fiemap>(), 32 + 56 * EXTENTS);
    assert_eq!(std::mem::size_of::<BtrfsSpaceArgs>(), 16 + 24 * SPACE_SLOTS);
    assert_eq!(std::mem::size_of::<LoopStatus>(), 232);
}
