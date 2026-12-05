use super::LOOPBACK_BASE;

#[test]
fn loopback_base_is_fixed() {
    assert_eq!(LOOPBACK_BASE, 20_000);
}
