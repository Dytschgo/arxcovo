use super::read::disk_object;
use serde_json::json;

const MAX_SAFE_INTEGER: u64 = (1_u64 << 53) - 1;

#[test]
fn empty_inventory_displays_zero_totals() {
    assert_eq!(
        disk_object(std::iter::empty()),
        json!({"totalBytes": 0, "freeBytes": 0, "capBytes": null}),
    );
}

#[test]
fn sums_total_and_free_bytes_independently() {
    let disks = [(400, 120), (900, 30), (60, 0)];
    assert_eq!(
        disk_object(disks.into_iter()),
        json!({"totalBytes": 1360, "freeBytes": 150, "capBytes": null}),
    );
}

#[test]
fn caps_each_total_at_the_safe_integer_boundary() {
    let limit = MAX_SAFE_INTEGER;
    let cases = [
        ([(limit - 2, limit - 3), (1, 1)], (limit - 1, limit - 2)),
        ([(limit - 1, limit - 1), (1, 1)], (limit, limit)),
        ([(limit, limit - 2), (2, 1)], (limit, limit - 1)),
        ([(limit, limit), (1, 1)], (limit, limit)),
    ];
    for (disks, (total, free)) in cases {
        assert_eq!(
            disk_object(disks.into_iter()),
            json!({"totalBytes": total, "freeBytes": free, "capBytes": null}),
            "disk samples: {disks:?}",
        );
    }
}

#[test]
fn overflowing_totals_saturate_before_display() {
    let disks = [(u64::MAX - 1, u64::MAX - 2), (3, 3)];
    assert_eq!(
        disk_object(disks.into_iter()),
        json!({"totalBytes": MAX_SAFE_INTEGER, "freeBytes": MAX_SAFE_INTEGER, "capBytes": null}),
    );
}
