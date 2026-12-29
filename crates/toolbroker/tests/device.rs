//! T73: an expired or revoked lease fails, a double acquire is refused, and a
//! private device refuses a cloud consumer.

use toolbroker::device::{DeviceKind, DeviceTable, LeaseError};

#[test]
fn an_expired_lease_cannot_use_the_device() {
    // T73 bug confirmation: the first version checked the expiry only at
    // acquisition, so a lease taken for 10 seconds kept working for an hour.
    let mut table = DeviceTable::new();
    table.register("cam0", DeviceKind::Camera, true);
    let lease = table.acquire("cam0", "inst-thinking", 1_000, 10).unwrap();

    assert!(table.use_device(&lease.lease_id, "inst-thinking", 1_005, false).is_ok());
    let err = table
        .use_device(&lease.lease_id, "inst-thinking", 1_010, false)
        .unwrap_err();
    assert!(matches!(err, LeaseError::Expired { .. }));
}

#[test]
fn a_revoked_lease_fails_on_the_next_use() {
    let mut table = DeviceTable::new();
    table.register("mic0", DeviceKind::Microphone, true);
    let lease = table.acquire("mic0", "inst-thinking", 1_000, 10_000).unwrap();
    assert!(table.use_device(&lease.lease_id, "inst-thinking", 1_001, false).is_ok());

    assert!(table.revoke(&lease.lease_id));
    let err = table
        .use_device(&lease.lease_id, "inst-thinking", 1_002, false)
        .unwrap_err();
    assert_eq!(err, LeaseError::Revoked(lease.lease_id.clone()));
}

#[test]
fn a_double_acquire_on_an_exclusive_device_is_refused() {
    let mut table = DeviceTable::new();
    table.register("gpu0", DeviceKind::Gpu, true);
    let first = table.acquire("gpu0", "inst-thinking", 1_000, 100).unwrap();
    let err = table.acquire("gpu0", "inst-coding", 1_001, 100).unwrap_err();
    assert_eq!(
        err,
        LeaseError::Busy {
            device: DeviceKind::Gpu,
            holder: "inst-thinking".to_string()
        }
    );

    // After the first lease expires, a new one is granted.
    let second = table.acquire("gpu0", "inst-coding", 1_200, 100).unwrap();
    assert_ne!(second.lease_id, first.lease_id);
}

#[test]
fn a_non_exclusive_device_allows_two_holders() {
    let mut table = DeviceTable::new();
    table.register("gpu1", DeviceKind::Gpu, false);
    table.acquire("gpu1", "inst-thinking", 1_000, 100).unwrap();
    assert!(table.acquire("gpu1", "inst-coding", 1_001, 100).is_ok());
    assert_eq!(table.live_leases(1_002).len(), 2);
}

#[test]
fn a_private_device_refuses_a_cloud_consumer() {
    let mut table = DeviceTable::new();
    table.register("cam0", DeviceKind::Camera, true);
    let lease = table.acquire("cam0", "inst-thinking", 1_000, 100).unwrap();
    let err = table
        .use_device(&lease.lease_id, "inst-thinking", 1_001, true)
        .unwrap_err();
    assert_eq!(
        err,
        LeaseError::PrivateDataToCloud {
            device: DeviceKind::Camera
        }
    );

    // A GPU frame is not private in the same sense, so a cloud consumer is
    // allowed to use it.
    table.register("gpu0", DeviceKind::Gpu, true);
    let gpu = table.acquire("gpu0", "inst-thinking", 1_000, 100).unwrap();
    assert!(table.use_device(&gpu.lease_id, "inst-thinking", 1_001, true).is_ok());
}

#[test]
fn a_non_holder_cannot_use_a_lease() {
    let mut table = DeviceTable::new();
    table.register("cam0", DeviceKind::Camera, true);
    let lease = table.acquire("cam0", "inst-thinking", 1_000, 100).unwrap();
    let err = table
        .use_device(&lease.lease_id, "inst-coding", 1_001, false)
        .unwrap_err();
    assert!(matches!(err, LeaseError::NotHolder { .. }));
}

#[test]
fn an_unknown_device_or_lease_is_reported() {
    let mut table = DeviceTable::new();
    assert_eq!(
        table.acquire("nothing", "inst", 1, 1).unwrap_err(),
        LeaseError::UnknownDevice("nothing".to_string())
    );
    assert_eq!(
        table.use_device("lease-nope", "inst", 1, false).unwrap_err(),
        LeaseError::UnknownLease("lease-nope".to_string())
    );
}
