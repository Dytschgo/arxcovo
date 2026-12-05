use std::cell::{Cell, RefCell};

use super::*;

const UID: u32 = 1000;
const GID: u32 = 100;
const KVM: DeviceNode = DeviceNode {
    kind: libc::S_IFCHR,
    device: (10, 232),
    filesystem: 7,
    inode: 41,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    ReadCredentials,
    Pin,
    InspectPin,
    Open,
    InspectDevice,
    Ioctl,
}

use Step::{InspectDevice, InspectPin, Ioctl, Open, Pin, ReadCredentials};

const THROUGH_PIN: &[Step] = &[ReadCredentials, Pin, InspectPin];
const THROUGH_OPEN: &[Step] = &[ReadCredentials, Pin, InspectPin, Open];
const THROUGH_DEVICE: &[Step] = &[ReadCredentials, Pin, InspectPin, Open, InspectDevice];
const FULL_PROBE: &[Step] = &[ReadCredentials, Pin, InspectPin, Open, InspectDevice, Ioctl];

struct Fixture<'a> {
    credentials: io::Result<Credentials>,
    pin: io::Result<()>,
    pinned_node: io::Result<DeviceNode>,
    open: io::Result<()>,
    opened_node: io::Result<DeviceNode>,
    version: io::Result<i32>,
    steps: RefCell<Vec<Step>>,
    handles: &'a Cell<usize>,
}

impl<'a> Fixture<'a> {
    fn new(handles: &'a Cell<usize>) -> Self {
        Self {
            credentials: Ok(Credentials {
                uids: [UID; 3],
                gids: [GID; 3],
            }),
            pin: Ok(()),
            pinned_node: Ok(KVM),
            open: Ok(()),
            opened_node: Ok(KVM),
            version: Ok(12),
            steps: RefCell::default(),
            handles,
        }
    }

    fn handle(&self, pinned: bool) -> Handle<'a> {
        self.handles.set(self.handles.get() + 1);
        Handle {
            pinned,
            count: self.handles,
        }
    }

    fn refused(&self, uid: u32, gid: u32, why: KvmProbeRefusal, steps: &[Step]) {
        assert_eq!(probe(self, uid, gid).err(), Some(why));
        assert_eq!(*self.steps.borrow(), steps);
        assert_eq!(self.handles.get(), 0, "handles must close on refusal");
    }
}

struct Handle<'a> {
    pinned: bool,
    count: &'a Cell<usize>,
}

impl Drop for Handle<'_> {
    fn drop(&mut self) {
        self.count.set(self.count.get() - 1);
    }
}

fn synthetic<T: Copy>(result: &io::Result<T>) -> io::Result<T> {
    result
        .as_ref()
        .copied()
        .map_err(|error| error.kind().into())
}

impl<'a> ProbeIo for Fixture<'a> {
    type Handle = Handle<'a>;

    fn credentials(&self) -> io::Result<Credentials> {
        self.steps.borrow_mut().push(ReadCredentials);
        synthetic(&self.credentials)
    }

    fn pin_node(&self) -> io::Result<Self::Handle> {
        self.steps.borrow_mut().push(Pin);
        synthetic(&self.pin).map(|()| self.handle(true))
    }

    fn inspect(&self, handle: &Self::Handle) -> io::Result<DeviceNode> {
        if handle.pinned {
            self.steps.borrow_mut().push(InspectPin);
            synthetic(&self.pinned_node)
        } else {
            self.steps.borrow_mut().push(InspectDevice);
            synthetic(&self.opened_node)
        }
    }

    fn open_pinned(&self, node: &Self::Handle) -> io::Result<Self::Handle> {
        assert!(node.pinned);
        assert_eq!(self.handles.get(), 1);
        self.steps.borrow_mut().push(Open);
        synthetic(&self.open).map(|()| self.handle(false))
    }

    fn api_version(&self, device: &Self::Handle) -> io::Result<i32> {
        assert!(!device.pinned);
        assert_eq!(self.handles.get(), 2, "the original pin is still held");
        self.steps.borrow_mut().push(Ioctl);
        synthetic(&self.version)
    }
}

#[test]
fn reports_the_checked_owner_api_and_sample_time_and_closes_both_handles() {
    let handles = Cell::new(0);
    let fixture = Fixture::new(&handles);
    let start = Instant::now();
    let evidence = probe(&fixture, UID, GID).unwrap();
    assert_eq!(evidence.api_version(), 12);
    assert!(evidence.owner() == Owner { uid: UID, gid: GID });
    assert!((start..=Instant::now()).contains(&evidence.observed_since()));
    assert_eq!(*fixture.steps.borrow(), FULL_PROBE);
    assert_eq!(handles.get(), 0);
}

#[test]
fn refuses_invalid_unavailable_and_mismatched_owner_before_device_io() {
    use KvmProbeRefusal::{CredentialsUnavailable, InvalidOwner, OwnerMismatch};

    let handles = Cell::new(0);
    for (uid, gid) in [
        (0, GID),
        (999, GID),
        (u32::MAX, GID),
        (UID, 0),
        (UID, u32::MAX),
    ] {
        Fixture::new(&handles).refused(uid, gid, InvalidOwner, &[]);
    }
    Fixture {
        credentials: Err(io::ErrorKind::Interrupted.into()),
        ..Fixture::new(&handles)
    }
    .refused(UID, GID, CredentialsUnavailable, &[ReadCredentials]);

    for (uids, gids) in [
        ([0; 3], [0; 3]),
        ([2000; 3], [GID; 3]),
        ([UID, UID, 0], [GID; 3]),
        ([0, UID, UID], [GID; 3]),
        ([UID, 0, UID], [GID; 3]),
        ([UID; 3], [GID + 1; 3]),
        ([UID; 3], [GID, GID, 0]),
        ([UID; 3], [0, GID, GID]),
        ([UID; 3], [GID, 0, GID]),
    ] {
        Fixture {
            credentials: Ok(Credentials { uids, gids }),
            ..Fixture::new(&handles)
        }
        .refused(UID, GID, OwnerMismatch, &[ReadCredentials]);
    }
}

#[test]
fn distinguishes_absent_denied_and_unknown_device_before_reopening() {
    use KvmProbeRefusal::{AccessDenied, DeviceMissing, InspectionFailed};

    let handles = Cell::new(0);
    for (error, refusal) in [
        (io::ErrorKind::NotFound, DeviceMissing),
        (io::ErrorKind::PermissionDenied, AccessDenied),
        (io::ErrorKind::Interrupted, InspectionFailed),
    ] {
        Fixture {
            pin: Err(error.into()),
            ..Fixture::new(&handles)
        }
        .refused(UID, GID, refusal, &[ReadCredentials, Pin]);
    }
    Fixture {
        pinned_node: Err(io::ErrorKind::Other.into()),
        ..Fixture::new(&handles)
    }
    .refused(UID, GID, InspectionFailed, THROUGH_PIN);
}

#[test]
fn refuses_non_kvm_nodes_without_opening_a_driver() {
    use KvmProbeRefusal::UnexpectedDevice;

    let handles = Cell::new(0);
    for kind in [
        libc::S_IFREG,
        libc::S_IFDIR,
        libc::S_IFLNK,
        libc::S_IFIFO,
        libc::S_IFSOCK,
        libc::S_IFBLK,
    ] {
        Fixture {
            pinned_node: Ok(DeviceNode { kind, ..KVM }),
            ..Fixture::new(&handles)
        }
        .refused(UID, GID, UnexpectedDevice, THROUGH_PIN);
    }
    for device in [(1, 232), (10, 231)] {
        Fixture {
            pinned_node: Ok(DeviceNode { device, ..KVM }),
            ..Fixture::new(&handles)
        }
        .refused(UID, GID, UnexpectedDevice, THROUGH_PIN);
    }
}

#[test]
fn device_visibility_never_substitutes_for_open_and_descriptor_validation() {
    use KvmProbeRefusal::{AccessDenied, DeviceChanged, InspectionFailed, OpenFailed};

    let handles = Cell::new(0);
    for (error, refusal) in [
        (io::ErrorKind::PermissionDenied, AccessDenied),
        (io::ErrorKind::NotFound, OpenFailed),
        (io::ErrorKind::Interrupted, OpenFailed),
    ] {
        Fixture {
            open: Err(error.into()),
            ..Fixture::new(&handles)
        }
        .refused(UID, GID, refusal, THROUGH_OPEN);
    }
    Fixture {
        opened_node: Err(io::ErrorKind::Other.into()),
        ..Fixture::new(&handles)
    }
    .refused(UID, GID, InspectionFailed, THROUGH_DEVICE);

    for swapped in [
        DeviceNode { inode: 42, ..KVM },
        DeviceNode {
            filesystem: 8,
            ..KVM
        },
        DeviceNode {
            kind: libc::S_IFBLK,
            ..KVM
        },
        DeviceNode {
            device: (10, 231),
            ..KVM
        },
    ] {
        Fixture {
            opened_node: Ok(swapped),
            ..Fixture::new(&handles)
        }
        .refused(UID, GID, DeviceChanged, THROUGH_DEVICE);
    }
}

#[test]
fn requires_the_exact_api_version_without_retry() {
    use KvmProbeRefusal::{ApiQueryFailed, UnsupportedApiVersion};

    let handles = Cell::new(0);
    for error in [
        io::ErrorKind::Unsupported,
        io::ErrorKind::PermissionDenied,
        io::ErrorKind::Interrupted,
    ] {
        Fixture {
            version: Err(error.into()),
            ..Fixture::new(&handles)
        }
        .refused(UID, GID, ApiQueryFailed, FULL_PROBE);
    }
    for version in [-1, 0, 11, 13, i32::MAX] {
        Fixture {
            version: Ok(version),
            ..Fixture::new(&handles)
        }
        .refused(UID, GID, UnsupportedApiVersion, FULL_PROBE);
    }
}
