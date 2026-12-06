//! Private lifecycle contract for native TEST backends.

use super::{NativeRefusal, StopDisposition};
use crate::vm::Id;
use std::time::Instant;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::vm) struct GuestReadiness {
    pub boot: Id,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::vm) enum StartRecovery {
    Undispatched,
    Stopped(StopDisposition),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::vm) struct StartRefusal {
    pub reason: NativeRefusal,
    pub recovery: StartRecovery,
}

/// The backend owns its admission token and running handle. The caller only
/// sees a boot-local readiness receipt and the independent release disposition.
pub(in crate::vm) trait TestBackend {
    type Admission;
    type Running;

    /// Use a fresh boot identity. Any child created before failure stays in
    /// backend custody until release is proved or recovery takes ownership.
    fn start(
        &mut self,
        admission: Self::Admission,
        deadline: Instant,
    ) -> Result<Self::Running, StartRefusal>;

    /// Observe guest readiness for this exact boot by the deadline.
    fn ready(
        &mut self,
        running: &mut Self::Running,
        deadline: Instant,
    ) -> Result<GuestReadiness, NativeRefusal>;

    /// Resolve process and resource custody by the deadline. A charged
    /// quarantine retains the handle for subsequent recovery.
    fn release(&mut self, running: &mut Self::Running, deadline: Instant) -> StopDisposition;
}

#[cfg(test)]
mod tests {
    use super::{GuestReadiness, StartRefusal, TestBackend};
    use crate::vm::runtime::{NativeRefusal, StopDisposition};
    use std::time::{Duration, Instant};

    #[derive(Default)]
    struct Fixture {
        sequence: u8,
        release_proved: bool,
    }

    struct Running {
        boot: [u8; 16],
        live: bool,
    }

    impl TestBackend for Fixture {
        type Admission = ();
        type Running = Running;

        fn start(&mut self, (): (), _: Instant) -> Result<Self::Running, StartRefusal> {
            self.sequence += 1;
            Ok(Running {
                boot: [self.sequence; 16],
                live: true,
            })
        }

        fn ready(
            &mut self,
            running: &mut Self::Running,
            _: Instant,
        ) -> Result<GuestReadiness, NativeRefusal> {
            if !running.live {
                return Err(NativeRefusal::GuestEndpointUnverified);
            }
            Ok(GuestReadiness { boot: running.boot })
        }

        fn release(&mut self, running: &mut Self::Running, _: Instant) -> StopDisposition {
            if !self.release_proved {
                return StopDisposition::ChargedQuarantine;
            }
            running.live = false;
            StopDisposition::CleanRelease
        }
    }

    #[test]
    fn backend_supplies_fresh_readiness_and_independent_release() {
        let mut backend = Fixture::default();
        let deadline = Instant::now() + Duration::from_secs(1);
        let mut first = backend.start((), deadline).unwrap();
        let original = backend.ready(&mut first, deadline).unwrap();

        assert_eq!(
            backend.release(&mut first, deadline),
            StopDisposition::ChargedQuarantine
        );
        assert!(first.live);
        backend.release_proved = true;
        assert_eq!(
            backend.release(&mut first, deadline),
            StopDisposition::CleanRelease
        );
        assert_eq!(
            backend.ready(&mut first, deadline),
            Err(NativeRefusal::GuestEndpointUnverified)
        );

        let mut second = backend.start((), deadline).unwrap();
        let restarted = backend.ready(&mut second, deadline).unwrap();
        assert_ne!(original, restarted);
        assert_eq!(
            backend.release(&mut second, deadline),
            StopDisposition::CleanRelease
        );
    }
}
