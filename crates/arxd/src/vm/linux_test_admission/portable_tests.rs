use super::{BootSubject, ContainmentBackend, Disposition, Refusal, Result};
use crate::vm::Action;

struct VirtualizationFramework;
struct MacAdmission(BootSubject);
struct MacSession {
    subject: BootSubject,
    reply: Option<BootSubject>,
    running: bool,
    stopped: bool,
}

impl ContainmentBackend for VirtualizationFramework {
    type Authority = MacAdmission;
    type Session = MacSession;

    fn start(&mut self, authority: MacAdmission) -> Result<MacSession> {
        Ok(MacSession {
            subject: authority.0,
            reply: None,
            running: false,
            stopped: false,
        })
    }

    fn resume(session: &mut MacSession) -> Result<()> {
        session.running = true;
        Ok(())
    }

    fn ready(session: &mut MacSession) -> Result<bool> {
        Ok(session.running && session.reply == Some(session.subject))
    }

    fn stop(session: &mut MacSession) -> Result<()> {
        session.running = false;
        session.stopped = true;
        Ok(())
    }

    fn release(session: &mut MacSession) -> Result<Disposition> {
        if session.stopped {
            Ok(Disposition::Released)
        } else {
            Err(Refusal::CleanupUnconfirmed)
        }
    }
}

#[test]
fn native_macos_shaped_backend_runs_the_shared_lifecycle_and_reboots() {
    let mut subject = BootSubject {
        store: [1; 16],
        operation: [2; 16],
        action: Action::Start,
        phase: [3; 16],
        vm: [4; 16],
        generation: [5; 16],
        boot_nonce: [6; 16],
    };
    let mut backend = VirtualizationFramework;
    let mut session = backend.start(MacAdmission(subject)).unwrap();
    VirtualizationFramework::resume(&mut session).unwrap();
    session.reply = Some(subject);
    assert_eq!(VirtualizationFramework::ready(&mut session), Ok(true));
    VirtualizationFramework::stop(&mut session).unwrap();
    assert_eq!(VirtualizationFramework::ready(&mut session), Ok(false));
    assert_eq!(
        VirtualizationFramework::release(&mut session),
        Ok(Disposition::Released)
    );

    subject.boot_nonce = [99; 16];
    let mut fresh = backend.start(MacAdmission(subject)).unwrap();
    VirtualizationFramework::resume(&mut fresh).unwrap();
    fresh.reply = session.reply;
    assert_eq!(VirtualizationFramework::ready(&mut fresh), Ok(false));
    fresh.reply = Some(subject);
    assert_eq!(VirtualizationFramework::ready(&mut fresh), Ok(true));
}
