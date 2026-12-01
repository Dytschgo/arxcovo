use super::*;
use crate::service::application::tests::private_temp;
use std::sync::atomic::AtomicUsize;
use std::time::{Duration, Instant};

mod backend_admission;
mod durable_privacy;
mod lifecycle;
mod reporting;
mod service_arguments;

struct Fake {
    calls: Arc<AtomicUsize>,
    wait: bool,
    cleanup: bool,
}
impl Executor for Fake {
    fn preflight(&self) -> Result<(), Unavailable> {
        Ok(())
    }
    fn run(&self, _: Option<&Request>, cancel: &Cancellation, shutdown: &Cancellation) -> Report {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let until = Instant::now() + Duration::from_secs(3);
        while self.wait
            && !cancel.is_cancelled()
            && !shutdown.is_cancelled()
            && Instant::now() < until
        {
            std::thread::sleep(Duration::from_millis(2));
        }
        Report::FakeForTest {
            stop: if shutdown.is_cancelled() {
                StopReason::Shutdown
            } else if cancel.is_cancelled() {
                StopReason::Cancelled
            } else {
                StopReason::Exited
            },
            cleanup: self.cleanup,
        }
    }
}
pub(crate) fn fake(wait: bool, cleanup: bool) -> (Arc<Execution>, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let e = Execution {
        drain_snapshot: Mutex::new(DrainSnapshot::default()),
        admission_barrier: Mutex::new(None),
        backend: Arc::new(Fake {
            calls: calls.clone(),
            wait,
            cleanup,
        }),
        reason: Arc::new(Mutex::new(Unavailable::MechanismUnavailable)),
        shutdown: Cancellation::default(),
        quarantined: AtomicBool::new(false),
        active: AtomicUsize::new(0),
        audit_failed: AtomicBool::new(false),
        limit: 1,
        workers: Mutex::new(tokio::task::JoinSet::new()),
        pin: Ok(windows_pin(Rights::Standard)),
        configured_rights: Some(Rights::Standard),
    };
    (Arc::new(e), calls)
}
fn request() -> Request {
    serde_json::from_value(json!({"tool":"cargo","args":["private-argv"],"cwd":"private-cwd"}))
        .unwrap()
}

pub(crate) fn default_fixture(backend: Arc<dyn Executor>) -> Arc<Execution> {
    let (e, _) = fake(false, true);
    let mut e = Arc::try_unwrap(e).ok().unwrap();
    e.backend = backend;
    Arc::new(e)
}
pub(crate) struct OnceReport(pub(crate) Mutex<Option<Report>>);
impl Executor for OnceReport {
    fn preflight(&self) -> Result<(), Unavailable> {
        Ok(())
    }
    fn run(&self, _: Option<&Request>, _: &Cancellation, _: &Cancellation) -> Report {
        self.0.lock().unwrap().take().unwrap()
    }
}

fn tools() -> Vec<ToolVersion> {
    crate::development::TOOLS
        .iter()
        .map(|n| ToolVersion {
            name: (*n).into(),
            found: false,
            version: None,
        })
        .collect()
}

pub(crate) struct Gate {
    pub entered: tokio::sync::Notify,
    open: Mutex<bool>,
    cv: std::sync::Condvar,
}
impl Gate {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            entered: tokio::sync::Notify::new(),
            open: Mutex::new(false),
            cv: std::sync::Condvar::new(),
        })
    }
    pub fn wait(&self) {
        self.entered.notify_one();
        let mut open = self.open.lock().unwrap();
        while !*open {
            open = self.cv.wait(open).unwrap();
        }
    }
    pub fn release(&self) {
        *self.open.lock().unwrap() = true;
        self.cv.notify_all();
    }
}
pub(crate) struct GatedBackend {
    pub gate: Arc<Gate>,
    pub preflight_gate: bool,
    pub calls: Arc<AtomicUsize>,
}
impl Executor for GatedBackend {
    fn preflight(&self) -> Result<(), Unavailable> {
        if self.preflight_gate {
            self.gate.wait();
        }
        Ok(())
    }
    fn run(&self, _: Option<&Request>, _: &Cancellation, shutdown: &Cancellation) -> Report {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if !self.preflight_gate {
            self.gate.wait();
        }
        Report::FakeForTest {
            stop: if shutdown.is_cancelled() {
                StopReason::Shutdown
            } else {
                StopReason::Exited
            },
            cleanup: true,
        }
    }
}

pub(crate) const SID_A: &str = "S-1-5-21-100-200-300-1001";
pub(crate) const SID_B: &str = "S-1-5-21-700-800-900-4242";
fn windows_pin(rights: Rights) -> Pin {
    Pin::for_test(Platform::Windows, SID_A, None, rights)
}
pub(crate) fn good(platform: Platform, rights: Rights) -> Evidence {
    let (observation, point, boundary) = match platform {
        Platform::Windows => (
            Observation::Windows {
                sid: SID_A.into(),
                integrity_rid: if rights == Rights::Admin { 12288 } else { 8192 },
                elevated: rights == Rights::Admin,
                elevation_type: if rights == Rights::Admin {
                    ElevationType::Full
                } else {
                    ElevationType::Default
                },
                administrators: if rights == Rights::Admin {
                    GroupState::Enabled
                } else {
                    GroupState::Absent
                },
            },
            ObservationPoint::PostSwitch,
            TreeBoundary::WindowsJob,
        ),
        Platform::Linux | Platform::Macos => (
            Observation::Unix {
                uid: 61001,
                gid: 61001,
            },
            ObservationPoint::PreExec,
            if platform == Platform::Linux {
                TreeBoundary::LinuxCgroup
            } else {
                TreeBoundary::MacUidSweep
            },
        ),
    };
    Evidence {
        observation: Some(observation),
        point: Some(point),
        stop: Some(StopReason::Exited),
        exit_code: Some(0),
        tree_boundary: Some(boundary),
        cleanup_confirmed: Some(true),
    }
}
pub(crate) fn backend_fixture(
    backend: Arc<dyn Executor>,
    pin: Result<Pin, Unavailable>,
) -> Arc<Execution> {
    let mut e = Arc::try_unwrap(default_fixture(backend)).ok().unwrap();
    e.configured_rights = pin.as_ref().ok().map(|p| p.rights);
    e.pin = pin;
    Arc::new(e)
}
pub(crate) const OUTPUT_MARKER: &str = "ARX0017-OUTPUT-MARKER";
pub(crate) fn completed(evidence: Evidence) -> Report {
    Report::Completed {
        evidence,
        stdout: CapturedOutput {
            head: SID_B.as_bytes().to_vec(),
            tail: OUTPUT_MARKER.as_bytes().to_vec(),
            dropped_bytes: 5,
        },
        stderr: CapturedOutput {
            head: OUTPUT_MARKER.as_bytes().to_vec(),
            tail: b"62002".to_vec(),
            dropped_bytes: 7,
        },
    }
}
pub(crate) fn assert_output_release(v: &Value, released: bool, name: &str) {
    if released {
        assert_eq!(
            v["stdout"],
            json!({"head":SID_B,"tail":OUTPUT_MARKER,"dropped_bytes":5}),
            "{name} stdout released verbatim"
        );
        assert_eq!(
            v["stderr"],
            json!({"head":OUTPUT_MARKER,"tail":"62002","dropped_bytes":7}),
            "{name} stderr released verbatim"
        );
        let mut metadata = v.clone();
        metadata.as_object_mut().unwrap().remove("stdout");
        metadata.as_object_mut().unwrap().remove("stderr");
        assert_private(&metadata);
    } else {
        for stream in ["stdout", "stderr"] {
            assert_eq!(
                v[stream],
                json!({"head":"","tail":"","dropped_bytes":null}),
                "{name} {stream} withheld constant"
            );
        }
        assert_private(v);
        assert!(
            !v.to_string().contains(OUTPUT_MARKER),
            "{name} marker withheld"
        );
    }
}
pub(crate) fn assert_private(v: &Value) {
    match v {
        Value::String(s) => {
            assert!(!s.contains(SID_B));
            assert!(!["62002", "63003"].contains(&s.as_str()));
        }
        Value::Number(n) => assert!(![Some(62002), Some(63003)].contains(&n.as_u64())),
        Value::Array(a) => {
            for x in a {
                assert_private(x);
            }
        }
        Value::Object(o) => {
            for x in o.values() {
                assert_private(x);
            }
        }
        Value::Null | Value::Bool(_) => {}
    }
}
