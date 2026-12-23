use super::*;
use crate::dashboard::tests::perf::{Report as PerfReport, Sample, Size, Timer, WRITE_SAMPLES};
use serde_json::json;

struct Ready {
    request: Shutdown,
    timer: Option<Timer>,
    sample: Option<Sample>,
}

impl Reporter for Ready {
    fn report(&mut self, state: State, _: ExitCode) -> Result<(), ExitCode> {
        if state == State::Running {
            self.sample = Some(self.timer.take().unwrap().stop());
            self.request.cancel();
        }
        Ok(())
    }
}

pub(crate) async fn startup(report: &mut PerfReport) {
    let (warmup, count) = report.sample_counts(WRITE_SAMPLES);
    for (case, restore_existing) in [("fresh_db", false), ("existing_db", true)] {
        let mut samples = Vec::new();
        for iteration in 0..warmup + count {
            let dir = private_temp();
            if restore_existing {
                let store = Activity::open_service_fixture(dir.path()).unwrap();
                crate::store::perf::seed_activity(&store, Size::NearLimit);
            }
            let mut hooks = injected(dir.path(), None);
            hooks.abandoned_principal = None;
            let mut app = ServiceApplication::new(hooks);
            let request = Shutdown::default();
            let mut ready = Ready {
                request: request.clone(),
                timer: Some(Timer::start()),
                sample: None,
            };
            assert_eq!(
                Host::run(&mut app, request, &mut ready).await,
                ExitCode::Clean
            );
            let sample = ready.sample.unwrap();
            if iteration >= warmup {
                samples.push(sample);
            }
        }
        let activity_rows = if restore_existing {
            Size::NearLimit.activity_rows() + 199
        } else {
            0
        };
        report.add(
            "startup.application_to_running",
            case,
            &json!({"initial_activity_rows": activity_rows}),
            &samples,
        );
    }
}
