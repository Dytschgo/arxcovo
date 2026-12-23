use super::*;
use crate::perf::{Report as PerfReport, Sample, Size, Timer, WARMUP, WRITE_SAMPLES};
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
    for size in [Size::Small, Size::NearLimit] {
        let mut samples = Vec::new();
        for iteration in 0..WARMUP + WRITE_SAMPLES {
            let dir = private_temp();
            if let Size::NearLimit = size {
                let store = Activity::open_service_fixture(dir.path()).unwrap();
                crate::store::perf::seed_activity(&store, size);
            }
            let mut hooks = injected(dir.path(), None);
            hooks.seed_abandoned = false;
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
            if iteration >= WARMUP {
                samples.push(sample);
            }
        }
        let activity_rows = match size {
            Size::Small => 0,
            Size::NearLimit => size.activity_rows() + 199,
        };
        report.add(
            "startup.application_to_running",
            size,
            json!({"initial_activity_rows": activity_rows}),
            &samples,
        );
    }
}
