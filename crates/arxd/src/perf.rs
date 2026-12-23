use serde_json::{Value, json};
use std::{
    hint::black_box,
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        mpsc,
    },
    time::{Duration, Instant},
};

pub(crate) const PRINCIPAL: &str = "benchmark-agent";
pub(crate) const WARMUP: usize = 8;
pub(crate) const READ_SAMPLES: usize = 160;
pub(crate) const WRITE_SAMPLES: usize = 100;

#[derive(Clone, Copy)]
pub(crate) enum Size {
    Small,
    NearLimit,
}

impl Size {
    pub(crate) fn activity_rows(self) -> usize {
        match self {
            Self::Small => 10,
            Self::NearLimit => 1_000,
        }
    }

    pub(crate) fn vm_rows(self) -> usize {
        match self {
            Self::Small => 1,
            Self::NearLimit => 8,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Small => "small",
            Self::NearLimit => "near_limit",
        }
    }
}

// The disposable profiling build calls these from its SQLite amalgamation.
// Each counter is monotonic across blocking-pool threads. The harness never
// runs multiple measured operations at once.
#[derive(Default)]
struct Counter {
    calls: AtomicU64,
    ns: AtomicU64,
}

static SQL: [Counter; 3] = [const {
    Counter {
        calls: AtomicU64::new(0),
        ns: AtomicU64::new(0),
    }
}; 3];

#[unsafe(no_mangle)]
extern "C" fn arx_perf_begin() -> u64 {
    static EPOCH: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    ns(EPOCH.get_or_init(Instant::now).elapsed())
}

#[unsafe(no_mangle)]
extern "C" fn arx_perf_end(kind: u32, start: u64) {
    let elapsed = arx_perf_begin().saturating_sub(start);
    let counter = &SQL[kind as usize];
    counter.calls.fetch_add(1, Relaxed);
    counter.ns.fetch_add(elapsed, Relaxed);
}

fn ns(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap()
}

fn counters() -> [(u64, u64); 3] {
    SQL.each_ref()
        .map(|c| (c.calls.load(Relaxed), c.ns.load(Relaxed)))
}

pub(crate) struct Timer {
    start: Instant,
    sql: [(u64, u64); 3],
}

pub(crate) struct Sample {
    elapsed: u64,
    sql: [(u64, u64); 3],
}

impl Timer {
    pub(crate) fn start() -> Self {
        let sql = counters();
        Self {
            start: Instant::now(),
            sql,
        }
    }

    pub(crate) fn stop(self) -> Sample {
        let elapsed = ns(self.start.elapsed());
        let after = counters();
        Sample {
            elapsed,
            sql: std::array::from_fn(|i| (after[i].0 - self.sql[i].0, after[i].1 - self.sql[i].1)),
        }
    }
}

pub(crate) async fn measure(count: usize, mut op: impl AsyncFnMut()) -> Vec<Sample> {
    for _ in 0..WARMUP {
        op().await;
    }
    let mut samples = Vec::with_capacity(count);
    for _ in 0..count {
        let timer = Timer::start();
        op().await;
        samples.push(timer.stop());
    }
    samples
}

fn distribution(values: impl Iterator<Item = u64>) -> Value {
    let mut values: Vec<_> = values.collect();
    values.sort_unstable();
    let percentile = |rank: usize| values[(values.len() * rank).div_ceil(100) - 1];
    json!({
        "min": values[0],
        "p25": percentile(25),
        "p50": percentile(50),
        "p75": percentile(75),
        "p95": percentile(95),
        "p99": percentile(99),
        "max": values[values.len() - 1],
        "iqr": percentile(75) - percentile(25),
    })
}

pub(crate) struct Report {
    metrics: Vec<Value>,
    profile: bool,
}

impl Report {
    pub(crate) fn add(&mut self, name: &str, size: Size, fixture: Value, samples: &[Sample]) {
        let sql = self.profile.then(|| {
            let phases = ["prepare", "step_inclusive", "vfs_sync"];
            phases
                .into_iter()
                .enumerate()
                .map(|(i, phase)| {
                    (
                        phase.to_owned(),
                        json!({
                            "calls_per_op": distribution(samples.iter().map(|s| s.sql[i].0)),
                            "ns_per_op": distribution(samples.iter().map(|s| s.sql[i].1)),
                        }),
                    )
                })
                .collect::<serde_json::Map<_, _>>()
        });
        self.metrics.push(json!({
            "operation": name,
            "size": size.label(),
            "fixture": fixture,
            "sample_count": samples.len(),
            "samples_ns": samples.iter().map(|sample| sample.elapsed).collect::<Vec<_>>(),
            "latency_ns": distribution(samples.iter().map(|s| s.elapsed)),
            "sqlite": sql,
        }));
    }
}

pub(crate) fn page_count(db: &rusqlite::Connection) -> u32 {
    let pages = db
        .pragma_query_value(None, "page_count", |r| r.get(0))
        .unwrap();
    assert!(pages < 1_024, "fixture must leave room for writes");
    pages
}

#[tokio::test]
#[ignore = "release benchmark, run with scripts/measure-arxd.ps1"]
async fn arxd_performance() {
    let build_profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    assert_eq!(build_profile, "release", "use the release profile");
    let profile = std::env::var("ARX_PERF_SQL").is_ok_and(|v| v == "profile");
    let revision = std::env::var("ARX_PERF_REVISION").unwrap();
    let dirty = std::env::var("ARX_PERF_DIRTY").unwrap() == "true";
    let (stop, stopped) = mpsc::channel();
    let (ready, started) = mpsc::channel();
    let load = std::thread::spawn(move || {
        let mut sys = sysinfo::System::new();
        sys.refresh_cpu_usage();
        let cpus = sys.cpus().len();
        let interval = sysinfo::MINIMUM_CPU_UPDATE_INTERVAL.max(Duration::from_millis(250));
        let mut load = Vec::new();
        std::thread::sleep(interval);
        sys.refresh_cpu_usage();
        load.push(f64::from(sys.global_cpu_usage()));
        ready.send(()).unwrap();
        loop {
            if stopped.recv_timeout(interval) != Err(mpsc::RecvTimeoutError::Timeout) {
                return (cpus, load);
            }
            sys.refresh_cpu_usage();
            load.push(f64::from(sys.global_cpu_usage()));
        }
    });
    started.recv().unwrap();
    let suite_start = Instant::now();

    let mut report = Report {
        metrics: Vec::new(),
        profile,
    };
    let control = measure(20, async || {
        black_box(0_u8);
    })
    .await;
    let delayed = measure(20, async || {
        tokio::time::sleep(Duration::from_millis(5)).await;
    })
    .await;
    let control_ns = distribution(control.iter().map(|s| s.elapsed));
    let delayed_ns = distribution(delayed.iter().map(|s| s.elapsed));
    assert!(delayed_ns["p50"].as_u64().unwrap() >= control_ns["p50"].as_u64().unwrap() + 4_000_000);
    report.add("control.baseline", Size::Small, json!({}), &control);
    report.add(
        "control.injected_delay",
        Size::Small,
        json!({"delay_ns": 5_000_000}),
        &delayed,
    );

    for size in [Size::Small, Size::NearLimit] {
        crate::store::perf::activity(&mut report, size).await;
        crate::store::perf::vm(&mut report, size).await;
        crate::dashboard::tests::perf::reads(&mut report, size).await;
    }
    crate::service::application::tests::perf::startup(&mut report).await;
    assert_eq!(
        counters()[0].0 > 0,
        profile,
        "SQLite instrumentation mismatch"
    );
    stop.send(()).unwrap();
    let (cpus, load) = load.join().unwrap();
    let mean = load.iter().sum::<f64>() / f64::from(u32::try_from(load.len()).unwrap());
    let peak = load.iter().copied().fold(0.0, f64::max);
    println!(
        "{}",
        json!({
            "schema": 1,
            "status": "PROVISIONAL",
            "revision": revision,
            "dirty": dirty,
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "host_logical_cpus": cpus,
            "build_profile": build_profile,
        "suite_duration_ns": ns(suite_start.elapsed()),
            "mode": if profile { "profile" } else { "latency" },
            "host_cpu_load_pct": {"mean": mean, "peak": peak, "sample_count": load.len()},
            "results": report.metrics,
        })
    );
}
