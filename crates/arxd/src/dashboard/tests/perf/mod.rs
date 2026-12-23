mod reads;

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
const WARMUP: usize = 8;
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

    pub(crate) fn label(self) -> &'static str {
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

async fn measure(count: usize, warmup: usize, mut op: impl AsyncFnMut()) -> Vec<Sample> {
    for _ in 0..warmup {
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
    smoke: bool,
}

impl Report {
    pub(crate) fn sample_counts(&self, count: usize) -> (usize, usize) {
        if self.smoke { (1, 3) } else { (WARMUP, count) }
    }

    pub(crate) async fn measure(&self, count: usize, op: impl AsyncFnMut()) -> Vec<Sample> {
        let (warmup, count) = self.sample_counts(count);
        measure(count, warmup, op).await
    }

    pub(crate) fn add(&mut self, name: &str, size: &str, fixture: &Value, samples: &[Sample]) {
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
            "size": size,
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

const BUSY_THRESHOLD_PCT: f64 = 10.0;

struct CpuLoad {
    logical_cpus: usize,
    before: f64,
    during: Vec<CpuSample>,
}

struct CpuSample {
    host: f64,
    benchmark: Option<f64>,
}

impl CpuSample {
    fn other(&self) -> Option<f64> {
        self.benchmark.map(|own| (self.host - own).max(0.0))
    }
}

impl CpuLoad {
    fn comparison_reason(&self, smoke: bool) -> Option<&'static str> {
        if self.before > BUSY_THRESHOLD_PCT
            || self
                .during
                .iter()
                .filter_map(CpuSample::other)
                .any(|load| load > BUSY_THRESHOLD_PCT)
        {
            Some("Host load exceeded the 10% background CPU limit. Rerun on a quiet host.")
        } else if smoke {
            Some("Smoke mode uses fewer samples and a lower optimization level.")
        } else if !self.before.is_finite()
            || self.during.is_empty()
            || self
                .during
                .iter()
                .any(|sample| !sample.host.is_finite() || sample.benchmark.is_none())
        {
            Some("CPU load sampling was incomplete. Rerun before comparing.")
        } else {
            None
        }
    }

    fn json(&self) -> Value {
        let mean = self.during.iter().map(|sample| sample.host).sum::<f64>()
            / f64::from(u32::try_from(self.during.len()).unwrap());
        let peak = self
            .during
            .iter()
            .map(|sample| sample.host)
            .reduce(f64::max);
        let peak_other = self
            .during
            .iter()
            .filter_map(CpuSample::other)
            .reduce(f64::max);
        json!({
            "before": self.before,
            "during_mean": self.during.first().map(|_| mean),
            "during_peak": peak,
            "during_estimated_background_peak": peak_other,
            "background_limit": BUSY_THRESHOLD_PCT,
            "samples": self.during.iter().map(|sample| json!({
                "host": sample.host,
                "benchmark": sample.benchmark,
                "estimated_background": sample.other(),
            })).collect::<Vec<_>>(),
        })
    }
}

fn observe_cpu(ready: &mpsc::Sender<()>, stopped: &mpsc::Receiver<()>) -> CpuLoad {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System};

    let mut sys = System::new();
    let pid = sysinfo::get_current_pid().unwrap();
    let watched = [pid];
    let interval = sysinfo::MINIMUM_CPU_UPDATE_INTERVAL.max(Duration::from_millis(250));
    sys.refresh_cpu_usage();
    let cpus = sys.cpus().len();
    std::thread::sleep(interval);
    sys.refresh_cpu_usage();
    let before = f64::from(sys.global_cpu_usage());
    let refresh_own_cpu = |sys: &mut System| {
        let updated = sys.refresh_processes_specifics(
            ProcessesToUpdate::Some(&watched),
            false,
            ProcessRefreshKind::nothing().with_cpu().without_tasks(),
        );
        let cpus = f64::from(u32::try_from(cpus).unwrap());
        sys.process(pid)
            .filter(|_| updated > 0)
            .map(|process| f64::from(process.cpu_usage()) / cpus)
            .filter(|usage| usage.is_finite() && *usage >= 0.0)
    };
    refresh_own_cpu(&mut sys);
    ready.send(()).unwrap();

    let mut during = Vec::new();
    while stopped.recv_timeout(interval) == Err(mpsc::RecvTimeoutError::Timeout) {
        sys.refresh_cpu_usage();
        during.push(CpuSample {
            host: f64::from(sys.global_cpu_usage()),
            benchmark: refresh_own_cpu(&mut sys),
        });
    }
    CpuLoad {
        logical_cpus: cpus,
        before,
        during,
    }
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
    let smoke = std::env::var("ARX_PERF_SMOKE").is_ok_and(|v| v == "true");
    let (stop, stopped) = mpsc::channel();
    let (ready, started) = mpsc::channel();
    let load = std::thread::spawn(move || observe_cpu(&ready, &stopped));
    started.recv().unwrap();
    let suite_start = Instant::now();

    let mut report = Report {
        metrics: Vec::new(),
        profile,
        smoke,
    };
    let control = report
        .measure(20, async || {
            black_box(0_u8);
        })
        .await;
    let delayed = report
        .measure(20, async || {
            tokio::time::sleep(Duration::from_millis(5)).await;
        })
        .await;
    let control_ns = distribution(control.iter().map(|s| s.elapsed));
    let delayed_ns = distribution(delayed.iter().map(|s| s.elapsed));
    assert!(delayed_ns["p50"].as_u64().unwrap() >= control_ns["p50"].as_u64().unwrap() + 4_000_000);
    report.add(
        "control.baseline",
        Size::Small.label(),
        &json!({}),
        &control,
    );
    report.add(
        "control.injected_delay",
        Size::Small.label(),
        &json!({"delay_ns": 5_000_000}),
        &delayed,
    );

    for size in [Size::Small, Size::NearLimit] {
        crate::store::perf::activity(&mut report, size).await;
        crate::store::perf::vm(&mut report, size).await;
        reads::run(&mut report, size).await;
    }
    crate::service::application::tests::perf::startup(&mut report).await;
    assert_eq!(
        counters()[0].0 > 0,
        profile,
        "SQLite instrumentation mismatch"
    );
    stop.send(()).unwrap();
    let load = load.join().unwrap();
    let reason = load.comparison_reason(smoke);
    println!(
        "{}",
        json!({
            "schema": 2,
            "status": "PROVISIONAL",
            "revision": revision,
            "dirty": dirty,
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "host_logical_cpus": load.logical_cpus,
            "build_profile": if smoke { "release-smoke" } else { build_profile },
            "suite_duration_ns": ns(suite_start.elapsed()),
            "mode": if profile { "profile" } else { "latency" },
            "valid_for_comparison": reason.is_none(),
            "comparison_reason": reason,
            "host_cpu_load_pct": load.json(),
            "results": report.metrics,
        })
    );
}
