//! ADR 0101 D2-2: `arxd.service` refuses a legacy UID-only (unbound) Linux
//! owner at its configuration load, before any store, bind or `READY=1`,
//! even with `arx-lookup` unavailable. The standalone CLI flows keep their
//! native resolution, so `configure` can still bind the same config.
use crate::{
    local::Listener,
    service::{
        Host, Reporter, Shutdown, State,
        application::{ExitCode, Hooks, ServiceApplication, category},
        config::ServiceConfig,
        layout::{Error, Layout, Platform},
        native::Observed,
        owner_agreement::{ServiceResolver, unavailable_service_resolver},
        preflight::ExecutionUnavailable,
    },
    store::Activity,
};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};

type Events = Arc<Mutex<Vec<&'static str>>>;

/// The production load over a fixed config: `arxd.service`'s own resolver
/// parses the inventory. Every later startup step is recorded.
struct Service {
    layout: Layout,
    bytes: Vec<u8>,
    resolver: ServiceResolver,
    events: Events,
}

impl Service {
    fn record(&self, event: &'static str) {
        self.events.lock().unwrap().push(event);
    }
}

impl Hooks for Service {
    fn load(&self) -> Result<(Layout, ServiceConfig), ExitCode> {
        self.record("config");
        let config = ServiceConfig::parse_inventory(&self.bytes, &self.layout, &self.resolver)
            .map_err(category)?;
        Ok((self.layout.clone(), config))
    }

    fn layout(&self, _: &Layout) -> Result<Vec<Observed>, ExitCode> {
        self.record("layout");
        Ok(Vec::new())
    }

    fn store(&self, _: &Layout) -> Result<Activity, ExitCode> {
        self.record("store");
        Err(ExitCode::Store)
    }

    fn bind(&self, _: &Layout, _: String) -> Result<Listener, ExitCode> {
        self.record("bind");
        Err(ExitCode::Endpoint)
    }

    fn preflight(&self, _: &Layout, _: &ServiceConfig) -> ExecutionUnavailable {
        self.record("preflight");
        ExecutionUnavailable::PreflightFailed
    }
}

struct Ready(Events);

impl Reporter for Ready {
    fn report(&mut self, state: State, _: ExitCode) -> Result<(), ExitCode> {
        if state == State::Running {
            self.0.lock().unwrap().push("ready");
        }
        Ok(())
    }
}

/// An otherwise valid ADR 0091 owner config: owner and client UID 1000, no
/// `linux_account` binding.
fn unbound_owner() -> Vec<u8> {
    let mut value = crate::service::config::tests::fixture();
    value.as_object_mut().unwrap().remove("build_account");
    value["owner"] = serde_json::json!({ "identity": "1000" });
    value["client"]["identity"] = "1000".into();
    value["workspace"] = "/var/lib/arxcovo-work".into();
    serde_json::to_vec(&value).unwrap()
}

#[tokio::test]
async fn an_unbound_owner_refuses_before_store_bind_or_ready_with_lookup_unavailable() {
    let checks = Arc::new(AtomicUsize::new(0));
    let events = Events::default();
    let hooks = Service {
        layout: Layout::for_test(Platform::Linux),
        bytes: unbound_owner(),
        resolver: unavailable_service_resolver(Arc::clone(&checks)),
        events: Arc::clone(&events),
    };
    let mut app = ServiceApplication::new(hooks);
    let mut reporter = Ready(Arc::clone(&events));
    let code = Host::run(&mut app, Shutdown::default(), &mut reporter).await;
    assert_eq!(code, category(Error::Identity));
    // Refused at the load itself: no store, layout, bind, preflight or
    // READY=1, and the refusal needs no lookup attempt.
    assert_eq!(*events.lock().unwrap(), ["config"]);
    assert_eq!(checks.load(Ordering::SeqCst), 0);
}
