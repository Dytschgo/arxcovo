pub(super) fn key(number: u64) -> String {
    format!("{UTC:016x}{number:016x}")
}

pub(super) fn request(name: &str, arguments: &Value) -> CallToolRequestParams {
    CallToolRequestParams::new(name.to_owned())
        .with_arguments(arguments.as_object().unwrap().clone())
}

type Client = RunningService<RoleClient, ()>;

async fn call(client: &Client, name: &str, args: Value) -> Value {
    let result = client.call_tool(request(name, &args)).await.unwrap();
    let row = result.structured_content.expect("one structured result");
    assert!(result.content.is_empty());
    assert_eq!(result.is_error, Some(row["ok"] == false));
    row
}

const OPERATION_TIMEOUT_MESSAGE: &str = "operation did not settle";

async fn terminal(client: &Client, reference: &Value) -> Value {
    terminal_with_timeout_message(client, reference, OPERATION_TIMEOUT_MESSAGE).await
}

async fn terminal_with_timeout_message(
    client: &Client,
    reference: &Value,
    timeout_message: &'static str,
) -> Value {
    // Hang guard only. A settled row returns at once. Expected static
    // starts use [`terminal_static_start`] so a slow probe can finish.
    await_operation_with_timeout_message(client, reference, Duration::from_secs(2), timeout_message)
        .await
}

async fn terminal_static_start(client: &Client, reference: &Value) -> Value {
    await_operation(client, reference, FIXTURE_START_GUARD).await
}

async fn await_operation(client: &Client, reference: &Value, bound: Duration) -> Value {
    await_operation_with_timeout_message(client, reference, bound, OPERATION_TIMEOUT_MESSAGE).await
}

async fn await_operation_with_timeout_message(
    client: &Client,
    reference: &Value,
    bound: Duration,
    timeout_message: &'static str,
) -> Value {
    assert_eq!(reference["ok"], true, "{reference}");
    tokio::time::timeout(bound, async {
        loop {
            let result = call(
                client,
                "vm_operation",
                json!({"operation_id":reference["operation_id"]}),
            )
            .await;
            assert_eq!(result["ok"], true, "{result}");
            if result["state"] != "pending" {
                return result;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect(timeout_message)
}

fn fixture_boot_stage(h: &Harness, vm: &Value) -> Option<&'static str> {
    let id = parse_id(vm.as_str().expect("vm id")).expect("vm id");
    h.fixture(|fixture| fixture.boot_failure_stage(id))
}

/// Success prints no stage. A failure prints the sanitized receipt
/// `reason` and `cleanup` beside the retained fixture stage.
fn assert_settled_static_start(h: &Harness, vm: &Value, started: &Value) {
    let stage = fixture_boot_stage(h, vm);
    assert_eq!(
        (
            started.get("state").and_then(Value::as_str),
            started.get("reason").and_then(Value::as_str),
            started.get("cleanup").and_then(Value::as_str),
            stage,
        ),
        (Some("succeeded"), None, Some("confirmed"), None),
        "fixture boot stage {stage:?}: {started}"
    );
}

/// Parks one tool call between SDK dispatch and admission. `done` fires
/// when the parked handler finishes or the SDK drops it.
pub(super) struct Hold {
    pub(super) entered: Arc<Notify>,
    pub(super) release: Arc<Notify>,
    done: Option<tokio::sync::oneshot::Sender<()>>,
}

impl Drop for Hold {
    fn drop(&mut self) {
        if let Some(done) = self.done.take() {
            let _ = done.send(());
        }
    }
}

type Raw = BufReader<Box<dyn Stream>>;
trait Stream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Stream for T {}

async fn wire(raw: &mut Raw, value: Value) {
    raw.get_mut()
        .write_all(format!("{value}\n").as_bytes())
        .await
        .unwrap();
}

async fn reply(raw: &mut Raw, id: u64) -> Value {
    loop {
        let mut line = String::new();
        assert!(
            raw.read_line(&mut line).await.unwrap() > 0,
            "session closed"
        );
        let value: Value = serde_json::from_str(&line).unwrap();
        if value["id"] == id {
            return value;
        }
    }
}

type HarnessState = (
    tempfile::TempDir,
    std::path::PathBuf,
    Arc<AtomicI64>,
    Arc<Mutex<HashMap<Id, Arc<FixtureOrigin>>>>,
);

struct Harness {
    temp: tempfile::TempDir,
    media: std::path::PathBuf,
    now: Arc<AtomicI64>,
    origins: Arc<Mutex<HashMap<Id, Arc<FixtureOrigin>>>>,
    supervisor: Option<Arc<Supervisor>>,
    endpoint: Endpoint,
    tokens: [String; 2],
    ticks: tokio::sync::mpsc::UnboundedSender<TickCompletion>,
    trip: Arc<Notify>,
    interrupt: Option<tokio::sync::oneshot::Sender<()>>,
    server: Option<JoinHandle<Result<()>>>,
    hold_build: Arc<Notify>,
    hold_script: Arc<Notify>,
}

impl Harness {
    async fn start(fail_cancelled: bool, interrupt_on_fatal_accept: bool) -> Self {
        Self::start_with_web(fail_cancelled, interrupt_on_fatal_accept, false).await
    }

    async fn start_with_web(
        fail_cancelled: bool,
        interrupt_on_fatal_accept: bool,
        web: bool,
    ) -> Self {
        Self::start_configured(fail_cancelled, interrupt_on_fatal_accept, web, |_| {}).await
    }

    async fn start_configured(
        fail_cancelled: bool,
        interrupt_on_fatal_accept: bool,
        web: bool,
        configure: impl FnOnce(&mut Fixture),
    ) -> Self {
        let temp = crate::service::application::tests::private_temp();
        let media = temp.path().join("fixture-media");
        fs::create_dir(&media).unwrap();
        protect_fixture(&media, true).unwrap();
        let now = Arc::new(AtomicI64::new(UTC));
        let origins = Arc::new(Mutex::new(HashMap::new()));
        Self::launch(
            (temp, media, now, origins),
            fail_cancelled,
            interrupt_on_fatal_accept,
            web,
            configure,
        )
        .await
    }

    /// Open a supervisor, fixture and server over existing state and
    /// fixture media, as a fresh foreground process would.
    async fn launch(
        (temp, media, now, origins): HarnessState,
        fail_cancelled: bool,
        interrupt_on_fatal_accept: bool,
        web: bool,
        configure: impl FnOnce(&mut Fixture),
    ) -> Self {
        let mut supervisor = Supervisor::new(
            temp.path(),
            VmPolicy::default(),
            ForegroundClock {
                utc: Some(now.clone()),
            },
            Some(RECIPE),
            NativeRefusal::QualificationMissing,
            None,
        )
        .unwrap();
        if web {
            Arc::get_mut(&mut supervisor).unwrap().recipes[1] =
                Some((WEB_RECIPE_ID, Some(WEB_DIGEST)));
        }
        let hold_build = Arc::new(Notify::new());
        let hold_script = Arc::new(Notify::new());
        let mut fixture = Fixture::new(&media, origins.clone());
        fixture.build_hold = Some(hold_build.clone());
        fixture.script_hold = Some(hold_script.clone());
        fixture.fail_cancelled = fail_cancelled;
        configure(&mut fixture);
        if fixture.static_compose {
            Arc::get_mut(&mut supervisor)
                .unwrap()
                .install_static_selection(Ok(selected_static::FixtureStaticQualification::select()))
                .unwrap();
        }
        if fixture.windows_recipe {
            Arc::get_mut(&mut supervisor).unwrap().recipes[2] = Some((
                Controller::windows_recipe_id(),
                Some(Controller::windows_fixture_digest()),
            ));
        }
        supervisor.gate.lock().unwrap().fixture = Some(fixture);
        let (ticks, receiver) = TestTicks::channel();
        *supervisor.ticks.lock().unwrap() = Some(receiver);
        supervisor.startup_sweep().unwrap();
        let endpoint = Endpoint {
            #[cfg(unix)]
            address: temp.path().join("vm.sock").to_str().unwrap().into(),
            #[cfg(windows)]
            address: format!(
                r"\\.\pipe\arxcovo-mcp-{}",
                hex::encode(crate::store::vm::new_id().unwrap())
            ),
            client_identity: local::vm_supervisor_identity().unwrap(),
        };
        let tokens = ["a".repeat(64), "b".repeat(64)];
        let config = Arc::new(Config {
            agents: ["alpha", "beta"]
                .into_iter()
                .zip(&tokens)
                .map(|(principal, token)| Agent {
                    principal: principal.into(),
                    token_sha256: hex::encode(Sha256::digest(token.as_bytes())),
                })
                .collect(),
            ..Config::default()
        });
        let trip = Arc::new(Notify::new());
        let (interrupt, interrupted) = tokio::sync::oneshot::channel::<()>();
        // Optionally race an interrupt that fires once a failed listener
        // has fenced admission. The listener then completes only after
        // teardown stops it, so the interrupt deterministically wins.
        let fatal = interrupt_on_fatal_accept.then(|| {
            let (ack, observed) = tokio::sync::oneshot::channel();
            *supervisor.fatal_accept.lock().unwrap() = Some(ack);
            observed
        });
        let server = tokio::spawn(local::serve_vm_profile(
            local::TripAcceptor::new(Listener::bind(&endpoint).unwrap(), trip.clone()),
            config,
            supervisor.clone(),
            async move {
                match fatal {
                    Some(observed) => observed.await.unwrap(),
                    None => {
                        let _ = interrupted.await;
                    }
                }
                Ok(())
            },
        ));
        Self {
            temp,
            media,
            now,
            origins,
            supervisor: Some(supervisor),
            endpoint,
            tokens,
            ticks,
            trip,
            interrupt: Some(interrupt),
            server: Some(server),
            hold_build,
            hold_script,
        }
    }

    fn supervisor(&self) -> &Arc<Supervisor> {
        self.supervisor.as_ref().unwrap()
    }

    /// Run one synchronous reaper sweep on the blocking pool so workers and
    /// boot tasks on a current-thread test runtime can make progress.
    async fn sweep(&self) {
        let supervisor = self.supervisor().clone();
        tokio::task::spawn_blocking(move || supervisor.sweep())
            .await
            .unwrap()
            .unwrap();
    }

    /// Interrupt the server and return its drain and recovery result.
    /// Callers drop their clients first.
    async fn shutdown(&mut self) -> Result<()> {
        self.interrupt.take().unwrap().send(()).unwrap();
        let result = self.server.take().unwrap().await.unwrap();
        self.supervisor = None;
        result
    }

    /// A new foreground process over the same state and fixture media.
    async fn reopen(self, configure: impl FnOnce(&mut Fixture)) -> Self {
        assert!(self.server.is_none(), "shut down before reopening");
        Self::launch(
            (self.temp, self.media, self.now, self.origins),
            false,
            false,
            true,
            configure,
        )
        .await
    }

    fn fixture<T>(&self, run: impl FnOnce(&mut Fixture) -> T) -> T {
        run(self
            .supervisor()
            .gate
            .lock()
            .unwrap()
            .fixture
            .as_mut()
            .unwrap())
    }

    async fn connect(&self, token: &str) -> Result<Box<dyn Stream>> {
        let stream = local::connect_vm_fixture(
            &self.endpoint.address,
            &self.endpoint.client_identity,
            token,
        )
        .await?;
        Ok(Box::new(stream))
    }

    async fn client(&self, which: usize) -> Client {
        let (read, write) = split(self.connect(&self.tokens[which]).await.unwrap());
        ().serve(AsyncRwTransport::new_client(read, write))
            .await
            .unwrap()
    }

    async fn raw(&self) -> Raw {
        let mut stream = BufReader::new(self.connect(&self.tokens[0]).await.unwrap());
        wire(
            &mut stream,
            json!({"jsonrpc":"2.0","method":"initialize","id":0,"params":{
            "protocolVersion":"2025-06-18","capabilities":{},
            "clientInfo":{"name":"fixture","version":"1"}}}),
        )
        .await;
        assert!(reply(&mut stream, 0).await["result"]["capabilities"]["tools"].is_object());
        wire(
            &mut stream,
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        )
        .await;
        stream
    }

    fn hold(&self) -> (Arc<Notify>, Arc<Notify>, tokio::sync::oneshot::Receiver<()>) {
        let (entered, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        let (done, finished) = tokio::sync::oneshot::channel();
        *self.supervisor().hold.lock().unwrap() = Some(Hold {
            entered: entered.clone(),
            release: release.clone(),
            done: Some(done),
        });
        (entered, release, finished)
    }

    /// Alpha's audit and receipt rows, read through the controller.
    fn audit(&self) -> Vec<crate::vm::ActivityReceipt> {
        self.supervisor()
            .controller
            .foreground_activity("alpha", None, None, 100)
            .unwrap()
    }

    fn tick(&self) {
        self.ticks.send(None).unwrap();
    }

    async fn tick_and_wait(&self) {
        let (completed, wait) = tokio::sync::oneshot::channel();
        self.ticks.send(Some(completed)).unwrap();
        tokio::time::timeout(Duration::from_secs(5), wait)
            .await
            .expect("reaper turn did not complete")
            .expect("reaper exited before completing the turn");
    }
}
