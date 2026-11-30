//! ADR 0086 PR 5: the worker's side of VM requests, through the real worker
//! session loop with an injected VM backend.
use super::vm::vm_settings;
use super::*;
use crate::service::owner_worker::{
    protocol::{Output, REQUEST_FRAME, Runner},
    vm::{CatalogVm, Teardown, VM_REPLY_FRAME, VmBackend, VmOperation, VmOutput},
};
use crate::store::Reason;
use serde_json::{Map, Value, json};

#[derive(Default)]
struct Backend {
    opened: AtomicU32,
    fail_opens: AtomicU32,
    drained: AtomicBool,
    /// The teardown the next drain reports.
    teardown: Mutex<Option<Teardown>>,
    started: AtomicBool,
    /// Size of the string field in each tool reply.
    reply_bytes: AtomicU32,
    calls: Mutex<Vec<(String, String)>>,
}
struct Shared(Arc<Backend>);
impl VmBackend for Shared {
    fn tool(
        &self,
        principal: &str,
        name: &str,
        _: Map<String, Value>,
        _: &dyn Fn() -> bool,
    ) -> (bool, Map<String, Value>) {
        self.0
            .calls
            .lock()
            .unwrap()
            .push((principal.into(), name.into()));
        let size = self.0.reply_bytes.load(Ordering::SeqCst) as usize;
        let value = json!({"vm":{"id":"ab".repeat(16)},"pad":"a".repeat(size)});
        (true, value.as_object().unwrap().clone())
    }
    fn catalog(&self, _: Option<[u8; 16]>) -> anyhow::Result<(Vec<CatalogVm>, bool)> {
        Ok((Vec::new(), false))
    }
    fn start(self: Arc<Self>) {
        self.0.started.store(true, Ordering::SeqCst);
    }
    fn drain(
        self: Arc<Self>,
        _: Duration,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Teardown> + Send>> {
        Box::pin(async move {
            self.0.drained.store(true, Ordering::SeqCst);
            self.0.teardown.lock().unwrap().unwrap_or(Teardown::Clean)
        })
    }
}
fn runner(backend: &Arc<Backend>) -> Runner {
    let backend = backend.clone();
    Runner::with_opener(Arc::new(move |path| {
        assert_eq!(path, std::path::Path::new(r"C:\owner\vm.json"));
        backend.opened.fetch_add(1, Ordering::SeqCst);
        if backend.fail_opens.load(Ordering::SeqCst) > 0 {
            backend.fail_opens.fetch_sub(1, Ordering::SeqCst);
            anyhow::bail!("owner VM config refused");
        }
        Ok(Arc::new(Shared(backend.clone())) as Arc<dyn VmBackend>)
    }))
}

/// The service end of one worker session after its handshake.
struct Service {
    io: DuplexStream,
    seq: u64,
    worker: tokio::task::JoinHandle<Result<(), Refusal>>,
}
impl Service {
    async fn start(backend: &Arc<Backend>) -> Self {
        let (mut io, mut worker_io) = tokio::io::duplex(2 * VM_REPLY_FRAME);
        let nonce = Nonce::random().unwrap();
        let hex = nonce.to_hex();
        let runner = runner(backend);
        let worker = tokio::spawn(async move {
            worker_session_with(&mut worker_io, &nonce, Duration::from_secs(5), runner).await
        });
        let ToService::Hello { nonce: offered } = read_frame(&mut io).await.unwrap() else {
            panic!("hello expected");
        };
        assert_eq!(offered, hex);
        write_frame(&mut io, &ToWorker::HelloOk).await.unwrap();
        Self { io, seq: 0, worker }
    }
    async fn send(&mut self, settings: Settings, operation: VmOperation) -> Result<Output, Reason> {
        self.seq += 1;
        let request = ToWorker::Execute {
            seq: self.seq,
            settings,
            operation: Operation::Vm(operation),
        };
        write_bounded(&mut self.io, &request, REQUEST_FRAME)
            .await
            .unwrap();
        let ToService::Executed { seq, result } =
            read_bounded(&mut self.io, VM_REPLY_FRAME).await.unwrap()
        else {
            panic!("executed expected");
        };
        assert_eq!(seq, self.seq);
        result
    }
}
fn list() -> VmOperation {
    VmOperation::Tool {
        principal: "fixture-agent".into(),
        name: "vm_list".into(),
        arguments: Map::new(),
    }
}

#[tokio::test]
async fn the_vm_host_opens_lazily_once_per_launch_and_stays_bound_to_its_config() {
    let backend = Arc::new(Backend::default());
    let mut service = Service::start(&backend).await;
    assert_eq!(backend.opened.load(Ordering::SeqCst), 0, "not at hello");
    assert!(matches!(
        service.send(vm_settings(), list()).await,
        Ok(Output::Vm(VmOutput::Tool { ok: true, .. }))
    ));
    assert!(
        backend.started.load(Ordering::SeqCst),
        "reaper started once open"
    );
    assert!(matches!(
        service
            .send(vm_settings(), VmOperation::Catalog { vm: None })
            .await,
        Ok(Output::Vm(VmOutput::Catalog { .. }))
    ));
    assert_eq!(backend.opened.load(Ordering::SeqCst), 1);
    // Another config for the same launch, or none, refuses.
    let other = Settings {
        vm_config: Some(r"C:\other\vm.json".into()),
        ..vm_settings()
    };
    assert_eq!(
        service.send(other, list()).await,
        Err(Reason::InvalidArguments)
    );
    let none = Settings {
        vm_config: None,
        ..vm_settings()
    };
    assert_eq!(
        service.send(none, list()).await,
        Err(Reason::PreflightFailed)
    );
    // A request the service should never send is refused by the worker too.
    let unknown = VmOperation::Tool {
        principal: "fixture-agent".into(),
        name: "static_vm_delete".into(),
        arguments: Map::new(),
    };
    assert_eq!(
        service.send(vm_settings(), unknown).await,
        Err(Reason::InvalidArguments)
    );
    assert_eq!(
        backend.calls.lock().unwrap().as_slice(),
        [("fixture-agent".to_owned(), "vm_list".to_owned())]
    );
    // Shutdown drains the VM host before the worker answers.
    write_frame(&mut service.io, &ToWorker::Shutdown)
        .await
        .unwrap();
    assert_eq!(
        read_bounded::<ToService>(&mut service.io, VM_REPLY_FRAME)
            .await
            .unwrap(),
        ToService::ShutdownOk {
            vm: Teardown::Clean
        }
    );
    assert!(backend.drained.load(Ordering::SeqCst));
    assert_eq!(service.worker.await.unwrap(), Ok(()));
}

/// Review finding (PR 5): the shutdown reply carries the VM host's actual
/// teardown, never an unconditional acknowledgement; a launch that never
/// opened a VM host tears down clean.
#[tokio::test]
async fn the_shutdown_reply_carries_the_vm_teardown_outcome() {
    for teardown in [Teardown::Clean, Teardown::Forced, Teardown::Unconfirmed] {
        let backend = Arc::new(Backend::default());
        *backend.teardown.lock().unwrap() = Some(teardown);
        let mut service = Service::start(&backend).await;
        assert!(service.send(vm_settings(), list()).await.is_ok());
        write_frame(&mut service.io, &ToWorker::Shutdown)
            .await
            .unwrap();
        assert_eq!(
            read_bounded::<ToService>(&mut service.io, VM_REPLY_FRAME)
                .await
                .unwrap(),
            ToService::ShutdownOk { vm: teardown }
        );
        assert_eq!(service.worker.await.unwrap(), Ok(()));
    }
    // No VM host opened: nothing to tear down, and the backend is untouched.
    let backend = Arc::new(Backend::default());
    *backend.teardown.lock().unwrap() = Some(Teardown::Forced);
    let mut service = Service::start(&backend).await;
    write_frame(&mut service.io, &ToWorker::Shutdown)
        .await
        .unwrap();
    assert_eq!(
        read_bounded::<ToService>(&mut service.io, VM_REPLY_FRAME)
            .await
            .unwrap(),
        ToService::ShutdownOk {
            vm: Teardown::Clean
        }
    );
    assert!(!backend.drained.load(Ordering::SeqCst));
    assert_eq!(service.worker.await.unwrap(), Ok(()));
}

#[tokio::test]
async fn a_failed_open_is_typed_and_retried_and_oversized_replies_never_break_the_pipe() {
    let backend = Arc::new(Backend::default());
    backend.fail_opens.store(1, Ordering::SeqCst);
    let mut service = Service::start(&backend).await;
    assert_eq!(
        service.send(vm_settings(), list()).await,
        Err(Reason::PreflightFailed)
    );
    assert!(service.send(vm_settings(), list()).await.is_ok());
    assert_eq!(backend.opened.load(Ordering::SeqCst), 2);
    // A reply past the VM frame bound becomes a typed failure in the worker,
    // and the session keeps serving.
    backend
        .reply_bytes
        .store(u32::try_from(VM_REPLY_FRAME).unwrap(), Ordering::SeqCst);
    assert_eq!(
        service.send(vm_settings(), list()).await,
        Err(Reason::ExecutionFailed)
    );
    backend.reply_bytes.store(0, Ordering::SeqCst);
    assert!(service.send(vm_settings(), list()).await.is_ok());
    // Losing the pipe also drains the VM host.
    drop(service.io);
    assert_eq!(service.worker.await.unwrap(), Ok(()));
    assert!(backend.drained.load(Ordering::SeqCst));
}
