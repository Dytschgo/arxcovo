// An installed Linux owner TEST capability compiled only into the fixture binary.
pub(super) const INSTALLED_TOOLS: [ToolName; 7] = [
    ToolName::Catalog,
    ToolName::List,
    ToolName::Get,
    ToolName::Operation,
    ToolName::Create,
    ToolName::Start,
    ToolName::Stop,
];

#[derive(Clone)]
pub(crate) struct InstalledRoute {
    pub(crate) supervisor: Arc<Supervisor>,
    controls: Arc<InstalledControls>,
}

impl InstalledRoute {
    pub(crate) fn new(supervisor: Arc<Supervisor>) -> Result<Self> {
        let controls = supervisor
            .lock()?
            .fixture
            .as_ref()
            .and_then(|fixture| fixture.installed.clone())
            .context("missing installed TEST fixture controls")?;
        Ok(Self {
            supervisor,
            controls,
        })
    }

    pub(crate) fn inventory<L: ServerHandler>(
        &self,
        local: L,
        vm: VmInventory,
    ) -> InstalledInventory<L> {
        InstalledInventory {
            local,
            vm,
            controls: self.controls.clone(),
        }
    }
}

pub(crate) struct InstalledInventory<L> {
    local: L,
    vm: VmInventory,
    controls: Arc<InstalledControls>,
}

impl<L: ServerHandler> ServerHandler for InstalledInventory<L> {
    fn get_info(&self) -> ServerConfig {
        self.local.get_info()
    }

    async fn list_tools(
        &self,
        request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let mut listed = self.local.list_tools(request, context).await?;
        listed.tools.extend(INSTALLED_TOOLS.map(ToolName::schema));
        Ok(listed)
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        if INSTALLED_TOOLS
            .iter()
            .any(|tool| request.name == tool.name())
        {
            let observer = if request.name == ToolName::Create.name() {
                self.controls.create_cancellation.lock().unwrap().take()
            } else {
                None
            };
            let cancellation = observer.map(|observer| (observer, context.ct.clone()));
            let response = self.vm.call_tool(request, context).await?;
            // Dispatch has returned its receipt. Hold the SDK reply only for
            // the armed cancellation observer.
            if let Some((observer, token)) = cancellation
                && observer.send(token.clone()).is_ok()
            {
                token.cancelled().await;
            }
            Ok(response)
        } else {
            self.local.call_tool(request, context).await
        }
    }
}

const INSTALLED_SEED: &str = "fixture-seed";
const WITNESS_LIFETIME_MS: i64 = 30_000;

#[derive(Clone, Copy, Debug)]
pub(crate) enum InstalledWitness {
    OwnerKvm,
    DiskReserve,
    PinnedAssets,
    CpuRam,
    Recovery,
}

impl InstalledWitness {
    pub(crate) const ALL: [Self; 5] = [
        Self::OwnerKvm,
        Self::DiskReserve,
        Self::PinnedAssets,
        Self::CpuRam,
        Self::Recovery,
    ];
}

#[derive(Clone, Copy)]
struct InstalledEvidence {
    owner: u32,
    generation: u64,
    observed: i64,
    expires: i64,
}

#[derive(Default)]
struct InstalledControls {
    clone_effects: AtomicU64,
    start_effects: AtomicU64,
    stop_effects: AtomicU64,
    clone_pause: Mutex<Option<InstalledPause>>,
    create_cancellation:
        Mutex<Option<tokio::sync::oneshot::Sender<tokio_util::sync::CancellationToken>>>,
}

pub(crate) struct InstalledPause {
    pub(crate) after_write: bool,
    pub(crate) entered: tokio::sync::oneshot::Sender<()>,
    pub(crate) resume: tokio::sync::oneshot::Receiver<bool>,
}

impl InstalledPause {
    async fn settle(self) -> bool {
        let _ = self.entered.send(());
        matches!(self.resume.await, Ok(true))
    }
}

#[derive(Clone)]
pub(crate) struct InstalledEnrollment {
    root: std::path::PathBuf,
    now: Arc<AtomicI64>,
    generation: Arc<AtomicU64>,
    controls: Arc<InstalledControls>,
    running: Arc<Mutex<std::sync::Weak<Supervisor>>>,
}

impl InstalledEnrollment {
    pub(crate) fn new(root: &Path) -> Self {
        Self {
            root: root.into(),
            now: Arc::new(AtomicI64::new(UTC)),
            generation: Arc::default(),
            controls: Arc::default(),
            running: Arc::default(),
        }
    }

    pub(crate) fn open(&self, owner: &str) -> Result<Arc<Supervisor>> {
        let owner = owner.parse()?;
        let state = self.root.join("state");
        let media = self.root.join("media");
        for dir in [&state, &media] {
            if !dir.try_exists()? {
                fs::create_dir(dir)?;
                protect_fixture(dir, true)?;
            }
            crate::config::checked_path(dir)?;
            crate::security::private(dir)?;
        }
        let new_store = !state.join("activity.sqlite3").try_exists()?;
        // The service cannot publish this supervisor until recovery returns.
        // A fresh generation starts with every witness missing.
        let generation = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        ensure!(
            !new_store || generation == 1,
            "fixture ledger missing on reopen"
        );
        let supervisor = Supervisor::new(
            &state,
            VmPolicy::default(),
            ForegroundClock {
                utc: Some(self.now.clone()),
            },
            None,
            NativeRefusal::QualificationMissing,
            None,
        )?;
        // Capture the template in the admission transaction while the VM row
        // exists. The scope record is pruned with its operation.
        supervisor.controller.store_for_test().transact(|db| {
            db.execute_batch(
                "CREATE TABLE IF NOT EXISTS installed_run_scope (
                    operation_id BLOB PRIMARY KEY
                        REFERENCES vm_operations(operation_id) ON DELETE CASCADE,
                    template BLOB NOT NULL CHECK(length(template)=16)
                ) STRICT, WITHOUT ROWID;
                CREATE TRIGGER IF NOT EXISTS installed_run_scope_insert
                AFTER INSERT ON vm_operations
                WHEN NEW.action IN (3,4) AND NEW.binding_kind='vm'
                BEGIN
                    INSERT INTO installed_run_scope(operation_id,template)
                    SELECT NEW.operation_id,v.template FROM vm_instances v
                    WHERE v.id=NEW.vm AND v.principal=NEW.principal;
                END;",
            )?;
            Ok(())
        })?;
        let mut fixture = Fixture::new(&media, Arc::default());
        fixture.installed = Some(self.controls.clone());
        let template = fixture.installed_golden(&supervisor.controller, new_store)?;
        {
            let mut gate = supervisor.lock()?;
            gate.fixture = Some(fixture);
            gate.installed = Some(InstalledAdmission {
                owner,
                generation,
                witnesses: [None; 5],
                now: self.now.clone(),
                template,
            });
        }
        supervisor.startup_sweep()?;
        *self.running.lock().unwrap() = Arc::downgrade(&supervisor);
        Ok(supervisor)
    }

    pub(crate) fn request_key(&self, nonce: u64) -> String {
        let now = self.now.load(Ordering::SeqCst);
        format!("{now:016x}{nonce:016x}")
    }

    pub(crate) fn advance(&self, millis: i64) {
        self.now.fetch_add(millis, Ordering::SeqCst);
    }

    pub(crate) fn effects(&self) -> [u64; 3] {
        [
            self.controls.clone_effects.load(Ordering::SeqCst),
            self.controls.start_effects.load(Ordering::SeqCst),
            self.controls.stop_effects.load(Ordering::SeqCst),
        ]
    }

    pub(crate) fn pause_clone(&self, pause: InstalledPause) {
        assert!(
            self.controls
                .clone_pause
                .lock()
                .unwrap()
                .replace(pause)
                .is_none()
        );
    }

    pub(crate) fn observe_create_cancellation(
        &self,
    ) -> tokio::sync::oneshot::Receiver<tokio_util::sync::CancellationToken> {
        let (send, receive) = tokio::sync::oneshot::channel();
        assert!(
            self.controls
                .create_cancellation
                .lock()
                .unwrap()
                .replace(send)
                .is_none()
        );
        receive
    }

    fn supervisor(&self) -> Arc<Supervisor> {
        self.running.lock().unwrap().upgrade().unwrap()
    }

    pub(crate) fn stall_dispatch(&self) -> Stall {
        Stall::install(&self.supervisor().stall_dispatch)
    }

    pub(crate) fn closed_connections(&self) -> usize {
        self.supervisor().closed_connections.load(Ordering::SeqCst)
    }

    pub(crate) fn qualify(&self) {
        for witness in InstalledWitness::ALL {
            self.witness(witness, true, false);
        }
    }

    pub(crate) fn witness(&self, class: InstalledWitness, present: bool, mismatched: bool) {
        let supervisor = self.supervisor();
        let mut gate = supervisor.lock().unwrap();
        let installed = gate.installed.as_mut().unwrap();
        let observed = self.now.load(Ordering::SeqCst);
        installed.witnesses[class as usize] = present.then_some(InstalledEvidence {
            owner: installed.owner,
            generation: installed.generation + u64::from(mismatched),
            observed,
            expires: observed + WITNESS_LIFETIME_MS,
        });
    }

    pub(crate) fn boot_epoch(&self, vm: &Value) -> Option<Id> {
        let vm = parse_id(vm.as_str().unwrap()).unwrap();
        let supervisor = self.supervisor();
        let gate = supervisor.lock().unwrap();
        let live = gate.fixture.as_ref().unwrap().live.lock().unwrap();
        match live.boots.get(&vm) {
            Some(Slot::Idle(boot)) => Some(boot.writer_epoch),
            _ => None,
        }
    }

    pub(crate) fn set_boot_epoch(&self, vm: &Value, epoch: Id) {
        let vm = parse_id(vm.as_str().unwrap()).unwrap();
        let supervisor = self.supervisor();
        let gate = supervisor.lock().unwrap();
        let mut live = gate.fixture.as_ref().unwrap().live.lock().unwrap();
        let Some(Slot::Idle(boot)) = live.boots.get_mut(&vm) else {
            panic!("fixture boot missing");
        };
        boot.writer_epoch = epoch;
    }

    pub(crate) fn workers_idle(&self) -> bool {
        let supervisor = self.supervisor();
        let gate = supervisor.lock().unwrap();
        gate.fixture
            .as_ref()
            .unwrap()
            .live
            .lock()
            .unwrap()
            .working
            .is_empty()
    }

    pub(crate) async fn sweep(&self) {
        let supervisor = self.supervisor();
        tokio::task::spawn_blocking(move || supervisor.sweep())
            .await
            .unwrap()
            .unwrap();
    }

    pub(crate) fn seed_other_scope(&self) -> [String; 2] {
        use rusqlite::params;
        let supervisor = self.supervisor();
        let template = [0x51u8; 16];
        let test_vm = [0x52u8; 16];
        let static_vm = [0x53u8; 16];
        let digest = [0x54u8; 32];
        supervisor.controller.store_for_test().transact(|db| {
            db.execute(
                "INSERT INTO vm_templates VALUES(?1,1,?2,zeroblob(32),zeroblob(32),4096)",
                params![template, digest],
            )?;
            db.execute(
                "INSERT INTO vm_instances(id,template,principal,expires_ms,state)
                 VALUES(?1,?2,'test',?3,1)",
                params![test_vm, template, self.now.load(Ordering::SeqCst) + 86_400_000],
            )?;
            db.execute(
                "INSERT INTO vm_static_instances(id,name,principal,host,template,
                 source_generation,recipe_digest,disk_digest,vars_digest,state,persistent,staging)
                 VALUES(?1,'other-scope','test',?2,?3,zeroblob(16),?4,zeroblob(32),zeroblob(32),1,4096,0)",
                params![static_vm, supervisor.host_id, template, digest],
            )?;
            Ok(())
        }).unwrap();
        [hex::encode(test_vm), hex::encode(static_vm)]
    }

    pub(crate) fn expire_other_scope(&self, vm: &str) -> String {
        use crate::store::vm::{Binding, expiry_claims, finish, record_expired};

        let vm = parse_id(vm).unwrap();
        let now = self.now.load(Ordering::SeqCst);
        let supervisor = self.supervisor();
        let start = supervisor
            .controller
            .store_for_test()
            .transact(|db| {
                let template: Id = db.query_row(
                    "SELECT template FROM vm_instances WHERE id=?1 AND principal='test'",
                    [vm],
                    |row| row.get(0),
                )?;
                let prior = |nonce, action, subject, lease_end| {
                    let op = Binding {
                        principal: "test",
                        key: RequestId::parse(&self.request_key(nonce)).unwrap(),
                        action: action as i64,
                        subject,
                    }
                    .record(db, now, Some(vm), lease_end)?;
                    finish(db, op.receipt.activity_id, Status::Succeeded, now, None)?;
                    Ok::<_, anyhow::Error>(op.id)
                };
                prior(
                    90,
                    Action::Clone,
                    Subject::Template(template, [0; 32]),
                    Some(now),
                )?;
                let start = prior(91, Action::Start, Subject::Vm(vm), None)?;
                db.execute(
                    "UPDATE vm_instances SET expires_ms=?2 WHERE id=?1",
                    rusqlite::params![vm, now],
                )?;
                let claims = expiry_claims(db, now)?;
                assert_eq!(claims.len(), 1);
                let claim = claims.into_iter().next().unwrap();
                assert_eq!(claim.vm, vm);
                record_expired(db, claim, now)?;
                Ok(start)
            })
            .unwrap();
        hex::encode(start)
    }

    pub(crate) fn ledger(&self) -> rusqlite::Connection {
        rusqlite::Connection::open_with_flags(
            self.root.join("state").join("activity.sqlite3"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap()
    }
}

pub(super) struct InstalledAdmission {
    owner: u32,
    generation: u64,
    witnesses: [Option<InstalledEvidence>; 5],
    now: Arc<AtomicI64>,
    pub(super) template: Id,
}

impl InstalledAdmission {
    pub(super) fn available(&self, supervisor: &Supervisor, gate: &Gate) -> bool {
        let now = self.now.load(Ordering::SeqCst);
        self.witnesses.iter().all(|entry| {
            entry.is_some_and(|proof| {
                proof.owner == self.owner
                    && proof.generation == self.generation
                    && (proof.observed..proof.expires).contains(&now)
            })
        }) && matches!(
            supervisor.controller.foreground_custody_uncertain(),
            Ok(false)
        ) && gate
            .fixture
            .as_ref()
            .is_some_and(|fixture| fixture.installed_golden_current(self.template))
    }

    pub(super) fn status(&self, inventory: &VmInventory, id: Id) -> Outcome<crate::vm::VmStatus> {
        let controller = &inventory.supervisor.controller;
        let principal = &inventory.principal;
        let status = controller.get_status(principal, id)??;
        if status.template == Some(self.template) {
            return Ok(status);
        }
        let Some(expiry) = status
            .cleanup_activity
            .filter(|_| status.state == "expired")
        else {
            return Err(NOT_FOUND);
        };
        // The tombstone omits the template. Require a unique retained create
        // for this owner and VM preceding the correlated expiry activity.
        let enrolled = controller.store_for_test().read_only(|db| {
            Ok(db.query_row(
                "SELECT count(*)=1 AND coalesce(max(o.status=1 AND o.binding_kind='template'
                     AND o.subject_id=?3 AND o.lease_end_ms<=t.expired_at_ms),0)
                 FROM vm_tombstones t JOIN vm_operations o ON o.principal=t.principal AND o.vm=t.id
                 WHERE t.id=?1 AND t.principal=?2 AND t.activity_id=?4
                     AND o.action=1 AND o.activity_id<t.activity_id",
                rusqlite::params![id, principal, self.template, expiry],
                |row| row.get::<_, bool>(0),
            )?)
        })?;
        if !enrolled {
            return Err(NOT_FOUND);
        }
        Ok(status)
    }

    pub(super) fn operation(&self, inventory: &VmInventory, id: Id) -> Outcome<OperationStatus> {
        let controller = &inventory.supervisor.controller;
        let principal = &inventory.principal;
        let operation = controller.operation_status(principal, id)??;
        let enrolled = match operation.action {
            "create" => operation.template == Some(self.template),
            "start" | "stop" => {
                let vm = operation.vm.ok_or(NOT_FOUND)?;
                controller.store_for_test().read_only(|db| {
                    Ok(db.query_row(
                        "SELECT EXISTS(
                            SELECT 1 FROM installed_run_scope s JOIN vm_operations o USING(operation_id)
                            WHERE o.operation_id=?1 AND o.principal=?2 AND o.vm=?3 AND s.template=?4
                        )",
                        rusqlite::params![id, principal, vm, self.template],
                        |row| row.get::<_, bool>(0),
                    )?)
                })?
            }
            _ => false,
        };
        if !enrolled {
            return Err(NOT_FOUND);
        }
        Ok(operation)
    }

    pub(super) fn subject(&self, inventory: &VmInventory, request: &Mutation) -> Outcome<()> {
        match request.work {
            Work::Create(_) if request.id == self.template => Ok(()),
            Work::Start | Work::Stop => self.status(inventory, request.id).map(drop),
            _ => Err(NOT_FOUND),
        }
    }
}

impl Fixture {
    fn installed_golden(&mut self, controller: &Controller, new_store: bool) -> Result<Id> {
        let recipe = hex::encode(RECIPE.0);
        if new_store {
            let spec = BuildRequest {
                principal: INSTALLED_SEED,
                key: RequestId::parse(&key(0)).expect("fixture seed key"),
                recipe: &recipe,
                digest: RECIPE.1,
                retained: RETAINED,
                transient: TRANSIENT,
            };
            let BuildAdmission::Fresh(slots, worker, _) = controller
                .admit_build(spec, HOST, RESOURCES, |_, _| None)?
                .map_err(|reason| anyhow::anyhow!("fixture seed refused: {reason:?}"))?
            else {
                anyhow::bail!("fixture seed unexpectedly already exists");
            };
            Self::finish_non_windows_fixture_build(
                controller,
                &self.live,
                &self.artifacts,
                &worker,
                *slots,
                spec,
                false,
            )?;
        }
        let (template, slots) = controller
            .store_for_test()
            .transact(|db| crate::store::vm::sealed_pair(db, &recipe, RECIPE.1))?
            .context("fixture golden missing from ledger")?;
        ensure!(
            controller.vault_test_template(RECIPE.0, RECIPE.1, Guest::UbuntuX86_64)?
                == Some(template),
            "fixture golden guest mismatch"
        );
        let observed = || -> Result<[ArtifactEvidence; 2]> {
            Ok([
                self.observe_golden_slot(slots.disk)?,
                self.observe_golden_slot(slots.vars)?,
            ])
        };
        if let Ok(proof) = observed()
            && controller.store_for_test().transact(|db| {
                Ok(
                    crate::store::vm::evidence_matches(db, slots.disk, proof[0], "sealed")?
                        && crate::store::vm::evidence_matches(db, slots.vars, proof[1], "sealed")?,
                )
            })?
        {
            self.live
                .lock()
                .unwrap()
                .templates
                .insert(template, (slots, proof));
        } else {
            self.live.lock().unwrap().templates.remove(&template);
        }
        Ok(template)
    }

    fn observe_golden_slot(&self, slot: ArtifactSlot) -> Result<ArtifactEvidence> {
        let path = self.artifacts.0.path(slot.role, slot.key);
        let dir = custody::open(
            path.parent().context("fixture golden directory")?,
            true,
            false,
        )?;
        let name = path.file_name().context("fixture golden name")?;
        let mut file = custody::open_leaf(&dir, &path, name, false)?;
        let proof = ArtifactEvidence {
            identity: custody::identity(&file, false)?,
            directory: custody::identity(&dir, true)?.file,
            pin: crate::vm::paths::ArtifactPin {
                size: slot.role.len() as u64,
                sha256: Sha256::digest(slot.role.as_bytes()).into(),
            },
        };
        ensure!(
            proof.pin.verify(&mut file, SNAPSHOT_FILE_LIMIT)?,
            "fixture golden bytes changed"
        );
        Ok(proof)
    }

    fn installed_golden_current(&self, template: Id) -> bool {
        let live = self.live.lock().unwrap();
        live.templates
            .get(&template)
            .is_some_and(|pair| self.installed_pair_current(pair))
    }

    fn installed_pair_current(&self, (slots, proof): &Pair) -> bool {
        self.artifacts.verify(slots.disk, proof[0]).is_ok()
            && self.artifacts.verify(slots.vars, proof[1]).is_ok()
    }

    fn installed_slot_refusal(
        &self,
        inventory: &VmInventory,
        registry: &Live,
        work: &Work,
        vm: Id,
    ) -> Outcome<Option<Fault>> {
        if self.installed.is_none() {
            return Ok(None);
        }
        Ok(match work {
            Work::Start if !registry.working.is_empty() || !registry.boots.is_empty() => {
                Some(Refusal::Busy.into())
            }
            Work::Stop if !self.proven_installed_run(inventory, registry, vm)? => Some(NOT_READY),
            _ => None,
        })
    }

    fn installed_start_custody(&self, registry: &Live, vm: Id) -> bool {
        self.installed.is_none()
            || registry
                .instances
                .get(&vm)
                .is_some_and(|pair| self.installed_pair_current(pair))
    }

    fn proven_installed_run(&self, inventory: &VmInventory, live: &Live, vm: Id) -> Outcome<bool> {
        let Some(Slot::Idle(boot)) = live.boots.get(&vm) else {
            return Ok(false);
        };
        let Some(pair) = live.instances.get(&vm) else {
            return Ok(false);
        };
        let controller = &inventory.supervisor.controller;
        let principal = &inventory.principal;
        Ok(controller
            .get_status(principal, vm)?
            .is_ok_and(|status| status.state == "running")
            && live
                .installed_run
                .as_ref()
                .is_some_and(|(run_vm, epoch, owner)| {
                    *run_vm == vm && *epoch == boot.writer_epoch && owner == principal
                })
            && self.installed_pair_current(pair))
    }
}

pub(crate) async fn drain_installed_vm(supervisor: &Arc<Supervisor>) -> Result<()> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let remaining = || deadline.saturating_duration_since(tokio::time::Instant::now());
    supervisor.close_within(remaining()).await?;
    let drained = supervisor.drain_workers(remaining()).await?;
    supervisor.recover(remaining()).await?;
    ensure!(
        drained == runtime::publication::Drained::Clean,
        "fixture drain unconfirmed"
    );
    Ok(())
}
