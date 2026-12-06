use super::*;
use crate::vm::{
    linux_preparation::{
        ClaimAllocation, CleanupClaim, DisposalProgress, ObjectIdentity, PreparationCleanup,
        PreparationJournal, RecoveryRecord, ReleasedPreparation,
    },
    template::linux_prepare::recovery::{
        InterruptedSlot, identity, open_directory, recover_interrupted,
    },
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard},
};

#[derive(Clone)]
pub(super) struct FixtureJournal {
    ledger: PathBuf,
    observer: Arc<Mutex<FixtureObserver>>,
}

#[derive(Default)]
struct FixtureObserver {
    scopes: HashMap<PreparationKey, FixtureScope>,
    settlements: usize,
}

#[derive(Default)]
struct FixtureScope {
    members: Vec<ObjectIdentity>,
    references: Vec<File>,
}

#[derive(Deserialize, Serialize)]
enum IdentityFormat {
    Canonical,
}

#[derive(Deserialize, Serialize)]
struct Receipt {
    identity_format: IdentityFormat,
    custody: RecoveryRecord,
    released: bool,
    settled: bool,
    #[serde(default)]
    disposal: DisposalProgress,
}

impl FixtureJournal {
    pub(super) fn new(ledger: PathBuf) -> Self {
        Self {
            ledger,
            observer: Arc::default(),
        }
    }

    fn lock(&self) -> io::Result<MutexGuard<'_, FixtureObserver>> {
        self.observer
            .lock()
            .map_err(|_| io::Error::other("fixture claim lock poisoned"))
    }

    fn path(&self, key: PreparationKey) -> PathBuf {
        self.ledger.join(hex::encode(key.generation))
    }

    fn load(&self, key: PreparationKey) -> io::Result<Option<Receipt>> {
        let receipt: Receipt = match File::open(self.path(key)) {
            Ok(file) => serde_json::from_reader(file).map_err(io::Error::other)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        if receipt.custody.key != key {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(Some(receipt))
    }

    fn save(&self, receipt: &Receipt) -> io::Result<()> {
        let mut file = tempfile::NamedTempFile::new_in(&self.ledger)?;
        serde_json::to_writer(&mut file, receipt).map_err(io::Error::other)?;
        file.as_file().sync_all()?;
        file.persist(self.path(receipt.custody.key))?;
        let ledger =
            open_directory(&self.ledger).map_err(|error| io::Error::other(format!("{error:?}")))?;
        sync_dir(&ledger)?;
        Ok(())
    }

    fn release(&self, key: PreparationKey) {
        let _observer = self.lock().unwrap();
        let mut receipt = self.load(key).unwrap().unwrap();
        receipt.released = true;
        self.save(&receipt).unwrap();
    }

    fn settled(&self, key: PreparationKey) -> bool {
        self.load(key).unwrap().unwrap().settled
    }
}

impl PreparationJournal for FixtureJournal {
    fn checkpoint(&self, key: PreparationKey, change: Checkpoint) -> io::Result<()> {
        let mut observer = self.lock()?;
        let mut receipt = match (self.load(key)?, change) {
            (Some(receipt), _) if !receipt.released && !receipt.settled => receipt,
            (None, Checkpoint::Root(root)) => {
                if observer.scopes.contains_key(&key) {
                    return Err(io::ErrorKind::AlreadyExists.into());
                }
                observer.scopes.insert(key, FixtureScope::default());
                return self.save(&Receipt {
                    identity_format: IdentityFormat::Canonical,
                    custody: RecoveryRecord {
                        key,
                        root,
                        slot: None,
                        leaves: [None; 3],
                    },
                    released: false,
                    settled: false,
                    disposal: DisposalProgress::NotStarted,
                });
            }
            _ => return Err(io::ErrorKind::PermissionDenied.into()),
        };
        let member = match change {
            Checkpoint::Root(identity) if receipt.custody.root == identity => return Ok(()),
            Checkpoint::Root(_) => return Err(io::ErrorKind::InvalidData.into()),
            Checkpoint::Slot(identity) => {
                insert(&mut receipt.custody.slot, identity)?;
                identity
            }
            Checkpoint::Leaf(role, identity) if receipt.custody.slot.is_some() => {
                let index = match role {
                    PreparationLeaf::Seed => 0,
                    PreparationLeaf::Vars => 1,
                    PreparationLeaf::Disk => 2,
                };
                insert(&mut receipt.custody.leaves[index], identity)?;
                identity
            }
            Checkpoint::Leaf(..) => return Err(io::ErrorKind::InvalidData.into()),
        };
        observer
            .scopes
            .get_mut(&key)
            .ok_or(io::ErrorKind::PermissionDenied)?
            .members
            .push(member);
        self.save(&receipt)
    }
}

impl PreparationEffects for FixtureJournal {
    fn effect(
        &self,
        key: PreparationKey,
        run: &mut dyn FnMut() -> io::Result<()>,
    ) -> io::Result<()> {
        let _observer = self.lock()?;
        let receipt = self.load(key)?.ok_or(io::ErrorKind::PermissionDenied)?;
        if receipt.released || receipt.settled {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        run()
    }
}

fn insert(entry: &mut Option<ObjectIdentity>, identity: ObjectIdentity) -> io::Result<()> {
    if entry.is_some() {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    *entry = Some(identity);
    Ok(())
}

impl PreparationCleanup for FixtureJournal {
    type Fence<'a> = FixtureFence<'a>;

    fn claim_released(&self, key: PreparationKey) -> io::Result<CleanupClaim<Self::Fence<'_>>> {
        let observer = self.lock()?;
        Ok(match self.load(key)? {
            Some(receipt) if receipt.settled => CleanupClaim::Settled(receipt.custody.key),
            Some(receipt) if receipt.released => CleanupClaim::Released(FixtureFence {
                journal: self,
                observer,
                receipt,
                fault: None,
            }),
            _ => CleanupClaim::Refused,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CleanupFault {
    Begin(DisposalProgress),
    AfterBegin(DisposalProgress),
    Observe,
    ResidualStorage,
    Settle,
    LostSettlementReply,
}

struct FaultedCleanup<'a> {
    journal: &'a FixtureJournal,
    fault: CleanupFault,
}

impl PreparationCleanup for FaultedCleanup<'_> {
    type Fence<'a>
        = FixtureFence<'a>
    where
        Self: 'a;

    fn claim_released(&self, key: PreparationKey) -> io::Result<CleanupClaim<Self::Fence<'_>>> {
        let mut claim = self.journal.claim_released(key)?;
        if let CleanupClaim::Released(fence) = &mut claim {
            fence.fault = Some(self.fault);
        }
        Ok(claim)
    }
}

pub(super) struct FixtureFence<'a> {
    journal: &'a FixtureJournal,
    observer: MutexGuard<'a, FixtureObserver>,
    receipt: Receipt,
    fault: Option<CleanupFault>,
}

impl FixtureFence<'_> {
    fn current(&self) -> io::Result<Receipt> {
        self.journal
            .load(self.receipt.custody.key)?
            .filter(|receipt| {
                receipt.released
                    && !receipt.settled
                    && receipt.custody == self.receipt.custody
                    && receipt.disposal == self.receipt.disposal
            })
            .ok_or(io::ErrorKind::PermissionDenied.into())
    }
}

impl ReleasedPreparation for FixtureFence<'_> {
    fn record(&self) -> &RecoveryRecord {
        &self.receipt.custody
    }

    fn progress(&self) -> DisposalProgress {
        self.receipt.disposal
    }

    fn observe_allocation(&self, survivors: &[ObjectIdentity]) -> io::Result<ClaimAllocation> {
        if self.fault == Some(CleanupFault::Observe) {
            return Err(io::ErrorKind::Unsupported.into());
        }
        let scope = self
            .observer
            .scopes
            .get(&self.receipt.custody.key)
            .ok_or(io::ErrorKind::PermissionDenied)?;
        let root = self.journal.ledger.parent().unwrap();
        let mut remaining = 128;
        let mut inventory = Vec::new();
        inventory_directory(
            root,
            &self.journal.ledger,
            &mut remaining,
            scope,
            &mut inventory,
        )?;
        for file in &scope.references {
            inventory_file(file, scope, &mut inventory)?;
        }
        if survivors
            .iter()
            .any(|id| !inventory.iter().any(|(live, _)| live == id))
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut charged_bytes = inventory.iter().map(|(_, bytes)| bytes).sum();
        if survivors.is_empty() && self.fault == Some(CleanupFault::ResidualStorage) {
            charged_bytes += 1;
        }
        Ok(ClaimAllocation {
            live_objects: inventory.len(),
            charged_bytes,
        })
    }

    fn begin_disposal(&mut self, next: DisposalProgress) -> io::Result<()> {
        if self.fault == Some(CleanupFault::Begin(next)) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let mut receipt = self.current()?;
        if next <= receipt.disposal {
            return Err(io::ErrorKind::InvalidData.into());
        }
        receipt.disposal = next;
        self.journal.save(&receipt)?;
        self.receipt = receipt;
        if self.fault == Some(CleanupFault::AfterBegin(next)) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        Ok(())
    }

    fn disposal_effect(
        &mut self,
        step: DisposalProgress,
        run: &mut dyn FnMut() -> io::Result<()>,
    ) -> io::Result<()> {
        let receipt = self.current()?;
        if step == DisposalProgress::NotStarted || step > receipt.disposal {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        run()
    }

    fn settle(mut self) -> io::Result<()> {
        if self.fault == Some(CleanupFault::Settle) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let mut receipt = self.current()?;
        if receipt.disposal != DisposalProgress::Slot {
            return Err(io::ErrorKind::InvalidData.into());
        }
        receipt.settled = true;
        self.journal.save(&receipt)?;
        self.observer.settlements += 1;
        if self.fault == Some(CleanupFault::LostSettlementReply) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        Ok(())
    }
}

// The fixture confines renames to its private tree. Observe that entire tree
// and separately held references using enrollment independent of the receipt.
// Native code must supply complete accounting, including after process restart.
fn inventory_directory(
    directory: &Path,
    ledger: &Path,
    remaining: &mut usize,
    scope: &FixtureScope,
    inventory: &mut Vec<(ObjectIdentity, u64)>,
) -> io::Result<()> {
    for entry in fs::read_dir(directory)? {
        *remaining = remaining.checked_sub(1).ok_or(io::ErrorKind::InvalidData)?;
        let path = entry?.path();
        if path == ledger {
            continue;
        }
        let metadata = fs::symlink_metadata(&path)?;
        if is_link(&metadata) {
            continue;
        }
        if metadata.is_dir() {
            let file =
                open_directory(&path).map_err(|error| io::Error::other(format!("{error:?}")))?;
            inventory_file(&file, scope, inventory)?;
            inventory_directory(&path, ledger, remaining, scope, inventory)?;
        } else {
            inventory_file(&File::open(&path)?, scope, inventory)?;
        }
    }
    Ok(())
}

fn inventory_file(
    file: &File,
    scope: &FixtureScope,
    inventory: &mut Vec<(ObjectIdentity, u64)>,
) -> io::Result<()> {
    let id = identity(file)?;
    if scope.members.contains(&id) && !inventory.iter().any(|(live, _)| *live == id) {
        inventory.push((id, file.metadata()?.len()));
    }
    Ok(())
}

#[test]
fn restart_after_each_checkpoint_clears_only_after_exact_worker_release() {
    let fixture = Fixture::new();
    for (index, count) in [0, 1, 2, 3].into_iter().enumerate() {
        let key = key([u8::try_from(index).unwrap(); 16]);
        let slot = fixture.slot_for(key.generation);
        let path = slot.path.clone();
        let leaves = [
            PreparationLeaf::Seed,
            PreparationLeaf::Vars,
            PreparationLeaf::Disk,
        ];
        for role in leaves.into_iter().take(count) {
            slot.claim_file(role)
                .unwrap()
                .write_all(b"interrupted write")
                .unwrap();
        }
        drop(slot);
        let restarted = fixture.journal.clone();
        assert_eq!(
            recover_interrupted(&fixture.slots, key, &restarted),
            InterruptedSlot::ChargedQuarantine
        );
        assert!(path.is_dir());
        assert!(!restarted.settled(key));

        restarted.release(key);
        let wrong_worker = PreparationKey {
            activity: key.activity + 1,
            ..key
        };
        assert_eq!(
            recover_interrupted(&fixture.slots, wrong_worker, &restarted),
            InterruptedSlot::ChargedQuarantine
        );
        assert!(path.is_dir());
        assert_eq!(
            recover_interrupted(&fixture.slots, key, &restarted),
            InterruptedSlot::Cleared
        );
        assert!(restarted.settled(key));
        assert!(!path.exists());
    }
    assert_eq!(
        pin(&fs::read(fixture.assets.join(GOLDEN)).unwrap()),
        fixture.golden
    );
    assert_eq!(fs::read(fixture.assets.join(TEMPLATE)).unwrap(), FIRMWARE);
}

#[test]
fn replacement_directory_keeps_the_charge_and_preserves_its_contents() {
    let fixture = Fixture::new();
    let slot = fixture.slot();
    let path = slot.path.clone();
    drop(slot);
    let retained = fixture.slots.join("retained");
    fs::rename(&path, &retained).unwrap();
    fs::create_dir(&path).unwrap();
    let foreign_disk = path.join(DISK);
    fs::write(&foreign_disk, b"foreign directory").unwrap();
    let key = key(ID);
    fixture.journal.release(key);
    assert_eq!(
        recover_interrupted(&fixture.slots, key, &fixture.journal),
        InterruptedSlot::Unattributed
    );
    assert!(retained.is_dir());
    assert_eq!(fs::read(foreign_disk).unwrap(), b"foreign directory");
    assert!(!fixture.journal.settled(key));
}

#[test]
fn leaf_collisions_preflight_all_files_before_removal() {
    let fixture = Fixture::new();
    let slot = fixture.slot();
    let protected_seed = slot.path.join(SEED);
    let disk = slot.path.join(DISK);
    slot.claim_file(PreparationLeaf::Seed)
        .unwrap()
        .write_all(b"owned seed")
        .unwrap();
    slot.claim_file(PreparationLeaf::Disk)
        .unwrap()
        .write_all(b"owned disk")
        .unwrap();
    let retained = fixture.slots.join("retained-disk");
    fs::rename(&disk, &retained).unwrap();
    fs::write(&disk, b"foreign disk").unwrap();
    let key = key(ID);
    fixture.journal.release(key);
    assert_eq!(
        recover_interrupted(&fixture.slots, key, &fixture.journal),
        InterruptedSlot::Unattributed
    );
    assert_eq!(fs::read(protected_seed).unwrap(), b"owned seed");
    assert_eq!(fs::read(retained).unwrap(), b"owned disk");
    assert_eq!(fs::read(disk).unwrap(), b"foreign disk");
    assert!(!fixture.journal.settled(key));
}

#[test]
fn unknown_leaf_in_create_checkpoint_gap_is_never_adopted() {
    let fixture = Fixture::new();
    let slot = fixture.slot();
    let disk = slot.path.join(DISK);
    fs::write(&disk, b"file with no committed identity").unwrap();
    let key = key(ID);
    fixture.journal.release(key);
    assert_eq!(
        recover_interrupted(&fixture.slots, key, &fixture.journal),
        InterruptedSlot::Unattributed
    );
    assert_eq!(fs::read(disk).unwrap(), b"file with no committed identity");
    assert!(!fixture.journal.settled(key));
}

#[test]
fn ordinary_directory_in_create_checkpoint_gap_is_never_adopted() {
    let fixture = Fixture::new();
    let key = key(ID);
    let dir = open_directory(&fixture.slots).unwrap();
    fixture
        .journal
        .checkpoint(key, Checkpoint::Root(identity(&dir).unwrap()))
        .unwrap();
    let path = slot_path(&fixture.slots, ID).unwrap();
    fs::create_dir(&path).unwrap();
    fixture.journal.release(key);
    assert_eq!(
        recover_interrupted(&fixture.slots, key, &fixture.journal),
        InterruptedSlot::Unattributed
    );
    assert!(path.is_dir());
    assert!(!fixture.journal.settled(key));
}

#[test]
fn interrupted_helper_cleanup_removes_only_the_claimed_preparation() {
    let fixture = Fixture::new();
    let slot = fixture.slot();
    let path = slot.path.clone();
    let key = key(ID);
    let (recipe, guest) = test_recipe_fixture();
    let seed = recipe.render_test_seed(ID, guest).unwrap();
    slot.stage_seed_bytes(&seed, pin(&seed)).unwrap();
    let foreign = fixture.slots.join(DISK);
    fs::write(&foreign, b"foreign disk at workspace root").unwrap();
    assert!(matches!(
        slot.prepare_clone(
            fixture.golden_asset(),
            fixture.vars_asset(),
            limits(),
            |_| {
                fs::write(path.join(DISK), b"partially populated disk")?;
                Err(io::ErrorKind::Interrupted.into())
            }
        ),
        Err(PrepareError::Io(io::ErrorKind::Interrupted))
    ));
    drop(slot);

    fixture.journal.release(key);
    let restarted = fixture.journal.clone();
    assert_eq!(
        recover_interrupted(&fixture.slots, key, &restarted),
        InterruptedSlot::Cleared
    );
    assert!(restarted.settled(key));
    assert!(!path.exists());
    assert_eq!(
        fs::read(foreign).unwrap(),
        b"foreign disk at workspace root"
    );
    assert_eq!(
        pin(&fs::read(fixture.assets.join(GOLDEN)).unwrap()),
        fixture.golden
    );
    assert_eq!(fs::read(fixture.assets.join(TEMPLATE)).unwrap(), FIRMWARE);
}

fn interrupt_after_first_unlink(fixture: &Fixture) -> PathBuf {
    let slot = fixture.slot();
    let path = slot.path.clone();
    for role in [PreparationLeaf::Seed, PreparationLeaf::Vars] {
        slot.claim_file(role)
            .unwrap()
            .write_all(b"owned leaf")
            .unwrap();
    }
    drop(slot);

    let key = key(ID);
    fixture.journal.release(key);
    let owner = FaultedCleanup {
        journal: &fixture.journal,
        fault: CleanupFault::Begin(DisposalProgress::Leaf(PreparationLeaf::Vars)),
    };
    assert_eq!(
        recover_interrupted(&fixture.slots, key, &owner),
        InterruptedSlot::ChargedQuarantine
    );
    assert!(!path.join(SEED).exists());
    assert_eq!(fs::read(path.join(VARS)).unwrap(), b"owned leaf");
    let receipt = fixture.journal.load(key).unwrap().unwrap();
    assert_eq!(
        receipt.disposal,
        DisposalProgress::Leaf(PreparationLeaf::Seed)
    );
    assert!(!receipt.settled);
    path
}

#[test]
fn interrupted_unlink_resumes_through_settlement() {
    let fixture = Fixture::new();
    let path = interrupt_after_first_unlink(&fixture);
    let restarted = fixture.journal.clone();
    assert_eq!(
        recover_interrupted(&fixture.slots, key(ID), &restarted),
        InterruptedSlot::Cleared
    );
    assert!(!path.exists());
    assert!(restarted.settled(key(ID)));
}

#[test]
fn retry_preserves_a_replacement_at_an_already_unlinked_name() {
    let fixture = Fixture::new();
    let path = interrupt_after_first_unlink(&fixture);
    let foreign = path.join(SEED);
    fs::write(&foreign, b"replacement").unwrap();
    let restarted = fixture.journal.clone();
    assert_eq!(
        recover_interrupted(&fixture.slots, key(ID), &restarted),
        InterruptedSlot::Unattributed
    );
    assert_eq!(fs::read(foreign).unwrap(), b"replacement");
    assert_eq!(fs::read(path.join(VARS)).unwrap(), b"owned leaf");
    assert!(!restarted.settled(key(ID)));
}

#[test]
fn failed_settlement_retries_only_after_rechecking_the_removed_slot() {
    for replace_slot in [false, true] {
        let fixture = Fixture::new();
        let slot = fixture.slot();
        let path = slot.path.clone();
        slot.claim_file(PreparationLeaf::Disk)
            .unwrap()
            .write_all(b"owned disk")
            .unwrap();
        drop(slot);
        let key = key(ID);
        fixture.journal.release(key);
        let owner = FaultedCleanup {
            journal: &fixture.journal,
            fault: CleanupFault::Settle,
        };
        assert_eq!(
            recover_interrupted(&fixture.slots, key, &owner),
            InterruptedSlot::ChargedQuarantine
        );
        assert!(!path.exists());
        let receipt = fixture.journal.load(key).unwrap().unwrap();
        assert_eq!(receipt.disposal, DisposalProgress::Slot);
        assert!(!receipt.settled);

        let restarted = fixture.journal.clone();
        if replace_slot {
            fs::create_dir(&path).unwrap();
            let foreign = path.join(DISK);
            fs::write(&foreign, b"foreign generation").unwrap();
            assert_eq!(
                recover_interrupted(&fixture.slots, key, &restarted),
                InterruptedSlot::Unattributed
            );
            assert_eq!(fs::read(foreign).unwrap(), b"foreign generation");
            assert!(!restarted.settled(key));
        } else {
            assert_eq!(
                recover_interrupted(&fixture.slots, key, &restarted),
                InterruptedSlot::Cleared
            );
            assert!(!path.exists());
            assert!(restarted.settled(key));
        }
    }
}

#[test]
fn unexplained_absence_cannot_clear_a_released_claim() {
    let fixture = Fixture::new();
    let slot = fixture.slot();
    let path = slot.path.clone();
    slot.claim_file(PreparationLeaf::Disk).unwrap();
    drop(slot);
    let retained_disk = fixture.slots.join("retained");
    fs::rename(path.join(DISK), &retained_disk).unwrap();
    let key = key(ID);
    fixture.journal.release(key);
    assert_eq!(
        recover_interrupted(&fixture.slots, key, &fixture.journal),
        InterruptedSlot::ChargedQuarantine
    );
    assert!(retained_disk.is_file());
    assert!(path.is_dir());

    fs::rename(&path, fixture.slots.join("moved-directory")).unwrap();
    assert_eq!(
        recover_interrupted(&fixture.slots, key, &fixture.journal),
        InterruptedSlot::ChargedQuarantine
    );
    let receipt = fixture.journal.load(key).unwrap().unwrap();
    assert_eq!(receipt.disposal, DisposalProgress::NotStarted);
    assert!(!receipt.settled);
}

#[test]
fn retry_does_not_excuse_an_unstarted_leaf_removal() {
    let fixture = Fixture::new();
    let path = interrupt_after_first_unlink(&fixture);
    let retained = fixture.slots.join("retained-vars");
    fs::rename(path.join(VARS), &retained).unwrap();

    let restarted = fixture.journal.clone();
    let key = key(ID);
    assert_eq!(
        recover_interrupted(&fixture.slots, key, &restarted),
        InterruptedSlot::ChargedQuarantine
    );
    assert_eq!(fs::read(retained).unwrap(), b"owned leaf");
    assert!(path.is_dir());
    let receipt = restarted.load(key).unwrap().unwrap();
    assert_eq!(
        receipt.disposal,
        DisposalProgress::Leaf(PreparationLeaf::Seed)
    );
    assert!(!receipt.settled);
}

fn interrupt_before_unlink(
    fixture: &Fixture,
    roles: &[PreparationLeaf],
    step: DisposalProgress,
) -> PathBuf {
    let slot = fixture.slot();
    let path = slot.path.clone();
    for &role in roles {
        drop(slot.claim_file(role).unwrap());
    }
    drop(slot);
    let key = key(ID);
    fixture.journal.release(key);
    let owner = FaultedCleanup {
        journal: &fixture.journal,
        fault: CleanupFault::AfterBegin(step),
    };
    assert_eq!(
        recover_interrupted(&fixture.slots, key, &owner),
        InterruptedSlot::ChargedQuarantine
    );
    let receipt = fixture.journal.load(key).unwrap().unwrap();
    assert_eq!(receipt.disposal, step);
    assert!(!receipt.settled);
    path
}

#[test]
fn genuine_unlink_before_directory_sync_resumes_at_each_leaf() {
    let roles = [
        PreparationLeaf::Seed,
        PreparationLeaf::Vars,
        PreparationLeaf::Disk,
    ];
    for (index, role) in roles.into_iter().enumerate() {
        let fixture = Fixture::new();
        let path = interrupt_before_unlink(&fixture, &roles, DisposalProgress::Leaf(role));
        fs::remove_file(path.join(role.name())).unwrap();
        for remaining in &roles[index + 1..] {
            assert!(path.join(remaining.name()).is_file());
        }

        let restarted = fixture.journal.clone();
        assert_eq!(
            recover_interrupted(&fixture.slots, key(ID), &restarted),
            InterruptedSlot::Cleared
        );
        assert!(!path.exists());
        assert!(restarted.settled(key(ID)));
    }
}

#[test]
fn disk_moved_after_intent_keeps_charge_even_for_an_empty_inode() {
    for contents in [b"".as_slice(), b"owned disk".as_slice()] {
        let fixture = Fixture::new();
        let role = PreparationLeaf::Disk;
        let step = DisposalProgress::Leaf(role);
        let path = interrupt_before_unlink(&fixture, &[role], step);
        let disk = path.join(DISK);
        let moved = fixture.assets.join("moved-disk");
        fs::write(&disk, contents).unwrap();
        fs::rename(&disk, &moved).unwrap();
        let sibling = fixture.slot_for([0x43; 16]);
        sibling
            .claim_file(role)
            .unwrap()
            .write_all(b"sibling")
            .unwrap();
        let sibling_path = sibling.path.clone();
        drop(sibling);

        let restarted = fixture.journal.clone();
        assert_eq!(
            recover_interrupted(&fixture.slots, key(ID), &restarted),
            InterruptedSlot::ChargedQuarantine
        );
        assert_eq!(fs::read(moved).unwrap(), contents);
        assert!(path.is_dir());
        assert_eq!(fs::read(sibling_path.join(DISK)).unwrap(), b"sibling");
        assert!(!restarted.settled(key([0x43; 16])));
        let receipt = restarted.load(key(ID)).unwrap().unwrap();
        assert_eq!(receipt.disposal, step);
        assert!(!receipt.settled);
    }
}

#[test]
fn slot_intent_requires_removal_of_the_actual_directory() {
    let fixture = Fixture::new();
    let path = interrupt_before_unlink(&fixture, &[], DisposalProgress::Slot);
    let moved = fixture.assets.join("moved-slot");
    fs::rename(&path, &moved).unwrap();
    let restarted = fixture.journal.clone();
    let key = key(ID);
    assert_eq!(
        recover_interrupted(&fixture.slots, key, &restarted),
        InterruptedSlot::ChargedQuarantine
    );
    assert!(moved.is_dir());
    assert!(!restarted.settled(key));

    fs::rename(&moved, &path).unwrap();
    fs::remove_dir(&path).unwrap();
    assert_eq!(
        recover_interrupted(&fixture.slots, key, &restarted),
        InterruptedSlot::Cleared
    );
    assert!(restarted.settled(key));
}

#[cfg(unix)]
#[test]
fn unlinked_disk_with_a_live_reference_keeps_the_charge() {
    let fixture = Fixture::new();
    let role = PreparationLeaf::Disk;
    let path = interrupt_before_unlink(&fixture, &[role], DisposalProgress::Leaf(role));
    let disk = path.join(DISK);
    fs::write(&disk, b"still allocated").unwrap();
    let file = File::open(&disk).unwrap();
    fs::remove_file(&disk).unwrap();
    let key = key(ID);
    let restarted = fixture.journal.clone();
    restarted
        .lock()
        .unwrap()
        .scopes
        .get_mut(&key)
        .unwrap()
        .references
        .push(file);
    assert_eq!(
        recover_interrupted(&fixture.slots, key, &restarted),
        InterruptedSlot::ChargedQuarantine
    );
    assert!(path.is_dir());
    assert!(!restarted.settled(key));

    restarted
        .lock()
        .unwrap()
        .scopes
        .get_mut(&key)
        .unwrap()
        .references
        .clear();
    assert_eq!(
        recover_interrupted(&fixture.slots, key, &restarted),
        InterruptedSlot::Cleared
    );
    assert!(restarted.settled(key));
}

#[test]
fn extra_allocation_without_a_checkpoint_blocks_preflight() {
    let fixture = Fixture::new();
    let slot = fixture.slot();
    let path = slot.path.clone();
    drop(slot.claim_file(PreparationLeaf::Disk).unwrap());
    drop(slot);
    let key = key(ID);
    let partial = fixture.assets.join("unattached-partial");
    fs::write(&partial, b"unattributed to any checkpoint").unwrap();
    let partial_id = identity(&File::open(&partial).unwrap()).unwrap();
    fixture
        .journal
        .lock()
        .unwrap()
        .scopes
        .get_mut(&key)
        .unwrap()
        .members
        .push(partial_id);
    fixture.journal.release(key);
    assert_eq!(
        recover_interrupted(&fixture.slots, key, &fixture.journal),
        InterruptedSlot::ChargedQuarantine
    );
    assert!(path.join(DISK).is_file());
    assert!(partial.is_file());
    assert!(!fixture.journal.settled(key));
}

#[test]
fn unavailable_observation_blocks_cleanup_and_residual_bytes_block_settlement() {
    let fixture = Fixture::new();
    let slot = fixture.slot();
    let path = slot.path.clone();
    drop(slot.claim_file(PreparationLeaf::Disk).unwrap());
    drop(slot);
    let key = key(ID);
    fixture.journal.release(key);
    for (fault, disk_present) in [
        (CleanupFault::Observe, true),
        (CleanupFault::ResidualStorage, false),
    ] {
        let owner = FaultedCleanup {
            journal: &fixture.journal,
            fault,
        };
        assert_eq!(
            recover_interrupted(&fixture.slots, key, &owner),
            InterruptedSlot::ChargedQuarantine
        );
        assert_eq!(path.join(DISK).is_file(), disk_present);
        assert!(!fixture.journal.settled(key));
    }
    assert_eq!(
        recover_interrupted(&fixture.slots, key, &fixture.journal),
        InterruptedSlot::Cleared
    );
}

#[test]
fn rebound_storage_root_is_refused_before_removing_any_entry() {
    let fixture = Fixture::new();
    let slot = fixture.slot();
    let name = slot.path.file_name().unwrap().to_owned();
    drop(slot.claim_file(PreparationLeaf::Disk).unwrap());
    drop(slot);
    let key = key(ID);
    fixture.journal.release(key);
    let enrolled = fixture.slots.with_extension("enrolled");
    fs::rename(&fixture.slots, &enrolled).unwrap();
    fs::create_dir(&fixture.slots).unwrap();
    fs::rename(enrolled.join(&name), fixture.slots.join(&name)).unwrap();

    assert_eq!(
        recover_interrupted(&fixture.slots, key, &fixture.journal),
        InterruptedSlot::ChargedQuarantine
    );
    assert!(fixture.slots.join(name).join(DISK).is_file());
    assert!(!fixture.journal.settled(key));
}

#[test]
fn committed_settlement_with_lost_reply_replays_only_the_exact_receipt() {
    let fixture = Fixture::new();
    let slot = fixture.slot();
    let path = slot.path.clone();
    drop(slot);
    let key = key(ID);
    fixture.journal.release(key);
    let owner = FaultedCleanup {
        journal: &fixture.journal,
        fault: CleanupFault::LostSettlementReply,
    };
    assert_eq!(
        recover_interrupted(&fixture.slots, key, &owner),
        InterruptedSlot::Cleared
    );
    assert!(!path.exists());
    fs::create_dir(&path).unwrap();
    fs::write(path.join(DISK), b"unrelated replacement").unwrap();
    let restarted = fixture.journal.clone();
    assert_eq!(
        recover_interrupted(&fixture.slots, key, &restarted),
        InterruptedSlot::Cleared
    );
    let wrong_key = PreparationKey {
        activity: key.activity + 1,
        ..key
    };
    assert_eq!(
        recover_interrupted(&fixture.slots, wrong_key, &restarted),
        InterruptedSlot::ChargedQuarantine
    );
    assert_eq!(fs::read(path.join(DISK)).unwrap(), b"unrelated replacement");
    assert_eq!(restarted.lock().unwrap().settlements, 1);
}

#[test]
fn concurrent_cleanup_callers_release_the_claim_once() {
    let fixture = Fixture::new();
    let slot = fixture.slot();
    drop(slot.claim_file(PreparationLeaf::Disk).unwrap());
    drop(slot);
    let key = key(ID);
    fixture.journal.release(key);
    let barrier = std::sync::Barrier::new(2);
    let cleanup = || {
        let restarted = fixture.journal.clone();
        barrier.wait();
        recover_interrupted(&fixture.slots, key, &restarted)
    };
    std::thread::scope(|scope| {
        let a = scope.spawn(cleanup);
        let b = scope.spawn(cleanup);
        assert_eq!(a.join().unwrap(), InterruptedSlot::Cleared);
        assert_eq!(b.join().unwrap(), InterruptedSlot::Cleared);
    });
    assert_eq!(fixture.journal.lock().unwrap().settlements, 1);
}

#[cfg(unix)]
#[test]
fn unix_identity_uses_canonical_inode_bytes_for_held_files_and_directories() {
    use crate::vm::template::linux_prepare::recovery::{file_identity, inode_bytes};
    use std::os::unix::fs::MetadataExt;

    assert_eq!(
        inode_bytes(1),
        [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    );
    assert_eq!(
        inode_bytes(0x0102_0304_0506_0708),
        [8, 7, 6, 5, 4, 3, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0]
    );
    let fixture = Fixture::new();
    let slot = fixture.slot();
    let disk = slot.claim_file(PreparationLeaf::Disk).unwrap();
    for file in [&disk, &slot.directory] {
        let metadata = file.metadata().unwrap();
        let identity = file_identity(file).unwrap();
        assert_eq!(identity.volume, metadata.dev());
        assert_eq!(identity.file, u128::from(metadata.ino()).to_le_bytes());
    }
}

#[cfg(unix)]
#[test]
fn unversioned_big_endian_receipt_is_left_charged() {
    let fixture = Fixture::new();
    let slot = fixture.slot();
    let path = slot.path.clone();
    drop(slot);
    let key = key(ID);
    fixture.journal.release(key);
    let receipt = fixture.journal.path(key);
    let mut legacy: serde_json::Value =
        serde_json::from_reader(File::open(&receipt).unwrap()).unwrap();
    legacy.as_object_mut().unwrap().remove("identity_format");
    for role in ["root", "slot"] {
        legacy["custody"][role]["file"]
            .as_array_mut()
            .unwrap()
            .reverse();
    }
    let bytes = serde_json::to_vec(&legacy).unwrap();
    fs::write(&receipt, &bytes).unwrap();
    assert_eq!(
        recover_interrupted(&fixture.slots, key, &fixture.journal),
        InterruptedSlot::ChargedQuarantine
    );
    assert!(path.is_dir());
    assert_eq!(fs::read(receipt).unwrap(), bytes);
}
