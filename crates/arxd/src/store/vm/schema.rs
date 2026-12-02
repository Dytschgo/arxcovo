pub(super) const SCHEMA_V5: &str = "
CREATE TABLE activity (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    principal TEXT NOT NULL CHECK(length(CAST(principal AS BLOB)) BETWEEN 1 AND 64
        AND principal NOT GLOB '*[^a-zA-Z0-9_-]*'),
    actor TEXT NOT NULL CHECK(actor IN ('agent','daemon')),
    vm_owner TEXT CHECK(length(CAST(vm_owner AS BLOB)) BETWEEN 1 AND 64
        AND vm_owner NOT GLOB '*[^a-zA-Z0-9_-]*'),
    vm BLOB NOT NULL CHECK(length(vm)=16),
    action INTEGER NOT NULL CHECK(action BETWEEN 1 AND 10),
    started_ms INTEGER NOT NULL CHECK(started_ms BETWEEN 0 AND 253402300799999),
    status INTEGER NOT NULL DEFAULT 0 CHECK(status BETWEEN 0 AND 4),
    reason INTEGER CHECK(reason BETWEEN 1 AND 18),
    finished_ms INTEGER CHECK(finished_ms BETWEEN 0 AND 253402300799999),
    terminal_order INTEGER UNIQUE CHECK(terminal_order>0),
    cleanup_confirmed INTEGER CHECK(cleanup_confirmed IN (0,1)),
    CHECK((status=0)=(finished_ms IS NULL)),
    CHECK((status=0)=(terminal_order IS NULL)),
    CHECK((status=4)=(reason IS NOT NULL)),
    CHECK((actor='daemon')=(action IN (7,9,10)) AND (actor='agent' OR principal='arxd')),
    CHECK((vm_owner IS NOT NULL)=(action IN (7,10)))
) STRICT;
CREATE INDEX activity_principal ON activity(principal,id);
CREATE UNIQUE INDEX pending_vm ON activity(vm) WHERE status=0 AND action<=6;
CREATE TABLE vm_retry_clock (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    high_water_ms INTEGER NOT NULL CHECK(high_water_ms BETWEEN 0 AND 253402300799999)
) STRICT;
INSERT INTO vm_retry_clock VALUES(1,0);
CREATE TABLE vm_operations (
    principal TEXT NOT NULL CHECK(length(CAST(principal AS BLOB)) BETWEEN 1 AND 64
        AND principal NOT GLOB '*[^a-zA-Z0-9_-]*'),
    request_key BLOB NOT NULL CHECK(length(request_key)=16),
    vm BLOB NOT NULL CHECK(length(vm)=16),
    action INTEGER NOT NULL CHECK(action BETWEEN 1 AND 6 OR action=8),
    activity_id INTEGER NOT NULL UNIQUE CHECK(activity_id>0),
    valid_through_ms INTEGER NOT NULL CHECK(valid_through_ms>=0),
    status INTEGER NOT NULL DEFAULT 0 CHECK(status BETWEEN 0 AND 3),
    lease_end_ms INTEGER CHECK(lease_end_ms BETWEEN 0 AND 253402300799999),
    CHECK((action=8)=(lease_end_ms IS NOT NULL)),
    PRIMARY KEY(principal,request_key)
) STRICT, WITHOUT ROWID;
CREATE TABLE vm_templates (
    id BLOB PRIMARY KEY CHECK(length(id)=16),
    guest INTEGER NOT NULL CHECK(guest IN (1,2)),
    recipe_digest BLOB NOT NULL UNIQUE CHECK(length(recipe_digest)=32),
    disk_digest BLOB NOT NULL CHECK(length(disk_digest)=32),
    vars_digest BLOB NOT NULL CHECK(length(vars_digest)=32),
    bytes INTEGER NOT NULL CHECK(bytes>0)
) STRICT, WITHOUT ROWID;
-- 0 creating; 1 stopped; 2 running; 3 recovery; 4 teardown required.
-- Every row is a managed TEST instance. Shared/static assets have no row here.
CREATE TABLE vm_instances (
    id BLOB PRIMARY KEY CHECK(length(id)=16),
    template BLOB NOT NULL REFERENCES vm_templates(id),
    principal TEXT NOT NULL CHECK(length(CAST(principal AS BLOB)) BETWEEN 1 AND 64
        AND principal NOT GLOB '*[^a-zA-Z0-9_-]*'),
    expires_ms INTEGER NOT NULL CHECK(expires_ms BETWEEN 0 AND 253402300799999),
    state INTEGER NOT NULL DEFAULT 0 CHECK(state BETWEEN 0 AND 4),
    cleanup_id INTEGER UNIQUE REFERENCES activity(id),
    CHECK(cleanup_id IS NULL OR state IN (3,4)),
    CHECK(state<>3 OR cleanup_id IS NOT NULL)
) STRICT, WITHOUT ROWID;
CREATE INDEX vm_expiry ON vm_instances(expires_ms,id);
CREATE INDEX vm_owner ON vm_instances(principal,id);
CREATE TABLE vm_tombstones (
    id BLOB PRIMARY KEY CHECK(length(id)=16),
    principal TEXT NOT NULL CHECK(length(CAST(principal AS BLOB)) BETWEEN 1 AND 64
        AND principal NOT GLOB '*[^a-zA-Z0-9_-]*'),
    activity_id INTEGER NOT NULL UNIQUE REFERENCES activity(id),
    expired_at_ms INTEGER NOT NULL CHECK(expired_at_ms BETWEEN 0 AND 253402300799999)
) STRICT, WITHOUT ROWID;
CREATE TABLE vm_snapshots (
    vm BLOB NOT NULL REFERENCES vm_instances(id) ON DELETE CASCADE,
    id BLOB NOT NULL CHECK(length(id)=16),
    ready INTEGER NOT NULL DEFAULT 0 CHECK(ready IN (0,1)),
    PRIMARY KEY(vm,id)
) STRICT, WITHOUT ROWID;
-- Keep byte claims independent of audit retention. A claim with a snapshot
-- belongs to that snapshot. A claim without one belongs to the VM.
CREATE TABLE vm_disk_claims (
    activity_id INTEGER PRIMARY KEY,
    vm BLOB NOT NULL REFERENCES vm_instances(id) ON DELETE CASCADE,
    snapshot BLOB,
    persistent INTEGER NOT NULL CHECK(persistent>=0),
    staging INTEGER NOT NULL CHECK(staging>=0),
    CHECK(persistent>0 OR staging>0),
    FOREIGN KEY(vm,snapshot) REFERENCES vm_snapshots(vm,id) ON DELETE CASCADE
) STRICT;
PRAGMA user_version=5;";

// Activity IDs also serve as audit order and as references from cleanup and
// tombstone rows. Copy them verbatim and carry the AUTOINCREMENT high-water.
// Action 11 is private build storage. The public Action codes stay as they were.
pub(super) const MIGRATE_V6: &str = "
CREATE TABLE activity_v6 (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    principal TEXT NOT NULL CHECK(length(CAST(principal AS BLOB)) BETWEEN 1 AND 64
        AND principal NOT GLOB '*[^a-zA-Z0-9_-]*'),
    actor TEXT NOT NULL CHECK(actor IN ('agent','daemon')),
    vm_owner TEXT CHECK(length(CAST(vm_owner AS BLOB)) BETWEEN 1 AND 64
        AND vm_owner NOT GLOB '*[^a-zA-Z0-9_-]*'),
    vm BLOB CHECK(length(vm)=16),
    action INTEGER NOT NULL CHECK(action BETWEEN 1 AND 11),
    started_ms INTEGER NOT NULL CHECK(started_ms BETWEEN 0 AND 253402300799999),
    status INTEGER NOT NULL DEFAULT 0 CHECK(status BETWEEN 0 AND 4),
    reason INTEGER CHECK(reason BETWEEN 1 AND 18),
    finished_ms INTEGER CHECK(finished_ms BETWEEN 0 AND 253402300799999),
    terminal_order INTEGER UNIQUE CHECK(terminal_order>0),
    cleanup_confirmed INTEGER CHECK(cleanup_confirmed IN (0,1)),
    CHECK(vm IS NOT NULL OR action=11),
    CHECK((status=0)=(finished_ms IS NULL)),
    CHECK((status=0)=(terminal_order IS NULL)),
    CHECK((status=4)=(reason IS NOT NULL)),
    CHECK((actor='daemon')=(action IN (7,9,10)) AND (actor='agent' OR principal='arxd')),
    CHECK((vm_owner IS NOT NULL)=(action IN (7,10)))
) STRICT;
INSERT INTO activity_v6 SELECT * FROM activity;
INSERT INTO sqlite_sequence(name,seq) SELECT 'activity_v6',seq FROM sqlite_sequence
    WHERE name='activity' AND NOT EXISTS(SELECT 1 FROM sqlite_sequence WHERE name='activity_v6');
UPDATE sqlite_sequence SET seq=max(seq,coalesce((SELECT seq FROM sqlite_sequence WHERE name='activity'),0))
    WHERE name='activity_v6';
DROP TABLE activity;
ALTER TABLE activity_v6 RENAME TO activity;
CREATE INDEX activity_principal ON activity(principal,id);
CREATE UNIQUE INDEX pending_vm ON activity(vm) WHERE status=0 AND action<=6;

CREATE TABLE vm_operations_v6 (
    principal TEXT NOT NULL CHECK(length(CAST(principal AS BLOB)) BETWEEN 1 AND 64
        AND principal NOT GLOB '*[^a-zA-Z0-9_-]*'),
    request_key BLOB NOT NULL CHECK(length(request_key)=16),
    operation_id BLOB NOT NULL UNIQUE DEFAULT (randomblob(16)) CHECK(length(operation_id)=16),
    vm BLOB CHECK(length(vm)=16),
    action INTEGER NOT NULL CHECK(action BETWEEN 1 AND 6 OR action IN (8,11)),
    activity_id INTEGER NOT NULL UNIQUE CHECK(activity_id>0),
    valid_through_ms INTEGER NOT NULL CHECK(valid_through_ms>=0),
    status INTEGER NOT NULL DEFAULT 0 CHECK(status BETWEEN 0 AND 3),
    lease_end_ms INTEGER CHECK(lease_end_ms BETWEEN 0 AND 253402300799999),
    binding_kind TEXT NOT NULL DEFAULT 'legacy_vm'
        CHECK(binding_kind IN ('legacy_vm','vm','template','recipe')),
    subject_id BLOB CHECK(length(subject_id)=16),
    recipe_id TEXT CHECK(length(recipe_id) BETWEEN 1 AND 64
        AND length(recipe_id)=length(CAST(recipe_id AS BLOB))
        AND recipe_id NOT GLOB '*[^a-z0-9-]*'),
    recipe_digest BLOB CHECK(length(recipe_digest)=32),
    request_digest BLOB CHECK(length(request_digest)=32),
    script_result TEXT CHECK(script_result IN
        ('legacy','exited','unavailable','timed_out','launch_failed','terminated','interrupted')),
    script_exit_code INTEGER CHECK(script_exit_code BETWEEN 0 AND 4294967295),
    CHECK((action=8)=(lease_end_ms IS NOT NULL)),
    CHECK((action=11)=(vm IS NULL)),
    CHECK((action=11)=(binding_kind='recipe')),
    CHECK((binding_kind IN ('vm','template'))=(subject_id IS NOT NULL)),
    CHECK((binding_kind='recipe')=(recipe_id IS NOT NULL)
        AND (binding_kind='recipe')=(recipe_digest IS NOT NULL)),
    CHECK(binding_kind NOT IN ('vm','template') OR (action=1)=(binding_kind='template')),
    CHECK(binding_kind<>'vm' OR subject_id=vm),
    CHECK((binding_kind='template')=(request_digest IS NOT NULL)),
    CHECK(action=2 OR script_result IS NULL),
    CHECK(action<>2 OR status=0 OR script_result IS NOT NULL),
    CHECK(script_result IS NULL OR status<>0 OR script_result='legacy'),
    CHECK((script_result IS 'exited')=(script_exit_code IS NOT NULL)),
    PRIMARY KEY(principal,request_key)
) STRICT, WITHOUT ROWID;
-- Ledger rows can outlive their activity projection. Copy directly from the ledger.
INSERT INTO vm_operations_v6(principal,request_key,vm,action,activity_id,valid_through_ms,
    status,lease_end_ms,script_result)
    SELECT principal,request_key,vm,action,activity_id,valid_through_ms,status,lease_end_ms,
        CASE WHEN action=2 THEN 'legacy' END FROM vm_operations;
DROP TABLE vm_operations;
ALTER TABLE vm_operations_v6 RENAME TO vm_operations;

-- Build charges live independently of instances. Completed build evidence can
-- outlive its retry ledger. The sealed charge lives in the referenced template.
CREATE TABLE vm_build_intents (
    id BLOB PRIMARY KEY CHECK(length(id)=16),
    operation_id BLOB UNIQUE REFERENCES vm_operations(operation_id) ON DELETE SET NULL,
    recipe_id TEXT NOT NULL CHECK(length(recipe_id) BETWEEN 1 AND 64
        AND length(recipe_id)=length(CAST(recipe_id AS BLOB))
        AND recipe_id NOT GLOB '*[^a-z0-9-]*'),
    recipe_digest BLOB NOT NULL CHECK(length(recipe_digest)=32),
    staging_bytes INTEGER NOT NULL CHECK(staging_bytes>=0),
    template_id BLOB UNIQUE REFERENCES vm_templates(id),
    health_verified INTEGER NOT NULL DEFAULT 0 CHECK(health_verified IN (0,1)),
    state TEXT NOT NULL CHECK(state IN ('pending','sealed','pending_disposal','quarantined')),
    CHECK((state='sealed')=(template_id IS NOT NULL)),
    CHECK((state='sealed')=(staging_bytes=0)),
    CHECK(state<>'sealed' OR health_verified=1),
    CHECK(state<>'pending' OR operation_id IS NOT NULL)
) STRICT, WITHOUT ROWID;
CREATE UNIQUE INDEX vm_pending_build ON vm_build_intents(recipe_digest) WHERE state='pending';

CREATE TABLE vm_generations (
    id BLOB PRIMARY KEY CHECK(length(id)=16),
    build_id BLOB REFERENCES vm_build_intents(id),
    vm_id BLOB REFERENCES vm_instances(id),
    generation INTEGER NOT NULL CHECK(generation>0),
    active INTEGER NOT NULL DEFAULT 0 CHECK(active IN (0,1)),
    CHECK((build_id IS NULL)<>(vm_id IS NULL)),
    UNIQUE(build_id,generation),
    UNIQUE(vm_id,generation)
) STRICT, WITHOUT ROWID;
CREATE UNIQUE INDEX vm_active_build_generation ON vm_generations(build_id) WHERE active=1;
CREATE UNIQUE INDEX vm_active_instance_generation ON vm_generations(vm_id) WHERE active=1;

-- object_key is a generated ID used with the role to derive a relative name.
-- File evidence uses opaque binary identities and bounded content digests.
CREATE TABLE vm_artifacts (
    generation_id BLOB NOT NULL REFERENCES vm_generations(id),
    role TEXT NOT NULL CHECK(role IN ('disk','vars','seed','verification_overlay')),
    object_key BLOB NOT NULL UNIQUE CHECK(length(object_key)=16),
    state TEXT NOT NULL CHECK(state IN
        ('planned','created','identified','sealed','active','pending_disposal','quarantined')),
    volume_id BLOB CHECK(length(volume_id)=8),
    directory_id BLOB CHECK(length(directory_id) IN (8,16)),
    file_id BLOB CHECK(length(file_id) IN (8,16)),
    content_digest BLOB CHECK(length(content_digest)=32),
    bytes INTEGER CHECK(bytes>0),
    CHECK((volume_id IS NULL)=(directory_id IS NULL)
        AND (volume_id IS NULL)=(file_id IS NULL)),
    CHECK(state NOT IN ('identified','sealed','active') OR file_id IS NOT NULL),
    CHECK(state<>'sealed' OR (content_digest IS NOT NULL AND bytes IS NOT NULL)),
    PRIMARY KEY(generation_id,role)
) STRICT, WITHOUT ROWID;

ALTER TABLE vm_instances ADD COLUMN cleanup_route TEXT
    CHECK(cleanup_route IN ('staging','lease','legacy_unknown'))
    CHECK(cleanup_route IS NULL OR state=4);
-- The first disk claim is the originating clone: its persistent charge stays
-- until instance deletion. An old claim taken before the deadline also proves
-- staging cleanup. Absent origin evidence, an older claim may be ambiguous.
WITH origin AS (
    SELECT v.id,v.expires_ms,v.cleanup_id,a.started_ms,
        coalesce(o.status,c.status) AS clone_status
    FROM vm_instances v
    LEFT JOIN activity a ON a.id=v.cleanup_id
    LEFT JOIN vm_disk_claims d ON d.activity_id=(SELECT min(activity_id) FROM vm_disk_claims WHERE vm=v.id)
    LEFT JOIN vm_operations o ON o.activity_id=d.activity_id AND o.action=1
    LEFT JOIN activity c ON c.id=d.activity_id AND c.action=1
    WHERE v.state=4
)
UPDATE vm_instances SET cleanup_route=CASE
    WHEN origin.cleanup_id IS NULL OR origin.started_ms<origin.expires_ms
        OR origin.clone_status IN (0,2,3) THEN 'staging'
    WHEN origin.clone_status=1 THEN 'lease'
    ELSE 'legacy_unknown' END
    FROM origin WHERE vm_instances.id=origin.id;
CREATE TRIGGER vm_cleanup_route AFTER UPDATE OF state ON vm_instances
    WHEN NEW.state=4 AND OLD.state<>4 AND NEW.cleanup_route IS NULL
    BEGIN
        UPDATE vm_instances SET cleanup_route=CASE WHEN OLD.state=0 THEN 'staging' ELSE 'lease' END
            WHERE id=NEW.id;
    END;
";

// Caller receipts keep their own cleanup proof because audit rows are pruned.
// Copy still-retained terminal agent proof before recovery can prune more.
// NULL means the proof is unavailable, and the receipt omits cleanup.
pub(super) const MIGRATE_V7: &str = "
ALTER TABLE vm_operations ADD COLUMN cleanup_confirmed INTEGER
    CHECK(cleanup_confirmed IN (0,1))
    CHECK(cleanup_confirmed IS NULL OR status BETWEEN 1 AND 3);
UPDATE vm_operations AS o SET cleanup_confirmed=a.cleanup_confirmed
    FROM activity AS a
    WHERE a.id=o.activity_id AND a.actor='agent' AND a.principal=o.principal
        AND a.vm IS o.vm AND a.action=o.action AND a.status=o.status
        AND o.status BETWEEN 1 AND 3 AND a.cleanup_confirmed IS NOT NULL;
";

pub(super) const MIGRATE_V8: &str = "
ALTER TABLE vm_instances ADD COLUMN dashboard_cpus INTEGER CHECK(dashboard_cpus BETWEEN 1 AND 1024);
ALTER TABLE vm_instances ADD COLUMN dashboard_memory INTEGER CHECK(dashboard_memory BETWEEN 1 AND 9007199254740991);
ALTER TABLE vm_snapshots ADD COLUMN dashboard_created_ms INTEGER CHECK(dashboard_created_ms BETWEEN 0 AND 253402300799999);
";

pub(super) const MIGRATE_V9: &str = "CREATE TABLE activity_v9 (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    principal TEXT NOT NULL CHECK(length(CAST(principal AS BLOB)) BETWEEN 1 AND 64
        AND principal NOT GLOB '*[^a-zA-Z0-9_-]*'),
    actor TEXT NOT NULL CHECK(actor IN ('agent','daemon')),
    vm_owner TEXT CHECK(length(CAST(vm_owner AS BLOB)) BETWEEN 1 AND 64
        AND vm_owner NOT GLOB '*[^a-zA-Z0-9_-]*'),
    vm BLOB CHECK(length(vm)=16),
    action INTEGER NOT NULL CHECK(action BETWEEN 1 AND 14),
    started_ms INTEGER NOT NULL CHECK(started_ms BETWEEN 0 AND 253402300799999),
    status INTEGER NOT NULL DEFAULT 0 CHECK(status BETWEEN 0 AND 4),
    reason INTEGER CHECK(reason BETWEEN 1 AND 44),
    finished_ms INTEGER CHECK(finished_ms BETWEEN 0 AND 253402300799999),
    terminal_order INTEGER UNIQUE CHECK(terminal_order>0),
    cleanup_confirmed INTEGER CHECK(cleanup_confirmed IN (0,1)),
    CHECK(vm IS NOT NULL OR action=11 OR status=4),
    CHECK(action NOT IN (13,14) OR status=4),
    CHECK((status=0)=(finished_ms IS NULL)),
    CHECK((status=0)=(terminal_order IS NULL)),
    CHECK((status=4)=(reason IS NOT NULL)),
    CHECK((actor='daemon')=(action IN (7,9,10)) AND (actor='agent' OR principal='arxd')),
    CHECK((vm_owner IS NOT NULL)=(action IN (7,10)))
) STRICT;
INSERT INTO activity_v9
    SELECT id,principal,actor,vm_owner,CASE WHEN status=4 AND NOT EXISTS(
        SELECT 1 FROM vm_instances v WHERE v.id=a.vm AND v.principal=a.principal
        UNION ALL SELECT 1 FROM vm_tombstones t WHERE t.id=a.vm AND t.principal=a.principal
    ) THEN NULL ELSE vm END,action,started_ms,status,reason,finished_ms,terminal_order,cleanup_confirmed
    FROM activity a;
INSERT INTO sqlite_sequence(name,seq) SELECT 'activity_v9',seq FROM sqlite_sequence
    WHERE name='activity' AND NOT EXISTS(SELECT 1 FROM sqlite_sequence WHERE name='activity_v9');
UPDATE sqlite_sequence SET seq=max(seq,coalesce((SELECT seq FROM sqlite_sequence WHERE name='activity'),0))
    WHERE name='activity_v9';
DROP TABLE activity;
ALTER TABLE activity_v9 RENAME TO activity;
CREATE INDEX activity_principal ON activity(principal,id);
CREATE UNIQUE INDEX pending_vm ON activity(vm) WHERE status=0 AND (action<=6 OR action=12);

CREATE TABLE vm_operations_v9 (
    principal TEXT NOT NULL CHECK(length(CAST(principal AS BLOB)) BETWEEN 1 AND 64
        AND principal NOT GLOB '*[^a-zA-Z0-9_-]*'),
    request_key BLOB NOT NULL CHECK(length(request_key)=16),
    operation_id BLOB NOT NULL UNIQUE DEFAULT (randomblob(16)) CHECK(length(operation_id)=16),
    vm BLOB CHECK(length(vm)=16),
    action INTEGER NOT NULL CHECK(action BETWEEN 1 AND 6 OR action IN (8,11,12)),
    activity_id INTEGER NOT NULL UNIQUE CHECK(activity_id>0),
    valid_through_ms INTEGER NOT NULL CHECK(valid_through_ms>=0),
    status INTEGER NOT NULL DEFAULT 0 CHECK(status BETWEEN 0 AND 3),
    lease_end_ms INTEGER CHECK(lease_end_ms BETWEEN 0 AND 253402300799999),
    binding_kind TEXT NOT NULL DEFAULT 'legacy_vm'
        CHECK(binding_kind IN ('legacy_vm','vm','template','recipe')),
    subject_id BLOB CHECK(length(subject_id)=16),
    recipe_id TEXT CHECK(length(recipe_id) BETWEEN 1 AND 64
        AND length(recipe_id)=length(CAST(recipe_id AS BLOB))
        AND recipe_id NOT GLOB '*[^a-z0-9-]*'),
    recipe_digest BLOB CHECK(length(recipe_digest)=32),
    request_digest BLOB CHECK(length(request_digest)=32),
    script_result TEXT CHECK(script_result IN
        ('legacy','exited','unavailable','timed_out','launch_failed','terminated','interrupted')),
    script_exit_code INTEGER CHECK(script_exit_code BETWEEN 0 AND 4294967295),
    cleanup_confirmed INTEGER CHECK(cleanup_confirmed IN (0,1))
        CHECK(cleanup_confirmed IS NULL OR status BETWEEN 1 AND 3),
    failure_reason INTEGER CHECK(failure_reason BETWEEN 1 AND 11)
        CHECK(failure_reason IS NULL OR status IN (2,3)),
    CHECK(action<>8 OR lease_end_ms IS NOT NULL),
    CHECK(lease_end_ms IS NULL OR action IN (1,8)),
    CHECK((action=11)=(vm IS NULL)),
    CHECK((action=11)=(binding_kind='recipe')),
    CHECK((binding_kind IN ('vm','template'))=(subject_id IS NOT NULL)),
    CHECK((binding_kind='recipe')=(recipe_id IS NOT NULL)
        AND (binding_kind='recipe')=(recipe_digest IS NOT NULL)),
    CHECK(binding_kind NOT IN ('vm','template') OR (action IN (1,12))=(binding_kind='template')),
    CHECK(binding_kind<>'vm' OR subject_id=vm),
    CHECK((binding_kind='template')=(request_digest IS NOT NULL)),
    CHECK(action=2 OR script_result IS NULL),
    CHECK(action<>2 OR status=0 OR script_result IS NOT NULL),
    CHECK(script_result IS NULL OR status<>0 OR script_result='legacy'),
    CHECK((script_result IS 'exited')=(script_exit_code IS NOT NULL)),
    PRIMARY KEY(principal,request_key)
) STRICT, WITHOUT ROWID;
INSERT INTO vm_operations_v9
    SELECT principal,request_key,operation_id,vm,action,activity_id,valid_through_ms,status,
        lease_end_ms,binding_kind,subject_id,recipe_id,recipe_digest,request_digest,
        script_result,script_exit_code,cleanup_confirmed,CASE
    WHEN status=3 AND cleanup_confirmed=0 THEN 11
    WHEN status=3 AND action=2 THEN 9 END FROM vm_operations;
DROP TABLE vm_operations;
ALTER TABLE vm_operations_v9 RENAME TO vm_operations;

CREATE TABLE vm_state_host (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    id BLOB NOT NULL UNIQUE CHECK(length(id)=16)
) STRICT;
INSERT INTO vm_state_host VALUES(1,randomblob(16));

CREATE TABLE vm_static_instances (
    id BLOB PRIMARY KEY CHECK(length(id)=16),
    name TEXT NOT NULL UNIQUE CHECK(length(name) BETWEEN 1 AND 63
        AND length(name)=length(CAST(name AS BLOB))
        AND name NOT GLOB '*[^a-z0-9-]*' AND name NOT GLOB '-*' AND name NOT GLOB '*-'),
    principal TEXT NOT NULL CHECK(length(CAST(principal AS BLOB)) BETWEEN 1 AND 64
        AND principal NOT GLOB '*[^a-zA-Z0-9_-]*'),
    host BLOB NOT NULL REFERENCES vm_state_host(id) CHECK(length(host)=16),
    template BLOB NOT NULL CHECK(length(template)=16),
    source_generation BLOB NOT NULL CHECK(length(source_generation)=16),
    recipe_digest BLOB NOT NULL CHECK(length(recipe_digest)=32),
    disk_digest BLOB NOT NULL CHECK(length(disk_digest)=32),
    vars_digest BLOB NOT NULL CHECK(length(vars_digest)=32),
    state INTEGER NOT NULL CHECK(state BETWEEN 0 AND 4),
    persistent INTEGER NOT NULL CHECK(persistent>0),
    staging INTEGER NOT NULL CHECK(staging>=0),
    CHECK(state NOT IN (1,2) OR staging=0)
) STRICT, WITHOUT ROWID;
CREATE INDEX vm_static_owner ON vm_static_instances(principal,id);
-- The exclusive store pins these rows to this host. Provenance is deliberately
-- not an FK. Pending copies hold their existing source through admission.
CREATE TABLE vm_generations_v9 (
    id BLOB PRIMARY KEY CHECK(length(id)=16),
    build_id BLOB REFERENCES vm_build_intents(id),
    vm_id BLOB REFERENCES vm_instances(id),
    static_id BLOB REFERENCES vm_static_instances(id),
    generation INTEGER NOT NULL CHECK(generation>0),
    active INTEGER NOT NULL DEFAULT 0 CHECK(active IN (0,1)),
    CHECK((build_id IS NOT NULL)+(vm_id IS NOT NULL)+(static_id IS NOT NULL)=1),
    UNIQUE(build_id,generation),
    UNIQUE(vm_id,generation),
    UNIQUE(static_id,generation)
) STRICT, WITHOUT ROWID;
INSERT INTO vm_generations_v9(id,build_id,vm_id,generation,active)
    SELECT id,build_id,vm_id,generation,active FROM vm_generations;
DROP TABLE vm_generations;
ALTER TABLE vm_generations_v9 RENAME TO vm_generations;
CREATE UNIQUE INDEX vm_active_build_generation ON vm_generations(build_id) WHERE active=1;
CREATE UNIQUE INDEX vm_active_instance_generation ON vm_generations(vm_id) WHERE active=1;
CREATE UNIQUE INDEX vm_active_static_generation ON vm_generations(static_id) WHERE active=1;

CREATE TABLE vm_artifacts_v9 (
    generation_id BLOB NOT NULL REFERENCES vm_generations(id),
    role TEXT NOT NULL CHECK(role IN ('disk','vars','seed','verification_overlay','static_disk','static_vars')),
    object_key BLOB NOT NULL UNIQUE CHECK(length(object_key)=16),
    state TEXT NOT NULL CHECK(state IN
        ('planned','created','identified','sealed','active','pending_disposal','quarantined')),
    volume_id BLOB CHECK(length(volume_id)=8),
    directory_id BLOB CHECK(length(directory_id) IN (8,16)),
    file_id BLOB CHECK(length(file_id) IN (8,16)),
    content_digest BLOB CHECK(length(content_digest)=32),
    bytes INTEGER CHECK(bytes>0),
    CHECK((volume_id IS NULL)=(directory_id IS NULL)
        AND (volume_id IS NULL)=(file_id IS NULL)),
    CHECK(state NOT IN ('identified','sealed','active') OR file_id IS NOT NULL),
    CHECK(state<>'sealed' OR (content_digest IS NOT NULL AND bytes IS NOT NULL)),
    PRIMARY KEY(generation_id,role)
) STRICT, WITHOUT ROWID;

INSERT INTO vm_artifacts_v9 SELECT * FROM vm_artifacts;
DROP TABLE vm_artifacts;
ALTER TABLE vm_artifacts_v9 RENAME TO vm_artifacts;

CREATE TRIGGER vm_test_disjoint BEFORE INSERT ON vm_instances
    WHEN EXISTS(SELECT 1 FROM vm_static_instances WHERE id=NEW.id)
    BEGIN SELECT RAISE(ABORT,'occupied VM identity'); END;
CREATE TRIGGER vm_static_disjoint BEFORE INSERT ON vm_static_instances
    WHEN EXISTS(SELECT 1 FROM vm_instances WHERE id=NEW.id)
      OR EXISTS(SELECT 1 FROM vm_tombstones WHERE id=NEW.id)
    BEGIN SELECT RAISE(ABORT,'occupied VM identity'); END;";
