/*
 * Read-only QEMU 11.1.2 TCG plugin (API v7) for the shipping credential trace.
 *
 * It copies registers and guest memory at the hooks `symbols.HOOKS` and `symbols.MARKERS`
 * into an ordered, framed stream. It never writes guest state and never judges what it
 * sees: `verifier.py` is the only judge. Anything it cannot observe completely becomes a
 * FATAL record, after which it emits no more events, so the reader always refuses.
 *
 * One vCPU thread produces records. One host thread writes them. The vCPU never waits.
 */
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <qemu-plugin.h>

#ifdef ARX_PLUGIN_TEST /* only `plugin/mock_qemu.c`, which injects failures here */
static int test_fsync(int fd);
static int test_close(int fd);
#undef fsync
#define fsync test_fsync
#define close test_close
#endif

#if QEMU_PLUGIN_VERSION != 7
#error "QEMU plugin API version 7 required"
#endif
#if __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "little-endian host required"
#endif

QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;

/* Bounds. Reaching one is fatal; nothing is ever dropped or left untracked. */
#ifndef MAX_CHILDREN
#define MAX_CHILDREN 16384u
#endif
#ifndef MAX_THREADS
#define MAX_THREADS 1024u
#endif
#ifndef MAX_TGIDS
#define MAX_TGIDS 64u
#endif
#define CHILD_SLOTS (4u * MAX_CHILDREN)
#define CACHE_SLOTS 65536u
#define MAX_SEGS 32768u
#define BODY_MAX (4u << 20)
#define VECTOR_MAX 4096u
#define ARGV_SLOTS 5u
#define STRING_MAX 64u
#define SPAN_GAP 64u
#define RING_DEFAULT (256ull << 20)

#define KERNEL 0xffff800000000000ull
#define USER_END (1ull << 47)
#define ERR_PTR_MIN ((uint64_t)-4095)
#define PAGE_MASK 0xfffull
#define NR_EXECVE 59
#define NR_EXECVEAT 322
#define NR_CAPGET 125
#define NR_CAPSET 126

/* Record kinds: hook index + 1 in `symbols.HOOKS + symbols.MARKERS` order. */
enum { START_KERNEL, WAKE_UP_NEW_TASK, DO_EXECVEAT_COMMON, DO_SYSCALL_64, SYSCALL_EXIT, INT80,
       FAST32, DO_EXIT, CAPSET_TARGET, CAPSET_COPY, SECURITY_CAPSET, CAP_BPRM, COMMIT_CREDS,
       KERNEL_CLONE, SECCOMP_COPY, N_HOOKS };
enum { HANDOFF, CLOSED, REGISTERED, P3, N_MARKERS };
#define KIND_FATAL 0x100u
#define KIND_TRAILER 0x200u

static const char *const HOOK_NAMES[N_HOOKS] = {
    "start_kernel", "wake_up_new_task", "do_execveat_common", "do_syscall_64", "syscall_exit",
    "int80", "fast32", "do_exit", "capset_target", "capset_copy", "security_capset",
    "cap_bprm_creds_from_file", "commit_creds", "kernel_clone", "seccomp_copy" };
static const char *const MARKER_NAMES[N_MARKERS] = { "handoff", "closed", "registered", "p3" };

/* Fixed fatal codes, mirrored by `plugin_stream.FATALS`. */
enum { E_RING = 1, E_RECORD, E_MEMORY, E_REGISTER, E_VCPU, E_MID_INSN, E_TABLE, E_POINTER,
       E_ORDER, E_TRANSLATE, E_STREAM };
enum { EXIT_STREAM = 70 };

/* `rsp.REGS` order. */
enum { AX, BX, CX, DX, SI, DI, BP, SP, R8, R9, R10, R11, R12, R13, R14, R15, IP, N_REGS };
static const char *const REG_NAMES[N_REGS] = {
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12",
    "r13", "r14", "r15", "rip" };
static const char *const REG_KEYS[N_REGS] = {
    "ax", "bx", "cx", "dx", "si", "di", "bp", "sp", "r8", "r9", "r10", "r11", "r12", "r13",
    "r14", "r15", "ip" };
#define GENERAL 0xffffu /* every register but rip, which is stale inside a block */

/* `symbols.LAYOUT`. Offsets come from the reviewed manifest. */
enum { S_TASK, S_CRED, S_GROUPS, S_REGS, S_HEADER, S_DATA, S_BPRM, S_FILENAME, S_FILE, S_INODE,
       S_SB, S_MM, S_CLONE, N_STRUCTS };
enum { TASK_PID, TASK_TGID, TASK_START, TASK_PARENT, TASK_CRED, TASK_MM, TASK_STACK, TASK_FLAGS,
       TASK_SMODE, TASK_SFILTER,
       CRED_UID, CRED_EUID, CRED_SUID, CRED_FSUID, CRED_GID, CRED_EGID, CRED_SGID, CRED_FSGID,
       CRED_BITS, CRED_EFF, CRED_PRM, CRED_INH, CRED_BSET, CRED_AMB, CRED_GROUPS,
       GROUPS_N, GROUPS_GID,
       REGS_NR, REGS_AX, REGS_DI, REGS_SI, REGS_DX, REGS_R10, REGS_R8, REGS_R9, REGS_CS, REGS_IP,
       HEADER_VERSION, HEADER_PID, DATA_EFF, DATA_PRM, DATA_INH,
       BPRM_FILE, BPRM_CRED, BPRM_ARGC, BPRM_ENVC, FILENAME_NAME, FILE_INODE,
       INODE_INO, INODE_SB, INODE_SIZE, INODE_MODE, INODE_UID, INODE_NLINK, SB_DEV,
       MM_CODE, MM_ARG, MM_ARG_END, MM_ENV, MM_ENV_END, MM_EXE, MM_FLAGS,
       CLONE_FLAGS, CLONE_SIGNAL, N_FIELDS };
static const struct field { const char *name; int owner; uint32_t width; } FIELDS[N_FIELDS] = {
    { "task_struct.pid", S_TASK, 4 }, { "task_struct.tgid", S_TASK, 4 },
    { "task_struct.start_time", S_TASK, 8 }, { "task_struct.real_parent", S_TASK, 8 },
    { "task_struct.cred", S_TASK, 8 }, { "task_struct.mm", S_TASK, 8 },
    { "task_struct.stack", S_TASK, 8 }, { "task_struct.atomic_flags", S_TASK, 8 },
    { "task_struct.seccomp_mode", S_TASK, 4 }, { "task_struct.seccomp_filter", S_TASK, 8 },
    { "cred.uid", S_CRED, 4 }, { "cred.euid", S_CRED, 4 }, { "cred.suid", S_CRED, 4 },
    { "cred.fsuid", S_CRED, 4 }, { "cred.gid", S_CRED, 4 }, { "cred.egid", S_CRED, 4 },
    { "cred.sgid", S_CRED, 4 }, { "cred.fsgid", S_CRED, 4 }, { "cred.securebits", S_CRED, 4 },
    { "cred.cap_effective", S_CRED, 8 }, { "cred.cap_permitted", S_CRED, 8 },
    { "cred.cap_inheritable", S_CRED, 8 }, { "cred.cap_bset", S_CRED, 8 },
    { "cred.cap_ambient", S_CRED, 8 }, { "cred.group_info", S_CRED, 8 },
    { "group_info.ngroups", S_GROUPS, 4 }, { "group_info.gid", S_GROUPS, 4 },
    { "pt_regs.orig_ax", S_REGS, 8 }, { "pt_regs.ax", S_REGS, 8 }, { "pt_regs.di", S_REGS, 8 },
    { "pt_regs.si", S_REGS, 8 }, { "pt_regs.dx", S_REGS, 8 }, { "pt_regs.r10", S_REGS, 8 },
    { "pt_regs.r8", S_REGS, 8 }, { "pt_regs.r9", S_REGS, 8 }, { "pt_regs.cs", S_REGS, 8 },
    { "pt_regs.ip", S_REGS, 8 },
    { "__user_cap_header_struct.version", S_HEADER, 4 },
    { "__user_cap_header_struct.pid", S_HEADER, 4 },
    { "__user_cap_data_struct.effective", S_DATA, 4 },
    { "__user_cap_data_struct.permitted", S_DATA, 4 },
    { "__user_cap_data_struct.inheritable", S_DATA, 4 },
    { "linux_binprm.file", S_BPRM, 8 }, { "linux_binprm.cred", S_BPRM, 8 },
    { "linux_binprm.argc", S_BPRM, 4 }, { "linux_binprm.envc", S_BPRM, 4 },
    { "filename.name", S_FILENAME, 8 }, { "file.f_inode", S_FILE, 8 },
    { "inode.i_ino", S_INODE, 8 }, { "inode.i_sb", S_INODE, 8 }, { "inode.i_size", S_INODE, 8 },
    { "inode.i_mode", S_INODE, 2 }, { "inode.i_uid", S_INODE, 4 }, { "inode.i_nlink", S_INODE, 4 },
    { "super_block.s_dev", S_SB, 4 },
    { "mm_struct.start_code", S_MM, 8 }, { "mm_struct.arg_start", S_MM, 8 },
    { "mm_struct.arg_end", S_MM, 8 }, { "mm_struct.env_start", S_MM, 8 },
    { "mm_struct.env_end", S_MM, 8 }, { "mm_struct.exe_file", S_MM, 8 },
    { "mm_struct.flags", S_MM, 8 },
    { "kernel_clone_args.flags", S_CLONE, 8 }, { "kernel_clone_args.exit_signal", S_CLONE, 4 } };

/* `symbols.OPERANDS`, with the size read at the final address. */
enum { OP_CAPSET, OP_SECCOMP, OP_REGISTERED, OP_ACTOR, OP_CLOSURE, OP_WORKLOAD, OP_NETWORK,
       OP_HIERARCHY, OP_GENERATION, OP_COUNT, N_OPERANDS };
static const struct { const char *name; bool kernel; uint32_t size; } OPERANDS[N_OPERANDS] = {
    { "capset_copy", true, 24 }, { "seccomp_copy", true, 208 }, { "registered", false, 4 },
    { "actor_pid", false, 4 }, { "launch_closure", false, 32 }, { "workload_policy", false, 32 },
    { "network_policy", false, 32 }, { "hierarchy_policy", false, 32 },
    { "policy_generation", false, 8 }, { "filter_count", true, 2 } };
#define MAX_DISPLACEMENTS 8u

struct span { uint32_t offset, length; };
struct operand { int reg; uint32_t count; int64_t disp[MAX_DISPLACEMENTS]; };
struct marker { uint64_t offset, page; uint32_t size; uint8_t code[16]; };

/* Everything below up to `cfg` end comes from the plugin arguments. */
static struct {
    uint64_t hook[N_HOOKS], current_task, build_id, regs_offset, ring;
    uint32_t offset[N_FIELDS];
    struct operand operand[N_OPERANDS];
    struct marker marker[N_MARKERS];
    uint64_t arxd[3]; /* dev, ino, size */
    uint8_t nonce[16], manifest[32], qemu[32];
    char service[STRING_MAX], entry[STRING_MAX]; /* argv[0] and argv[1] of the daemon */
    const char *stream;
} cfg;
static struct span spans[N_STRUCTS][16];
static uint32_t n_spans[N_STRUCTS];

struct identity { uint64_t address, start; uint32_t pid, tgid; };
struct thread { uint64_t address, a0, a1; uint32_t nr; bool main, exec; };

static struct identity pid1, children[CHILD_SLOTS];
static uint32_t n_children;
static struct thread threads[MAX_THREADS];
static uint32_t n_threads, tgids[MAX_TGIDS], n_tgids;
static uint64_t arxd_start_code;
static bool started, service, sealed;

/* Tasks confirmed untracked in the current epoch. Every birth, exit and tracking change
 * starts a new epoch, which empties the whole cache. */
static struct { uint64_t address; uint64_t epoch; } cache[CACHE_SLOTS];
static uint64_t epoch = 1;

static struct qemu_plugin_register *reg_handle[N_REGS];
static bool reg_found[N_REGS]; /* a NULL handle is valid: rax is (0 << 1) | 0 */
static bool regs_ready;
static GByteArray *reg_buf, *mem_buf;

static uint64_t next_seq; /* vCPU thread only; published through `published` */
static _Atomic uint64_t published;
static _Atomic uint32_t translated;
static _Atomic int fatal, closing;
static uint32_t fatal_code;
static uint64_t fatal_address;

/* ---- Fatal state, ring and writer ------------------------------------------------- */

static void fail(uint32_t code, uint64_t address)
{
    if (!atomic_load_explicit(&fatal, memory_order_relaxed)) {
        fatal_code = code;
        fatal_address = address;
        atomic_store_explicit(&fatal, 1, memory_order_release);
    }
}

static bool halted(void)
{
    return sealed || atomic_load_explicit(&fatal, memory_order_relaxed) ||
           atomic_load_explicit(&closing, memory_order_relaxed);
}

static uint8_t *ring;
static _Atomic uint64_t ring_head, ring_tail; /* free-running byte counts */
static int stream_fd = -1;
static char *stream_path; /* a copy: QEMU frees the plugin arguments after the install */
static bool stream_failed; /* writer thread, then the exit callback after joining it */
static pthread_t writer_thread;
static bool writer_running;

struct frame { uint64_t seq; uint32_t kind, length; uint64_t vaddr; };
_Static_assert(sizeof(struct frame) == 24, "frame layout");

static void write_all(const void *data, size_t length)
{
    const uint8_t *next = data;
    while (length && !stream_failed) {
        ssize_t n = write(stream_fd, next, length > (1u << 20) ? (1u << 20) : length);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            stream_failed = true;
            return;
        }
        next += n;
        length -= (size_t)n;
    }
}

static bool sync_stream(void)
{
    int result;
    do {
        result = fsync(stream_fd);
    } while (result < 0 && errno == EINTR);
    return !result;
}

static void write_fatal(uint32_t code, uint64_t address)
{
    uint32_t payload[2] = { code, 0 };
    struct frame f = { atomic_load_explicit(&published, memory_order_acquire), KIND_FATAL,
                       sizeof payload, address };
    write_all(&f, sizeof f);
    write_all(payload, sizeof payload);
}

static void *writer(void *unused)
{
    const struct timespec pause = { 0, 1000000 };
    bool reported = false;
    (void)unused;
    for (;;) {
        /* Read both flags before the head: whatever they saw published is then drained. */
        int stop = atomic_load_explicit(&closing, memory_order_acquire);
        int failed = atomic_load_explicit(&fatal, memory_order_acquire);
        uint64_t head = atomic_load_explicit(&ring_head, memory_order_acquire);
        uint64_t tail = atomic_load_explicit(&ring_tail, memory_order_relaxed);
        if (head != tail) {
            uint64_t at = tail % cfg.ring, n = head - tail;
            if (n > cfg.ring - at) {
                n = cfg.ring - at;
            }
            write_all(ring + at, n);
            atomic_store_explicit(&ring_tail, tail + n, memory_order_release);
            continue;
        }
        if (failed && !reported) {
            write_fatal(fatal_code, fatal_address);
            reported = true;
        }
        if (stop) {
            return NULL;
        }
        nanosleep(&pause, NULL);
    }
}

static void ring_copy(uint64_t at, const void *data, size_t length)
{
    size_t first = cfg.ring - at % cfg.ring;
    if (first > length) {
        first = length;
    }
    memcpy(ring + at % cfg.ring, data, first);
    memcpy(ring, (const uint8_t *)data + first, length - first);
}

/* ---- One record under construction ------------------------------------------------ */

static uint8_t body[BODY_MAX];
static size_t body_len;
static struct { uint64_t address; uint32_t length, at; } segs[MAX_SEGS];
static uint32_t n_segs;
static uint64_t regs[N_REGS];
static uint32_t reg_mask, rec_kind;
static uint64_t rec_vaddr;

static void begin(uint32_t kind, uint64_t vaddr)
{
    rec_kind = kind + 1;
    rec_vaddr = vaddr;
    body_len = 0;
    n_segs = 0;
    reg_mask = 0;
}

static void commit(void)
{
    uint64_t values[N_REGS];
    uint32_t count = 0, prefix[2] = { reg_mask, n_segs };
    for (int i = 0; i < N_REGS; i++) {
        if (reg_mask & (1u << i)) {
            values[count++] = regs[i];
        }
    }
    size_t length = sizeof prefix + 8 * count + body_len, total = sizeof(struct frame) + length;
    uint64_t head = atomic_load_explicit(&ring_head, memory_order_relaxed);
    uint64_t used = head - atomic_load_explicit(&ring_tail, memory_order_acquire);
    if (atomic_load_explicit(&fatal, memory_order_relaxed)) {
        return;
    }
    if (total > cfg.ring - used) {
        fail(E_RING, rec_vaddr);
        return;
    }
    struct frame f = { next_seq, rec_kind, (uint32_t)length, rec_vaddr };
    ring_copy(head, &f, sizeof f);
    head += sizeof f;
    ring_copy(head, prefix, sizeof prefix);
    head += sizeof prefix;
    ring_copy(head, values, 8 * count);
    head += 8 * count;
    ring_copy(head, body, body_len);
    head += body_len;
    atomic_store_explicit(&published, ++next_seq, memory_order_release);
    atomic_store_explicit(&ring_head, head, memory_order_release);
}

static bool load_regs(uint32_t mask)
{
    for (int i = 0; i < N_REGS; i++) {
        if (!(mask & (1u << i)) || reg_mask & (1u << i)) {
            continue;
        }
        g_byte_array_set_size(reg_buf, 0); /* the read appends */
        if (!reg_found[i] || !qemu_plugin_read_register(reg_handle[i], reg_buf) ||
            reg_buf->len != 8) {
            fail(E_REGISTER, (uint64_t)i);
            return false;
        }
        memcpy(&regs[i], reg_buf->data, 8);
    }
    reg_mask |= mask;
    return true;
}

/* Bytes of guest memory, kept in the record. NULL after a fatal failure. */
static const uint8_t *capture(uint64_t address, size_t length)
{
    for (uint32_t i = 0; i < n_segs; i++) {
        if (segs[i].address <= address && length <= segs[i].length &&
            address - segs[i].address <= segs[i].length - length) {
            return body + segs[i].at + (address - segs[i].address);
        }
    }
    if (n_segs == MAX_SEGS || length > BODY_MAX || body_len + 12 + length > BODY_MAX) {
        fail(E_RECORD, rec_vaddr);
        return NULL;
    }
    g_byte_array_set_size(mem_buf, 0);
    if (!qemu_plugin_read_memory_vaddr(address, mem_buf, length) || mem_buf->len != length) {
        fail(E_MEMORY, address);
        return NULL;
    }
    uint32_t size = (uint32_t)length;
    memcpy(body + body_len, &address, 8);
    memcpy(body + body_len + 8, &size, 4);
    memcpy(body + body_len + 12, mem_buf->data, length);
    segs[n_segs].address = address;
    segs[n_segs].length = size;
    segs[n_segs].at = (uint32_t)body_len + 12;
    n_segs++;
    body_len += 12 + length;
    return body + body_len - length;
}

static const uint8_t *kernel(uint64_t address, size_t length)
{
    if (!length || address < KERNEL || address + length < address) {
        fail(E_POINTER, address);
        return NULL;
    }
    return capture(address, length);
}

static const uint8_t *user(uint64_t address, size_t length)
{
    if (!length || !address || address >= USER_END || length > USER_END - address) {
        fail(E_POINTER, address);
        return NULL;
    }
    return capture(address, length);
}

static uint64_t decode(const uint8_t *bytes, uint32_t width)
{
    uint64_t value = 0;
    memcpy(&value, bytes, width);
    return value;
}

static bool field(int id, uint64_t base, uint64_t *value)
{
    const uint8_t *bytes = kernel(base + cfg.offset[id], FIELDS[id].width);
    if (bytes) {
        *value = decode(bytes, FIELDS[id].width);
    }
    return bytes != NULL;
}

/* Every manifest field of one kernel structure, in a few contiguous reads. */
static bool structure(int id, uint64_t base)
{
    if (base < KERNEL) {
        fail(E_POINTER, base);
        return false;
    }
    for (uint32_t i = 0; i < n_spans[id]; i++) {
        if (!kernel(base + spans[id][i].offset, spans[id][i].length)) {
            return false;
        }
    }
    return true;
}

static bool operand(int id)
{
    const struct operand *o = &cfg.operand[id];
    bool in_kernel = OPERANDS[id].kernel;
    uint64_t address = regs[o->reg] + (uint64_t)o->disp[0];
    for (uint32_t i = 1; i < o->count; i++) {
        const uint8_t *bytes = in_kernel ? kernel(address, 8) : user(address, 8);
        if (!bytes) {
            return false;
        }
        address = decode(bytes, 8) + (uint64_t)o->disp[i];
    }
    return (in_kernel ? kernel(address, OPERANDS[id].size) : user(address, OPERANDS[id].size)) != NULL;
}

static bool credentials(uint64_t cred)
{
    uint64_t info, count;
    if (!structure(S_CRED, cred) || !field(CRED_GROUPS, cred, &info) ||
        !field(GROUPS_N, info, &count)) {
        return false;
    }
    if (count > 64) { /* the verifier refuses the count it reads */
        count = 0;
    }
    return !count || kernel(info + cfg.offset[GROUPS_GID], 4 * count);
}

/* task_struct, committed credentials, groups and dumpability: `security` and `live`. */
static bool profile(uint64_t task)
{
    uint64_t cred, mm, flags;
    return structure(S_TASK, task) && field(TASK_CRED, task, &cred) && credentials(cred) &&
           field(TASK_MM, task, &mm) && field(MM_FLAGS, mm, &flags);
}

static bool image(uint64_t file, uint64_t seen[3])
{
    uint64_t inode, sb;
    return field(FILE_INODE, file, &inode) && structure(S_INODE, inode) &&
           field(INODE_SB, inode, &sb) && field(SB_DEV, sb, &seen[0]) &&
           field(INODE_INO, inode, &seen[1]) && field(INODE_SIZE, inode, &seen[2]);
}

static bool frame_of(uint64_t task, uint64_t *frame)
{
    if (!field(TASK_STACK, task, frame)) {
        return false;
    }
    *frame += cfg.regs_offset;
    return true;
}

/* ---- Task tracking ---------------------------------------------------------------- */

static uint32_t kid(uint64_t address)
{
    /* Mask to 32 bits before the shift. A 64-bit product shifted by 16 is not an index. */
    return (uint32_t)((address >> 6) * 2654435761ULL) >> 16;
}

static bool same(const struct identity *a, const struct identity *b)
{
    return a->address && a->address == b->address && a->start == b->start && a->pid == b->pid &&
           a->tgid == b->tgid;
}

static struct identity *child_slot(uint64_t address)
{
    /* At most a quarter full, so a free slot always ends the probe. */
    uint32_t i = kid(address) % CHILD_SLOTS;
    while (children[i].address && children[i].address != address) {
        i = (i + 1) % CHILD_SLOTS;
    }
    return &children[i];
}

static bool add_child(const struct identity *child)
{
    struct identity *slot = child_slot(child->address);
    if (!slot->address && n_children++ == MAX_CHILDREN) {
        fail(E_TABLE, child->address);
        return false;
    }
    *slot = *child; /* a reused address names only its newest task */
    return true;
}

static struct thread *find_thread(uint64_t address)
{
    for (uint32_t i = 0; i < n_threads; i++) {
        if (threads[i].address == address) {
            return &threads[i];
        }
    }
    return NULL;
}

static bool tracked_tgid(uint32_t tgid)
{
    for (uint32_t i = 0; i < n_tgids; i++) {
        if (tgids[i] == tgid) {
            return true;
        }
    }
    return false;
}

static void flush_cache(void)
{
    epoch++;
}

static bool cached(uint64_t address)
{
    uint32_t i = kid(address);
    return cache[i].address == address && cache[i].epoch == epoch;
}

static void remember(uint64_t address)
{
    uint32_t i = kid(address);
    cache[i].address = address;
    cache[i].epoch = epoch;
}

static struct thread *track(const struct identity *task)
{
    struct thread *t = find_thread(task->address);
    flush_cache();
    if (t) {
        return t;
    }
    if (n_threads == MAX_THREADS || (!tracked_tgid(task->tgid) && n_tgids == MAX_TGIDS)) {
        fail(E_TABLE, task->address);
        return NULL;
    }
    if (!tracked_tgid(task->tgid)) {
        tgids[n_tgids++] = task->tgid; /* kept for the whole run */
    }
    t = &threads[n_threads++];
    memset(t, 0, sizeof *t);
    t->address = task->address;
    return t;
}

static void untrack(struct thread *t)
{
    *t = threads[--n_threads];
    flush_cache();
}

static bool identify(uint64_t task, struct identity *id)
{
    uint64_t pid, tgid;
    if (!structure(S_TASK, task) || !field(TASK_PID, task, &pid) ||
        !field(TASK_TGID, task, &tgid) || !field(TASK_START, task, &id->start)) {
        return false;
    }
    id->address = task;
    id->pid = (uint32_t)pid;
    id->tgid = (uint32_t)tgid;
    return true;
}

static bool current(uint64_t *task)
{
    const uint8_t *bytes = kernel(cfg.current_task, 8);
    if (bytes) {
        *task = decode(bytes, 8);
    }
    return bytes != NULL;
}

/* A task the verifier must see although nothing introduced it: a sibling thread or a child. */
static bool related(const struct identity *id, bool *yes)
{
    uint64_t parent;
    if (!field(TASK_PARENT, id->address, &parent)) {
        return false;
    }
    *yes = tracked_tgid(id->tgid) || find_thread(parent);
    return true;
}

/* ---- Hook events ------------------------------------------------------------------ */

/* argv pointers and strings of a daemon exec. `entry` is true for the service command. */
static bool arguments(uint64_t vector, bool *entry)
{
    *entry = false;
    for (uint32_t i = 0; i < ARGV_SLOTS; i++) {
        const uint8_t *slot = user(vector + 8 * i, 8), *text;
        if (!slot) {
            return false;
        }
        uint64_t at = decode(slot, 8);
        if (!at || i == ARGV_SLOTS - 1) {
            return true;
        }
        /* Do not touch the next page unless the string reaches it. */
        size_t length = 0x1000 - (at & PAGE_MASK);
        if (length > STRING_MAX) {
            length = STRING_MAX;
        }
        text = user(at, length);
        if (text && length < STRING_MAX && !memchr(text, 0, length)) {
            text = user(at, STRING_MAX);
        }
        if (!text) {
            return false;
        }
        if (i == 1) {
            *entry = !strncmp((const char *)text, cfg.entry, length);
        }
    }
    return true;
}

/* An exec by a direct child of PID 1 that is not a service task. */
static void origin(int hook, const struct identity *task)
{
    uint64_t frame, nr, vector, parent, name, seen[3];
    bool entry, held = false;
    if (!load_regs(GENERAL)) {
        return;
    }
    if (hook == DO_EXECVEAT_COMMON) {
        const uint8_t *text;
        if (regs[SI] >= ERR_PTR_MIN) { /* no executable */
            commit();
            return;
        }
        if (!field(FILENAME_NAME, regs[SI], &name) || !(text = kernel(name, 1))) {
            return;
        }
        held = !text[0];
        if (!held) {
            size_t length = strlen(cfg.service) + 1;
            if (!(text = kernel(name, length))) {
                return;
            }
            if (memcmp(text, cfg.service, length)) {
                commit();
                return;
            }
        }
        if (!field(TASK_PARENT, task->address, &parent) || !structure(S_TASK, parent)) {
            return;
        }
    } else {
        if (!image(regs[SI], seen)) {
            return;
        }
        if (memcmp(seen, cfg.arxd, sizeof seen)) {
            commit();
            return;
        }
        if (!structure(S_BPRM, regs[DI])) {
            return;
        }
    }
    if (!frame_of(task->address, &frame) || !structure(S_REGS, frame) ||
        !field(REGS_NR, frame, &nr)) {
        return;
    }
    if (held || (nr != NR_EXECVE && nr != NR_EXECVEAT)) {
        commit();
        return;
    }
    if (!field(nr == NR_EXECVE ? REGS_SI : REGS_DX, frame, &vector) || !arguments(vector, &entry)) {
        return;
    }
    /* A named exec selects at the filename hook, a held-fd one at the bprm hook. */
    bool select = !service && entry && (hook == DO_EXECVEAT_COMMON || nr == NR_EXECVEAT);
    if (select && !profile(task->address)) {
        return;
    }
    commit();
    if (select) {
        struct thread *t = track(task);
        if (t) {
            t->main = t->exec = true;
            t->nr = (uint32_t)nr;
            service = true;
        }
    }
}

/* argv, environment and image after a successful exec. */
static bool vectors(struct thread *t, uint64_t task)
{
    uint64_t mm, file, code, seen[3], bound[4];
    if (!field(TASK_MM, task, &mm) || !structure(S_MM, mm) || !field(MM_EXE, mm, &file) ||
        !image(file, seen) || !field(MM_CODE, mm, &code)) {
        return false;
    }
    for (int i = 0; i < 4; i++) {
        if (!field(MM_ARG + i, mm, &bound[i])) {
            return false;
        }
    }
    for (int i = 0; i < 4; i += 2) {
        /* The verifier refuses a reversed or oversized vector from its bounds. */
        if (bound[i] < bound[i + 1] && bound[i + 1] - bound[i] <= VECTOR_MAX &&
            !user(bound[i], bound[i + 1] - bound[i])) {
            return false;
        }
    }
    if (t->main && !arxd_start_code) {
        arxd_start_code = code;
    }
    return true;
}

static bool syscall_exit(struct thread *t, uint64_t task)
{
    uint64_t frame, result;
    if (!frame_of(task, &frame) || !field(REGS_AX, frame, &result)) {
        return false;
    }
    if (t->nr == NR_CAPGET && !(user(t->a0, 8) && user(t->a1, 24))) {
        return false;
    }
    if (t->exec && !result && !vectors(t, task)) {
        return false;
    }
    t->exec = false;
    t->nr = 0;
    return true;
}

static bool syscall_enter(struct thread *t)
{
    uint64_t nr;
    if (!structure(S_REGS, regs[DI]) || !field(REGS_NR, regs[DI], &nr) ||
        !field(REGS_DI, regs[DI], &t->a0) || !field(REGS_SI, regs[DI], &t->a1)) {
        return false;
    }
    t->nr = nr < 512 ? (uint32_t)nr : 0;
    t->exec = nr == NR_EXECVE || nr == NR_EXECVEAT;
    /* No read of the execveat path here: a fresh clone3 child may not have that page
     * mapped yet. do_execveat_common reports the kernel's own copy of it. */
    return (nr != NR_CAPGET && nr != NR_CAPSET) || user(t->a0, 8);
}

/* Memory of one hook hit by a tracked task, beyond its profile. */
static bool observe(int hook, struct thread *t, uint64_t task)
{
    uint64_t value, seen[3];
    switch (hook) {
    case DO_SYSCALL_64:
        return syscall_enter(t);
    case SYSCALL_EXIT:
        return syscall_exit(t, task);
    case DO_EXECVEAT_COMMON:
        return field(FILENAME_NAME, regs[SI], &value) && kernel(value, 1);
    case KERNEL_CLONE:
        return structure(S_CLONE, regs[DI]);
    case WAKE_UP_NEW_TASK:
        return profile(regs[DI]);
    case CAPSET_COPY:
        return operand(OP_CAPSET);
    case SECURITY_CAPSET:
        return kernel(regs[DX], 8) && kernel(regs[R8], 8) && kernel(regs[CX], 8);
    case SECCOMP_COPY:
        return operand(OP_COUNT) && operand(OP_SECCOMP);
    case CAP_BPRM:
        return structure(S_BPRM, regs[DI]) && field(BPRM_FILE, regs[DI], &value) &&
               image(value, seen);
    case COMMIT_CREDS:
        return credentials(regs[DI]);
    default: /* capset_target, do_exit, int80 and fast32 need only registers and profile */
        return true;
    }
}

static void tracked(int hook, struct thread *t, uint64_t task)
{
    struct identity child;
    uint32_t mask = hook == SYSCALL_EXIT ? 0 :
                    hook == DO_SYSCALL_64 ? (1u << DI) | (1u << SI) : GENERAL;
    if (!load_regs(mask) || !profile(task) || !observe(hook, t, task)) {
        return;
    }
    if (hook == WAKE_UP_NEW_TASK && !identify(regs[DI], &child)) {
        return;
    }
    commit();
    if (hook == WAKE_UP_NEW_TASK) {
        track(&child);
    } else if (hook == DO_EXIT) {
        untrack(t);
    }
}

/* A birth whose parent is not a service task. */
static void birth(const struct identity *task)
{
    struct identity child;
    bool by_pid1 = same(task, &pid1), parent = false, sibling = false;
    if (!load_regs(GENERAL) || !identify(regs[DI], &child) || !related(task, &parent) ||
        !related(&child, &sibling)) {
        return;
    }
    if (child.pid == 1 && !pid1.address) {
        pid1 = child;
    } else if (by_pid1 && !add_child(&child)) {
        return;
    }
    if (child.pid == 1 || by_pid1 || parent || sibling) {
        commit();
    }
}

static void hook_hit(unsigned int vcpu, void *data)
{
    int hook = (int)(intptr_t)data;
    uint64_t address;
    struct identity task;
    struct thread *t;
    bool relevant;
    if (halted()) {
        return;
    }
    if (vcpu || !regs_ready) {
        fail(vcpu ? E_VCPU : E_REGISTER, cfg.hook[hook]);
        return;
    }
    begin((uint32_t)hook, cfg.hook[hook]);
    if (hook == START_KERNEL) {
        if (kernel(cfg.build_id, 20)) {
            started = true;
            commit();
        }
        return;
    }
    if (!started) {
        fail(E_ORDER, cfg.hook[hook]);
        return;
    }
    if (hook == WAKE_UP_NEW_TASK || hook == DO_EXIT) {
        flush_cache();
    }
    /* Before the service exec only these three hooks are observed (`Trace.hit`). */
    if (!service && hook != WAKE_UP_NEW_TASK && hook != DO_EXECVEAT_COMMON && hook != CAP_BPRM) {
        return;
    }
    if (!current(&address)) {
        return;
    }
    t = find_thread(address);
    if (t) {
        tracked(hook, t, address);
        return;
    }
    if (cached(address)) {
        return;
    }
    if (!identify(address, &task)) {
        return;
    }
    if (hook == WAKE_UP_NEW_TASK) {
        birth(&task);
        return;
    }
    if (!related(&task, &relevant)) {
        return;
    }
    if (same(&task, child_slot(address))) {
        if (hook == DO_EXECVEAT_COMMON || hook == CAP_BPRM) {
            origin(hook, &task);
        } else {
            commit();
        }
    } else if (relevant || same(&task, &pid1)) {
        commit(); /* the verifier repeats the relation checks and refuses a relative */
    } else {
        remember(address);
    }
}

static void marker_hit(unsigned int vcpu, void *data)
{
    int id = (int)(intptr_t)data;
    uint64_t address, vaddr;
    struct identity task;
    struct thread *t;
    bool relevant;
    if (halted() || !arxd_start_code) {
        return;
    }
    if (vcpu || !regs_ready) {
        fail(vcpu ? E_VCPU : E_REGISTER, cfg.marker[id].offset);
        return;
    }
    /* Translated blocks are position independent and shared, so only the running rip
     * locates this mapping. Its page is current; its low bits may lag. */
    begin((uint32_t)(N_HOOKS + id), 0);
    if (!load_regs(1u << IP)) {
        return;
    }
    reg_mask = 0;
    vaddr = (regs[IP] & ~PAGE_MASK) | cfg.marker[id].page;
    if (vaddr != arxd_start_code + cfg.marker[id].offset) {
        return; /* the same bytes in another mapping */
    }
    rec_vaddr = vaddr;
    if (!current(&address)) {
        return;
    }
    t = find_thread(address);
    if (!t) { /* the same address in another process */
        if (identify(address, &task) && related(&task, &relevant) && relevant) {
            commit();
        }
        return;
    }
    if (!load_regs(GENERAL) || !profile(address)) {
        return;
    }
    if (id == REGISTERED && !operand(OP_REGISTERED)) {
        return;
    }
    if (id == P3) {
        for (int o = OP_ACTOR; o <= OP_GENERATION; o++) {
            if (!operand(o)) {
                return;
            }
        }
        for (uint32_t i = 0; i < n_threads; i++) {
            if (!profile(threads[i].address)) {
                return;
            }
        }
    }
    commit();
    if (id == P3) {
        sealed = true; /* the observation ends here, as the gdbstub detach did */
    }
}

/* ---- Translation ------------------------------------------------------------------ */

static void translate(struct qemu_plugin_tb *tb, void *unused)
{
    size_t n = qemu_plugin_tb_n_insns(tb);
    uint64_t start = qemu_plugin_tb_vaddr(tb), end = start;
    uint32_t found = 0;
    (void)unused;
    for (size_t i = 0; i < n; i++) {
        struct qemu_plugin_insn *insn = qemu_plugin_tb_get_insn(tb, i);
        if (!insn) {
            fail(E_TRANSLATE, start);
            return;
        }
        uint64_t at = qemu_plugin_insn_vaddr(insn);
        size_t size = qemu_plugin_insn_size(insn);
        end = at + size;
        if (at >= KERNEL) {
            for (int h = 0; h < N_HOOKS; h++) {
                if (at == cfg.hook[h]) {
                    found |= 1u << h;
                    qemu_plugin_register_vcpu_insn_exec_cb(insn, hook_hit, QEMU_PLUGIN_CB_R_REGS,
                                                           (void *)(intptr_t)h);
                }
            }
            continue;
        }
        for (int m = 0; m < N_MARKERS; m++) {
            uint8_t code[16];
            if ((at & PAGE_MASK) != cfg.marker[m].page) {
                continue;
            }
            if (!size || size > sizeof code || qemu_plugin_insn_data(insn, code, size) != size) {
                fail(E_TRANSLATE, at);
                return;
            }
            if (size <= cfg.marker[m].size && !memcmp(code, cfg.marker[m].code, size)) {
                found |= 1u << (N_HOOKS + m);
                qemu_plugin_register_vcpu_insn_exec_cb(insn, marker_hit, QEMU_PLUGIN_CB_R_REGS,
                                                       (void *)(intptr_t)m);
            }
        }
    }
    for (int h = 0; h < N_HOOKS; h++) {
        if (start <= cfg.hook[h] && cfg.hook[h] < end && !(found & (1u << h))) {
            fail(E_MID_INSN, cfg.hook[h]);
        }
    }
    atomic_fetch_or_explicit(&translated, found, memory_order_relaxed);
}

static void vcpu_init(unsigned int vcpu, void *unused)
{
    (void)unused;
    if (vcpu) {
        fail(E_VCPU, vcpu);
        return;
    }
    GArray *list = qemu_plugin_get_registers();
    for (guint i = 0; list && i < list->len; i++) {
        qemu_plugin_reg_descriptor *d = &g_array_index(list, qemu_plugin_reg_descriptor, i);
        for (int r = 0; r < N_REGS; r++) {
            if (!reg_found[r] && d->name && !strcmp(d->name, REG_NAMES[r])) {
                reg_handle[r] = d->handle;
                reg_found[r] = true;
            }
        }
    }
    if (list) {
        g_array_free(list, TRUE);
    }
    for (int r = 0; r < N_REGS; r++) {
        if (!reg_found[r]) {
            fail(E_REGISTER, (uint64_t)r);
            return;
        }
    }
    regs_ready = true;
}

/* The stream did not reach the disk. QEMU must not exit with status 0, because that is
 * what the launcher accepts. The guest is disposable, so no later exit handler matters. */
static _Noreturn void refuse_stream(void)
{
    fprintf(stderr, "shipping trace: stream write failed\n");
    _exit(EXIT_STREAM);
}

static void finish(void *unused)
{
    (void)unused;
    if (!writer_running) {
        return;
    }
    atomic_store_explicit(&closing, 1, memory_order_release);
    pthread_join(writer_thread, NULL);
    writer_running = false;
    uint64_t events = atomic_load_explicit(&published, memory_order_acquire);
    uint64_t failures = atomic_load_explicit(&fatal, memory_order_acquire) ? 1 : 0;
    /* Every record is durable before a trailer can call the stream complete. */
    if (stream_failed || !sync_stream()) {
        if (!failures) {
            write_fatal(E_STREAM, 0);
        }
        refuse_stream();
    }
    struct { uint64_t events; uint32_t hooks, clean; uint64_t fatal; } payload = {
        events, atomic_load_explicit(&translated, memory_order_relaxed), !failures, failures };
    _Static_assert(sizeof payload == 24, "trailer layout");
    struct frame f = { events + failures, KIND_TRAILER, sizeof payload, 0 };
    write_all(&f, sizeof f);
    write_all(&payload, sizeof payload);
    bool synced = !stream_failed && sync_stream();
    if (close(stream_fd) || !synced) { /* closed on both paths, never retried */
        unlink(stream_path); /* it may already hold a clean trailer */
        refuse_stream();
    }
    stream_fd = -1;
}

/* ---- Arguments -------------------------------------------------------------------- */

static bool number(const char **text, uint64_t *value)
{
    char *end;
    if (!strchr("0123456789abcdef", **text) || !**text) {
        return false;
    }
    errno = 0;
    *value = strtoull(*text, &end, 16);
    bool ok = !errno && end - *text <= 16 && (*text)[1] != 'x';
    *text = end;
    return ok;
}

static bool only_number(const char *text, uint64_t *value)
{
    return number(&text, value) && !*text;
}

/* Exactly `size` bytes, or 1..=size when `count` is given. */
static bool bytes(const char *text, uint8_t *out, size_t size, uint32_t *count)
{
    size_t n = strlen(text) / 2;
    if (strlen(text) % 2 || !n || n > size || (!count && n != size)) {
        return false;
    }
    for (size_t i = 0; i < n; i++) {
        char pair[3] = { text[2 * i], text[2 * i + 1], 0 };
        if (strspn(pair, "0123456789abcdef") != 2) {
            return false;
        }
        out[i] = (uint8_t)strtoul(pair, NULL, 16);
    }
    if (count) {
        *count = (uint32_t)n;
    }
    return true;
}

static bool text_bytes(const char *text, char out[STRING_MAX])
{
    uint32_t n = 0;
    memset(out, 0, STRING_MAX);
    return bytes(text, (uint8_t *)out, STRING_MAX - 1, &n) && strlen(out) == n;
}

static bool list3(const char *text, uint64_t out[3])
{
    for (int i = 0; i < 3; i++) {
        if (!number(&text, &out[i]) || *text++ != (i < 2 ? ':' : 0)) {
            return false;
        }
    }
    return true;
}

static bool parse_operand(const char *text, struct operand *o)
{
    size_t length = strcspn(text, ":");
    o->reg = -1;
    for (int r = 0; r < IP; r++) {
        if (strlen(REG_KEYS[r]) == length && !strncmp(text, REG_KEYS[r], length)) {
            o->reg = r;
        }
    }
    text += length;
    o->count = 0;
    while (*text == ':' && o->count < MAX_DISPLACEMENTS) {
        uint64_t value;
        bool negative = *++text == '-';
        text += negative;
        if (!number(&text, &value) || value > 1u << 20) {
            return false;
        }
        o->disp[o->count++] = negative ? -(int64_t)value : (int64_t)value;
    }
    return o->reg >= 0 && o->count && !*text;
}

static bool parse_marker(const char *text, struct marker *m)
{
    return number(&text, &m->offset) && *text++ == ':' && number(&text, &m->page) &&
           *text++ == ':' && m->page <= PAGE_MASK && bytes(text, m->code, sizeof m->code, &m->size);
}

static int index_of(const char *name, const char *const *names, int count)
{
    for (int i = 0; i < count; i++) {
        if (!strcmp(name, names[i])) {
            return i;
        }
    }
    return -1;
}

static bool parse(char *argument, bool *hooks, bool *markers, bool *fields, bool *operands,
                  uint32_t *plain)
{
    static const char *const KEYS[] = { "stream", "nonce", "manifest", "qemu", "current_task",
                                        "build_id", "regs_offset", "arxd", "service", "entry",
                                        "ring" };
    char *value = strchr(argument, '=');
    uint64_t n;
    int i;
    if (!value) {
        return false;
    }
    *value++ = 0;
    if (!strncmp(argument, "hook.", 5)) {
        i = index_of(argument + 5, HOOK_NAMES, N_HOOKS);
        if (i < 0 || hooks[i] || !only_number(value, &cfg.hook[i]) || cfg.hook[i] < KERNEL) {
            return false;
        }
        return hooks[i] = true;
    }
    if (!strncmp(argument, "marker.", 7)) {
        i = index_of(argument + 7, MARKER_NAMES, N_MARKERS);
        return i >= 0 && !markers[i] && (markers[i] = parse_marker(value, &cfg.marker[i]));
    }
    if (!strncmp(argument, "operand.", 8)) {
        for (i = 0; i < N_OPERANDS; i++) {
            if (!strcmp(argument + 8, OPERANDS[i].name)) {
                return !operands[i] && (operands[i] = parse_operand(value, &cfg.operand[i]));
            }
        }
        return false;
    }
    if (!strncmp(argument, "offset.", 7)) {
        for (i = 0; i < N_FIELDS; i++) {
            if (!strcmp(argument + 7, FIELDS[i].name)) {
                if (fields[i] || !only_number(value, &n) || n > 65535) {
                    return false;
                }
                cfg.offset[i] = (uint32_t)n;
                return fields[i] = true;
            }
        }
        return false;
    }
    i = index_of(argument, KEYS, (int)(sizeof KEYS / sizeof *KEYS));
    if (i < 0 || *plain & (1u << i)) {
        return false;
    }
    *plain |= 1u << i;
    switch (i) {
    case 0:
        cfg.stream = value;
        return *value == '/';
    case 1:
        return bytes(value, cfg.nonce, sizeof cfg.nonce, NULL);
    case 2:
        return bytes(value, cfg.manifest, sizeof cfg.manifest, NULL);
    case 3:
        return bytes(value, cfg.qemu, sizeof cfg.qemu, NULL);
    case 4:
        return only_number(value, &cfg.current_task) && cfg.current_task >= KERNEL;
    case 5:
        return only_number(value, &cfg.build_id) && cfg.build_id >= KERNEL;
    case 6:
        return only_number(value, &cfg.regs_offset) && cfg.regs_offset <= 65536;
    case 7:
        return list3(value, cfg.arxd);
    case 8:
        return text_bytes(value, cfg.service);
    case 9:
        return text_bytes(value, cfg.entry);
    default:
        return only_number(value, &cfg.ring) && cfg.ring >= 64 && cfg.ring <= 1ull << 36;
    }
}

static bool configure(int argc, char **argv)
{
    bool hooks[N_HOOKS] = { 0 }, markers[N_MARKERS] = { 0 }, fields[N_FIELDS] = { 0 };
    bool operands[N_OPERANDS] = { 0 }, complete = true;
    uint32_t plain = 0;
    cfg.ring = RING_DEFAULT;
    for (int i = 0; i < argc; i++) {
        if (!parse(argv[i], hooks, markers, fields, operands, &plain)) {
            return false;
        }
    }
    for (int i = 0; i < N_HOOKS; i++) {
        complete &= hooks[i];
    }
    for (int i = 0; i < N_MARKERS; i++) {
        complete &= markers[i];
    }
    for (int i = 0; i < N_FIELDS; i++) {
        complete &= fields[i];
    }
    for (int i = 0; i < N_OPERANDS; i++) {
        complete &= operands[i];
    }
    return complete && (plain & 0x3ff) == 0x3ff; /* `ring` alone is optional */
}

/* Join nearby fields of each structure into few reads. */
static void plan_spans(void)
{
    for (int s = 0; s < N_STRUCTS; s++) {
        uint32_t last = 0;
        n_spans[s] = 0;
        for (;;) { /* the next field by offset; offsets within one structure never repeat */
            int next = -1;
            for (int f = 0; f < N_FIELDS; f++) {
                if (FIELDS[f].owner == s && cfg.offset[f] >= last &&
                    (next < 0 || cfg.offset[f] < cfg.offset[next])) {
                    next = f;
                }
            }
            if (next < 0) {
                break;
            }
            uint32_t at = cfg.offset[next], end = at + FIELDS[next].width;
            struct span *tail = n_spans[s] ? &spans[s][n_spans[s] - 1] : NULL;
            if (tail && at - (tail->offset + tail->length) <= SPAN_GAP) {
                tail->length = end - tail->offset;
            } else {
                spans[s][n_spans[s]].offset = at;
                spans[s][n_spans[s]++].length = end - at;
            }
            last = end;
        }
    }
}

static bool open_stream(void)
{
    struct { uint8_t magic[8]; uint32_t format, abi; uint8_t nonce[16], manifest[32], qemu[32]; }
        header = { "ARXTR01", 1, QEMU_PLUGIN_VERSION, { 0 }, { 0 }, { 0 } };
    sigset_t all, old;
    _Static_assert(sizeof header == 96, "header layout");
    memcpy(header.nonce, cfg.nonce, sizeof cfg.nonce);
    memcpy(header.manifest, cfg.manifest, sizeof cfg.manifest);
    memcpy(header.qemu, cfg.qemu, sizeof cfg.qemu);
    stream_fd = open(cfg.stream, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    stream_path = strdup(cfg.stream);
    ring = malloc(cfg.ring);
    reg_buf = g_byte_array_sized_new(64);
    mem_buf = g_byte_array_sized_new(8192);
    if (stream_fd < 0 || !stream_path || !ring || !reg_buf || !mem_buf) {
        return false;
    }
    write_all(&header, sizeof header);
    /* QEMU's signals belong to QEMU's threads. */
    sigfillset(&all);
    if (stream_failed || pthread_sigmask(SIG_SETMASK, &all, &old)) {
        return false;
    }
    writer_running = !pthread_create(&writer_thread, NULL, writer, NULL);
    pthread_sigmask(SIG_SETMASK, &old, NULL);
    return writer_running;
}

QEMU_PLUGIN_EXPORT int qemu_plugin_install(qemu_plugin_id_t id, const qemu_info_t *info, int argc,
                                           char **argv)
{
    if (!info->system_emulation || strcmp(info->target_name, "x86_64") ||
        info->system.smp_vcpus != 1 || info->system.max_vcpus != 1) {
        fprintf(stderr, "shipping trace: one x86_64 system vCPU required\n");
        return -1;
    }
    if (!configure(argc, argv)) {
        fprintf(stderr, "shipping trace: invalid arguments\n");
        return -1;
    }
    plan_spans();
    if (!open_stream()) {
        fprintf(stderr, "shipping trace: stream unavailable\n");
        return -1;
    }
    qemu_plugin_register_vcpu_init_cb(id, vcpu_init, NULL);
    qemu_plugin_register_vcpu_tb_trans_cb(id, translate, NULL);
    qemu_plugin_register_atexit_cb(id, finish, NULL);
    return 0;
}
