/*
 * A scripted stand-in for QEMU, linked with the real plugin source. `test_plugin.py` writes
 * the script on stdin; the plugin arguments follow `argv[0]`. One command per line:
 *
 *   I cpu               vCPU init callback          V addr...      print kid(addr)
 *   P page hex          map one 4 KiB page          U page         unmap it
 *   R index value       set a register              X index        make its read fail
 *   T vaddr hex...      translate one instruction per hex argument (last block wins)
 *   E cpu index...      execute instructions of the last block
 *   W                   wait for an empty ring      Q              run the exit callback
 *   F n errno           fail fsync call n           C              make close fail
 */
#define ARX_PLUGIN_TEST
#include "shipping_trace_plugin.c"
#undef fsync
#undef close

#define PAGES 65536
#define LINE (1 << 20)

struct qemu_plugin_insn {
    uint64_t vaddr;
    size_t size;
    uint8_t code[16];
    qemu_plugin_vcpu_udata_cb_t cb[4];
    void *data[4];
    int n;
};
struct qemu_plugin_tb { size_t n; struct qemu_plugin_insn insn[64]; };

static struct qemu_plugin_tb block;
static struct { uint64_t page; uint8_t *data; } pages[PAGES];
static uint64_t cpu_regs[N_REGS];
static bool cpu_fail[N_REGS], callback_reads_regs, installing;
static qemu_plugin_vcpu_udata_cb_t init_cb;
static qemu_plugin_vcpu_tb_trans_cb_t trans_cb;
static qemu_plugin_udata_cb_t exit_cb;

static uint64_t fsync_calls, fsync_failure;
static int fsync_errno;
static bool close_fails;

static int test_fsync(int fd)
{
    if (++fsync_calls == fsync_failure) {
        errno = fsync_errno;
        return -1;
    }
    return fsync(fd);
}

static int test_close(int fd)
{
    int result = close(fd);
    if (close_fails) {
        errno = EIO;
        return -1;
    }
    return result;
}

static void check(bool ok, const char *what)
{
    if (!ok) {
        fprintf(stderr, "mock: %s\n", what);
        exit(3);
    }
}

char *g_array_free(GArray *array, gboolean free_segment)
{
    check(free_segment, "leaked register list");
    free(array->data);
    free(array);
    return NULL;
}

GByteArray *g_byte_array_sized_new(guint reserved)
{
    (void)reserved;
    return calloc(1, sizeof(GByteArray));
}

GByteArray *g_byte_array_set_size(GByteArray *array, guint length)
{
    array->data = realloc(array->data, length + 1);
    check(array->data != NULL, "out of memory");
    array->len = length;
    return array;
}

void qemu_plugin_register_vcpu_init_cb(qemu_plugin_id_t id, qemu_plugin_vcpu_udata_cb_t cb, void *u)
{
    check(installing && id == 42 && !u, "init registration");
    init_cb = cb;
}

void qemu_plugin_register_vcpu_tb_trans_cb(qemu_plugin_id_t id, qemu_plugin_vcpu_tb_trans_cb_t cb,
                                           void *u)
{
    check(installing && id == 42 && !u, "translation registration");
    trans_cb = cb;
}

void qemu_plugin_register_atexit_cb(qemu_plugin_id_t id, qemu_plugin_udata_cb_t cb, void *u)
{
    check(installing && id == 42 && !u, "exit registration");
    exit_cb = cb;
}

void qemu_plugin_register_vcpu_insn_exec_cb(struct qemu_plugin_insn *insn,
                                            qemu_plugin_vcpu_udata_cb_t cb,
                                            enum qemu_plugin_cb_flags flags, void *data)
{
    check(flags == QEMU_PLUGIN_CB_R_REGS, "read-only register callback");
    check(insn->n < 4, "callbacks per instruction");
    insn->cb[insn->n] = cb;
    insn->data[insn->n++] = data;
}

size_t qemu_plugin_tb_n_insns(const struct qemu_plugin_tb *tb) { return tb->n; }
uint64_t qemu_plugin_tb_vaddr(const struct qemu_plugin_tb *tb) { return tb->insn[0].vaddr; }
size_t qemu_plugin_insn_size(const struct qemu_plugin_insn *insn) { return insn->size; }
uint64_t qemu_plugin_insn_vaddr(const struct qemu_plugin_insn *insn) { return insn->vaddr; }

struct qemu_plugin_insn *qemu_plugin_tb_get_insn(const struct qemu_plugin_tb *tb, size_t idx)
{
    return idx < tb->n ? (struct qemu_plugin_insn *)&tb->insn[idx] : NULL;
}

size_t qemu_plugin_insn_data(const struct qemu_plugin_insn *insn, void *dest, size_t len)
{
    len = len < insn->size ? len : insn->size;
    memcpy(dest, insn->code, len);
    return len;
}

/* QEMU 11.1.2 encodes a handle as (gdb_reg << 1) | readonly, so rax is NULL. */
GArray *qemu_plugin_get_registers(void)
{
    GArray *list = calloc(1, sizeof *list);
    qemu_plugin_reg_descriptor *d = calloc(N_REGS + 1, sizeof *d);
    check(list && d, "out of memory");
    for (int i = 0; i < N_REGS; i++) {
        d[i].name = REG_NAMES[i];
        d[i].is_readonly = i == IP;
        d[i].handle = (struct qemu_plugin_register *)(intptr_t)(i << 1 | d[i].is_readonly);
    }
    check(!d[AX].handle, "rax handle");
    d[N_REGS].name = "eflags";
    list->data = (char *)d;
    list->len = N_REGS + 1;
    return list;
}

bool qemu_plugin_read_register(struct qemu_plugin_register *handle, GByteArray *buf)
{
    int i = (int)((intptr_t)handle >> 1);
    if (!callback_reads_regs || i >= N_REGS || cpu_fail[i]) {
        return false;
    }
    guint old = buf->len;
    g_byte_array_set_size(buf, old + 8); /* appends, like QEMU */
    memcpy(buf->data + old, &cpu_regs[i], 8);
    return true;
}

static uint8_t **page_slot(uint64_t page, bool create)
{
    for (uint32_t i = (uint32_t)(page * 2654435761u) % PAGES;; i = (i + 1) % PAGES) {
        if (pages[i].data && pages[i].page == page) {
            return &pages[i].data;
        }
        if (!pages[i].data) {
            if (!create) {
                return NULL;
            }
            pages[i].page = page;
            pages[i].data = calloc(1, 4097);
            check(pages[i].data != NULL, "out of memory");
            return &pages[i].data;
        }
    }
}

bool qemu_plugin_read_memory_vaddr(uint64_t addr, GByteArray *data, size_t len)
{
    g_byte_array_set_size(data, (guint)len);
    for (size_t i = 0; i < len; i++) {
        uint8_t **page = page_slot((addr + i) >> 12, false);
        if (!page || (*page)[4096]) { /* the last byte marks an unmapped page */
            return false;
        }
        data->data[i] = (*page)[(addr + i) & 4095];
    }
    return len != 0;
}

static size_t unhex(const char *text, uint8_t *out, size_t limit)
{
    size_t n = strlen(text) / 2;
    check(n <= limit && strlen(text) % 2 == 0, "script hex");
    for (size_t i = 0; i < n; i++) {
        char pair[3] = { text[2 * i], text[2 * i + 1], 0 };
        out[i] = (uint8_t)strtoul(pair, NULL, 16);
    }
    return n;
}

int main(int argc, char **argv)
{
    qemu_info_t info = { .target_name = "x86_64", .version = { 7, 7 }, .system_emulation = true };
    char *line = malloc(LINE);
    info.system.smp_vcpus = info.system.max_vcpus = 1;
    if (argc > 1 && !strcmp(argv[1], "smp2")) {
        info.system.smp_vcpus = info.system.max_vcpus = 2;
        argv++;
        argc--;
    }
    check(line != NULL && qemu_plugin_version == 7, "start");
    installing = true;
    if (qemu_plugin_install(42, &info, argc - 1, argv + 1)) {
        return 1;
    }
    installing = false;
    check(init_cb && trans_cb && exit_cb, "callbacks");
    while (fgets(line, LINE, stdin)) {
        char *word = strtok(line, " \r\n"), *next;
        if (!word) {
            continue;
        }
#define NEXT() (next = strtok(NULL, " \r\n"))
#define HEX() (check(NEXT() != NULL, "script value"), strtoull(next, NULL, 16))
        uint64_t a;
        switch (*word) {
        case 'I':
            callback_reads_regs = true;
            init_cb((unsigned int)HEX(), NULL);
            break;
        case 'V':
            while (NEXT()) {
                printf("%u\n", kid(strtoull(next, NULL, 16)));
            }
            break;
        case 'P': {
            uint8_t *page = *page_slot(HEX(), true);
            check(NEXT() != NULL && unhex(next, page, 4096) == 4096, "script page");
            page[4096] = 0;
            break;
        }
        case 'U':
            (*page_slot(HEX(), true))[4096] = 1;
            break;
        case 'R':
            a = HEX();
            check(a < N_REGS, "script register");
            cpu_regs[a] = HEX();
            break;
        case 'X':
            a = HEX();
            check(a < N_REGS, "script register");
            cpu_fail[a] = true;
            break;
        case 'T':
            a = HEX();
            memset(&block, 0, sizeof block);
            while (NEXT()) {
                check(block.n < 64, "script block");
                struct qemu_plugin_insn *insn = &block.insn[block.n++];
                insn->vaddr = a;
                insn->size = unhex(next, insn->code, sizeof insn->code);
                a += insn->size;
            }
            callback_reads_regs = false;
            trans_cb(&block, NULL);
            break;
        case 'E': {
            unsigned int cpu = (unsigned int)HEX();
            callback_reads_regs = true;
            while (NEXT()) {
                a = strtoull(next, NULL, 16);
                check(a < block.n, "script instruction");
                for (int i = 0; i < block.insn[a].n; i++) {
                    block.insn[a].cb[i](cpu, block.insn[a].data[i]);
                }
            }
            break;
        }
        case 'W': {
            const struct timespec pause = { 0, 100000 };
            while (atomic_load(&ring_tail) != atomic_load(&ring_head)) {
                nanosleep(&pause, NULL);
            }
            break;
        }
        case 'F':
            fsync_failure = HEX();
            check(NEXT() != NULL, "script errno");
            fsync_errno = !strcmp(next, "EINTR") ? EINTR : EIO;
            break;
        case 'C':
            close_fails = true;
            break;
        case 'Q':
            exit_cb(NULL);
            break;
        default:
            check(false, "script command");
        }
    }
    free(line);
    return 0;
}
