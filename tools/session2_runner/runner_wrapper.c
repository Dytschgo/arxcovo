/*
 * Session 2 scoped root runner wrapper (ADR 0093 amendment 2026-12-21).
 *
 * sudo executes this ELF by descriptor (fdexec=always) after matching its
 * sha256: pin, so no interpreter line is ever resolved by path. The wrapper:
 *   1. requires real and effective UID 0 and exactly one verb, "next" or "revoke";
 *   2. for "revoke", writes the revoke marker and unlinks the sudoers drop-in at
 *      once, before anything that could fail for lack of memory or space; for
 *      "next", requires the pinned boot and then an unexpired grant on both the
 *      wall clock and the monotonic clock (on failure it marks, unlinks and
 *      exits non-zero);
 *   3. opens the pinned Python runner and plan with O_NOFOLLOW, checks custody on
 *      the descriptors and compares their SHA-256 in constant time;
 *   4. executes python3 -I -B /proc/self/fd/<n> <verb> with a minimal environment.
 * Any integrity failure also marks and unlinks the drop-in (fail closed).
 *
 * Build only with build_runner.py, which writes runner_pins.h. Unverified on
 * real hardware.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "runner_pins.h"

#ifndef ARXCOVO_TEST_ALLOW_NONROOT
#define ARXCOVO_TEST_ALLOW_NONROOT 0
#endif

enum {
    EXIT_USAGE = 64,
    EXIT_NOT_ROOT = 65,
    EXIT_WRONG_BOOT = 66,
    EXIT_EXPIRED = 67,
    EXIT_INTEGRITY = 68,
    EXIT_EXEC = 69
};

#define MAX_PYTHON_BYTES (4L * 1024L * 1024L)
#define MAX_PLAN_BYTES (256L * 1024L)

/* ---- SHA-256 (FIPS 180-4), no external libraries ---- */

typedef struct {
    uint32_t state[8];
    uint64_t bits;
    uint8_t block[64];
    size_t used;
} sha256_ctx;

static const uint32_t K256[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u,
    0xab1c5ed5u, 0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu,
    0x9bdc06a7u, 0xc19bf174u, 0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu,
    0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau, 0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu,
    0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u, 0xa2bfe8a1u, 0xa81a664bu,
    0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u, 0x19a4c116u,
    0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u,
    0xc67178f2u};

static uint32_t ror32(uint32_t x, unsigned n) { return (x >> n) | (x << (32u - n)); }

static void sha256_compress(sha256_ctx *ctx, const uint8_t *p)
{
    uint32_t w[64];
    uint32_t a, b, c, d, e, f, g, h;
    unsigned i;

    for (i = 0; i < 16; i++) {
        w[i] = ((uint32_t)p[4 * i] << 24) | ((uint32_t)p[4 * i + 1] << 16) |
               ((uint32_t)p[4 * i + 2] << 8) | (uint32_t)p[4 * i + 3];
    }
    for (i = 16; i < 64; i++) {
        uint32_t s0 = ror32(w[i - 15], 7) ^ ror32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ror32(w[i - 2], 17) ^ ror32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = ctx->state[0];
    b = ctx->state[1];
    c = ctx->state[2];
    d = ctx->state[3];
    e = ctx->state[4];
    f = ctx->state[5];
    g = ctx->state[6];
    h = ctx->state[7];
    for (i = 0; i < 64; i++) {
        uint32_t s1 = ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = h + s1 + ch + K256[i] + w[i];
        uint32_t s0 = ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = s0 + maj;
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }
    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

static void sha256_init(sha256_ctx *ctx)
{
    static const uint32_t iv[8] = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                                   0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
    memcpy(ctx->state, iv, sizeof(iv));
    ctx->bits = 0;
    ctx->used = 0;
}

static void sha256_update(sha256_ctx *ctx, const uint8_t *data, size_t len)
{
    ctx->bits += (uint64_t)len * 8u;
    while (len > 0) {
        size_t take = 64 - ctx->used;
        if (take > len)
            take = len;
        memcpy(ctx->block + ctx->used, data, take);
        ctx->used += take;
        data += take;
        len -= take;
        if (ctx->used == 64) {
            sha256_compress(ctx, ctx->block);
            ctx->used = 0;
        }
    }
}

static void sha256_final(sha256_ctx *ctx, uint8_t out[32])
{
    uint64_t bits = ctx->bits;
    unsigned i;

    ctx->block[ctx->used++] = 0x80;
    if (ctx->used > 56) {
        memset(ctx->block + ctx->used, 0, 64 - ctx->used);
        sha256_compress(ctx, ctx->block);
        ctx->used = 0;
    }
    memset(ctx->block + ctx->used, 0, 56 - ctx->used);
    for (i = 0; i < 8; i++)
        ctx->block[56 + i] = (uint8_t)(bits >> (56 - 8 * i));
    sha256_compress(ctx, ctx->block);
    for (i = 0; i < 8; i++) {
        out[4 * i] = (uint8_t)(ctx->state[i] >> 24);
        out[4 * i + 1] = (uint8_t)(ctx->state[i] >> 16);
        out[4 * i + 2] = (uint8_t)(ctx->state[i] >> 8);
        out[4 * i + 3] = (uint8_t)ctx->state[i];
    }
}

/* ---- helpers ---- */

static void on_signal(int signum) { (void)signum; }

/* All messages together wait at most about two seconds: a caller that does not
 * read its pipe must not hold up the wrapper. The timer repeats, so one that
 * fires just before write() starts cannot leave it waiting. */
static void say(const char *msg)
{
    static int unread = 0;
    const struct itimerval on = {{0, 100000}, {2, 0}}, off = {{0, 0}, {0, 0}};
    struct sigaction action;
    ssize_t rc;
    memset(&action, 0, sizeof(action));
    action.sa_handler = on_signal; /* no SA_RESTART: write() returns EINTR */
    if (unread || sigaction(SIGALRM, &action, NULL) != 0 || setitimer(ITIMER_REAL, &on, NULL) != 0)
        return;
    rc = write(STDERR_FILENO, msg, strlen(msg));
    unread = rc < 0 && errno == EINTR;
    (void)setitimer(ITIMER_REAL, &off, NULL);
}

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    return -1;
}

static int parse_hex32(const char *hex, uint8_t out[32])
{
    size_t i;
    if (strlen(hex) != 64)
        return -1;
    for (i = 0; i < 32; i++) {
        int hi = hex_nibble(hex[2 * i]);
        int lo = hex_nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0)
            return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static int equal32_ct(const uint8_t *a, const uint8_t *b)
{
    volatile uint8_t diff = 0;
    size_t i;
    for (i = 0; i < 32; i++)
        diff = (uint8_t)(diff | (a[i] ^ b[i]));
    return diff == 0;
}

/* The runner's revoke marker, <STATE_DIR>/expired (Runner.marker_path). It is
 * written before the drop-in is unlinked, so a card that finishes in between
 * sees the removal as revoked rather than as an unexplained sudoers.d change.
 * A missing state directory is the only tolerated failure. */
#define MARKER_NAME "expired"

static int mark_revoked(void)
{
    int dfd, fd, ok = 1;
    struct stat st;
    dfd = open(STATE_DIR, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0)
        return errno == ENOENT;
    fd = openat(dfd, MARKER_NAME,
                O_WRONLY | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC, 0600);
    /* what Runner.marker_valid accepts: an entry someone else left does not count */
    if (fd < 0 || fsync(fd) != 0 || fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_uid != geteuid() || st.st_gid != getegid() || st.st_nlink != 1 || (st.st_mode & 07777) != 0600)
        ok = 0;
    if (fd >= 0)
        (void)close(fd);
    if (fsync(dfd) != 0)
        ok = 0;
    (void)close(dfd);
    return ok;
}

/* Mark, then remove the sudoers drop-in, then speak. ENOENT counts as success. */
static void revoke_grant(void)
{
    int marked = mark_revoked();
    int kept = unlink(SUDOERS_PATH) != 0 && errno != ENOENT;
    if (!marked)
        say("session2-runner: could not write the revoke marker\n");
    if (kept)
        say("session2-runner: could not unlink the sudoers drop-in\n");
    else
        say("session2-runner: sudoers drop-in removed\n");
}

static void ensure_std_fds(void)
{
    int fd;
    for (fd = 0; fd <= 2; fd++) {
        if (fcntl(fd, F_GETFD) == -1) {
            int null_fd = open("/dev/null", O_RDWR | O_NOCTTY);
            if (null_fd != fd)
                _exit(EXIT_EXEC);
        }
    }
}

static int boot_matches(void)
{
    char buf[64];
    ssize_t n;
    int fd = open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return 0;
    n = read(fd, buf, sizeof(buf) - 1);
    (void)close(fd);
    if (n <= 0)
        return 0;
    buf[n] = '\0';
    if (buf[n - 1] == '\n')
        buf[n - 1] = '\0';
    return strcmp(buf, PINNED_BOOT_ID) == 0;
}

/* Both clocks: setting the wall clock back gains no time. The monotonic value
 * means something only on the pinned boot, so call this after boot_matches(). */
static int unexpired(void)
{
    struct timespec wall, boot;
    if (clock_gettime(CLOCK_REALTIME, &wall) != 0 || clock_gettime(CLOCK_BOOTTIME, &boot) != 0)
        return 0;
    return (long long)wall.tv_sec <= (long long)EXPIRES_UTC_EPOCH &&
           (long long)boot.tv_sec <= (long long)EXPIRES_BOOTTIME_S;
}

static uid_t expected_uid(void)
{
#if ARXCOVO_TEST_ALLOW_NONROOT
    return geteuid();
#else
    return 0;
#endif
}

static gid_t expected_gid(void)
{
#if ARXCOVO_TEST_ALLOW_NONROOT
    return getegid();
#else
    return 0;
#endif
}

/* The directory holding a pinned file must be a root-owned directory that no
 * one else can write. */
static int parent_dir_ok(const char *path)
{
    char dir[PATH_MAX];
    struct stat st;
    const char *slash = strrchr(path, '/');
    size_t len;
    if (slash == NULL || slash == path)
        return 0;
    len = (size_t)(slash - path);
    if (len >= sizeof(dir))
        return 0;
    memcpy(dir, path, len);
    dir[len] = '\0';
    if (lstat(dir, &st) != 0 || !S_ISDIR(st.st_mode))
        return 0;
    return st.st_uid == expected_uid() && (st.st_mode & 022) == 0;
}

static int state_dir_ok(void)
{
    struct stat st;
    if (lstat(STATE_DIR, &st) != 0 || !S_ISDIR(st.st_mode))
        return 0;
    return st.st_uid == expected_uid() && (st.st_mode & 07777) == 0700;
}

/* Open, check custody on the descriptor, hash the descriptor and compare. */
static int open_pinned(const char *path, const char *pinned_hex, long max_bytes)
{
    uint8_t want[32], got[32];
    uint8_t buf[65536];
    sha256_ctx ctx;
    struct stat st;
    long total = 0;
    ssize_t n;
    int fd;

    if (parse_hex32(pinned_hex, want) != 0 || !parent_dir_ok(path))
        return -1;
    fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NOCTTY);
    if (fd < 0)
        return -1;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != expected_uid() ||
        st.st_gid != expected_gid() || (st.st_mode & 07777) != 0600 || st.st_nlink != 1 ||
        st.st_size <= 0 || st.st_size > max_bytes) {
        (void)close(fd);
        return -1;
    }
    sha256_init(&ctx);
    for (;;) {
        n = read(fd, buf, sizeof(buf));
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0) {
            (void)close(fd);
            return -1;
        }
        if (n == 0)
            break;
        total += (long)n;
        if (total > max_bytes) {
            (void)close(fd);
            return -1;
        }
        sha256_update(&ctx, buf, (size_t)n);
    }
    sha256_final(&ctx, got);
    if (total != (long)st.st_size || !equal32_ct(want, got) || lseek(fd, 0, SEEK_SET) != 0) {
        (void)close(fd);
        return -1;
    }
    return fd;
}

int main(int argc, char **argv)
{
    sigset_t none;
    char script[64], plan_env[64];
    char *child_argv[6];
    char *child_envp[4];
    int revoke, closed, py_fd, plan_fd;

    (void)sigemptyset(&none); /* a caller's blocked SIGALRM would unbound say() */
    (void)sigprocmask(SIG_SETMASK, &none, NULL);
    /* a caller that closed its pipe must not end a revoke half-way; unlike
     * SIG_IGN, a handler is reset by the exec */
    (void)signal(SIGPIPE, on_signal);
#if ARXCOVO_TEST_ALLOW_NONROOT
    say("ARXCOVO_TEST_ALLOW_NONROOT_ENABLED: test build, never install\n");
#else
    if (getuid() != 0 || geteuid() != 0) {
        say("session2-runner: must run as root through the pinned sudo rule\n");
        return EXIT_NOT_ROOT;
    }
#endif
    if (argc != 2 || argv[1] == NULL ||
        (strcmp(argv[1], "next") != 0 && strcmp(argv[1], "revoke") != 0)) {
        say("session2-runner: usage: session2-runner next|revoke\n");
        return EXIT_USAGE;
    }
    revoke = strcmp(argv[1], "revoke") == 0;
    umask(077);
    ensure_std_fds();
    closed = close_range(3, ~0U, 0) == 0; /* the runner gets no descriptor of the caller */
    if (revoke)
        revoke_grant(); /* the runner repeats this, then cleans up and records it */

    if (!closed) {
        revoke_grant();
        say("session2-runner: refuse close_range\n");
        return EXIT_EXEC;
    }
    if (!boot_matches() && !revoke) {
        revoke_grant();
        say("session2-runner: refuse wrong_boot\n");
        return EXIT_WRONG_BOOT;
    }
    if (!unexpired() && !revoke) {
        revoke_grant();
        say("session2-runner: refuse expired\n");
        return EXIT_EXPIRED;
    }
    if (!state_dir_ok()) {
        revoke_grant();
        say("session2-runner: refuse state_dir_custody\n");
        return EXIT_INTEGRITY;
    }
    py_fd = open_pinned(PYTHON_PATH, PINNED_PYTHON_SHA256, MAX_PYTHON_BYTES);
    plan_fd = py_fd < 0 ? -1 : open_pinned(PLAN_PATH, PINNED_PLAN_SHA256, MAX_PLAN_BYTES);
    if (py_fd < 0 || plan_fd < 0) {
        revoke_grant();
        say("session2-runner: refuse integrity\n");
        return EXIT_INTEGRITY;
    }
    if (fcntl(py_fd, F_SETFD, 0) != 0 || fcntl(plan_fd, F_SETFD, 0) != 0) {
        revoke_grant();
        return EXIT_EXEC;
    }
    if (snprintf(script, sizeof(script), "/proc/self/fd/%d", py_fd) >= (int)sizeof(script) ||
        snprintf(plan_env, sizeof(plan_env), "ARXCOVO_SESSION2_PLAN_FD=%d", plan_fd) >=
            (int)sizeof(plan_env)) {
        revoke_grant();
        return EXIT_EXEC;
    }
    child_argv[0] = (char *)"python3";
    child_argv[1] = (char *)"-I";
    child_argv[2] = (char *)"-B";
    child_argv[3] = script;
    child_argv[4] = revoke ? (char *)"revoke" : (char *)"next";
    child_argv[5] = NULL;
    child_envp[0] = (char *)"PATH=/usr/bin";
    child_envp[1] = (char *)"LC_ALL=C";
    child_envp[2] = plan_env;
    child_envp[3] = NULL;
    execve(PYTHON_EXE, child_argv, child_envp);
    revoke_grant();
    say("session2-runner: exec failed\n");
    return EXIT_EXEC;
}
