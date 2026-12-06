/*
 * The app shield: native side of layers 1-6. Its one job is to measure and report raw facts;
 * it never decides, blocks or reacts (Layer 7) - the server does that.
 *
 *  Layer 1  JNI_OnLoad binds com.example.demo.n.N with RegisterNatives (no Java_ symbols to
 *           find), every string is encrypted (obf.h), the report sections run in an order that
 *           changes with every build (SHIELD_SEED).
 *  Layer 2  The same fact asked several independent ways (libc, raw syscalls, a second file
 *           API); the raw answers go to the server, which compares them. A hook has to fake
 *           every path consistently, including the Java ones measured in Shield.kt.
 *  Layer 3  Hook / instrumentation detection: Frida and Xposed traces in memory maps, thread
 *           names, ports, executable anonymous memory, libraries the linker does not know,
 *           patched libc prologues, a tracer.
 *  Layer 4  Two guard threads re-hash this library's code at random intervals and watch each
 *           other; tamper counters are kept masked in memory and reported.
 *  Layer 5  Proof of code: the server picks regions of this library's code (from the nonce);
 *           the app hashes the bytes it is actually executing. Only an unmodified library, or
 *           an attacker who keeps an exact copy of it and redirects the reads, can answer.
 *  Layer 6  Kernel: KernelSU prctl probe, kernel strings, mount table anomalies, SELinux context.
 */
#include "core.h"
#include "obf.h"
#include "sha256.h"
#include "sys.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <dlfcn.h>
#include <elf.h>
#include <link.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/uio.h>
#include <sys/utsname.h>
#include <time.h>

#define NOINLINE __attribute__((noinline))

/* ======================= this library's own image ======================= */

typedef struct {
    uintptr_t base;
    uintptr_t text;     /* start of the executable PT_LOAD segment in memory */
    size_t text_len;    /* its p_filesz: the same bytes sit at p_offset in the .so file */
    uint8_t build_id[32];
    size_t build_id_len;
    uint8_t hash0[32];  /* SHA-256 of the text segment taken at load (Layer 4 baseline) */
    long load_diff;     /* text vs file at load: catches a library patched before JNI_OnLoad */
    int ok;
} self_image_t;

static self_image_t g_self;

static NOINLINE void anchor(void) { __asm__ volatile(""); }

static int find_self_cb(struct dl_phdr_info *info, size_t, void *) {
    uintptr_t me = (uintptr_t) &anchor;
    for (int i = 0; i < info->dlpi_phnum; i++) {
        const ElfW(Phdr) *p = &info->dlpi_phdr[i];
        if (p->p_type != PT_LOAD || !(p->p_flags & PF_X)) continue;
        uintptr_t start = info->dlpi_addr + p->p_vaddr;
        if (me < start || me >= start + p->p_memsz) continue;
        g_self.base = info->dlpi_addr;
        g_self.text = start;
        g_self.text_len = p->p_filesz;
        for (int j = 0; j < info->dlpi_phnum; j++) {
            const ElfW(Phdr) *n = &info->dlpi_phdr[j];
            if (n->p_type != PT_NOTE) continue;
            const uint8_t *q = (const uint8_t *) (info->dlpi_addr + n->p_vaddr);
            const uint8_t *e = q + n->p_memsz;
            while (q + 12 <= e) {
                uint32_t namesz = *(const uint32_t *) q, descsz = *(const uint32_t *) (q + 4),
                         type = *(const uint32_t *) (q + 8);
                const uint8_t *desc = q + 12 + ((namesz + 3) & ~3u);
                if (type == NT_GNU_BUILD_ID && namesz == 4 && descsz <= sizeof g_self.build_id) {
                    memcpy(g_self.build_id, desc, descsz);
                    g_self.build_id_len = descsz;
                }
                q = desc + ((descsz + 3) & ~3u);
            }
        }
        g_self.ok = 1;
        return 1;
    }
    return 0;
}

static void hash_text(uint8_t out[32]) {
    sha256_ctx c;
    sha256_init(&c);
    sha256_update(&c, (const void *) g_self.text, g_self.text_len);
    sha256_final(&c, out);
}

static void hex(sb_t *s, const uint8_t *b, size_t n) {
    for (size_t i = 0; i < n; i++) sb_add(s, "%02x", b[i]);
}

/* ======================= Layer 4: guard threads ======================= */

/* Counters are stored XOR a random mask so a memory scan for small integers does not find them. */
typedef struct {
    volatile uint32_t runs, text_bad, peer_bad, stalled, traced, beat;
} guard_t;

static guard_t g_guard[2];
static uint32_t g_mask;
static uint8_t g_peer_snap[2][64];  /* first bytes of each guard function, taken at load */
static void *g_guard_fn[2];

static inline uint32_t gget(volatile uint32_t *v) { return *v ^ g_mask; }
static inline void ginc(volatile uint32_t *v) { *v = ((*v ^ g_mask) + 1) ^ g_mask; }

static int tracer_pid(void) {
    char buf[2048];
    if (svc_slurp(OBF("/proc/self/status"), buf, sizeof buf) <= 0) return -1;
    char *p = strstr(buf, OBF("TracerPid:"));
    return p ? atoi(p + 10) : -1;
}

static uint32_t rnd(void) { return arc4random(); }

template <int ID>
static NOINLINE void *guard_loop(void *) {
    const int peer = 1 - ID;
    uint32_t last_peer_beat = gget(&g_guard[peer].beat);
    int same = 0;
    for (;;) {
        /* random 1.5 - 6 s, so an attacker cannot time a patch-and-restore between runs */
        struct timespec ts = {0, 0};
        uint32_t ms = 1500 + rnd() % 4500;
        ts.tv_sec = ms / 1000;
        ts.tv_nsec = (long) (ms % 1000) * 1000000L;
        nanosleep(&ts, NULL);

        ginc(&g_guard[ID].beat);
        ginc(&g_guard[ID].runs);
        if (g_self.ok) {
            uint8_t h[32];
            hash_text(h);
            if (memcmp(h, g_self.hash0, 32) != 0) ginc(&g_guard[ID].text_bad);
        }
        if (memcmp(g_guard_fn[peer], g_peer_snap[peer], sizeof g_peer_snap[peer]) != 0) ginc(&g_guard[ID].peer_bad);
        uint32_t pb = gget(&g_guard[peer].beat);
        if (pb == last_peer_beat) {
            if (++same >= 3) { ginc(&g_guard[ID].stalled); same = 0; }  /* peer thread stopped or frozen */
        } else {
            same = 0;
        }
        last_peer_beat = pb;
        if (tracer_pid() > 0) ginc(&g_guard[ID].traced);
    }
    return NULL;
}

static void start_guards(void) {
    g_mask = rnd() | 1u;
    memset((void *) g_guard, 0, sizeof g_guard);
    for (int i = 0; i < 2; i++) {
        volatile uint32_t *f = (volatile uint32_t *) &g_guard[i];
        for (size_t k = 0; k < sizeof(guard_t) / 4; k++) f[k] = g_mask;  /* every counter = 0 */
    }
    g_guard_fn[0] = (void *) &guard_loop<0>;
    g_guard_fn[1] = (void *) &guard_loop<1>;
    for (int i = 0; i < 2; i++) memcpy(g_peer_snap[i], g_guard_fn[i], sizeof g_peer_snap[i]);
    pthread_t t;
    pthread_attr_t a;
    pthread_attr_init(&a);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    pthread_create(&t, &a, &guard_loop<0>, NULL);
    pthread_create(&t, &a, &guard_loop<1>, NULL);
    pthread_attr_destroy(&a);
}

static void sec_guard(sb_t *s) {
    uint8_t h[32];
    int now_bad = 0;
    if (g_self.ok) { hash_text(h); now_bad = memcmp(h, g_self.hash0, 32) != 0; }
    sb_add(s, "\"guard\":{\"runs\":[%u,%u],\"text_bad\":%u,\"peer_bad\":%u,\"stalled\":%u,\"traced\":%u,"
              "\"text_bad_now\":%d,\"load_diff\":%ld}",
           gget(&g_guard[0].runs), gget(&g_guard[1].runs),
           gget(&g_guard[0].text_bad) + gget(&g_guard[1].text_bad),
           gget(&g_guard[0].peer_bad) + gget(&g_guard[1].peer_bad),
           gget(&g_guard[0].stalled) + gget(&g_guard[1].stalled),
           gget(&g_guard[0].traced) + gget(&g_guard[1].traced), now_bad, g_self.load_diff);
}

/* ======================= Layer 2: independent check paths ======================= */

/* One char per path: '1' found, '0' ENOENT, 'a' EACCES / EPERM, 'e' other error. */
static char code_of(long rc, int err) {
    if (rc >= 0) return '1';
    if (err == ENOENT || err == ENOTDIR) return '0';
    if (err == EACCES || err == EPERM) return 'a';
    return 'e';
}

static uint32_t fnv1a(const char *p, size_t n) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; i++) { h ^= (uint8_t) p[i]; h *= 16777619u; }
    return h;
}

static int count_lines(const char *p) {
    int n = 0;
    for (; *p; p++) if (*p == '\n') n++;
    return n;
}

static void sec_paths(sb_t *s) {
    auto list = OBF("/system/bin/su|/system/xbin/su|/sbin/su|/su/bin/su|/data/local/su|/data/local/xbin/su|"
                    "/data/local/bin/su|/system/sbin/su|/vendor/bin/su|/debug_ramdisk/su|/system/bin/magisk|"
                    "/data/adb/magisk|/data/adb/ksu|/data/adb/ap|/data/adb/modules|/data/adb/lspd|"
                    "/system/app/Superuser.apk|/system/etc/init/magisk.rc|/dev/zygisk|/data/local/tmp/frida-server");
    const char *p[32];
    int n = obf_split(list.m(), p, 32);
    char m_access[33], m_svc_access[33], m_svc_open[33], m_stat[33], m_svc_stat[33], m_svc_statx[33];
    for (int i = 0; i < n; i++) {
        errno = 0;
        long r = access(p[i], F_OK);
        m_access[i] = code_of(r, errno);
        r = svc_faccessat(p[i]);
        m_svc_access[i] = code_of(r, (int) -r);
        r = svc_open(p[i], O_PATH);
        if (r >= 0) svc_close((int) r);
        m_svc_open[i] = code_of(r, (int) -r);
        struct stat st;
        errno = 0;
        r = stat(p[i], &st);
        m_stat[i] = code_of(r, errno);
        r = sys4(__NR_newfstatat, AT_FDCWD, (long) p[i], (long) &st, 0);
        m_svc_stat[i] = code_of(r, (int) -r);
        /* statx: a newer syscall that hiders patching only the classic stat family miss */
        alignas(8) unsigned char stx[256];
        r = sys6(__NR_statx, AT_FDCWD, (long) p[i], 0, 0x7ff /* STATX_BASIC_STATS */, (long) stx, 0);
        m_svc_statx[i] = code_of(r, (int) -r);
    }
    m_access[n] = m_svc_access[n] = m_svc_open[n] = m_stat[n] = m_svc_stat[n] = m_svc_statx[n] = 0;
    sb_add(s, "\"paths\":{\"n\":%d,\"access\":\"%s\",\"svc_faccessat\":\"%s\",\"svc_openat\":\"%s\","
              "\"stat\":\"%s\",\"svc_fstatat\":\"%s\",\"svc_statx\":\"%s\"}",
           n, m_access, m_svc_access, m_svc_open, m_stat, m_svc_stat, m_svc_statx);
}

/* The mount table read through raw syscalls and through stdio: a hook that hides Magisk / KSU
 * mounts from fopen/read shows up as two different tables. Kotlin adds a third (Java) read. */
static void sec_mounts(sb_t *s) {
    const size_t cap = 512 * 1024;
    char *buf = (char *) malloc(cap);
    if (!buf) return;
    auto path = OBF("/proc/self/mounts");
    long n1 = svc_slurp(path, buf, cap);
    uint32_t h1 = n1 > 0 ? fnv1a(buf, (size_t) n1) : 0;
    int l1 = n1 > 0 ? count_lines(buf) : -1;

    size_t n2 = 0;
    FILE *f = fopen(path, "re");
    if (f) {
        size_t r;
        while (n2 + 1 < cap && (r = fread(buf + n2, 1, cap - 1 - n2, f)) > 0) n2 += r;
        fclose(f);
    }
    buf[n2] = 0;
    uint32_t h2 = f ? fnv1a(buf, n2) : 0;
    int l2 = f ? count_lines(buf) : -1;
    free(buf);
    sb_add(s, "\"mounts\":{\"svc\":{\"lines\":%d,\"hash\":%u},\"stdio\":{\"lines\":%d,\"hash\":%u}}", l1, h1, l2, h2);
}

/* Kernel identity three ways: libc uname, raw uname, /proc/version (Kotlin adds os.version). */
static void sec_kernel_id(sb_t *s) {
    struct utsname a, b;
    memset(&a, 0, sizeof a);
    memset(&b, 0, sizeof b);
    int ra = uname(&a);
    long rb = sys4(__NR_uname, (long) &b, 0, 0, 0);
    char pv[512];
    long rv = svc_slurp(OBF("/proc/version"), pv, sizeof pv);
    if (rv > 0) pv[strcspn(pv, "\n")] = 0;
    sb_add(s, "\"kernel_id\":{\"uname\":");
    sb_str(s, ra == 0 ? a.release : "");
    sb_add(s, ",\"svc_uname\":");
    sb_str(s, rb == 0 ? b.release : "");
    sb_add(s, ",\"uname_version\":");
    sb_str(s, ra == 0 ? a.version : "");
    sb_add(s, ",\"svc_uname_version\":");
    sb_str(s, rb == 0 ? b.version : "");
    sb_add(s, ",\"proc_version\":");
    sb_str(s, rv > 0 ? pv : "");
    sb_add(s, "}");
}

/* ======================= Layer 3: hooks and instrumentation ======================= */

typedef struct {
    uintptr_t start, end;
    char perms[5];
    char path[256];
} map_line_t;

static int parse_map_line(const char *line, map_line_t *m) {
    unsigned long a, b;
    unsigned long long off;
    int pos = 0;
    memset(m, 0, sizeof *m);
    if (sscanf(line, "%lx-%lx %4s %llx %*s %*s %n", &a, &b, m->perms, &off, &pos) < 4) return 0;
    m->start = a;
    m->end = b;
    const char *p = line + pos;
    size_t l = strcspn(p, "\n");
    if (l >= sizeof m->path) l = sizeof m->path - 1;
    memcpy(m->path, p, l);
    m->path[l] = 0;
    return 1;
}

static const char *base_name(const char *p) {
    const char *b = strrchr(p, '/');
    return b ? b + 1 : p;
}

#define DL_MAX 2048
typedef struct { char (*names)[80]; int n; } dl_names_t;   /* a process maps several hundred libraries */

static int dl_cb(struct dl_phdr_info *info, size_t, void *data) {
    dl_names_t *d = (dl_names_t *) data;
    if (info->dlpi_name && info->dlpi_name[0] && d->n < DL_MAX) {
        strncpy(d->names[d->n], base_name(info->dlpi_name), sizeof d->names[0] - 1);
        d->names[d->n][sizeof d->names[0] - 1] = 0;
        d->n++;
    }
    return 0;
}

/* Every 4 KB page of a library's executable segment in memory vs the same bytes in its file,
 * read through raw syscalls. Catches inline hooks wherever they are (Frida Interceptor, Dobby,
 * ShadowHook...), whatever the hooking tool calls its threads or files. The mapped file's
 * device + inode must also match the file opened by path, or the path was redirected. */
typedef struct { const char *want[6]; int nwant; sb_t *s; int written; } libscan_t;

static int maps_inode(uintptr_t addr, unsigned long *dev_major, unsigned long *dev_minor, unsigned long *ino) {
    FILE *f = fopen(OBF("/proc/self/maps"), "re");
    if (!f) return 0;
    char line[1024];
    int ok = 0;
    while (fgets(line, sizeof line, f)) {
        unsigned long a, b, off, maj, min, in;
        if (sscanf(line, "%lx-%lx %*s %lx %lx:%lx %lu", &a, &b, &off, &maj, &min, &in) == 6 && addr >= a && addr < b) {
            *dev_major = maj; *dev_minor = min; *ino = in; ok = 1;
            break;
        }
    }
    fclose(f);
    return ok;
}

static int libscan_cb(struct dl_phdr_info *info, size_t, void *data) {
    libscan_t *ls = (libscan_t *) data;
    if (!info->dlpi_name || info->dlpi_name[0] != '/') return 0;
    const char *b = strrchr(info->dlpi_name, '/');
    b = b ? b + 1 : info->dlpi_name;
    int match = 0;
    for (int i = 0; i < ls->nwant && !match; i++) match = !strcmp(b, ls->want[i]);
    if (!match) return 0;
    for (int i = 0; i < info->dlpi_phnum; i++) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        if (ph->p_type != PT_LOAD || !(ph->p_flags & PF_X)) continue;
        const uint8_t *mem = (const uint8_t *) (info->dlpi_addr + ph->p_vaddr);
        size_t len = ph->p_filesz;
        int fd = svc_open(info->dlpi_name, O_RDONLY);
        long pages = -1, diff = -1;
        int inode_ok = -1;
        if (fd >= 0) {
            struct stat st;
            unsigned long maj, min, ino;
            if (sys4(__NR_fstat, fd, (long) &st, 0, 0) == 0 && maps_inode((uintptr_t) mem, &maj, &min, &ino))
                inode_ok = st.st_ino == ino && major(st.st_dev) == maj && minor(st.st_dev) == min;
            uint8_t *buf = (uint8_t *) malloc(65536);
            if (buf) {
                pages = 0; diff = 0;
                for (size_t off = 0; off < len; off += 65536) {
                    size_t want = len - off < 65536 ? len - off : 65536;
                    long got = sys4(__NR_pread64, fd, (long) buf, (long) want, (long) (ph->p_offset + off));
                    if (got != (long) want) { diff = -1; break; }
                    for (size_t pg = 0; pg < want; pg += 4096) {
                        size_t n = want - pg < 4096 ? want - pg : 4096;
                        pages++;
                        if (memcmp(mem + off + pg, buf + pg, n) != 0) diff++;
                    }
                }
                free(buf);
            }
            svc_close(fd);
        }
        sb_add(ls->s, "%s", ls->written++ ? "," : "");
        sb_str(ls->s, b);
        sb_add(ls->s, ":{\"pages\":%ld,\"diff\":%ld,\"inode_ok\":%s}", pages, diff,
               inode_ok < 0 ? "null" : inode_ok ? "true" : "false");
        break;
    }
    return 0;
}

/* Safe read of our own memory: a page that faults returns an error instead of crashing. */
static long self_read(uintptr_t addr, void *buf, size_t n) {
    struct iovec local = {buf, n}, remote = {(void *) addr, n};
    return sys6(__NR_process_vm_readv, sys4(__NR_getpid, 0, 0, 0, 0), (long) &local, 1, (long) &remote, 1, 0);
}

static int has_token(const char *line, const char **tok, int ntok) {
    for (int i = 0; i < ntok; i++) if (strcasestr(line, tok[i])) return i;
    return -1;
}

static void sec_hooks(sb_t *s) {
    auto toks_s = OBF("frida|gadget|gum-js|linjector|xposed|lspd|lsposed|edxp|riru|zygisk|substrate|"
                      "magisk|/data/local/tmp|libsandhook|libpine|dobby|whale");
    const char *tok[24];
    int ntok = obf_split(toks_s.m(), tok, 24);

    const size_t cap = 4 * 1024 * 1024;
    char *maps = (char *) malloc(cap);
    if (!maps) return;
    long n = svc_slurp(OBF("/proc/self/maps"), maps, cap);
    if (n < 0) n = 0;

    /* 1. map lines: suspicious names, writable+executable pages, executable anonymous pages */
    int tok_hits = 0, rwx = 0, anon_x = 0, maps_lines = 0;
    char hit_names[4][64];
    int n_hit_names = 0;
    dl_names_t dl;
    dl.n = 0;
    dl.names = (char (*)[80]) calloc(DL_MAX, sizeof *dl.names);
    if (dl.names) dl_iterate_phdr(dl_cb, &dl);
    int unknown_so = 0;
    char unknown_names[4][64];
    int n_unknown = 0;
    auto jit = OBF("jit-");
    auto dot_so = OBF(".so");
    auto memfd = OBF("/memfd:");
    auto anon = OBF("[anon:");

    /* signature scan of executable anonymous / memfd memory */
    auto sigs_s = OBF("frida:rpc|gum-js-loop|GumInvocationListener|FridaScriptEngine|LIBFRIDA|frida-agent");
    const char *sig[8];
    int nsig = obf_split(sigs_s.m(), sig, 8);
    int sig_hits = 0;
    size_t scanned = 0;
    const size_t chunk = 64 * 1024;
    char *cbuf = (char *) malloc(chunk + 64);

    for (char *line = maps; line && *line;) {
        char *next = strchr(line, '\n');
        if (next) *next = 0;
        map_line_t m;
        if (parse_map_line(line, &m)) {
            maps_lines++;
            int t = has_token(m.path, tok, ntok);
            if (t >= 0) {
                tok_hits++;
                if (n_hit_names < 4) snprintf(hit_names[n_hit_names++], 64, "%s", base_name(m.path));
            }
            int x = m.perms[2] == 'x';
            if (x && m.perms[1] == 'w') rwx++;
            int anonymous = !m.path[0] || !strncmp(m.path, anon, 6) || !strncmp(m.path, memfd, 7);
            if (x && anonymous) {
                /* ART's JIT cache is normal executable anonymous memory, so it is not counted -
                 * but it is still scanned: hooking agents name their own memory "jit-cache". */
                if (!strstr(m.path, jit)) anon_x++;
                /* scan up to 32 MB per region, 128 MB in total */
                if (cbuf && m.perms[0] == 'r') {
                    size_t len = m.end - m.start;
                    if (len > 32u * 1024 * 1024) len = 32u * 1024 * 1024;
                    for (size_t off = 0; off < len && scanned < 128u * 1024 * 1024; off += chunk) {
                        size_t want = len - off < chunk + 64 ? len - off : chunk + 64;
                        long got = self_read(m.start + off, cbuf, want);
                        if (got <= 0) break;
                        scanned += (size_t) got;
                        for (int k = 0; k < nsig; k++)
                            if (memmem(cbuf, (size_t) got, sig[k], strlen(sig[k]))) { sig_hits++; break; }
                    }
                }
            }
            /* an executable .so the dynamic linker does not know was mapped by a custom loader */
            if (x && dl.names && m.path[0] == '/' && strstr(m.path, dot_so)) {
                const char *b = base_name(m.path);
                int known = 0;
                for (int i = 0; i < dl.n && !known; i++) known = !strcmp(dl.names[i], b);
                if (!known) {
                    unknown_so++;
                    if (n_unknown < 4) snprintf(unknown_names[n_unknown++], 64, "%s", b);
                }
            }
        }
        line = next ? next + 1 : NULL;
    }
    free(cbuf);
    free(dl.names);

    /* the same file through stdio: a read hook that filters maps leaves fewer lines there */
    int stdio_lines = 0;
    FILE *f = fopen(OBF("/proc/self/maps"), "re");
    if (f) {
        char l[1024];
        while (fgets(l, sizeof l, f)) stdio_lines++;
        fclose(f);
    }
    free(maps);

    sb_add(s, "\"hooks\":{\"maps_tokens\":%d,\"maps_names\":[", tok_hits);
    for (int i = 0; i < n_hit_names; i++) { if (i) sb_add(s, ","); sb_str(s, hit_names[i]); }
    sb_add(s, "],\"rwx\":%d,\"anon_exec\":%d,\"sig_hits\":%d,\"scanned_kb\":%zu,\"unknown_so\":%d,\"unknown_names\":[",
           rwx, anon_x, sig_hits, scanned / 1024, unknown_so);
    for (int i = 0; i < n_unknown; i++) { if (i) sb_add(s, ","); sb_str(s, unknown_names[i]); }
    sb_add(s, "],\"maps_lines_svc\":%d,\"maps_lines_stdio\":%d,\"dl_count\":%d,", maps_lines, stdio_lines, dl.n);

    /* 2. thread names: Frida's agent runs named threads inside the app */
    auto ttoks_s = OBF("gum-js-loop|gmain|gdbus|pool-frida|frida|linjector|pool-spawner");
    const char *ttok[8];
    int nttok = obf_split(ttoks_s.m(), ttok, 8);
    int threads = 0, bad_threads = 0;
    char tdir[64];
    int dfd = svc_open(OBF("/proc/self/task"), O_RDONLY | O_DIRECTORY);
    if (dfd >= 0) {
        char dbuf[4096];
        long nr;
        while ((nr = sys4(__NR_getdents64, dfd, (long) dbuf, sizeof dbuf, 0)) > 0) {
            for (long off = 0; off < nr;) {
                struct linux_dirent64 { uint64_t ino; int64_t off; unsigned short reclen; unsigned char type; char name[]; };
                auto *d = (struct linux_dirent64 *) (dbuf + off);
                off += d->reclen;
                if (d->name[0] < '0' || d->name[0] > '9') continue;
                threads++;
                snprintf(tdir, sizeof tdir, OBF("/proc/self/task/%s/comm"), d->name);
                char comm[64];
                if (svc_slurp(tdir, comm, sizeof comm) > 0) {
                    comm[strcspn(comm, "\n")] = 0;
                    for (int k = 0; k < nttok; k++)
                        if (!strncmp(comm, ttok[k], strlen(ttok[k]))) { bad_threads++; break; }
                }
            }
        }
        svc_close(dfd);
    }
    sb_add(s, "\"threads\":%d,\"bad_threads\":%d,", threads, bad_threads);

    /* 3. Frida server's default ports on loopback */
    int open_ports = 0;
    const uint16_t ports[2] = {27042, 27043};
    for (int i = 0; i < 2; i++) {
        int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0) continue;
        struct sockaddr_in a;
        memset(&a, 0, sizeof a);
        a.sin_family = AF_INET;
        a.sin_port = htons(ports[i]);
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (connect(fd, (struct sockaddr *) &a, sizeof a) == 0) open_ports++;
        close(fd);
    }
    sb_add(s, "\"lo_ports\":%d,", open_ports);

    /* 4. more libc entry points vs their file (inline hooks), beyond the catalogue's nine */
    auto fn_s = OBF("openat|__openat|readlinkat|connect|fgets|strstr|kill|pthread_create|dl_iterate_phdr|"
                    "__system_property_get|android_dlopen_ext|getdents64|fstatat|faccessat|uname|read");
    const char *fns[20];
    int nfn = obf_split(fn_s.m(), fns, 20);
    void *libc = dlopen(OBF("libc.so"), RTLD_NOW | RTLD_NOLOAD);
    int patched = 0, checked = 0;
    sb_add(s, "\"patched\":[");
    for (int i = 0; i < nfn; i++) {
        void *fn = libc ? dlsym(libc, fns[i]) : NULL;
        if (!fn) fn = dlsym(RTLD_DEFAULT, fns[i]);
        if (!fn) continue;
        long d = diff_with_file((uintptr_t) fn, 16);
        if (d < 0) continue;
        checked++;
        if (d > 0) { if (patched++) sb_add(s, ","); sb_str(s, fns[i]); }
    }
    if (libc) dlclose(libc);
    sb_add(s, "],\"prologues_checked\":%d,", checked);

    /* 5. our own JNI entry points vs our file (Frida Interceptor patches the function start) */
    long self_entry = 0;
    void *own[3] = {(void *) &tp_report, (void *) &sec_hooks, (void *) &sec_paths};
    for (int i = 0; i < 3; i++) {
        long d = diff_with_file((uintptr_t) own[i], 16);
        if (d > 0) self_entry += d;
    }
    sb_add(s, "\"self_entry_diff\":%ld,", self_entry);

    /* 5b. whole executable segments of the libraries hooks target */
    auto libs_s = OBF("libc.so|libart.so|libdl.so|libm.so|liblog.so|libbinder.so");
    libscan_t ls;
    ls.nwant = obf_split(libs_s.m(), ls.want, 6);
    ls.s = s;
    ls.written = 0;
    sb_add(s, "\"lib_pages\":{");
    dl_iterate_phdr(libscan_cb, &ls);
    sb_add(s, "},");

    /* 6. a debugger / tracer attached (ptrace-based tools, Frida in some modes) */
    sb_add(s, "\"tracer_pid\":%d}", tracer_pid());
}

/* ======================= Layer 6: kernel ======================= */

static void sec_kernel(sb_t *s) {
    /* KernelSU answers prctl(0xDEADBEEF, CMD_GET_VERSION) by writing 0xDEADBEEF into arg5. */
    int32_t ver = 0;
    uint32_t reply = 0;
    long rc = sys6(__NR_prctl, (long) 0xDEADBEEF, 2, (long) &ver, 0, (long) &reply, 0);
    sb_add(s, "\"kernel\":{\"ksu_prctl_rc\":%ld,\"ksu_reply\":%u,\"ksu_version\":%d,", rc, reply, ver);

    /* Current KernelSU hands its driver out through reboot() with magic numbers - but Android's
     * app seccomp filter kills any app that calls reboot() (SIGSYS), so that interface cannot be
     * probed from an app process. What an app can see is a driver descriptor already open in it. */
    /* KernelSU driver descriptors already open in this process ([ksu_driver], [ksu_fdwrapper]) */
    int ksu_fds = 0;
    auto fd_dir = OBF("/proc/self/fd");
    auto ksu_tag = OBF("[ksu_");
    int dfd = svc_open(fd_dir, O_RDONLY | O_DIRECTORY);
    if (dfd >= 0) {
        char dbuf[4096];
        long nr;
        while ((nr = sys4(__NR_getdents64, dfd, (long) dbuf, sizeof dbuf, 0)) > 0) {
            for (long off = 0; off < nr;) {
                struct ld64 { uint64_t ino; int64_t off; unsigned short reclen; unsigned char type; char name[]; };
                auto *d = (struct ld64 *) (dbuf + off);
                off += d->reclen;
                if (d->name[0] < '0' || d->name[0] > '9') continue;
                char link[256];
                long l = sys4(__NR_readlinkat, dfd, (long) d->name, (long) link, sizeof link - 1);
                if (l > 0) { link[l] = 0; if (strstr(link, ksu_tag)) ksu_fds++; }
            }
        }
        svc_close(dfd);
    }
    sb_add(s, "\"ksu_fds\":%d,", ksu_fds);

    /* mount table anomalies in mountinfo: module overlays and root tools' tmpfs / sources */
    const size_t cap = 512 * 1024;
    char *buf = (char *) malloc(cap);
    int overlay_sys = 0, tool_src = 0, tmpfs_sys = 0, lines = 0;
    if (buf && svc_slurp(OBF("/proc/self/mountinfo"), buf, cap) > 0) {
        auto ov = OBF("overlay");
        auto tmpfs = OBF("tmpfs");
        auto sys_s = OBF("/system|/vendor|/product|/system_ext|/odm");
        const char *sysd[6];
        int nsys = obf_split(sys_s.m(), sysd, 6);
        auto src_s = OBF("magisk|KSU|APatch|worker|/debug_ramdisk|/data/adb|zygisk");
        const char *src[8];
        int nsrc = obf_split(src_s.m(), src, 8);
        for (char *line = buf; line && *line;) {
            char *next = strchr(line, '\n');
            if (next) *next = 0;
            lines++;
            /* mountinfo: id parent maj:min root mountpoint opts ... - fstype source superopts */
            char mp[256] = {0}, fstype[64] = {0}, source[256] = {0};
            char *dash = strstr(line, " - ");
            if (sscanf(line, "%*s %*s %*s %*s %255s", mp) == 1 && dash &&
                sscanf(dash + 3, "%63s %255s", fstype, source) >= 1) {
                int on_sys = 0;
                for (int i = 0; i < nsys && !on_sys; i++) {
                    size_t l = strlen(sysd[i]);
                    on_sys = !strncmp(mp, sysd[i], l) && (mp[l] == 0 || mp[l] == '/');
                }
                if (on_sys && !strcmp(fstype, ov)) overlay_sys++;
                if (on_sys && !strcmp(fstype, tmpfs)) tmpfs_sys++;
                for (int i = 0; i < nsrc; i++) if (strstr(source, src[i]) || strstr(mp, src[i])) { tool_src++; break; }
            }
            line = next ? next + 1 : NULL;
        }
    }
    free(buf);
    sb_add(s, "\"mountinfo_lines\":%d,\"overlay_on_system\":%d,\"tmpfs_on_system\":%d,\"root_tool_mounts\":%d,",
           lines, overlay_sys, tmpfs_sys, tool_src);

    /* our SELinux domain: a normal app is u:r:untrusted_app...; root shells and some hiding
     * modules change or expose it */
    char ctx[128];
    long r = svc_slurp(OBF("/proc/self/attr/current"), ctx, sizeof ctx);
    if (r > 0) ctx[strcspn(ctx, "\n")] = 0;
    else ctx[0] = 0;
    sb_add(s, "\"selinux_context\":");
    sb_str(s, ctx);
    char enf[8];
    long e = svc_slurp(OBF("/sys/fs/selinux/enforce"), enf, sizeof enf);
    sb_add(s, ",\"selinux_enforce\":\"%s\"}", e > 0 ? (enf[0] == '1' ? "1" : "0") : (e == -EACCES ? "a" : "e"));
}

/* ======================= Layer 2: syscall interception ======================= */

/* A seccomp filter with user notification lets another process answer even raw syscalls, which
 * would make the libc / syscall / Java paths agree on a lie. Report the filter count and the
 * caught-signal mask; the server knows what is normal (zygote installs one filter). */
static void sec_seccomp(sb_t *s) {
    char buf[2048];
    int mode = -1, filters = -1;
    unsigned long long sigcgt = 0;
    if (svc_slurp(OBF("/proc/self/status"), buf, sizeof buf) > 0) {
        char *p;
        if ((p = strstr(buf, OBF("Seccomp:")))) mode = atoi(p + 8);
        if ((p = strstr(buf, OBF("Seccomp_filters:")))) filters = atoi(p + 16);
        if ((p = strstr(buf, OBF("SigCgt:")))) sigcgt = strtoull(p + 7, NULL, 16);
    }
    sb_add(s, "\"seccomp\":{\"mode\":%d,\"filters\":%d,\"sigsys_handler\":%s}",
           mode, filters, (sigcgt >> 30) & 1 ? "true" : "false");
}

/* ======================= Layer 5: proof of code ======================= */

/* regions: pairs (position 0..65535 within the code segment, length). The server sends them. */
static void sec_proof(sb_t *s, const uint8_t *nonce, size_t nonce_len, const int32_t *regions, int nreg) {
    sb_add(s, "\"proof\":{\"build_id\":\"");
    hex(s, g_self.build_id, g_self.build_id_len);
#if defined(__aarch64__)
    sb_add(s, "\",\"abi\":\"arm64-v8a\",");
#elif defined(__x86_64__)
    sb_add(s, "\",\"abi\":\"x86_64\",");
#else
    sb_add(s, "\",\"abi\":\"other\",");
#endif
    sb_add(s, "\"text_len\":%zu,", g_self.text_len);
    if (!g_self.ok || !nonce || nreg <= 0) { sb_add(s, "\"hash\":\"\"}"); return; }
    sha256_ctx c;
    sha256_init(&c);
    sha256_update(&c, nonce, nonce_len);
    for (int i = 0; i + 1 < nreg * 2; i += 2) {
        uint32_t pos = (uint32_t) regions[i] & 0xffff;
        size_t len = (size_t) regions[i + 1];
        if (len == 0 || len > 4096 || len > g_self.text_len) continue;
        size_t off = (size_t) (((uint64_t) pos * (uint64_t) (g_self.text_len - len)) / 65535u);
        sha256_update(&c, (const void *) (g_self.text + off), len);
    }
    uint8_t h[32];
    sha256_final(&c, h);
    sb_add(s, "\"hash\":\"");
    hex(s, h, 32);
    sb_add(s, "\"}");
}

/* ======================= JNI ======================= */

typedef void (*section_fn)(sb_t *);

/* N.c(nonce, regions): the whole shield report as JSON. Sections run in a per-build order. */
static jstring shield_report(JNIEnv *env, jclass, jbyteArray jnonce, jintArray jregions) {
    sb_t s;
    sb_init(&s);
    if (!s.buf) return NULL;
    sb_add(&s, "{\"v\":1,");

    section_fn secs[7] = {sec_paths, sec_mounts, sec_kernel_id, sec_hooks, sec_kernel, sec_guard, sec_seccomp};
    uint32_t seed = (uint32_t) SHIELD_SEED;
    for (int i = 6; i > 0; i--) {  /* Fisher-Yates with the build seed */
        seed = seed * 1103515245u + 12345u;
        int j = (int) ((seed >> 8) % (uint32_t) (i + 1));
        section_fn t = secs[i];
        secs[i] = secs[j];
        secs[j] = t;
    }
    for (int i = 0; i < 7; i++) {
        secs[i](&s);
        sb_add(&s, ",");
    }

    jbyte *nonce = jnonce ? env->GetByteArrayElements(jnonce, NULL) : NULL;
    jint *reg = jregions ? env->GetIntArrayElements(jregions, NULL) : NULL;
    sec_proof(&s, (const uint8_t *) nonce, nonce ? (size_t) env->GetArrayLength(jnonce) : 0,
              (const int32_t *) reg, reg ? env->GetArrayLength(jregions) / 2 : 0);
    if (nonce) env->ReleaseByteArrayElements(jnonce, nonce, JNI_ABORT);
    if (reg) env->ReleaseIntArrayElements(jregions, reg, JNI_ABORT);
    sb_add(&s, "}");
    jstring out = env->NewStringUTF(s.buf);
    free(s.buf);
    return out;
}

extern "C" JNIEXPORT jint JNI_OnLoad(JavaVM *vm, void *) {
    JNIEnv *env = NULL;
    if (vm->GetEnv((void **) &env, JNI_VERSION_1_6) != JNI_OK) return JNI_ERR;

    dl_iterate_phdr(find_self_cb, NULL);
    if (g_self.ok) {
        hash_text(g_self.hash0);
        g_self.load_diff = diff_with_file(g_self.text, g_self.text_len);
    } else {
        g_self.load_diff = -1;
    }

    jclass cls = env->FindClass(OBF("com/example/demo/n/N"));
    if (!cls) { env->ExceptionClear(); return JNI_ERR; }
    auto na = OBF("a"), nb = OBF("b"), nc = OBF("c");
    auto sa = OBF("()Ljava/lang/String;");
    auto sbv = OBF("()V");
    auto sc = OBF("([B[I)Ljava/lang/String;");
    JNINativeMethod m[3] = {
        {na, sa, (void *) &tp_report},
        {nb, sbv, (void *) &tp_nop},
        {nc, sc, (void *) &shield_report},
    };
    if (env->RegisterNatives(cls, m, 3) != JNI_OK) { env->ExceptionClear(); return JNI_ERR; }
    env->DeleteLocalRef(cls);

    start_guards();
    return JNI_VERSION_1_6;
}
