/*
 * Native integrity probes (catalogue F039/F040, F146-F157, F159, F163, F210, F213, F219, F220, F360, F368).
 *
 * Everything is measured from inside the process and returned as one JSON string; the Kotlin
 * side (NativeProbes.kt) turns it into catalogue signals. Nothing here decides risk: it reports
 * facts (bytes that differ, results that disagree, latencies).
 *
 *  - Raw syscalls bypass libc, so a libc hook that hides root files shows up as a disagreement
 *    between access() and the raw faccessat.
 *  - Prologue / text checks compare code in memory with the same bytes in the file it was
 *    mapped from (path + offset from /proc/self/maps). Inline hooks patch memory, not the file.
 *  - GOT check: &open as seen through this library's GOT must equal dlsym(libc, "open").
 *  - JNI table: every JNIEnv function pointer must point into libart.
 *
 * Layer 1: no exported Java_ symbols (bound with RegisterNatives in shield.cpp) and every string
 * the checks look for is encrypted (OBF).
 */
#include "core.h"
#include "obf.h"
#include "sys.h"

#include <dlfcn.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <time.h>

/* ---------- JSON builder ---------- */

void sb_init(sb_t *s) {
    s->cap = 4096;
    s->len = 0;
    s->buf = (char *) malloc(s->cap);
    if (s->buf) s->buf[0] = 0;
}

void sb_add(sb_t *s, const char *fmt, ...) {
    if (!s->buf) return;
    for (;;) {
        va_list ap;
        va_start(ap, fmt);
        int n = vsnprintf(s->buf + s->len, s->cap - s->len, fmt, ap);
        va_end(ap);
        if (n < 0) return;
        if (s->len + (size_t) n < s->cap) { s->len += (size_t) n; return; }
        size_t cap = s->cap * 2 + (size_t) n;
        char *nb = (char *) realloc(s->buf, cap);
        if (!nb) return;
        s->buf = nb;
        s->cap = cap;
    }
}

/* JSON string escaping (quotes, backslashes, control chars). */
void sb_str(sb_t *s, const char *v) {
    sb_add(s, "\"");
    for (const char *p = v; p && *p; p++) {
        unsigned char c = (unsigned char) *p;
        if (c == '"' || c == '\\') sb_add(s, "\\%c", c);
        else if (c < 0x20 || c >= 0x7f) sb_add(s, "\\u%04x", c);
        else sb_add(s, "%c", c);
    }
    sb_add(s, "\"");
}

/* ---------- /proc/self/maps lookup ---------- */

int find_mapping(uintptr_t addr, mapping_t *out) {
    FILE *f = fopen(OBF("/proc/self/maps"), "re");
    if (!f) return 0;
    char line[1024];
    int found = 0;
    while (fgets(line, sizeof line, f)) {
        mapping_t m;
        memset(&m, 0, sizeof m);
        int pos = 0;
        if (sscanf(line, "%lx-%lx %4s %llx %*s %*s %n", (unsigned long *) &m.start, (unsigned long *) &m.end,
                   m.perms, &m.offset, &pos) < 4) continue;
        if (addr < m.start || addr >= m.end) continue;
        char *p = line + pos;
        size_t l = strcspn(p, "\n");
        if (l >= sizeof m.path) l = sizeof m.path - 1;
        memcpy(m.path, p, l);
        m.path[l] = 0;
        *out = m;
        found = 1;
        break;
    }
    fclose(f);
    return found;
}

long diff_with_file(uintptr_t addr, size_t len) {
    mapping_t m;
    if (!find_mapping(addr, &m) || m.perms[0] != 'r' || m.path[0] != '/') return -1;
    if (strstr(m.path, OBF("(deleted)"))) return -1;
    if (addr + len > m.end) len = m.end - addr;
    /* Read the file through a raw syscall: a hooked open/read cannot hand back patched bytes. */
    int fd = svc_open(m.path, O_RDONLY);
    if (fd < 0) return -1;
    unsigned char *file = (unsigned char *) malloc(len);
    if (!file) { svc_close(fd); return -1; }
    size_t got = 0;
    off_t at = (off_t) (m.offset + (addr - m.start));
    while (got < len) {
        long r = sys4(__NR_pread64, fd, (long) (file + got), (long) (len - got), (long) (at + (off_t) got));
        if (r <= 0) break;
        got += (size_t) r;
    }
    svc_close(fd);
    if (got != len) { free(file); return -1; }
    const unsigned char *mem = (const unsigned char *) addr;
    long diff = 0;
    for (size_t i = 0; i < len; i++) if (mem[i] != file[i]) diff++;
    free(file);
    return diff;
}

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t) ts.tv_sec * 1000000000ull + (uint64_t) ts.tv_nsec;
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *) a, y = *(const uint64_t *) b;
    return x < y ? -1 : x > y;
}

#define TRIALS 64
static uint64_t median(uint64_t *v) {
    qsort(v, TRIALS, sizeof *v, cmp_u64);
    return v[TRIALS / 2];
}

void tp_nop(JNIEnv *env, jclass cls) {
    (void) env;
    (void) cls;
}

jstring tp_report(JNIEnv *env, jclass cls) {
    (void) cls;
    sb_t s;
    sb_init(&s);
    if (!s.buf) return NULL;
    sb_add(&s, "{");

    /* F039 / F040: su paths via raw syscall vs libc */
    auto su_list = OBF("/system/bin/su|/system/xbin/su|/sbin/su|/su/bin/su|/system/su|/data/local/su|"
                       "/data/local/bin/su|/data/local/xbin/su|/system/sbin/su|/vendor/bin/su|/product/bin/su|"
                       "/debug_ramdisk/su|/data/adb/magisk|/data/adb/ksu|/data/adb/ap");
    const char *su[24];
    int n_su = obf_split(su_list.m(), su, 24);
    int disagree = 0, svc_hits = 0;
    sb_add(&s, "\"su_svc\":[");
    for (int i = 0; i < n_su; i++) {
        int raw = svc_faccessat(su[i]) == 0;
        int lib = access(su[i], F_OK) == 0;
        if (raw != lib) disagree++;
        if (raw) { if (svc_hits++) sb_add(&s, ","); sb_str(&s, su[i]); }
    }
    sb_add(&s, "],\"su_disagree\":%d,", disagree);

    /* F146-F155: first 16 bytes of libc / libdl entry points vs the file they were mapped from */
    void *libc = dlopen(OBF("libc.so"), RTLD_NOW | RTLD_NOLOAD);
    auto pro_list = OBF("open|read|stat|access|fopen|ptrace|dlopen|mmap|syscall");
    const char *pro[12];
    int n_pro = obf_split(pro_list.m(), pro, 12);
    sb_add(&s, "\"prologue\":{");
    for (int i = 0; i < n_pro; i++) {
        void *fn = libc ? dlsym(libc, pro[i]) : NULL;
        if (!fn) fn = dlsym(RTLD_DEFAULT, pro[i]);
        long d = fn ? diff_with_file((uintptr_t) fn, 16) : -1;
        sb_add(&s, "%s\"%s\":%ld", i ? "," : "", pro[i], d);
    }
    sb_add(&s, "},");

    /* F156 / F157: this library's GOT entries vs libc's own symbols */
    auto got_list = OBF("open|read|close|access|stat|mmap|ptrace|fopen");
    const char *got_name[8];
    obf_split(got_list.m(), got_name, 8);
    void *got_ptr[8] = {(void *) &open, (void *) &read, (void *) &close, (void *) &access,
                        (void *) static_cast<int (*)(const char *, struct stat *)>(&stat), (void *) &mmap,
                        (void *) &ptrace, (void *) &fopen};
    int got_mismatch = 0, got_outside = 0;
    auto libc_name = OBF("libc.so");
    for (int i = 0; i < 8; i++) {
        void *real = libc ? dlsym(libc, got_name[i]) : NULL;
        if (real && real != got_ptr[i]) got_mismatch++;
        Dl_info info;
        if (!dladdr(got_ptr[i], &info) || !info.dli_fname || !strstr(info.dli_fname, libc_name)) got_outside++;
    }
    sb_add(&s, "\"got_checked\":8,\"got_mismatch\":%d,\"got_outside\":%d,", got_mismatch, got_outside);

    /* F159: libc vs raw syscall results for calls that must agree */
    int svc_diff = 0;
    if ((long) getpid() != sys4(__NR_getpid, 0, 0, 0, 0)) svc_diff++;
    if ((long) getuid() != sys4(__NR_getuid, 0, 0, 0, 0)) svc_diff++;
    auto exe = OBF("/proc/self/exe");
    auto sh = OBF("/system/bin/sh");
    if ((access(exe, F_OK) == 0) != (svc_faccessat(exe) == 0)) svc_diff++;
    if ((access(sh, F_OK) == 0) != (svc_faccessat(sh) == 0)) svc_diff++;
    sb_add(&s, "\"svc_libc_diff\":%d,", svc_diff + disagree);

    /* F163: JNIEnv function table entries outside libart */
    void **table = *(void ***) env;
    size_t n_fn = sizeof(JNINativeInterface) / sizeof(void *);
    int jni_outside = 0, jni_checked = 0;
    auto libart = OBF("libart");
    for (size_t i = 4; i < n_fn; i++) {  /* first four are reserved NULLs */
        if (!table[i]) continue;
        jni_checked++;
        Dl_info info;
        if (!dladdr(table[i], &info) || !info.dli_fname || !strstr(info.dli_fname, libart)) jni_outside++;
    }
    sb_add(&s, "\"jni_checked\":%d,\"jni_outside\":%d,", jni_checked, jni_outside);

    /* F210 / F213 / F219 / F220: latencies (median of 64) */
    uint64_t t[TRIALS];
    for (int i = 0; i < TRIALS; i++) { uint64_t a = now_ns(); (void) getpid(); t[i] = now_ns() - a; }
    uint64_t getpid_libc = median(t);
    for (int i = 0; i < TRIALS; i++) { uint64_t a = now_ns(); sys4(__NR_getpid, 0, 0, 0, 0); t[i] = now_ns() - a; }
    uint64_t getpid_svc = median(t);
    for (int i = 0; i < TRIALS; i++) {
        uint64_t a = now_ns();
        void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p != MAP_FAILED) munmap(p, 4096);
        t[i] = now_ns() - a;
    }
    uint64_t mmap_ns = median(t);
    auto open_name = OBF("open");
    for (int i = 0; i < TRIALS; i++) {
        uint64_t a = now_ns();
        (void) dlsym(libc ? libc : RTLD_DEFAULT, open_name);
        t[i] = now_ns() - a;
    }
    uint64_t dlsym_ns = median(t);
    sb_add(&s, "\"getpid_libc_ns\":%llu,\"getpid_svc_ns\":%llu,\"mmap_ns\":%llu,\"dlsym_ns\":%llu,",
           (unsigned long long) getpid_libc, (unsigned long long) getpid_svc,
           (unsigned long long) mmap_ns, (unsigned long long) dlsym_ns);

    /* F360 / F368: this library's own code vs its file, and where it was loaded from */
    mapping_t self;
    uintptr_t me = (uintptr_t) &tp_report;
    if (find_mapping(me, &self)) {
        long d = diff_with_file(self.start, self.end - self.start);
        sb_add(&s, "\"own_text_bytes\":%lu,\"own_text_diff\":%ld,\"own_path\":",
               (unsigned long) (self.end - self.start), d);
        sb_str(&s, self.path);
    } else {
        sb_add(&s, "\"own_text_diff\":-1,\"own_path\":\"\"");
    }

    if (libc) dlclose(libc);
    sb_add(&s, "}");
    jstring out = env->NewStringUTF(s.buf);
    free(s.buf);
    return out;
}
