// Raw system calls: the svc / syscall instruction straight to the kernel, so a hook placed on
// libc (by Frida, an LSPosed native hook or a PLT hook) never sees these calls. Layer 2 compares
// their answers with libc's; Layer 3 reads /proc through them.
#pragma once
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/syscall.h>
#include <unistd.h>

static inline long sys6(long n, long a, long b, long c, long d, long e, long f) {
#if defined(__aarch64__)
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    register long x5 __asm__("x5") = f;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory", "cc");
    return x0;
#elif defined(__x86_64__)
    long ret;
    register long r10 __asm__("r10") = d;
    register long r8 __asm__("r8") = e;
    register long r9 __asm__("r9") = f;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return ret;
#else
    long r = syscall(n, a, b, c, d, e, f);
    return r < 0 ? -errno : r;
#endif
}

static inline long sys4(long n, long a, long b, long c, long d) { return sys6(n, a, b, c, d, 0, 0); }

static inline int svc_open(const char *path, int flags) {
    return (int) sys4(__NR_openat, AT_FDCWD, (long) path, flags | O_CLOEXEC, 0);
}
static inline long svc_read(int fd, void *buf, size_t n) { return sys4(__NR_read, fd, (long) buf, (long) n, 0); }
static inline void svc_close(int fd) { sys4(__NR_close, fd, 0, 0, 0); }
static inline long svc_faccessat(const char *path) { return sys4(__NR_faccessat, AT_FDCWD, (long) path, F_OK, 0); }

/* Reads a whole (proc) file through raw syscalls into buf (NUL-terminated). Returns the length or -errno. */
static inline long svc_slurp(const char *path, char *buf, size_t cap) {
    int fd = svc_open(path, O_RDONLY);
    if (fd < 0) return fd;
    size_t len = 0;
    while (len + 1 < cap) {
        long r = svc_read(fd, buf + len, cap - 1 - len);
        if (r <= 0) break;
        len += (size_t) r;
    }
    svc_close(fd);
    buf[len] = 0;
    return (long) len;
}
