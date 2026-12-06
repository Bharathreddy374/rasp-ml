// Shared between the catalogue probes (trustprobe.cpp) and the shield (shield.cpp).
#pragma once
#include <jni.h>
#include <stddef.h>
#include <stdint.h>

typedef struct { char *buf; size_t len, cap; } sb_t;
void sb_init(sb_t *s);
void sb_add(sb_t *s, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
void sb_str(sb_t *s, const char *v);

typedef struct {
    uintptr_t start, end;
    unsigned long long offset;
    char perms[5];
    char path[512];
} mapping_t;

int find_mapping(uintptr_t addr, mapping_t *out);
/* Differing bytes between code at addr and the file it was mapped from, or -1 if unreadable. */
long diff_with_file(uintptr_t addr, size_t len);

/* Catalogue probes (bound to N.a / N.b). */
jstring tp_report(JNIEnv *env, jclass cls);
void tp_nop(JNIEnv *env, jclass cls);
