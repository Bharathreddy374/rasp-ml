// Layer 1: compile-time string encryption.
//
// OBF("text") stores "text" XOR-encrypted in the library and decrypts it onto the stack only
// when it is used; the copy is wiped when the expression ends. The key mixes SHIELD_SEED (new
// for every Gradle build) with the line and a counter, so every string has its own key and every
// build has different bytes. Running `strings` on libcore.so shows none of the paths, library
// names or tool names the checks look for.
//
// This defeats reading the file, not a debugger: the plain text exists briefly in memory.
#pragma once
#include <stddef.h>
#include <stdint.h>

#ifndef SHIELD_SEED
#define SHIELD_SEED 0x5eedu
#endif

namespace obf {

constexpr uint32_t mix(uint32_t k, uint32_t i) {
    uint32_t x = k ^ (i * 0x9E3779B1u);
    x ^= x >> 15;
    x *= 0x2C1B3C6Du;
    x ^= x >> 12;
    x *= 0x297A2D39u;
    x ^= x >> 15;
    return x;
}

template <size_t N, uint32_t K>
struct Enc {
    char d[N];
    constexpr explicit Enc(const char (&s)[N]) : d{} {
        for (size_t i = 0; i < N; i++) d[i] = (char) (s[i] ^ (char) mix(K, (uint32_t) i));
    }
};

template <size_t N>
struct Plain {
    char s[N];
    operator const char *() const { return s; }
    char *m() { return s; }
    ~Plain() {
        volatile char *p = s;
        for (size_t i = 0; i < N; i++) p[i] = 0;
    }
};

template <size_t N, uint32_t K>
inline Plain<N> dec(const Enc<N, K> &e) {
    Plain<N> p;
    volatile uint32_t key = K;  // a volatile read stops the compiler folding the plain text back in
    uint32_t k = key;
    for (size_t i = 0; i < N; i++) p.s[i] = (char) (e.d[i] ^ (char) mix(k, (uint32_t) i));
    return p;
}

}  // namespace obf

#define OBF_KEY ((uint32_t) (SHIELD_SEED) ^ ((uint32_t) __LINE__ * 0x01000193u) ^ ((uint32_t) __COUNTER__ * 0x9E3779B9u))
#define OBF(str)                                                                   \
    (::obf::dec([]() -> const auto & {                                             \
        static constexpr auto e = ::obf::Enc<sizeof(str), OBF_KEY>(str);           \
        return e;                                                                  \
    }()))

// Splits a '|'-separated list in place. Returns the number of items written to out.
static inline int obf_split(char *s, const char **out, int max) {
    int n = 0;
    if (!*s) return 0;
    out[n++] = s;
    for (char *p = s; *p && n < max; p++)
        if (*p == '|') { *p = 0; out[n++] = p + 1; }
    return n;
}
