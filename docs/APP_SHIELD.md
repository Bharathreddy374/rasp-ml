# App shield: seven layers

Built to answer one attack: a tester read the unobfuscated app, hooked every check to report a
clean device, hid root in a kernel module, and rewrote the server's answer in memory before the
app saw it. The shield makes each of those steps harder, and makes the server, not the app,
the place where every decision is made.

The app (`android/`, `n/Shield.kt`, `app/src/main/cpp/`) only measures. The
server (`trustpoc/shield.py`, `trustpoc/tokens.py`) judges.

| Layer | App | Server |
|---|---|---|
| 1 Hide the map | R8 renames everything into package `o` (only `MainActivity` and the bridge `n.N` keep names); logs stripped; one native library `libcore.so` exporting only `JNI_OnLoad` (methods bound with `RegisterNatives`); every path / tool name encrypted at compile time, re-keyed every build (`SHIELD_SEED`); report sections in a per-build order | - |
| 2 Independent paths | Root paths via libc `access`, `stat`, raw `faccessat`, `openat`, `fstatat`, `statx`, and Java; mount table via syscalls, stdio and Java; kernel release via libc `uname`, raw `uname`, Java | Any disagreement → `SH_PATH_DISAGREE`; anything found → `SH_ROOT_FILES`; extra seccomp filters on the app (system calls can be intercepted in user space) → `SH_SECCOMP_EXTRA` (C) |
| 3 Hook detection | Frida / Xposed names in maps, Frida thread names, ports 27042-3, signature scan of executable anonymous memory, libraries the linker does not know, 16 libc prologues vs file, own entry points vs file, every code page of libc / libart / libdl / libm / liblog / libbinder in memory vs the file read with raw syscalls (plus inode check against maps), TracerPid, maps line count syscall vs stdio, Java Xposed classes / frames, bridge still native | `SH_HOOK`, `RT_CODE_PATCHED` (any patched prologue or library page), `RT_TRACER_ATTACHED`, `RT_XPOSED`, `SH_HIDDEN_LIBRARY` (C), `SH_RWX_MEMORY` (C) |
| 4 Guard network | Two threads at random 1.5-6 s re-hash libcore's code, check each other's code and heartbeat, check for a tracer; counters masked in memory; code vs file at load | `SH_TAMPER`, `SH_GUARD_STALLED` (C) |
| 5 Server-set code challenge | `GET /v1/challenge` returns 8 regions derived from the nonce; the app hashes `SHA-256(nonce ‖ regions of the code it executes)` | Recomputed from the registered release build (`tools/shield_manifest.py`) → `SH_CODE_PROOF_FAIL`; unregistered build `SH_UNKNOWN_BUILD` (C); a shielded version without a report `SH_MISSING` |
| 6 Kernel and attestation | KernelSU driver fds (`[ksu_...]` links in `/proc/self/fd`), legacy KernelSU `prctl(0xDEADBEEF)` via raw syscall, root-tool and overlay mounts in mountinfo, SELinux domain, first API level | `SH_KERNELSU`, `SH_KERNEL_ROOT`, `DV_ROOT_MOUNTS`, `SH_SELINUX_DOMAIN`; factory (non-RKP) attestation key on a device launched with API 36+ (where RKP is mandatory) → `AT_FACTORY_KEYBOX`; RKP is recognised by the provisioning-info extension (OID 1.3.6.1.4.1.11129.2.1.30), and an expired certificate in an RKP chain fails the chain. Both Google roots (RSA and the 2026 EC P-384 "Key Attestation CA1") are trusted |
| 7 Quiet responses + token | Never reacts locally; release builds hide check details and reasons | Every decision carries an opaque token (AES-256-GCM, 5 min): the app cannot read the outcome from it, and it is bound to the attested install key. Business APIs call `POST /v1/verify-token` (`action`, `install_id`, `key_fp` of the key that signed the business request, `consume` for single use). `RESPONSE_DETAIL=minimal` returns only outcome + token |

## Operating it

- **Register every release**: `python tools/shield_manifest.py app-release.apk` → `data/shield_builds/<build_id>.so`
  (or `SHIELD_BUILDS_DIR`). Once any build is registered, unknown builds count as context evidence.
- **Secrets**: `CHALLENGE_SECRET` (nonces and code regions) and `TOKEN_SECRET` (decision tokens).
  Without them each process makes its own, so set them for any multi-instance deployment.
- **Production**: `RESPONSE_DETAIL=minimal`.
- `shield_min_version_code` in `config.json` (default 6): from this app version on, a missing shield report is evidence.
- The raw shield report is stored in `session_retrievals.checks.shield_raw` for forensics and model training.

## Honest limits

- No control-flow flattening or bytecode virtualisation (the NDK has no O-LLVM); string literals in the
  older catalogue checks are still readable in the dex. A commercial obfuscator or an O-LLVM toolchain is the next step.
- A kernel-level attacker can make the kernel lie to every path consistently. Layers 5 and 6 and the
  server-side ML are what still catch them; Play Integrity (deferred) would add Google's view.
- The code proof is answered by anyone holding an exact copy of the release library who redirects the reads to it;
  it raises the cost, it does not make tampering impossible.
- Current KernelSU is found by its driver fd only while the app holds one (it does not by default); its `reboot()` magic call cannot be probed from an app, because Android's app seccomp filter kills any app that calls `reboot`. Server-side attestation and ML remain the main kernel-root signals.
- A SIGSYS handler is not evidence: Android's crash handler installs one in every app.
