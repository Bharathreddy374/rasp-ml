"""Stage 3c: the app shield. Judges the raw answers the app's shield sends (payload["shield"]).

The app only measures; this stage decides. That split is the point: an attacker who reads or
hooks the app learns what is measured, but not how the answers are compared, and a faked
answer has to agree with every other path the same fact was measured by.

    Layer 2  independent paths   the same fact (root files, mount table, kernel release) asked
                                 through libc, raw syscalls, stdio and Java must agree
    Layer 3  hooks               Frida / Xposed traces, patched libc and own entry points
    Layer 4  guards              the app's guard threads saw its code change, or stopped
    Layer 5  proof of code       regions of libcore's code picked from the nonce, hashed by the
                                 app from the bytes it executes, recomputed here from the
                                 release build registered for that build id
    Layer 6  kernel              KernelSU prctl reply, root-tool mounts, SELinux domain,
                                 factory vs remotely-provisioned attestation keys

Challenge spec (sent with GET /v1/challenge, recomputed here, so nothing is stored):
    regions = HMAC-SHA256(secret, "shield" || nonce) -> 8 x (position 0..65535, length 256..1279)
The app maps position p to offset p * (text_len - length) / 65535 inside libcore's executable
PT_LOAD segment and hashes SHA-256(nonce || region bytes...).

Release builds are registered with tools/shield_manifest.py, which copies each libcore.so from
the release APK into SHIELD_BUILDS_DIR (default data/shield_builds) as <build_id>.so.
"""
import base64
import hashlib
import hmac
import os
import struct
from dataclasses import dataclass, field
from pathlib import Path

N_REGIONS = 8
KSU_REPLY = 0xDEADBEEF
NATIVE_METHODS = ("access", "svc_faccessat", "svc_openat", "stat", "svc_fstatat", "svc_statx")
RKP_REQUIRED_FROM_API = 36   # Google requires remotely provisioned attestation keys for devices launched on Android 16+
KERNEL_ROOT_TOKENS = ("ksu", "kernelsu", "apatch", "magisk")


# ---------------------------------------------------------------- challenge spec

def regions(secret: bytes, nonce_b64: str) -> list[list[int]]:
    try:
        nonce = base64.b64decode(nonce_b64, validate=True)
    except ValueError:
        return []
    out, counter = [], 0
    stream = b""
    while len(out) < N_REGIONS:
        if len(stream) < 4:
            stream += hmac.new(secret, b"shield" + nonce + bytes([counter]), hashlib.sha256).digest()
            counter += 1
        pos, ln = struct.unpack(">HH", stream[:4])
        stream = stream[4:]
        out.append([pos, 256 + ln % 1024])
    return out


def spec(secret: bytes, nonce_b64: str) -> dict:
    return {"v": 1, "r": regions(secret, nonce_b64)}


# ---------------------------------------------------------------- release builds

def text_segment(elf: bytes) -> bytes | None:
    """File bytes of the executable PT_LOAD segment of an ELF64 little-endian shared object."""
    if len(elf) < 64 or elf[:4] != b"\x7fELF" or elf[4] != 2 or elf[5] != 1:
        return None
    phoff, = struct.unpack_from("<Q", elf, 0x20)
    phentsize, phnum = struct.unpack_from("<HH", elf, 0x36)
    for i in range(phnum):
        p_type, p_flags, p_offset, _vaddr, _paddr, p_filesz = struct.unpack_from("<IIQQQQ", elf, phoff + i * phentsize)
        if p_type == 1 and p_flags & 1:          # PT_LOAD, PF_X
            return elf[p_offset:p_offset + p_filesz]
    return None


def build_id(elf: bytes) -> str | None:
    """GNU build id (hex) from the PT_NOTE segments."""
    if len(elf) < 64 or elf[:4] != b"\x7fELF":
        return None
    phoff, = struct.unpack_from("<Q", elf, 0x20)
    phentsize, phnum = struct.unpack_from("<HH", elf, 0x36)
    for i in range(phnum):
        p_type, _f, p_offset, _v, _p, p_filesz = struct.unpack_from("<IIQQQQ", elf, phoff + i * phentsize)
        if p_type != 4:
            continue
        q, end = p_offset, p_offset + p_filesz
        while q + 12 <= end:
            namesz, descsz, ntype = struct.unpack_from("<III", elf, q)
            desc = q + 12 + ((namesz + 3) & ~3)
            if ntype == 3 and elf[q + 12:q + 12 + namesz].rstrip(b"\0") == b"GNU":
                return elf[desc:desc + descsz].hex()
            q = desc + ((descsz + 3) & ~3)
    return None


class Builds:
    """Executable segments of the registered release builds of libcore, by build id."""

    def __init__(self, directory: Path | None = None):
        self.dir = Path(directory or os.environ.get("SHIELD_BUILDS_DIR") or Path(__file__).resolve().parent.parent / "data" / "shield_builds")
        self._cache: dict[str, bytes | None] = {}

    def any(self) -> bool:
        return self.dir.is_dir() and any(self.dir.glob("*.so"))

    def text(self, bid: str) -> bytes | None:
        if not bid or not all(c in "0123456789abcdef" for c in bid):
            return None
        if bid not in self._cache:
            f = self.dir / f"{bid}.so"
            self._cache[bid] = text_segment(f.read_bytes()) if f.is_file() else None
        return self._cache[bid]


def expected_proof(text: bytes, nonce: bytes, regs: list[list[int]]) -> str:
    h = hashlib.sha256(nonce)
    n = len(text)
    for pos, ln in regs:
        if ln <= 0 or ln > 4096 or ln > n:
            continue
        off = (pos & 0xFFFF) * (n - ln) // 65535
        h.update(text[off:off + ln])
    return h.hexdigest()


# ---------------------------------------------------------------- evaluation

@dataclass
class ShieldResult:
    present: bool = False
    evidence: list[tuple[str, str]] = field(default_factory=list)
    summary: dict = field(default_factory=dict)

    def add(self, tier: str, code: str, why: str) -> None:
        if (tier, code) not in self.evidence:
            self.evidence.append((tier, code))
        self.summary.setdefault("findings", []).append({"code": code, "why": why})


def _i(d: dict, key: str, default: int = 0) -> int:
    v = d.get(key, default) if isinstance(d, dict) else default
    return v if isinstance(v, int) and not isinstance(v, bool) else default


def _paths(sh: dict, r: ShieldResult) -> None:
    p, java = sh.get("paths") or {}, (sh.get("java") or {}).get("paths")
    answers = {m: p.get(m) for m in NATIVE_METHODS if isinstance(p.get(m), str)}
    if not answers:
        return
    n = max(len(v) for v in answers.values())
    disagree, found = [], []
    for i in range(n):
        col = {m: v[i] if i < len(v) else "?" for m, v in answers.items()}
        # 'a' (no permission) and '0' (absent) are both "cannot see it" for this comparison
        seen = {m: c == "1" for m, c in col.items()}
        if isinstance(java, str) and i < len(java):
            seen["java"] = java[i] == "1"
        if len(set(seen.values())) > 1:
            disagree.append(i)
        if any(seen.values()):
            found.append(i)
    r.summary["paths"] = {"checked": n, "found": found, "disagree": disagree}
    if disagree:
        r.add("B", "SH_PATH_DISAGREE", f"root paths {disagree} answered differently by libc / syscall / Java")
    if found:
        r.add("B", "SH_ROOT_FILES", f"root paths {found} exist")


def _mounts_and_kernel_id(sh: dict, r: ShieldResult) -> None:
    m, jm = sh.get("mounts") or {}, (sh.get("java") or {}).get("mounts") or {}
    reads = {k: v for k, v in (("svc", m.get("svc")), ("stdio", m.get("stdio")), ("java", jm)) if isinstance(v, dict) and _i(v, "lines", -1) > 0}
    if len(reads) >= 2 and len({(_i(v, "lines"), _i(v, "hash")) for v in reads.values()}) > 1:
        r.add("B", "SH_PATH_DISAGREE", "the mount table differs between syscall, stdio and Java reads")
    k = sh.get("kernel_id") or {}
    releases = {name: v for name, v in (("uname", k.get("uname")), ("svc_uname", k.get("svc_uname")),
                                         ("java", (sh.get("java") or {}).get("os_version"))) if isinstance(v, str) and v}
    if len(set(releases.values())) > 1:
        r.add("B", "SH_PATH_DISAGREE", "kernel release differs between libc uname, raw uname and Java")
    pv = k.get("proc_version") or ""
    if releases and pv and not any(v in pv for v in releases.values()):
        r.add("B", "SH_PATH_DISAGREE", "/proc/version does not contain the reported kernel release")
    text = " ".join([pv, *releases.values(), k.get("uname_version") or ""]).lower()
    hits = [t for t in KERNEL_ROOT_TOKENS if t in text]
    if hits:
        r.add("B", "SH_KERNEL_ROOT", f"kernel identifies a root kernel: {hits}")
    r.summary["kernel_release"] = releases.get("svc_uname") or releases.get("uname")


def _hooks(sh: dict, r: ShieldResult) -> None:
    h, j = sh.get("hooks") or {}, sh.get("java") or {}
    if _i(h, "maps_tokens") or _i(h, "sig_hits") or _i(h, "bad_threads") or _i(h, "lo_ports"):
        r.add("B", "SH_HOOK", f"instrumentation traces: maps={h.get('maps_names')} memory={_i(h, 'sig_hits')} "
                              f"threads={_i(h, 'bad_threads')} ports={_i(h, 'lo_ports')}")
    if h.get("patched") or _i(h, "self_entry_diff"):
        r.add("B", "RT_CODE_PATCHED", f"patched functions: {h.get('patched')} own entry bytes: {_i(h, 'self_entry_diff')}")
    if _i(h, "tracer_pid") > 0:
        r.add("B", "RT_TRACER_ATTACHED", "TracerPid is set")
    svc, stdio = _i(h, "maps_lines_svc"), _i(h, "maps_lines_stdio")
    if svc and stdio and abs(svc - stdio) > 3:
        r.add("B", "SH_PATH_DISAGREE", f"/proc/self/maps has {svc} lines via syscall but {stdio} via stdio (a filtering hook)")
    # whole-library check: every page of libc / libart / libdl / our own code vs the file on disk
    libs = h.get("lib_pages") if isinstance(h.get("lib_pages"), dict) else {}
    patched_libs = {n: _i(v, "diff") for n, v in libs.items() if isinstance(v, dict) and _i(v, "diff") > 0}
    if patched_libs:
        r.add("B", "RT_CODE_PATCHED", f"code pages differ from the file on disk: {patched_libs}")
    moved = [n for n, v in libs.items() if isinstance(v, dict) and v.get("inode_ok") is False]
    if moved:
        r.add("B", "SH_PATH_DISAGREE", f"the file behind the mapped code of {moved} is not the one mapped (redirected path)")
    if _i(h, "unknown_so"):
        r.add("C", "SH_HIDDEN_LIBRARY", f"executable libraries the linker does not know: {h.get('unknown_names')}")
    if _i(h, "rwx"):
        r.add("C", "SH_RWX_MEMORY", f"{_i(h, 'rwx')} writable+executable mappings")
    if j.get("xposed_class") is True or _i(j, "xposed_stack"):
        r.add("B", "RT_XPOSED", "Xposed classes or frames visible from Java")
    if j.get("bridge_native") is False:
        r.add("B", "SH_HOOK", "the native bridge methods are no longer native (hooked from Java)")


def _seccomp(sh: dict, r: ShieldResult) -> None:
    """A seccomp filter with user notification lets a supervisor answer even raw syscalls, which
    defeats the libc-vs-syscall comparison. Apps start with exactly one filter (zygote's).
    (A SIGSYS handler alone means nothing: Android's crash handler installs one in every app.)"""
    sc = sh.get("seccomp")
    if not isinstance(sc, dict):
        return
    r.summary["seccomp_filters"] = sc.get("filters")
    if _i(sc, "filters") > 1:
        r.add("C", "SH_SECCOMP_EXTRA", f"{_i(sc, 'filters')} seccomp filters on the app (zygote installs one)")


def _guards(sh: dict, r: ShieldResult) -> None:
    g = sh.get("guard") or {}
    if not g:
        return
    if _i(g, "text_bad") or _i(g, "text_bad_now") or _i(g, "peer_bad") or _i(g, "load_diff") > 0:
        r.add("B", "SH_TAMPER", f"guards saw code change: text={_i(g, 'text_bad')}/{_i(g, 'text_bad_now')} "
                                f"peer={_i(g, 'peer_bad')} at_load={_i(g, 'load_diff')}")
    if _i(g, "stalled"):
        r.add("C", "SH_GUARD_STALLED", "a guard thread stopped running")
    if _i(g, "traced"):
        r.add("B", "RT_TRACER_ATTACHED", "a guard thread saw a tracer attach")
    r.summary["guard_runs"] = g.get("runs")


def _kernel(sh: dict, r: ShieldResult, first_api: int | None, chain_kind: str | None) -> None:
    k = sh.get("kernel") or {}
    if _i(k, "ksu_reply") == KSU_REPLY:
        r.add("B", "SH_KERNELSU", f"KernelSU answered its legacy prctl (version {_i(k, 'ksu_version')})")
    if _i(k, "ksu_fds"):
        r.add("B", "SH_KERNELSU", f"{_i(k, 'ksu_fds')} KernelSU driver descriptors open in the app")
    if _i(k, "overlay_on_system") or _i(k, "root_tool_mounts"):
        r.add("B", "DV_ROOT_MOUNTS", f"module overlays on system: {_i(k, 'overlay_on_system')}, "
                                     f"root-tool mounts: {_i(k, 'root_tool_mounts')}")
    if _i(k, "tmpfs_on_system"):
        r.add("C", "SH_TMPFS_ON_SYSTEM", "tmpfs mounted over a system path")
    ctx = k.get("selinux_context")
    if isinstance(ctx, str) and ctx and not ctx.startswith("u:r:untrusted_app"):
        r.add("B", "SH_SELINUX_DOMAIN", f"app runs in SELinux domain {ctx!r}")
    if k.get("selinux_enforce") == "0":
        r.add("B", "DV_SELINUX_NOT_ENFORCING", "SELinux enforce = 0")
    # A device that launched on Android 16+ must use remotely provisioned attestation keys; a
    # factory-keybox chain on such a device usually means a leaked keybox (attestation spoofing).
    # Below API 36 RKP was optional, so a factory key there is normal. The launch level is
    # reported by the app, so an attacker can claim an older one: the factory-key share per
    # model in the fleet data is what catches that.
    if chain_kind == "factory":
        if first_api is not None and first_api >= RKP_REQUIRED_FROM_API:
            r.add("B", "AT_FACTORY_KEYBOX", f"factory attestation key on a device that launched with API {first_api}")
        r.summary["attestation_key"] = "factory"
    elif chain_kind:
        r.summary["attestation_key"] = chain_kind


def _proof(sh: dict, r: ShieldResult, secret: bytes, builds: Builds, attested_nonce: str | None) -> None:
    p = sh.get("proof") or {}
    nonce_b64 = sh.get("nonce")
    bid, got = p.get("build_id"), p.get("hash")
    status = "unverifiable"
    if not nonce_b64 or not got:
        status = "no_proof"
    elif attested_nonce and nonce_b64 != attested_nonce:
        status = "nonce_mismatch"
        r.add("B", "SH_CODE_PROOF_FAIL", "the code proof answers a different nonce than the request")
    else:
        text = builds.text(bid or "")
        if text is None:
            status = "unknown_build"
            if builds.any():
                r.add("C", "SH_UNKNOWN_BUILD", f"libcore build {bid} is not a registered release build")
        else:
            regs = regions(secret, nonce_b64)
            want = expected_proof(text, base64.b64decode(nonce_b64), regs)
            if _i(p, "text_len") != len(text) or not hmac.compare_digest(want, str(got)):
                status = "mismatch"
                r.add("B", "SH_CODE_PROOF_FAIL", "the code the app executes is not the registered release build")
            else:
                status = "verified"
    r.summary["proof"] = {"status": status, "build_id": bid, "abi": p.get("abi")}


def evaluate(sh: dict | None, *, app_version: int, config: dict, secret: bytes, builds: Builds,
             attested_nonce: str | None, chain_kind: str | None) -> ShieldResult:
    r = ShieldResult()
    min_version = int(config.get("shield_min_version_code") or 6)
    if not isinstance(sh, dict) or not sh.get("native"):
        r.summary = {"status": "missing"}
        if app_version >= min_version:
            # this app version always ships the shield: it was removed, blocked or failed to load
            r.add("B", "SH_MISSING", "a shielded app version sent no native shield report")
        return r
    r.present = True
    r.summary = {"status": "present"}
    first_api = _i(sh.get("java") or {}, "first_api", -1)
    _paths(sh, r)
    _mounts_and_kernel_id(sh, r)
    _hooks(sh, r)
    _seccomp(sh, r)
    _guards(sh, r)
    _kernel(sh, r, first_api if first_api > 0 else None, chain_kind)
    _proof(sh, r, secret, builds, attested_nonce)
    return r
