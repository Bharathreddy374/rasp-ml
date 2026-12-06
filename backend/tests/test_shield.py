"""The app shield (shield.py) and the decision token (tokens.py)."""
import base64
import hashlib
import struct
import tempfile
import unittest
from pathlib import Path

from helpers import call, phone, small_model_dir
from trustpoc import shield
from trustpoc.api import Settings, create_app
from trustpoc.integrity import Challenger
from trustpoc.scoring import ModelService
from trustpoc.store import MemoryStore
from trustpoc.tokens import Signer

SECRET = b"s" * 32


def tiny_elf(text: bytes, bid: bytes) -> bytes:
    """ELF64 LE with two program headers: PT_LOAD R+X over `text`, PT_NOTE with a GNU build id."""
    note = struct.pack("<III", 4, len(bid), 3) + b"GNU\0" + bid
    phoff, phnum = 64, 2
    text_off = phoff + 56 * phnum
    note_off = text_off + len(text)
    hdr = bytearray(64)
    hdr[:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<Q", hdr, 0x20, phoff)
    struct.pack_into("<HH", hdr, 0x36, 56, phnum)
    load = struct.pack("<IIQQQQQQ", 1, 5, text_off, 0x1000, 0x1000, len(text), len(text), 0x1000)
    pnote = struct.pack("<IIQQQQQQ", 4, 4, note_off, 0, 0, len(note), len(note), 4)
    return bytes(hdr) + load + pnote + text + note


def clean_shield(nonce: str, text: bytes, bid: str) -> dict:
    """What an untouched app on an unrooted phone reports."""
    regs = shield.regions(SECRET, nonce)
    return {
        "v": 1, "native": True, "nonce": nonce,
        "paths": {"n": 4, "access": "00a0", "svc_faccessat": "00a0", "svc_openat": "00a0",
                  "stat": "00a0", "svc_fstatat": "00a0", "svc_statx": "00a0"},
        "mounts": {"svc": {"lines": 40, "hash": 7}, "stdio": {"lines": 40, "hash": 7}},
        "kernel_id": {"uname": "5.15.1", "svc_uname": "5.15.1", "uname_version": "#1 SMP",
                      "proc_version": "Linux version 5.15.1 (builder@host)"},
        "hooks": {"maps_tokens": 0, "maps_names": [], "rwx": 0, "anon_exec": 0, "sig_hits": 0, "unknown_so": 0,
                  "unknown_names": [], "maps_lines_svc": 900, "maps_lines_stdio": 900, "threads": 30,
                  "bad_threads": 0, "lo_ports": 0, "patched": [], "prologues_checked": 16,
                  "self_entry_diff": 0, "tracer_pid": 0,
                  "lib_pages": {"libc.so": {"pages": 250, "diff": 0, "inode_ok": True},
                                "libart.so": {"pages": 2300, "diff": 0, "inode_ok": True}}},
        "kernel": {"ksu_prctl_rc": -22, "ksu_reply": 0, "ksu_version": 0, "ksu_fds": 0, "mountinfo_lines": 50,
                   "overlay_on_system": 0, "tmpfs_on_system": 0, "root_tool_mounts": 0,
                   "selinux_context": "u:r:untrusted_app:s0:c1,c2", "selinux_enforce": "a"},
        "guard": {"runs": [3, 4], "text_bad": 0, "peer_bad": 0, "stalled": 0, "traced": 0,
                  "text_bad_now": 0, "load_diff": 0},
        "proof": {"build_id": bid, "abi": "arm64-v8a", "text_len": len(text),
                  "hash": shield.expected_proof(text, base64.b64decode(nonce), regs)},
        "java": {"paths": "0000", "mounts": {"lines": 40, "hash": 7}, "os_version": "5.15.1",
                 "xposed_class": False, "xposed_stack": 0, "bridge_native": True, "first_api": 36},
        "seccomp": {"mode": 2, "filters": 1, "sigsys_handler": False},
    }


class ShieldTest(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.text = bytes(range(256)) * 64          # 16 KB of "code"
        self.bid = hashlib.sha1(b"build").digest()
        (self.dir / f"{self.bid.hex()}.so").write_bytes(tiny_elf(self.text, self.bid))
        self.builds = shield.Builds(self.dir)
        self.nonce = Challenger(SECRET).issue()

    def run_eval(self, sh, version=6, nonce=None, kind="rkp"):
        return shield.evaluate(sh, app_version=version, config={}, secret=SECRET, builds=self.builds,
                               attested_nonce=nonce, chain_kind=kind)

    def codes(self, r):
        return {c for _, c in r.evidence}

    def test_elf_parsing(self):
        elf = tiny_elf(self.text, self.bid)
        self.assertEqual(shield.text_segment(elf), self.text)
        self.assertEqual(shield.build_id(elf), self.bid.hex())

    def test_spec_is_deterministic_per_nonce(self):
        a, b = shield.regions(SECRET, self.nonce), shield.regions(SECRET, self.nonce)
        self.assertEqual(a, b)
        self.assertEqual(len(a), shield.N_REGIONS)
        self.assertNotEqual(a, shield.regions(SECRET, Challenger(SECRET).issue()))
        self.assertTrue(all(0 <= p <= 65535 and 256 <= ln < 1280 for p, ln in a))

    def test_clean_report_has_no_findings_and_a_verified_proof(self):
        r = self.run_eval(clean_shield(self.nonce, self.text, self.bid.hex()), nonce=self.nonce)
        self.assertEqual(r.evidence, [])
        self.assertEqual(r.summary["proof"]["status"], "verified")

    def test_patched_code_fails_the_proof(self):
        patched = bytearray(self.text)
        for i in range(0, len(patched), 64):        # an inline hook in every 64 bytes
            patched[i] ^= 0xFF
        sh = clean_shield(self.nonce, bytes(patched), self.bid.hex())
        r = self.run_eval(sh, nonce=self.nonce)
        self.assertIn("SH_CODE_PROOF_FAIL", self.codes(r))
        self.assertEqual(r.summary["proof"]["status"], "mismatch")

    def test_proof_for_another_nonce_is_rejected(self):
        sh = clean_shield(self.nonce, self.text, self.bid.hex())
        r = self.run_eval(sh, nonce=Challenger(SECRET).issue())
        self.assertIn("SH_CODE_PROOF_FAIL", self.codes(r))

    def test_unknown_build_is_context_only(self):
        sh = clean_shield(self.nonce, self.text, "ab" * 20)
        r = self.run_eval(sh, nonce=self.nonce)
        self.assertEqual(r.evidence, [("C", "SH_UNKNOWN_BUILD")])

    def test_a_hook_that_hides_root_from_libc_disagrees_with_the_syscalls(self):
        sh = clean_shield(self.nonce, self.text, self.bid.hex())
        sh["paths"]["svc_faccessat"] = "10a0"          # raw syscall sees su, libc and Java do not
        sh["paths"]["svc_openat"] = "10a0"
        r = self.run_eval(sh, nonce=self.nonce)
        self.assertTrue({"SH_PATH_DISAGREE", "SH_ROOT_FILES"} <= self.codes(r))

    def test_faking_every_native_path_still_disagrees_with_java(self):
        sh = clean_shield(self.nonce, self.text, self.bid.hex())
        sh["java"]["paths"] = "1000"
        self.assertIn("SH_PATH_DISAGREE", self.codes(self.run_eval(sh, nonce=self.nonce)))

    def test_kernel_and_mount_findings(self):
        sh = clean_shield(self.nonce, self.text, self.bid.hex())
        sh["kernel"].update(ksu_reply=shield.KSU_REPLY, ksu_version=11986, overlay_on_system=2,
                            selinux_context="u:r:magisk:s0")
        sh["kernel_id"]["svc_uname"] = "5.15.1-ksu"
        codes = self.codes(self.run_eval(sh, nonce=self.nonce))
        self.assertTrue({"SH_KERNELSU", "DV_ROOT_MOUNTS", "SH_SELINUX_DOMAIN", "SH_KERNEL_ROOT", "SH_PATH_DISAGREE"} <= codes)

    def test_hooks_guards_and_factory_keybox(self):
        sh = clean_shield(self.nonce, self.text, self.bid.hex())
        sh["hooks"].update(sig_hits=1, patched=["openat"], tracer_pid=1234, maps_lines_stdio=850)
        sh["guard"].update(text_bad=2)
        sh["java"].update(xposed_class=True, bridge_native=False)
        codes = self.codes(self.run_eval(sh, nonce=self.nonce, kind="factory"))
        self.assertTrue({"SH_HOOK", "RT_CODE_PATCHED", "RT_TRACER_ATTACHED", "SH_PATH_DISAGREE", "SH_TAMPER",
                         "RT_XPOSED", "AT_FACTORY_KEYBOX"} <= codes)

    def test_factory_key_is_normal_before_android_16(self):
        sh = clean_shield(self.nonce, self.text, self.bid.hex())
        sh["java"]["first_api"] = 35
        r = self.run_eval(sh, nonce=self.nonce, kind="factory")
        self.assertNotIn("AT_FACTORY_KEYBOX", self.codes(r))
        self.assertEqual(r.summary["attestation_key"], "factory")

    def test_current_kernelsu_interfaces_and_seccomp(self):
        sh = clean_shield(self.nonce, self.text, self.bid.hex())
        sh["kernel"].update(ksu_fds=1)
        self.assertIn("SH_KERNELSU", self.codes(self.run_eval(sh, nonce=self.nonce)))
        sh = clean_shield(self.nonce, self.text, self.bid.hex())
        sh["seccomp"]["filters"] = 2
        self.assertEqual(self.run_eval(sh, nonce=self.nonce).evidence, [("C", "SH_SECCOMP_EXTRA")])

    def test_any_patched_page_in_a_system_library(self):
        sh = clean_shield(self.nonce, self.text, self.bid.hex())
        sh["hooks"]["lib_pages"]["libart.so"].update(diff=3)
        sh["hooks"]["lib_pages"]["libc.so"].update(inode_ok=False)
        self.assertTrue({"RT_CODE_PATCHED", "SH_PATH_DISAGREE"} <= self.codes(self.run_eval(sh, nonce=self.nonce)))

    def test_missing_shield_counts_only_for_shielded_versions(self):
        self.assertIn("SH_MISSING", self.codes(self.run_eval(None, version=6)))
        self.assertEqual(self.run_eval(None, version=5).evidence, [])
        self.assertIn("SH_MISSING", self.codes(self.run_eval({"native": False}, version=7)))


class TokenTest(unittest.TestCase):
    def test_issue_and_verify(self):
        s = Signer(SECRET)
        t = s.issue(session_pk="p1", install_id="i1", action="transfer", level=2, outcome="allow", issued_at=1000)
        ok = s.verify(t, action="transfer", install_id="i1", now=1100)
        self.assertTrue(ok["valid"])
        self.assertEqual(ok["claims"]["out"], "allow")
        self.assertEqual(s.verify(t, now=2000)["problem"], "expired")
        self.assertEqual(s.verify(t, action="add_payee", now=1100)["problem"], "issued for action 'transfer'")
        self.assertEqual(s.verify(t, install_id="i2", now=1100)["problem"], "issued to another install")
        self.assertFalse(Signer(b"x" * 32).verify(t, now=1100)["valid"])

    def test_token_is_opaque_and_cannot_be_altered(self):
        s = Signer(SECRET)
        t = s.issue(session_pk="p1", install_id="i1", action="transfer", level=5, outcome="block", issued_at=1000)
        raw = base64.urlsafe_b64decode(t[3:] + "==")
        self.assertNotIn(b"block", raw)
        self.assertNotIn(b"transfer", raw)
        flipped = bytearray(raw)
        flipped[20] ^= 1
        forged = "v2." + base64.urlsafe_b64encode(bytes(flipped)).rstrip(b"=").decode()
        self.assertFalse(s.verify(forged, now=1100)["valid"])
        self.assertEqual(s.verify("v1.abc.def", now=1100)["problem"], "malformed token")

    def test_token_is_bound_to_the_install_key(self):
        s = Signer(SECRET)
        t = s.issue(session_pk="p1", install_id="i1", action="transfer", level=1, outcome="allow",
                    issued_at=1000, key_fp="aa" * 32)
        self.assertTrue(s.verify(t, key_fp="aa" * 32, now=1001)["valid"])
        self.assertEqual(s.verify(t, key_fp="bb" * 32, now=1001)["problem"], "issued to another install key")
        unbound = s.issue(session_pk="p2", install_id="i1", action="transfer", level=1, outcome="allow", issued_at=1000)
        self.assertEqual(s.verify(unbound, key_fp="aa" * 32, now=1001)["problem"], "not bound to an attested key")

    def test_consume_makes_it_single_use(self):
        s = Signer(SECRET)
        t = s.issue(session_pk="p1", install_id="i1", action="transfer", level=1, outcome="allow", issued_at=1000)
        self.assertTrue(s.verify(t, consume=True, now=1001)["valid"])
        self.assertEqual(s.verify(t, consume=True, now=1002)["problem"], "already used")


class ApiShieldTest(unittest.TestCase):
    def make(self, **kw):
        settings = Settings(store="memory", config_path=Path(tempfile.mkdtemp()) / "none.json", **kw)
        return create_app(settings, MemoryStore(), ModelService(small_model_dir(), settings.ml_mode),
                          challenger=Challenger(SECRET), signer=Signer(SECRET))

    def test_challenge_carries_the_shield_spec(self):
        status, body = call(self.make(), "GET", "/v1/challenge")
        self.assertEqual(status, 200)
        self.assertEqual(body["shield"]["r"], shield.regions(SECRET, body["nonce"]))

    def test_collect_returns_a_token_the_business_api_can_verify(self):
        app = self.make()
        _, res = call(app, "POST", "/v1/collect", phone(action="transfer"))
        token = res["decision"]["token"]
        self.assertTrue(token)
        _, v = call(app, "POST", "/v1/verify-token", {"token": token, "action": "transfer"})
        self.assertTrue(v["valid"])
        self.assertEqual(v["outcome"], res["decision"]["outcome"])
        self.assertEqual(v["level"], res["decision"]["level"])
        self.assertFalse(v["key_bound"])        # the test payload carries no attestation
        _, bad = call(app, "POST", "/v1/verify-token", {"token": token[:-4] + ("AAAA" if not token.endswith("AAAA") else "BBBB")})
        self.assertFalse(bad["valid"])

    def test_minimal_responses_hide_the_reasons(self):
        _, res = call(self.make(response_detail="minimal"), "POST", "/v1/collect", phone())
        self.assertEqual(set(res), {"id", "decision"})
        self.assertEqual(set(res["decision"]), {"outcome", "action", "token", "token_expires_in"})

    def test_shielded_app_without_a_shield_report_is_flagged(self):
        _, res = call(self.make(), "POST", "/v1/collect", phone(app={"version_code": 6}))
        self.assertIn("SH_MISSING", [r["code"] for r in res["decision"]["reasons"]])
        self.assertEqual(res["shield"], {"status": "missing", "findings": [
            {"code": "SH_MISSING", "why": "a shielded app version sent no native shield report"}]})


if __name__ == "__main__":
    unittest.main()


class KeyKindTest(unittest.TestCase):
    def cert(self, name, issuer_name, key, signer, ext_oid=None, days=3650):
        import datetime as dt
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        from cryptography.x509.oid import NameOID
        b = (x509.CertificateBuilder()
             .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
             .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_name)]))
             .public_key(key.public_key()).serial_number(x509.random_serial_number())
             .not_valid_before(dt.datetime(2025, 1, 1)).not_valid_after(dt.datetime(2025, 1, 1) + dt.timedelta(days=days)))
        if ext_oid:
            b = b.add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier(ext_oid), b"\x30\x00"), critical=False)
        return b.sign(signer, hashes.SHA256())

    def chain(self, ext_oid=None, issuer="Root"):
        from cryptography.hazmat.primitives.asymmetric import ec
        k = [ec.generate_private_key(ec.SECP256R1()) for _ in range(3)]
        root = self.cert("Root", "Root", k[2], k[2])
        att = self.cert("Attestation Key", issuer, k[1], k[2], ext_oid)
        leaf = self.cert("Android Keystore Key", "Attestation Key", k[0], k[1])
        return [leaf, att, root]

    def test_provisioning_extension_marks_rkp(self):
        from trustpoc.attestation import key_kind
        self.assertEqual(key_kind(self.chain("1.3.6.1.4.1.11129.2.1.30")), "rkp")
        self.assertEqual(key_kind(self.chain()), "factory")
        self.assertEqual(key_kind(self.chain(issuer="Droid CA3")), "rkp")

    def test_bundled_roots_include_the_2026_root(self):
        from cryptography import x509
        pem = (Path(__file__).resolve().parents[1] / "data" / "attestation_roots" / "google_roots.pem").read_bytes()
        names = [c.subject.rfc4514_string() for c in x509.load_pem_x509_certificates(pem)]
        self.assertTrue(any("Key Attestation CA1" in n for n in names))
