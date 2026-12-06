"""Register a release build's native shield so the server can check the app's proof of code.

    python tools/shield_manifest.py app-release.apk [--out data/shield_builds]

Copies every lib/<abi>/libcore.so in the APK to <out>/<build_id>.so (the GNU build id the app
reports). Run it for every APK you publish; the server reads the folder (SHIELD_BUILDS_DIR) at
request time, so no restart is needed. Only the executable segment is ever used.
"""
import argparse
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from trustpoc.shield import build_id, text_segment  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("apk", type=Path)
    ap.add_argument("--out", type=Path, default=Path(__file__).resolve().parents[1] / "data" / "shield_builds")
    a = ap.parse_args()
    a.out.mkdir(parents=True, exist_ok=True)
    found = 0
    with zipfile.ZipFile(a.apk) as z:
        for name in z.namelist():
            if not (name.startswith("lib/") and name.endswith("/libcore.so")):
                continue
            elf = z.read(name)
            bid, text = build_id(elf), text_segment(elf)
            if not bid or text is None:
                print(f"skip {name}: no build id or executable segment", file=sys.stderr)
                continue
            (a.out / f"{bid}.so").write_bytes(elf)
            print(f"{name.split('/')[1]:12} build {bid}  code {len(text)} bytes")
            found += 1
    if not found:
        print("no lib/*/libcore.so in this APK", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
