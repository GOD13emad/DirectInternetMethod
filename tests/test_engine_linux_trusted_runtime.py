"""Trusted runtime candidate tests; no root provisioning or native mutation."""
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile

from installer_engine.engine import EngineError
from tools.build_linux_trusted_runtime import (
    ROOT, SOURCE_PIN, LAYOUT_PIN, build, candidate_bytes,
)
from tests.test_engine_scoped_layout import _static_assignment


class TrustedRuntimeCandidate(unittest.TestCase):
    def test_layout_checkout_preserves_exact_independent_pin(self):
        attributes = (ROOT / ".gitattributes").read_text("utf-8").splitlines()
        self.assertIn("linux/native_layout.json text eol=lf", attributes)
        layout = (ROOT / "linux/native_layout.json").read_bytes()
        self.assertNotIn(b"\r", layout)
        self.assertEqual(hashlib.sha256(layout).hexdigest(), LAYOUT_PIN)

    def test_current_reviewed_shared_bootstrap_pin_matches_native_vm_gate(self):
        # Distinct SHA-pinned revision of the same single shared runtime.
        # If any bundled engine module changes, this MUST fail closed until
        # the new binary is independently reviewed and cross-OS reproduced.
        expected = "1954bddc42005df8292efe041a575a29572a8dfc766dc9208ba2c4bf200389b7"
        actual = candidate_bytes()
        self.assertEqual(len(actual), 289432)
        self.assertEqual(hashlib.sha256(actual).hexdigest(), expected)
        workflow = (ROOT / ".github/workflows/ci.yml").read_text("utf-8")
        guarded = (ROOT / "tests/r782_hosted_trusted_entry_ephemeral.py").read_text("utf-8")
        self.assertIn(expected, workflow)
        self.assertIn(expected.upper(), guarded)
        self.assertIn("SHARED_RUNTIME_PIN", guarded)

    def test_exact_deterministic_archive_and_no_clobber(self):
        blob = candidate_bytes()
        self.assertEqual(blob, candidate_bytes())
        with zipfile.ZipFile(io.BytesIO(blob)) as z:
            self.assertEqual(z.testzip(), None)
            self.assertEqual(z.namelist(), sorted(z.namelist()))
            for path in (ROOT / "installer_engine").glob("*.py"):
                self.assertEqual(z.read("installer_engine/" + path.name),
                                 path.read_bytes().replace(b"\r\n", b"\n"))
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp) / "bundle"
            result = build(out)
            self.assertEqual(result["sha256"], hashlib.sha256(blob).hexdigest())
            self.assertFalse(result["native_installation_accepted"])
            self.assertFalse(result["publisher_authenticated"])
            self.assertEqual((out / "privileged_entry.py").read_bytes(), blob)
            with self.assertRaisesRegex(EngineError, "DESTINATION_NOT_FRESH"):
                build(out)
            self.assertEqual((out / "privileged_entry.py").read_bytes(), blob)
        self.assertEqual(hashlib.sha256((ROOT / "tools/security/privileged_entry.py").read_bytes()).hexdigest(), SOURCE_PIN)
        self.assertEqual(hashlib.sha256((ROOT / "linux/native_layout.json").read_bytes()).hexdigest(), LAYOUT_PIN)

    @unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0,
                         "real rootless Linux source custody required")
    def test_real_archive_preflight_and_frozen_source_no_root(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            out = base / "bundle"
            build(out)
            archive = out / "privileged_entry.py"
            package = base / "DirectInternetMethod_1.5.7_Linux_x86_64"
            package.mkdir()
            rows = []
            for src, dst in _static_assignment(ROOT / "build_linux_package.py", "FILES"):
                raw = (ROOT / src).read_bytes()
                if Path(dst).suffix.lower() in {".sh", ".py", ".md", ".txt", ".svg", ".json"}:
                    raw = raw.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
                target = package / dst
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(raw)
                rows.append(dict(file=dst, bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest().upper()))
            manifest = dict(schema=1, product="Direct Internet Method", version="1.5.7",
                            platform="linux-x86_64", files=rows)
            (package / "PACKAGE_MANIFEST.json").write_bytes((json.dumps(manifest, ensure_ascii=False, indent=2)+"\n").encode())
            (package / "SHA256SUMS.txt").write_bytes("".join(
                f'{x["sha256"]}  {x["file"]}\n' for x in rows).encode())
            private = base / "private"
            private.mkdir(mode=0o700)
            args = ["--action", "install", "--source", str(package)]
            # CLI retains the exact fixed native trust path and root/Polkit checks.
            for flags, reason in [((), "ISOLATED_PYTHON_REQUIRED"), (("-I",), "ROOT_REQUIRED")]:
                r = subprocess.run([sys.executable,*flags,str(archive),*args], capture_output=True,text=True,timeout=10)
                self.assertEqual(r.returncode,86,r.stderr)
                self.assertIn(reason,r.stderr)
            # Exercise the actual archive's original pinned source reader with
            # the real shared compiler; this is only an unprivileged fixture.
            program = r"""
import os,sys
from pathlib import Path
sys.path.insert(0,sys.argv[1])
import dim_trusted_bootstrap as m
import installer_engine.native_handoff as handoff
assert handoff.__file__.startswith(sys.argv[1]+"/")
source,private=map(Path,sys.argv[2:])
old=m.EMBEDDED_LAYOUT_SHA
m.EMBEDDED_LAYOUT_SHA="0"*64
try:
    m.freeze_package(source,private,os.geteuid())
except m.AdmissionError as exc:
    assert "SHARED_PREFLIGHT:LAYOUT_PIN_MISMATCH" in str(exc),str(exc)
else:
    raise AssertionError("MISSING_SHARED_PREFLIGHT")
assert not list(private.iterdir())
m.EMBEDDED_LAYOUT_SHA=old
frozen=m.freeze_package(source,private,os.geteuid())
assert frozen.name==source.name
assert len([p for p in frozen.rglob("*") if p.is_file()])==30
for p in frozen.rglob("*"):
    if p.is_file():
        assert p.read_bytes()==(source/p.relative_to(frozen)).read_bytes()
# Test-owned directory made removable before returning.
frozen.chmod(0o700)
print("SHARED_PREFLIGHT_AND_EXACT_FREEZE_PASS")
"""
            r = subprocess.run([sys.executable,"-I","-B","-c",program,str(archive),
                                str(package),str(private)],capture_output=True,text=True,timeout=20)
            self.assertEqual(r.returncode,0,r.stdout+r.stderr)
            self.assertIn("SHARED_PREFLIGHT_AND_EXACT_FREEZE_PASS",r.stdout)


if __name__=="__main__":
    unittest.main()
