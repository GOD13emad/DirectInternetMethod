"""Exercise the actual manifest builder against disposable, non-executable input."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from installer_engine.engine import hash_file
from tools.build_native_engine_bundle import seal_runtime

ROOT = Path(__file__).resolve().parents[1]


class ForwardWindowsPackaging(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="dim-forward-package-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.windows = self.root / "windows"
        (self.root / "tests").mkdir()
        shutil.copyfile(ROOT / "tests/build_windows_manifest.py",
                        self.root / "tests/build_windows_manifest.py")
        shutil.copytree(ROOT / "installer_engine", self.root / "installer_engine",
                        ignore=shutil.ignore_patterns("__pycache__"))
        self.release = json.loads((ROOT / "windows/RELEASE.json").read_text("utf-8-sig"))
        original = json.loads((ROOT / "windows/manifest.json").read_text("utf-8-sig"))
        for row in original["files"]:
            src = self.windows / row["source"]
            src.parent.mkdir(parents=True, exist_ok=True)
            src.write_bytes(("SYNTHETIC " + row["source"]).encode())
        self.metadata = self.windows / "RELEASE.json"
        self.manifest = self.windows / "manifest.json"
        self.runtime = self.windows / "engine-runtime"
        self.payload = self.runtime / "payload"
        (self.payload / "_internal").mkdir(parents=True)
        (self.payload / "dim-universal-engine.exe").write_bytes(b"NOT EXECUTABLE")
        self.dll = self.payload / "_internal/python.dll"
        self.dll.write_bytes(b"NOT A DLL")
        self.pin = seal_runtime(self.runtime, "1.5.8")["manifest_sha256"]
        self.set_version("1.5.8")

    def set_version(self, value):
        self.release["version"] = value
        self.metadata.write_text(json.dumps(self.release), encoding="utf-8")

    def invoke(self, *args):
        return subprocess.run([sys.executable, "-B",
            str(self.root / "tests/build_windows_manifest.py"), *args],
            cwd=self.root, capture_output=True, text=True, timeout=30)

    def test_exact_runtime_inventory_and_legacy_mode(self):
        r = self.invoke("--forward-runtime-sha256", self.pin)
        self.assertEqual(r.returncode, 0, r.stderr)
        d = json.loads(self.manifest.read_text())
        self.assertEqual(d["version"], "1.5.8")
        rows = [x for x in d["files"] if x["file"].startswith("engine/")]
        self.assertEqual(len(rows), 3)
        self.assertTrue(all(x["scope"] == "privileged" for x in rows))
        self.assertEqual({x["file"] for x in rows}, {
            "engine/manifest.json", "engine/payload/dim-universal-engine.exe",
            "engine/payload/_internal/python.dll"})
        self.assertEqual(next(x for x in rows if x["file"] == "engine/manifest.json")["sha256"].lower(), self.pin)
        self.set_version("1.5.7")
        r = self.invoke()
        self.assertEqual(r.returncode, 0, r.stderr)
        d = json.loads(self.manifest.read_text())
        self.assertEqual(d["version"], "1.5.7")
        self.assertFalse(any(x["file"].startswith("engine/") for x in d["files"]))

    def test_pin_required_wrong_pin_and_modified_dependency(self):
        self.manifest.write_bytes(b"original")
        for args, reason in [((), "FORWARD_RUNTIME_PIN_REQUIRED"),
             (("--forward-runtime-sha256", "0"*64), "MANIFEST_PIN_MISMATCH")]:
            r = self.invoke(*args)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn(reason, r.stderr)
            self.assertEqual(self.manifest.read_bytes(), b"original")
        self.dll.write_bytes(b"tampered")
        r = self.invoke("--forward-runtime-sha256", self.pin)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("PACKAGE_FILE_SHA_MISMATCH", r.stderr)
        self.assertEqual(self.manifest.read_bytes(), b"original")

    def test_runtime_version_binding(self):
        for v, reason in [("1.5.7", "FORWARD_VERSION_REQUIRED"),
                          ("1.5.9", "FORWARD_RUNTIME_VERSION_DRIFT")]:
            self.set_version(v)
            r = self.invoke("--forward-runtime-sha256", self.pin)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn(reason, r.stderr)
            self.assertFalse(self.manifest.exists())


if __name__ == "__main__":
    unittest.main()
