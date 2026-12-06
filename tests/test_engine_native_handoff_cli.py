"""Read-only cross-language native handoff, never OS authorization."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from tests.test_engine_scoped_layout import _current_source_manifest

ROOT = Path(__file__).resolve().parents[1]
PLATFORM = "windows-x86_64" if os.name == "nt" else "linux-x86_64"


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


class NativeHandoffCLI(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="dim-handoff-readonly-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.manifest = self.root / "manifest.json"
        self.layout = self.root / "layout.json"
        if os.name == "nt":
            raw = (ROOT / "windows/manifest.json").read_bytes()
            self.expected = {"privileged": 674, "user": 7}
        else:
            raw = json.dumps(_current_source_manifest()).encode()
            self.layout.write_bytes((ROOT / "linux/native_layout.json").read_bytes())
            self.expected = {"privileged": 13, "user": 8}
        self.manifest.write_bytes(raw)
        self.pin = digest(raw)

    def invoke(self, *extra, pin=None, platform=PLATFORM):
        args = [sys.executable, "-B", "-m", "installer_engine", "native-preflight",
                "--platform", platform, "--source-manifest", str(self.manifest),
                "--expected-manifest-sha256", self.pin if pin is None else pin]
        if self.layout.exists():
            args += ["--layout", str(self.layout), "--layout-sha256", digest(self.layout.read_bytes())]
        return subprocess.run(args + list(extra), cwd=ROOT, capture_output=True,
                              text=True, timeout=20)

    def test_exact_native_source_plan_receipt_no_writes(self):
        before = {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in self.root.iterdir()}
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        doc = json.loads(result.stdout)
        self.assertEqual(doc["status"], "READONLY_NATIVE_SOURCE_PLAN_NOT_AUTHORIZED")
        self.assertEqual(doc["source_manifest_sha256"], self.pin)
        self.assertEqual(doc["scope_files"], self.expected)
        self.assertEqual([x["name"] for x in doc["scope_pins"]], ["privileged", "user"])
        for field in ("native_installation_accepted", "publisher_authenticated",
                      "source_payload_verified", "privileged_broker_implemented"):
            self.assertIs(doc[field], False)
        self.assertEqual(before, {p.name: (p.read_bytes(), p.stat().st_mtime_ns)
                                 for p in self.root.iterdir()})

    def test_wrong_pin_and_fixture_flags_fail_closed(self):
        for extra, pin, reason in (((), "0" * 64, "NATIVE_HANDOFF_MANIFEST_PIN_MISMATCH"),
            (("--accepted",), None, "NATIVE_PREFLIGHT_READONLY_OPTIONS_ONLY"),
            (("--quiesced",), None, "NATIVE_PREFLIGHT_READONLY_OPTIONS_ONLY"),
            (("--native-unregistered",), None, "NATIVE_PREFLIGHT_READONLY_OPTIONS_ONLY"),
            (("--root", str(self.root / "forbidden")), None, "NATIVE_PREFLIGHT_READONLY_OPTIONS_ONLY")):
            with self.subTest(extra=extra, pin=pin):
                result = self.invoke(*extra, pin=pin)
                self.assertEqual(result.returncode, 3, result.stderr)
                self.assertEqual(json.loads(result.stderr)["reason"], reason)
        self.assertFalse((self.root / "forbidden").exists())

    def test_duplicate_manifest_fields_refused_even_with_correct_pin(self):
        raw = self.manifest.read_bytes().replace(b"{", b'{"schema":999,', 1)
        self.manifest.write_bytes(raw)
        result = self.invoke(pin=digest(raw))
        self.assertEqual(result.returncode, 3, result.stderr)
        self.assertIn("DUPLICATE_JSON_KEY", result.stderr)


if __name__ == "__main__":
    unittest.main()
