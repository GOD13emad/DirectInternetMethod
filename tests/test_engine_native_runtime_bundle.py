"""Windows onedir artifact inventory contracts; no native deployment."""
import tempfile
from pathlib import Path
import unittest
from installer_engine.engine import EngineError, read_package
from tools.build_native_engine_bundle import seal_runtime


class NativeRuntimeBundle(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="dim-native-runtime-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.payload = self.root / "payload"
        self.payload.mkdir()
        (self.payload / "dim-universal-engine.exe").write_bytes(b"synthetic launcher")
        (self.payload / "_internal").mkdir()
        self.dll = self.payload / "_internal/python.dll"
        self.dll.write_bytes(b"synthetic dependency")

    def test_exact_inventory_and_tamper(self):
        result = seal_runtime(self.root, "1.5.7")
        self.assertFalse(result["native_installation_accepted"])
        self.assertFalse(result["publisher_authenticated"])
        self.assertEqual(result["files"], 2)
        pin = result["manifest_sha256"]
        read_package(self.root, pin, "windows-x86_64")
        self.dll.write_bytes(b"modified")
        with self.assertRaisesRegex(EngineError, "PACKAGE_FILE_SHA_MISMATCH"):
            read_package(self.root, pin, "windows-x86_64")

    def test_extra_dependency_refused(self):
        pin = seal_runtime(self.root, "1.5.7")["manifest_sha256"]
        (self.payload / "_internal/extra.dll").write_bytes(b"foreign")
        with self.assertRaisesRegex(EngineError, "PACKAGE_UNDECLARED_OR_MISSING_MEMBER"):
            read_package(self.root, pin, "windows-x86_64")

    def test_onefile_only_rejected(self):
        self.dll.unlink()
        with self.assertRaisesRegex(EngineError, "RUNTIME_NOT_WINDOWS_ONEDIR"):
            seal_runtime(self.root, "1.5.7")
        self.assertFalse((self.root / "manifest.json").exists())

    def test_existing_manifest_preserved(self):
        marker = self.root / "manifest.json"
        marker.write_bytes(b"foreign")
        with self.assertRaisesRegex(EngineError, "RUNTIME_BUNDLE_NOT_FRESH"):
            seal_runtime(self.root, "1.5.7")
        self.assertEqual(marker.read_bytes(), b"foreign")


if __name__ == "__main__":
    unittest.main()
