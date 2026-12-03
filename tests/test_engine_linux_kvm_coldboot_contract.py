"""R1017: source-only QA safeguards; no KVM, host service or sudo in unit tests."""
from __future__ import annotations

import hashlib
import io
from pathlib import Path
import tarfile
import tempfile
import unittest

from tools import r1017_firecracker_coldboot_qa as qa

ROOT = Path(__file__).resolve().parents[1]
GUEST = ROOT / "tests" / "r1017_linux_kvm_guest.py"
HOST = ROOT / "tools" / "r1017_firecracker_coldboot_qa.py"


class IsolatedColdBootContracts(unittest.TestCase):
    def test_exact_guest_source_and_vendor_pins(self):
        self.assertEqual(hashlib.sha256(GUEST.read_bytes()).hexdigest(),
                         qa.GUEST_TEST_SHA256)
        self.assertEqual(
            qa.FIRECRACKER_ARCHIVE_SHA256,
            "1ac8eec866dd5eea14efecf6323e22b23eea24054545338a5b34bc5bca6623cd")
        self.assertEqual(
            qa.GUEST_KERNEL_SHA256,
            "ac04d058115f86026dc74018f3c9593eb05a0344f5c25c88e445b2e72b937832")
        self.assertEqual(qa.FIRECRACKER_VERSION, "v1.18.0")

    def test_only_ephemeral_offline_vm_and_no_host_mount(self):
        s = HOST.read_text(encoding="utf-8")
        self.assertIn('os.access("/dev/kvm", os.R_OK | os.W_OK)', s)
        self.assertIn('tempfile.TemporaryDirectory(', s)
        self.assertIn('dir="/var/tmp"', s)
        self.assertIn('"is_read_only": False', s)
        self.assertIn('firecracker_archive_sha256', s)
        self.assertNotIn('"network-interfaces":', s)
        self.assertNotIn("shell=True", s)
        self.assertNotIn("tar.extractall", s)
        self.assertNotIn("os.system(", s)
        self.assertNotIn("subprocess.Popen(", s)
        self.assertIn("R1017_GUEST_SOURCE_NOT_CLEAN", s)
        self.assertIn("R1017_OFFICIAL_ASSET_SHA_DRIFT", s)

    def test_three_guest_kernel_recovery_boundaries_explicitly_fixture_only(self):
        s = GUEST.read_text(encoding="utf-8")
        for marker in qa.EXPECTED_BOOT_MARKERS:
            self.assertIn(marker, s)
        self.assertIn("TwoScopeFixtureCoordinator", s)
        self.assertIn("fault_after=", s)
        self.assertIn("FORWARD_RECOVERY_REQUIRED", s)
        self.assertIn("OWNER_DATA_MUST_SURVIVE_ALL_COLD_BOOTS", s)
        self.assertIn('"native_os_authorized": False', s)
        self.assertIn('"power_cut_accepted": False', s)
        self.assertEqual(qa.EXPECTED_FINAL["guest_cold_boots"], 3)
        self.assertIs(qa.EXPECTED_FINAL["native_os_authorized"], False)
        self.assertIs(qa.EXPECTED_FINAL["power_cut_accepted"], False)
        h = HOST.read_text(encoding="utf-8")
        for flag in (
                '"native_systemd_authorized": False',
                '"native_installation_accepted": False',
                '"native_rollback_accepted": False',
                '"hardware_power_cut_tested": False',
                '"same_vm_in_guest_reboot_tested": False'):
            self.assertIn(flag, h)

    def test_official_archive_extract_is_exact_member_only(self):
        member = (
            "release-v1.18.0-x86_64/"
            "firecracker-v1.18.0-x86_64")
        with tempfile.TemporaryDirectory(prefix="dim-r1017-tar-") as temp:
            path = Path(temp)
            cases = [
                ("foreign", "R1017_FIRECRACKER_MEMBER_MISSING"),
                ("symlink", "R1017_FIRECRACKER_MEMBER_INVALID"),
                ("tiny", "R1017_FIRECRACKER_MEMBER_INVALID"),
            ]
            for name, reason in cases:
                with self.subTest(case=name):
                    package = path / (name + ".tgz")
                    with tarfile.open(package, "w:gz") as tar:
                        data = b"abc"
                        meta = tarfile.TarInfo(
                            "escape/../../outside" if name == "foreign"
                            else member)
                        if name == "symlink":
                            meta.type = tarfile.SYMTYPE
                            meta.linkname = "../../../../outside"
                            tar.addfile(meta)
                        else:
                            meta.size = len(data)
                            tar.addfile(meta, io.BytesIO(data))
                    with self.assertRaisesRegex(RuntimeError, reason):
                        qa.firecracker_binary(package, path)
                    self.assertFalse((path / "firecracker").exists())
                    self.assertFalse((path / "outside").exists())

    def test_small_hash_uses_actual_file_bytes(self):
        with tempfile.TemporaryDirectory(prefix="dim-r1017-hash-") as temp:
            path = Path(temp) / "hash-target"
            path.write_bytes(b"R1017\x00exact bytes")
            self.assertEqual(qa.sha256(path),
                             hashlib.sha256(path.read_bytes()).hexdigest())


if __name__ == "__main__":
    unittest.main()
