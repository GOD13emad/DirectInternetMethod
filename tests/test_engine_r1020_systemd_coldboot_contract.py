"""R1020 source-only safeguards for disposable real-systemd KVM recovery QA."""
from __future__ import annotations

import hashlib
from pathlib import Path
import tempfile
import unittest

from tools import r1020_firecracker_systemd_coldboot_qa as qa
from tools import r1017_firecracker_coldboot_qa as core

ROOT = Path(__file__).resolve().parents[1]
BUNDLE = ROOT / "tools/native_fixtures/linux"
RUNNER = ROOT / "tools/r1020_firecracker_systemd_coldboot_qa.py"


class SystemdKernelColdBootContracts(unittest.TestCase):
    def test_exact_pinned_original_files_and_guest_code(self):
        for name, sha in qa.STATIC_GUEST_PINS.items():
            with self.subTest(name=name):
                self.assertEqual(hashlib.sha256(
                    (BUNDLE / name).read_bytes()).hexdigest(), sha)
        self.assertEqual(hashlib.sha256(
            (ROOT / "tests/r1017_linux_kvm_guest.py").read_bytes()
        ).hexdigest(), core.GUEST_TEST_SHA256)
        self.assertEqual(
            qa.SQUASHFS_SHA256,
            "6d9c3698d2234b9179f7936f8bd681b093ffa612badee2c2a64f7ab3e4bb6a7d")
        attrs = (ROOT / ".gitattributes").read_text("utf-8")
        self.assertIn(
            "tools/native_fixtures/linux/r1020_managed_code.service text eol=lf",
            attrs)
        self.assertIn(
            "tools/native_fixtures/linux/r1020_guest.target text eol=lf",
            attrs)

    def test_actual_systemd_pid1_root_execution_and_exact_unit_cgroup(self):
        worker = (BUNDLE / "r1020_service_worker.py").read_text("utf-8")
        service = (BUNDLE / "r1020_managed_code.service").read_text("utf-8")
        init = (BUNDLE / "r1020_guest_init.sh").read_text("utf-8")
        target = (BUNDLE / "r1020_guest.target").read_text("utf-8")
        for marker in (
            'os.geteuid()==0',
            '"/proc/1/comm"',
            '=="systemd"',
            '"INVOCATION_ID"',
            '"/proc/self/cgroup"',
            '"dim-r1020-managed-code.service"',
            "R1020_ACTUAL_SYSTEMD_ROOT_SERVICE_SUPERVISOR_VERIFIED",
            'runpy.run_path("/opt/dim/guest_roundtrip.py",run_name="__main__")',
        ):
            self.assertIn(marker, worker)
        self.assertIn("ExecStart=/usr/bin/python3 /opt/dim/r1020_service_worker.py",
                      service)
        self.assertIn("ExecStartPost=/usr/bin/systemctl --no-block reboot",
                      service)
        self.assertIn("StandardOutput=tty", service)
        self.assertIn("TTYPath=/dev/ttyS0", service)
        self.assertIn("NoNewPrivileges=yes", service)
        self.assertIn("DefaultDependencies=no", target)
        self.assertIn("Requires=local-fs.target dim-r1020-managed-code.service",
                      target)
        self.assertIn("exec /usr/lib/systemd/systemd --system --unit=dim-r1020.target",
                      init)
        self.assertIn("chown -R 0:0 /etc/systemd/system /opt/dim /state /packages",
                      init)

    def test_runner_does_not_authorize_native_product_or_change_host(self):
        content = RUNNER.read_text("utf-8")
        self.assertIn('os.geteuid() == 0', content)
        self.assertIn('os.access("/dev/kvm", os.R_OK | os.W_OK)', content)
        self.assertIn('tempfile.TemporaryDirectory(', content)
        self.assertIn('dir="/var/tmp"', content)
        self.assertNotIn('"network-interfaces":', content)
        self.assertNotIn("shell=True", content)
        self.assertNotIn("os.system(", content)
        self.assertIn('"os_native_installation_authorized": False', content)
        self.assertIn('"native_rollback_accepted": False', content)
        self.assertIn('"physical_power_loss_tested": False', content)
        self.assertIn('"publisher_authenticated": False', content)
        self.assertIn('"same_vm_in_guest_reboot_tested": False', content)
        self.assertIn('"no_guest_network_configured": True', content)
        self.assertIn("R1020_OFFICIAL_EXACT_IMAGE_SHA_DRIFT", content)
        self.assertIn("R1020_DIRTY_QA_SOURCE_DENIED", content)

    def test_guest_output_proves_three_distinct_kernel_runs_and_owner_data(self):
        content = RUNNER.read_text("utf-8")
        self.assertIn("R1020_SYSTEMD_BOOT", content)
        self.assertIn("core.EXPECTED_BOOT_MARKERS", content)
        self.assertIn("SYSTEMD_MARKER", content)
        self.assertIn('("activated-cut", "finalizing-cut", "complete")', content)
        self.assertIn("core.EXPECTED_FINAL", content)
        self.assertIn("core.EXPECTED_OWNER_DATA", content)
        self.assertIn("R1020_FINAL_JOURNAL_OR_OWNER_BYTES_DRIFT", content)
        self.assertIn(
            "PASS_THREE_REAL_LINUX_SYSTEMD_KERNEL_COLD_BOOTS_FILE_ONLY",
            content)

    def test_non_directory_and_symlinked_rootfs_target_fails_before_write(self):
        with tempfile.TemporaryDirectory(prefix="dim-r1020-guard-") as temp:
            root = Path(temp)
            (root / "opt").write_bytes(b"owned sentinel")
            with self.assertRaisesRegex(
                    RuntimeError, "R1020_GUEST_DIRECTORY_NOT_DIR"):
                qa.secure_directory(root, "opt/dim")
            self.assertEqual((root / "opt").read_bytes(), b"owned sentinel")
            self.assertFalse((root / "opt/dim").exists())


if __name__ == "__main__":
    unittest.main()
