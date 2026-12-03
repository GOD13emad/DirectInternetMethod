"""R1021: independent source and security guard for real systemd fixture QA."""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

from tools import r1021_firecracker_systemd_native_rollback_qa as qa
from tests import r1021_linux_native_unit_roundtrip as guest
from installer_engine.engine import EngineError

ROOT = Path(__file__).resolve().parents[1]
GUEST = ROOT / "tests/r1021_linux_native_unit_roundtrip.py"
RUNNER = ROOT / "tools/r1021_firecracker_systemd_native_rollback_qa.py"


class R1021Contract(unittest.TestCase):
    def test_exact_guest_source_and_four_cold_boot_boundaries(self):
        self.assertEqual(hashlib.sha256(GUEST.read_bytes()).hexdigest(),
                         qa.GUEST_SCRIPT_SHA256)
        self.assertEqual(len(qa.MARKERS), 4)
        self.assertEqual(
            qa.PHASES,
            ("rollback-required", "forward-required", "remove-required",
             "complete"))
        s = GUEST.read_text("utf-8")
        for marker in qa.MARKERS:
            self.assertIn(marker, s)
        self.assertIn("UniversalFixtureInstaller", s)
        self.assertIn("engine.recover()", s)
        self.assertIn('engine.commit(fault_after="privileged")', s)
        self.assertIn("adapter.complete_on_apply = False", s)
        self.assertIn("engine.begin_uninstall()", s)
        self.assertIn("engine.finish_uninstall()", s)

    def test_actual_systemd_unit_change_is_literal_path_and_command_only(self):
        s = GUEST.read_text("utf-8")
        self.assertEqual(guest.UNIT, "dim-r1021-native-fixture.service")
        self.assertEqual(str(guest.UNIT_PATH).replace(chr(92), "/"),
                         "/etc/systemd/system/dim-r1021-native-fixture.service")
        for verb in ('"stop"', '"start"', '"enable"', '"disable"', '"daemon-reload"'):
            self.assertIn(verb, s)
        self.assertIn('["/usr/bin/systemctl", "--no-pager", *args]', s)
        self.assertNotIn("shell=True", s)
        self.assertNotIn("os.system(", s)
        self.assertNotIn("sudo ", s)
        self.assertIn('os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW', s)
        self.assertIn("os.replace(tmp, UNIT_PATH)", s)
        self.assertIn("os.fsync(stream.fileno())", s)
        self.assertIn("fsync_dir(UNIT_PATH.parent)", s)
        self.assertIn("R1021_NATIVE_UNIT_SYMLINK_REFUSED", s)
        self.assertIn("R1021_NATIVE_PREIMAGE_IDENTITY_DRIFT", s)
        self.assertIn('"native_os_authorized": False', s)
        self.assertIn('"physical_power_cut_tested": False', s)

    def test_activated_code_scope_is_checked_without_premature_commit(self):
        src = GUEST.read_text("utf-8")
        self.assertIn("slot._installed()", src)
        self.assertIn("slot._pending()", src)
        self.assertIn('pending["new"]', src)
        self.assertIn("slot.previous.is_dir()", src)
        self.assertIn("validate_slot(slot.current, record[", src)
        self.assertIn("R1021_INFLIGHT_CODE_PENDING_DRIFT", src)
        self.assertIn("R1021_FINALIZED_CODE_ORPHANED_SLOT", src)
        self.assertNotIn('Engine(root, PLATFORM).verify()', src)
        # Native version is still compared against the observed real unit.
        self.assertIn("adapter.observed_version() != version", src)

    def test_stopped_native_service_preimage_is_pinned_and_strictly_typed(self):
        unit = guest.unit_bytes("1.5.6")
        doc = {"schema": 1, "version": "1.5.6",
               "unit_sha256": hashlib.sha256(unit).hexdigest(),
               "unit_b64": base64.b64encode(unit).decode("ascii"),
               "enabled": True, "active": False}
        def verify(candidate, *, pin_override=None):
            raw = (json.dumps(candidate, sort_keys=True,
                              separators=(",", ":")) + "\n").encode("ascii")
            intent = {
                "old": "1.5.6",
                "preimage_sha256": (
                    pin_override if pin_override is not None else
                    hashlib.sha256(raw).hexdigest())}
            return guest.RealSystemdFixtureAdapter._checked_preimage(raw, intent)
        self.assertIs(verify(doc)["active"], False)
        with self.assertRaisesRegex(EngineError, "R1023_NATIVE_PREIMAGE_PIN_MISMATCH"):
            verify(doc, pin_override="0" * 64)
        for key, changed in (
                ("active", "false"),
                ("enabled", 1),
                ("unit_sha256", "0" * 64),
                ("unit_b64", "not-base64"),
                ("version", "1.5.7")):
            invalid = dict(doc, **{key: changed})
            with self.subTest(key=key):
                with self.assertRaises(EngineError):
                    verify(invalid)

    def test_r1023_persists_original_native_run_state_before_restore(self):
        s = GUEST.read_text("utf-8")
        start = s.index("    def restore(self, snapshot: bytes, intent: dict)")
        end = s.index("    def restored(self, _intent: dict)", start)
        native = s[start:end]
        self.assertIn("atomic_json(RESTORE_PLAN,", native)
        self.assertLess(native.index("atomic_json(RESTORE_PLAN,"),
                        native.index("self.quiesce()"))
        self.assertIn('record["intent_sha256"] != intent_sha256(intent)', native)
        self.assertIn('record["preimage_sha256"] != intent["preimage_sha256"]', native)
        self.assertIn('if doc["active"] and not self.active():', native)
        self.assertIn('if self.active() is not doc["active"]:', native)
        self.assertLess(
            native.index('atomic_json(RESTORED,'),
            native.index('RESTORE_PLAN.unlink()'))
        self.assertIn("R1023_NATIVE_RESTORED_RUN_STATE_DRIFT", native)
        self.assertIn('"original_stopped_native_state_restored": True', s)
        r = RUNNER.read_text("utf-8")
        self.assertIn('p.add_argument("--stopped-baseline"', r)
        self.assertEqual(len(qa.STOP_MARKERS), 2)
        self.assertEqual(qa.STOP_PHASES,
                         ("stopped-rollback-required", "complete"))
        self.assertIn(
            "PASS_REAL_SYSTEMD_ORIGINAL_STOPPED_PREIMAGE_AFTER_VM_RESTART_FIXTURE",
            r)
        self.assertIn('"original_stopped_native_state_restored": stopped_baseline', r)
        self.assertIn('"hardware_power_cut_tested": False', r)
        self.assertIn('"native_product_installation_accepted": False', r)

    def test_native_versioned_unit_bytes_are_bounded_and_distinct(self):
        a = guest.unit_bytes("1.5.6")
        b = guest.unit_bytes("1.5.7")
        self.assertNotEqual(a, b)
        self.assertLess(max(len(a), len(b)), 1024)
        for version, raw in (("1.5.6", a), ("1.5.7", b)):
            self.assertIn(("DIM_NATIVE_QA_VERSION=" + version).encode(), raw)
            self.assertIn(b"ExecStart=/usr/bin/sleep infinity", raw)
            self.assertIn(b"WantedBy=dim-r1020.target", raw)
            self.assertIn(b"NoNewPrivileges=yes", raw)
            self.assertIn(b"ProtectSystem=strict", raw)
        with self.assertRaisesRegex(RuntimeError, "R1021_NOT_APPROVED_UNIT_VERSION"):
            guest.unit_bytes("0.0.0")
        with self.assertRaisesRegex(RuntimeError, "R1021_NOT_APPROVED_UNIT_VERSION"):
            guest.unit_bytes("../1.5.7")

    def test_runner_is_not_a_privilege_bypass_or_production_install(self):
        r = RUNNER.read_text("utf-8")
        self.assertIn("R1021_UNPRIVILEGED_LINUX_KVM_ONLY", r)
        self.assertIn('os.geteuid() == 0', r)
        self.assertIn('os.access("/dev/kvm", os.R_OK | os.W_OK)', r)
        self.assertIn("R1021_EXACT_SOURCE_SHA_REQUIRED", r)
        self.assertIn("R1021_DIRTY_EXECUTABLE_SOURCE", r)
        self.assertIn("R1021_EXECUTABLE_OR_OFFICIAL_ASSET_SHA_DRIFT", r)
        self.assertIn("systemd.build_guest(scratch, source, rootfs)", r)
        self.assertIn('tempfile.TemporaryDirectory(', r)
        self.assertNotIn('"network-interfaces":', r)
        self.assertIn('"native_product_installation_accepted": False', r)
        self.assertIn('"physical_machine_touched": False', r)
        self.assertIn('"hardware_power_cut_tested": False', r)
        self.assertIn('"publisher_authenticated": False', r)
        self.assertIn('"os_native_systemd_unit_changed_and_restored": True', r)
        self.assertIn("R1021_NATIVE_UNINSTALL_LEFT_UNIT_FILE", r)
        self.assertIn("File not found by ext2_lookup", r)
        self.assertIn("observed.stderr.splitlines()", r)
        self.assertIn("observed.stdout.strip()", r)
        self.assertIn("observed.returncode != 0", r)

    def test_unprivileged_host_rejects_direct_native_guest_invoke(self):
        if sys.platform == "linux" and getattr(__import__("os"), "geteuid")() == 0:
            self.skipTest("root CI must not invoke a host-native unit fixture")
        r = subprocess.run(
            [sys.executable, "-B", "-m", "tests.r1021_linux_native_unit_roundtrip"], cwd=ROOT,
            capture_output=True, text=True, timeout=5)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("R1021_REAL_SYSTEMD_ROOT_SERVICE_GUEST_REQUIRED",
                      r.stdout + r.stderr)

    def test_forced_vm_exit_is_opt_in_guest_only_and_not_physical_power_loss(self):
        src = RUNNER.read_text("utf-8")
        self.assertIn('p.add_argument("--abrupt-vm-exit"', src)
        self.assertIn('if abrupt_vm_exit:', src)
        self.assertIn('firecracker, cfg_path, scratch, boot, marker, success)', src)
        self.assertIn('marker: str,', src)
        self.assertIn('success: str) -> str:', src)
        self.assertIn("terminate_owned_vmm_after_guest_sync(", src)
        self.assertIn('child.kill()', src)
        self.assertIn('child.wait(timeout=5)', src)
        self.assertIn('returncode != -signal.SIGKILL', src)
        self.assertIn('R1022_VM_EXITED_BEFORE_DURABLE_GUEST_BOUNDARY', src)
        self.assertIn('R1022_DURABLE_GUEST_BOUNDARY_NOT_REACHED', src)
        self.assertIn('R1022_VM_EXIT_NOT_HOST_SIGKILL', src)
        self.assertIn('ExecStartPost=/usr/bin/sleep 3600', src)
        self.assertIn('R1022_GUEST_SYSTEMD_REBOOT_UNIT_SOURCE_DRIFT', src)
        self.assertIn('PASS_REAL_SYSTEMD_NATIVE_UNIT_AFTER_FORCED_VM_EXITS_FIXTURE', src)
        self.assertIn('"vmm_process_sigkill_after_guest_sync": abrupt_vm_exit', src)
        self.assertIn('"graceful_guest_shutdown": not abrupt_vm_exit', src)
        self.assertIn('"hardware_power_cut_tested": False', src)
        self.assertIn('"physical_machine_touched": False', src)
        self.assertNotIn("shell=True", src)
        guest = GUEST.read_text("utf-8")
        self.assertIn('os.sync()', guest)
        self.assertIn('R1021_NATIVE_SYSTEMD_CODE_TRANSACTION_PASS_SCOPE_FIXTURE_ONLY', guest)

    def test_qa_runner_keeps_exact_historical_image_pins(self):
        self.assertEqual(qa.systemd.SQUASHFS_SHA256,
                         "6d9c3698d2234b9179f7936f8bd681b093ffa612badee2c2a64f7ab3e4bb6a7d")
        self.assertEqual(qa.core.GUEST_KERNEL_SHA256,
                         "ac04d058115f86026dc74018f3c9593eb05a0344f5c25c88e445b2e72b937832")
        self.assertEqual(qa.core.FIRECRACKER_ARCHIVE_SHA256,
                         "1ac8eec866dd5eea14efecf6323e22b23eea24054545338a5b34bc5bca6623cd")


if __name__ == "__main__":
    unittest.main()
