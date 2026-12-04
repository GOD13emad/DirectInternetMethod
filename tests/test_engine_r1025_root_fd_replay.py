"""R1025 common native replay storage contract and negative host boundaries.

No root writes on a developer machine. Real root verification is performed
only by tests/r1025_hosted_root_fd_replay_qa.py on a disposable GitHub VM.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / "installer_engine/linux_protected_replay.py"
TRUST = ROOT / "installer_engine/linux_trusted_fd.py"
LEDGER = ROOT / "installer_engine/broker_replay.py"
GUEST = ROOT / "tests/r1025_hosted_root_fd_replay_qa.py"
CI = ROOT / ".github/workflows/ci.yml"


class ProtectedRootReplayContract(unittest.TestCase):
    def test_existing_replay_machine_reused_not_reimplemented(self):
        src = MODULE.read_text("utf-8")
        shared = LEDGER.read_text("utf-8")
        self.assertIn(
            "class LinuxProtectedReplayLedger(BrokerReplayFixtureLedger):",
            src)
        self.assertIn("def _save(self, doc: dict)", shared)
        self.assertIn("def _save(self, doc: dict)", src)
        self.assertEqual(shared.count("self._save(doc)"), 5)
        for method in ("def reserve(", "def mark_staging_fixture(",
                       "def mark_applying_fixture(", "def mark_terminal_fixture(",
                       "def close_fixture("):
            self.assertIn(method, shared)
            self.assertNotIn(method, src)
        self.assertIn("parse_replay_snapshot", src)
        self.assertIn("validate_replay_document", src)

    def test_handle_bound_durable_write_and_fail_closed_files(self):
        src = MODULE.read_text("utf-8")
        self.assertIn("root.duplicate_verified_directory_fd()", src)
        self.assertIn("os.O_NOFOLLOW", src)
        self.assertIn("os.O_EXCL", src)
        self.assertIn("os.O_CLOEXEC", src)
        self.assertIn("fcntl.LOCK_EX | fcntl.LOCK_NB", src)
        self.assertIn("st.st_nlink == 1", src)
        self.assertIn("stat.S_IMODE(st.st_mode) == 0o600", src)
        self.assertIn("stat.S_IMODE(st.st_mode) == 0o700", src)
        self.assertIn("os.replace(TEMP, FILE, src_dir_fd=self._fd,", src)
        self.assertIn("os.fsync(stream.fileno())", src)
        self.assertIn("os.fsync(self._fd)", src)
        self.assertIn("self.read_locked() == raw", src)
        self.assertIn("self._path.lstat()", src)
        self.assertIn("R1025_PROTECTED_ROOT_PATH_REPLACED", src)
        self.assertIn("R1025_NATIVE_LEDGER_CONCURRENT_WRITER", src)
        self.assertIn("R1025_STALE_OR_UNTRUSTED_TEMP_REFUSED", src)
        self.assertNotIn("os.system(", src)
        self.assertNotIn("shell=True", src)
        self.assertNotIn("subprocess", src)
        self.assertNotIn("mkdir(", src)
        self.assertNotIn("sudo", src.lower())

    def test_no_native_auth_publisher_or_product_write_grant(self):
        src = MODULE.read_text("utf-8")
        for marker in ('"publisher_authenticated": False',
                       '"polkit_authorized": False',
                       '"privileged_broker_implemented": False',
                       '"native_product_installation_accepted": False'):
            self.assertIn(marker, src)
        self.assertIn("R1025_REAL_LINUX_ROOT_REQUIRED", src)
        self.assertIn("R1025_PRIVATE_ROOT_DIRECTORY_0700_REQUIRED", src)
        self.assertIn("TRUSTED_FD_ROOT_ABSOLUTE_REQUIRED",
                      TRUST.read_text("utf-8"))

    def test_root_qa_has_github_only_identity_guard_and_scoped_cleanup(self):
        qa = GUEST.read_text("utf-8")
        self.assertIn('DEST = Path("/run/dim-r1025-root-fd-replay-qa")', qa)
        self.assertIn('e.get("GITHUB_REPOSITORY")', qa)
        self.assertIn('e.get("RUNNER_ENVIRONMENT") == "github-hosted"', qa)
        self.assertIn('e.get("GITHUB_EVENT_NAME") == "workflow_dispatch"', qa)
        self.assertIn('e.get("R962_EXPECTED_SHA") == e.get("GITHUB_SHA")', qa)
        self.assertLess(qa.index("guarded()  # No mutable effect"),
                        qa.index("DEST.mkdir(mode=0o700)"))
        self.assertIn('R1025_NATIVE_LEDGER_CONCURRENT_WRITER', qa)
        self.assertIn('R1025_PROTECTED_ROOT_PATH_MISSING', qa)
        self.assertIn('R1025_WRITABLE_LEDGER_ACCEPTED', qa)
        self.assertIn('R1025_HARDLINK_ACCEPTED', qa)
        self.assertIn('R1025_DUPLICATE_REQUEST_ACCEPTED', qa)
        self.assertIn("DEST.rmdir()", qa)
        self.assertNotIn("shutil.rmtree", qa)
        self.assertNotIn("shell=True", qa)
        self.assertIn('"native_product_installation_accepted": False', qa)
        self.assertIn('"publisher_authenticated": False', qa)

    @unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0,
                         "nonroot Linux local negative guard only")
    def test_unprivileged_real_linux_host_has_no_root_writer_access(self):
        from installer_engine.linux_trusted_fd import TrustedLinuxRootFD
        from installer_engine.linux_protected_replay import (
            LinuxProtectedReplayLedger)
        from installer_engine.engine import EngineError
        with TrustedLinuxRootFD("/") as root:
            with self.assertRaisesRegex(
                    EngineError, "R1025_REAL_LINUX_ROOT_REQUIRED"):
                LinuxProtectedReplayLedger(root)

    @unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0,
                         "nonroot Linux process guard only")
    def test_direct_qa_run_fails_before_creating_root_scratch(self):
        # No privileged actions and no fake GitHub identity; call directly.
        result = subprocess.run(
            [sys.executable, "-B", str(GUEST)], cwd=ROOT,
            capture_output=True, text=True, timeout=5)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("R1025_DISPOSABLE_GITHUB_ROOT_ONLY",
                      result.stdout + result.stderr)

    def test_script_source_syntax_uses_only_existing_fixture_policy(self):
        compile(MODULE.read_bytes(), str(MODULE), "exec")
        compile(GUEST.read_bytes(), str(GUEST), "exec")
        root = TRUST.read_text("utf-8")
        self.assertIn("def duplicate_verified_directory_fd(self)", root)
        self.assertIn("_dir_ok(self._fd)", root)
        ci = CI.read_text("utf-8")
        self.assertIn("linux-r782-root-owned-bootstrap-ephemeral", ci)


if __name__ == "__main__":
    unittest.main()
