"""R1026: fail-closed real kernel peer+polkit+protected replay admission.

No actual native privilege or production installation is performed by these
cross-platform unit tests. UID0 positive belongs to the reviewed GH runner.
"""
from __future__ import annotations

import ast
from contextlib import ExitStack
import os
from pathlib import Path
import select
import sys
import unittest
from unittest import mock

from installer_engine.engine import EngineError, hash_bytes
from tests.test_engine_broker_intent import fixture_contract

ROOT = Path(__file__).resolve().parents[1]
ADMISSION = ROOT / "installer_engine/linux_protected_admission.py"
QA = ROOT / "tests/r1026_hosted_polkit_peer_ledger_qa.py"
CI = ROOT / ".github/workflows/ci.yml"


@unittest.skipUnless(sys.platform == "linux", "native Linux pidfd+fcntl only")
class LinuxPinnedAdmissionUnitTests(unittest.TestCase):
    def setUp(self):
        from installer_engine import linux_protected_admission as mod
        self.mod = mod
        self.plan, self.policy, self.request, self.pb, self.rb = (
            fixture_contract())
        self.gate = mod.LinuxPinnedPeerReplayGate.__new__(
            mod.LinuxPinnedPeerReplayGate)
        self.gate._uid = 1001
        self.gate._pin = hash_bytes(self.pb)
        self.gate._size = len(self.pb)
        self.gate._action = "org.directinternetmethod.r1026.fixture"
        self.gate._plan = self.plan
        self.gate._root = mock.Mock()
        self.gate._root.read_pinned_small_file.return_value = self.pb
        self.gate._ledger = mock.Mock()
        self.gate._ledger.reserve.return_value = {
            "phase": "reserved", "request_id": self.request["request_id"]}
        self.peer = mock.Mock()
        self.peer_identity = {
            "kernel_peer_pid": 22333, "kernel_peer_uid": 1001, "kernel_peer_gid": 1001}
        self.authorization = {
            "polkit_authorized": True, "kernel_peer_pid": 22333,
            "kernel_peer_uid": 1001, "pid_start_time_ticks": 998}
        self.poller = mock.Mock()
        self.poller.poll.return_value = []
        self.patches = [
            mock.patch.object(mod, "observe_linux_peer_credentials",
                              return_value=self.peer_identity),
            mock.patch.object(mod, "observe_linux_polkit_authorization",
                              return_value=self.authorization),
            mock.patch.object(mod, "_subject_proc", return_value=(998, 1001)),
            mock.patch.object(mod.os, "pidfd_open", return_value=23456,
                              create=True),
            mock.patch.object(mod.os, "close"),
            mock.patch.object(mod.select, "poll", return_value=self.poller),
        ]
        for item in self.patches:
            item.start()
            self.addCleanup(item.stop)

    def test_socket_received_request_bound_to_same_peer(self):
        import socket
        with ExitStack() as stack:
            peer, client = socket.socketpair()
            stack.enter_context(peer)
            stack.enter_context(client)
            peer.settimeout(0.7)
            client.sendall(self.rb)
            client.shutdown(socket.SHUT_WR)
            with mock.patch.object(
                    self.gate, "reserve_live_peer",
                    return_value={"status": "fixture-only"}) as reserve:
                result = self.gate.reserve_connected_peer(peer)
                self.assertEqual(result["status"], "fixture-only")
                reserve.assert_called_once_with(peer, self.rb)
            self.assertEqual(peer.gettimeout(), 0.7)

    def test_socket_request_has_total_deadline_not_per_recv_budget(self):
        import socket
        with ExitStack() as stack:
            peer, client = socket.socketpair()
            stack.enter_context(peer)
            stack.enter_context(client)
            client.sendall(b"{")
            with mock.patch.object(self.mod.time, "monotonic",
                                   side_effect=[100.0, 104.0]):
                with mock.patch.object(
                        self.gate, "reserve_live_peer") as reserve:
                    with self.assertRaisesRegex(
                            EngineError, "R1027_PEER_REQUEST_TOTAL_DEADLINE"):
                        self.gate.reserve_connected_peer(peer)
                    reserve.assert_not_called()
    def test_actual_kernel_socket_slow_drip_expires_total_deadline(self):
        # Real monotonic clock and kernel socket, not a synthetic time mock.
        # A per-recv timeout would allow this client to drip for >7 seconds.
        import socket
        import threading
        import time

        with ExitStack() as stack:
            peer, client = socket.socketpair()
            stack.enter_context(peer)
            stack.enter_context(client)
            peer.settimeout(0.7)
            stop = threading.Event()

            def drip():
                for _ in range(12):
                    if stop.is_set():
                        return
                    try:
                        client.sendall(b"x")
                    except OSError:
                        return
                    if stop.wait(0.62):
                        return
                try:
                    client.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

            sender = threading.Thread(target=drip, daemon=True)
            sender.start()
            try:
                start = time.monotonic()
                with mock.patch.object(self.gate, "reserve_live_peer") as reserve:
                    with self.assertRaisesRegex(
                            EngineError,
                            "R1027_PEER_REQUEST_(READ_FAILED|TOTAL_DEADLINE)"):
                        self.gate.reserve_connected_peer(peer)
                    elapsed = time.monotonic() - start
                    self.assertGreaterEqual(elapsed, 2.4)
                    self.assertLess(elapsed, 5.5)
                    reserve.assert_not_called()
                    self.gate._ledger.reserve.assert_not_called()
                self.assertEqual(peer.gettimeout(), 0.7)
            finally:
                stop.set()
                sender.join(timeout=1)
    def test_socket_received_request_rejects_noncanonical_framing(self):
        import socket
        cases = (
            (b"{}", "R1027_PEER_REQUEST_EOF"),
            (self.rb + b"{}" + bytes([10]), "R1027_PEER_REQUEST_TRAILING_BYTES"),
            (b"x" * 65536 + bytes([10]), "R1027_PEER_REQUEST_MISSING_TERMINATOR"),
        )
        for payload, code in cases:
            with self.subTest(code=code):
                with ExitStack() as stack:
                    peer, client = socket.socketpair()
                    stack.enter_context(peer)
                    stack.enter_context(client)
                    client.sendall(payload)
                    client.shutdown(socket.SHUT_WR)
                    with mock.patch.object(
                            self.gate, "reserve_live_peer") as reserve:
                        with self.assertRaisesRegex(EngineError, code):
                            self.gate.reserve_connected_peer(peer)
                        reserve.assert_not_called()

    def test_socket_received_request_rejects_wrong_kernel_uid_before_read(self):
        import socket
        with ExitStack() as stack:
            peer, client = socket.socketpair()
            stack.enter_context(peer)
            stack.enter_context(client)
            with mock.patch.object(
                    self.mod, "observe_linux_peer_credentials",
                    return_value=dict(self.peer_identity, kernel_peer_uid=0)):
                with mock.patch.object(
                        self.gate, "reserve_live_peer") as reserve:
                    with self.assertRaisesRegex(
                            EngineError, "R1027_KERNEL_PEER_UID_NOT_INSTALLED_PROFILE"):
                        self.gate.reserve_connected_peer(peer)
                    reserve.assert_not_called()

    def test_exact_peer_policy_and_real_polkit_result_reserves_only_fixture(self):
        got = self.gate.reserve_live_peer(self.peer, self.rb)
        self.assertEqual(got["status"],
                         "R1026_OS_POLKIT_PEER_REPLAY_RESERVED_FIXTURE_ONLY")
        self.assertFalse(got["native_product_installation_accepted"])
        self.assertFalse(got["publisher_authenticated"])
        self.gate._root.read_pinned_small_file.assert_called_once_with(
            "broker-policy.json", self.gate._pin, len(self.pb))
        self.gate._ledger.reserve.assert_called_once_with(
            self.plan, self.pb, self.gate._pin, self.rb)

    def test_unauthorized_polkit_never_reserves_or_stages(self):
        with mock.patch.object(
                self.mod, "observe_linux_polkit_authorization",
                return_value=dict(self.authorization, polkit_authorized=False)):
            with self.assertRaisesRegex(
                    EngineError, "R1026_LIVE_POLKIT_AUTHORIZATION_REQUIRED"):
                self.gate.reserve_live_peer(self.peer, self.rb)
        self.gate._ledger.reserve.assert_not_called()

    def test_wrong_untrusted_client_uid_rejected_before_root_policy_read(self):
        self.gate._uid = 1234
        with self.assertRaisesRegex(
                EngineError, "R1026_KERNEL_PEER_UID_NOT_INSTALLED_PROFILE"):
            self.gate.reserve_live_peer(self.peer, self.rb)
        self.gate._ledger.reserve.assert_not_called()
        self.gate._root.read_pinned_small_file.assert_not_called()

    def test_changed_subject_after_polkit_never_reserves(self):
        with mock.patch.object(self.mod, "_subject_proc",
                               side_effect=[(998, 1001), (999, 1001)]):
            with self.assertRaisesRegex(
                    EngineError, "R1026_AUTHORIZED_CLIENT_EXITED_OR_CHANGED"):
                self.gate.reserve_live_peer(self.peer, self.rb)
        self.gate._ledger.reserve.assert_not_called()

    def test_dead_pidfd_never_reads_policy_or_reserves(self):
        self.poller.poll.return_value = [(23456, select.POLLIN)]
        with self.assertRaisesRegex(
                EngineError, "R1026_KERNEL_PEER_ALREADY_EXITED"):
            self.gate.reserve_live_peer(self.peer, self.rb)
        self.gate._root.read_pinned_small_file.assert_not_called()
        self.gate._ledger.reserve.assert_not_called()

    def test_modified_request_violates_root_policy_binding(self):
        with self.assertRaisesRegex(
                EngineError, "BROKER_REQUEST_BYTES_NOT_POLICY_PINNED"):
            self.gate.reserve_live_peer(self.peer, self.rb + b"\n")
        self.gate._ledger.reserve.assert_not_called()

    def test_changed_native_plan_scope_is_not_permitted(self):
        self.gate._root.read_pinned_small_file.return_value = self.pb[:-1]
        with self.assertRaises(EngineError):
            self.gate.reserve_live_peer(self.peer, self.rb)
        self.gate._ledger.reserve.assert_not_called()


class LinuxPolkitRealRunnerContract(unittest.TestCase):
    def test_socket_entrypoint_has_no_out_of_band_request_parameter(self):
        tree = ast.parse(ADMISSION.read_text("utf-8"))
        gate = next(n for n in tree.body if isinstance(n, ast.ClassDef)
                    and n.name == "LinuxPinnedPeerReplayGate")
        entry = next(n for n in gate.body if isinstance(n, ast.FunctionDef)
                     and n.name == "reserve_connected_peer")
        self.assertEqual([arg.arg for arg in entry.args.args], ["self", "peer"])
        self.assertIn("peer.recv(", ADMISSION.read_text("utf-8"))
    def test_source_has_root_only_immutable_installed_identity(self):
        src = ADMISSION.read_text("utf-8")
        self.assertIn("class LinuxPinnedPeerReplayGate:", src)
        self.assertIn("POLICY_NAME = \"broker-policy.json\"", src)
        self.assertIn("self._pin = installed_policy_sha256.lower()", src)
        self.assertIn("self._action = installed_action_id", src)
        self.assertIn("self._uid = installed_client_uid", src)
        self.assertIn("observe_linux_peer_credentials(peer)", src)
        self.assertIn("os.pidfd_open(pid, 0)", src)
        self.assertIn("observe_linux_polkit_authorization(", src)
        self.assertIn("self._ledger.reserve(", src)
        self.assertIn("R1026_POLICY_LEDGER_ROOT_INODE_MISMATCH", src)
        self.assertIn("R1026_LIVE_POLKIT_AUTHORIZATION_REQUIRED", src)
        self.assertNotIn("os.system(", src)
        self.assertNotIn("shell=True", src)
        self.assertNotIn("os.makedirs(", src)
        self.assertNotIn("subprocess", src)

    def test_native_qa_never_accepts_without_git_host_root_gate(self):
        src = QA.read_text("utf-8")
        self.assertIn("root_identity_guard()  # EXACT GitHub", src)
        self.assertLess(src.index("preflight()\n    process = None"),
                        src.index("write_exact_policy(original_mode)\n        DEST.mkdir"))
        self.assertIn('RUNNER_ENVIRONMENT', (
            ROOT / "tests/r1025_hosted_root_fd_replay_qa.py").read_text(
                "utf-8"))
        self.assertIn("ACTION_FILE.open(\"xb\")", src)
        self.assertIn('e.get("GITHUB_REF")', (
            ROOT / "tests/r1025_hosted_root_fd_replay_qa.py").read_text(
                "utf-8"))
        self.assertIn("user=user.pw_uid, group=user.pw_gid", src)
        self.assertIn("extra_groups=[], umask=0o077", src)
        self.assertIn("not os.getgroups()", src)
        self.assertIn("root_policy_file_retired_after_qa", src)
        self.assertIn("vendor_policy_action_retired_after_qa", src)
        self.assertIn('DEST.rmdir()', src)
        self.assertIn('ACTION_FILE.unlink()', src)
        self.assertIn("original_mode in (0o755, 0o777)", src)
        self.assertIn("if original_mode == 0o777:", src)
        self.assertIn("os.chmod(ACTION_FILE.parent, 0o755", src)
        self.assertIn("os.chmod(ACTION_FILE.parent, original_mode", src)
        self.assertIn("R1026_ORIGINAL_POLICY_DIR_MODE_NOT_RESTORED", src)
        self.assertNotIn("shutil.rmtree", src)
        self.assertNotIn("shell=True", src)
        self.assertIn('"native_product_installation_accepted": False', src)

    def test_vendor_action_and_child_source_syntax(self):
        compile(ADMISSION.read_bytes(), str(ADMISSION), "exec")
        compile(QA.read_bytes(), str(QA), "exec")
        tree = ast.parse(QA.read_text("utf-8"))
        declarations = [
            node.value for node in ast.walk(tree)
            if isinstance(node, ast.Assign) and
            any(isinstance(target, ast.Name) and target.id == "child_code"
                for target in node.targets)]
        self.assertEqual(len(declarations), 1)
        script = ast.literal_eval(declarations[0])
        compile(script, "<r1026_unprivileged_real_client>", "exec")
        self.assertIn("socket.AF_UNIX", script)
        self.assertIn("client.sendall(", script)
        self.assertIn("client.shutdown(socket.SHUT_WR)", script)
        self.assertIn("approved.reserve_connected_peer(peer)", QA.read_text("utf-8"))
        self.assertIn("client.recv(2)", script)
        self.assertIn('real_pkcheck_allowed_fixture', QA.read_text("utf-8"))

    @unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0,
                         "only nonroot Linux host negative QA")
    def test_host_local_runner_refuses_before_mutation(self):
        import subprocess
        result = subprocess.run(
            [sys.executable, "-B", str(QA)],
            capture_output=True, text=True, timeout=5)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("R1025_DISPOSABLE_GITHUB_ROOT_ONLY",
                      result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
