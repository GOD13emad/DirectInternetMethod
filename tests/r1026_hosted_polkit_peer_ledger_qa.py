#!/usr/bin/env python3
"""R1026 disposable GitHub UID0 REAL polkit and unprivileged peer fixture.

Only an isolated GitHub-hosted original-repo runner is permitted. The root
fixture policy action deliberately permits a synthetic, non-product action,
and is deleted after the test. This is NOT a publisher trust or release.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import pwd
import socket
import stat
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from installer_engine.engine import EngineError, hash_bytes, require
from installer_engine.linux_protected_admission import (
    POLICY_NAME, LinuxPinnedPeerReplayGate,
)
from installer_engine.linux_protected_replay import (
    FILE, LOCK, LinuxProtectedReplayLedger,
)
from installer_engine.linux_trusted_fd import TrustedLinuxRootFD
from tests.r1025_hosted_root_fd_replay_qa import guarded as root_identity_guard
from tests.test_engine_broker_intent import fixture_contract

DEST = Path("/run/dim-r1026-peer-binding-qa")
SOCKET = Path("/run/dim-r1026-peer-binding-fixture.sock")
ACTION_FILE = Path(
    "/usr/share/polkit-1/actions/org.directinternetmethod.r1026.policy")
ACTION = "org.directinternetmethod.r1026.fixture"
MISSING_ACTION = "org.directinternetmethod.r1026.not-installed"
XML = b"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd">
<policyconfig>
 <vendor>DIM isolated QA only; no installed product action</vendor>
 <action id="org.directinternetmethod.r1026.fixture">
  <description>Permit only a disposable replay reservation fixture</description>
  <message>Test-only, no native product effect</message>
  <defaults>
   <allow_any>yes</allow_any>
   <allow_inactive>yes</allow_inactive>
   <allow_active>yes</allow_active>
  </defaults>
 </action>
</policyconfig>
"""


def preflight() -> int:
    root_identity_guard()  # EXACT GitHub repo+commit+ephemeral root preflight
    require(not DEST.exists() and not DEST.is_symlink() and
            not SOCKET.exists() and not SOCKET.is_symlink() and
            not ACTION_FILE.exists() and not ACTION_FILE.is_symlink(),
            "R1026_QA_NATIVE_RESOURCE_ALREADY_PRESENT")
    require(Path("/usr/bin/pkcheck").is_file() and
            Path("/usr/bin/pkaction").is_file(),
            "R1026_VENDOR_POLKIT_REQUIRED")
    parent = ACTION_FILE.parent.lstat()
    original_mode = stat.S_IMODE(parent.st_mode)
    require(stat.S_ISDIR(parent.st_mode) and parent.st_uid == 0 and
            parent.st_gid == 0 and original_mode in (0o755, 0o777),
            "R1026_POLKIT_ACTIONS_DIRECTORY_UNTRUSTED:" +
            f"type={stat.S_IFMT(parent.st_mode):o}," +
            f"uid={parent.st_uid},gid={parent.st_gid}," +
            f"mode={original_mode:o},path={ACTION_FILE.parent}")
    require(os.geteuid() == 0 and os.getegid() == 0,
            "R1026_NATIVE_ROOT_REQUIRED")
    return original_mode


def write_exact_policy(original_mode: int) -> None:
    # Hosted Ubuntu VM surfaced an ACTUAL 0777 root-owned vendor action
    # directory; do not install a test action under an untrusted parent.
    # Narrow permissions to 0755 *only* for the bounded disposable fixture,
    # then restore the PREEXISTING mode on exact scoped cleanup. A real
    # product MUST NOT silently repair an unsafe installed trust path.
    if original_mode == 0o777:
        os.chmod(ACTION_FILE.parent, 0o755, follow_symlinks=False)
    parent = ACTION_FILE.parent.lstat()
    require(stat.S_ISDIR(parent.st_mode) and parent.st_uid == 0 and
            parent.st_gid == 0 and stat.S_IMODE(parent.st_mode) == 0o755,
            "R1026_TEST_ACTIONS_PARENT_HARDENING_FAILED")
    with ACTION_FILE.open("xb") as file:
        os.fchmod(file.fileno(), 0o644)
        file.write(XML)
        file.flush()
        os.fsync(file.fileno())
    require(ACTION_FILE.read_bytes() == XML,
            "R1026_VENDOR_POLICY_INSTALL_DRIFT")
    # polkitd typically reloads new .policy files via directory monitor.
    # No system service restart; bounded observation of action discovery.
    for _ in range(40):
        result = subprocess.run(
            ["/usr/bin/pkaction", "--action-id", ACTION],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=3, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
        if result.returncode == 0:
            return
        time.sleep(0.1)
    raise RuntimeError("R1026_TEST_ACTION_NOT_REGISTERED")


def exact_owned_cleanup(original_mode: int) -> None:
    if SOCKET.exists() or SOCKET.is_symlink():
        st = SOCKET.lstat()
        require(stat.S_ISSOCK(st.st_mode) and st.st_uid == 0,
                "R1026_UNSAFE_SOCKET_CLEANUP")
        SOCKET.unlink()
    if DEST.exists() or DEST.is_symlink():
        st = DEST.lstat()
        require(stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode)
                and st.st_uid == 0 and st.st_gid == 0
                and stat.S_IMODE(st.st_mode) == 0o700,
                "R1026_UNSAFE_TEST_ROOT_CLEANUP")
        leaves = {v.name for v in DEST.iterdir()}
        require(leaves <= {POLICY_NAME, FILE, LOCK},
                "R1026_UNEXPECTED_PROTECTED_ROOT_MEMBER")
        for name in sorted(leaves):
            item = DEST / name
            info = item.lstat()
            require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and
                    info.st_gid == 0 and info.st_nlink == 1,
                    "R1026_UNSAFE_PROTECTED_MEMBER_CLEANUP")
            item.unlink()
        DEST.rmdir()
    if ACTION_FILE.exists() or ACTION_FILE.is_symlink():
        st = ACTION_FILE.lstat()
        require(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and
                stat.S_IMODE(st.st_mode) == 0o644 and
                ACTION_FILE.read_bytes() == XML,
                "R1026_UNSAFE_OS_POLKIT_POLICY_CLEANUP")
        ACTION_FILE.unlink()
    if original_mode == 0o777:
        parent = ACTION_FILE.parent.lstat()
        require(stat.S_ISDIR(parent.st_mode) and parent.st_uid == 0 and
                parent.st_gid == 0 and stat.S_IMODE(parent.st_mode) == 0o755,
                "R1026_UNSAFE_POLICY_DIR_RESTORE")
        os.chmod(ACTION_FILE.parent, original_mode, follow_symlinks=False)
        require(stat.S_IMODE(ACTION_FILE.parent.lstat().st_mode) ==
                original_mode, "R1026_ORIGINAL_POLICY_DIR_MODE_NOT_RESTORED")


def exercise() -> dict:
    original_mode = preflight()
    process = None
    try:
        # This temporary action has NO product implementation attached.
        write_exact_policy(original_mode)
        DEST.mkdir(mode=0o700)
        st = DEST.stat()
        require(st.st_uid == 0 and st.st_gid == 0 and
                stat.S_IMODE(st.st_mode) == 0o700,
                "R1026_ROOT_OWNED_POLICY_LEDGER_DIR_REQUIRED")
        plan, _policy, request, policy_bytes, req_bytes = fixture_contract()
        policy_file = DEST / POLICY_NAME
        with policy_file.open("xb") as output:
            os.fchmod(output.fileno(), 0o600)
            output.write(policy_bytes)
            output.flush()
            os.fsync(output.fileno())
        policy_pin = hash_bytes(policy_bytes)
        user = pwd.getpwnam("nobody")
        child_code = (
            "import base64,socket,sys,os;"
            "assert os.geteuid()>0 and not os.getgroups();"
            "client=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);"
            "client.connect(sys.argv[1]);"
            "client.sendall(base64.b64decode(sys.argv[2]));"
            "answer=client.recv(2);"
            "assert answer == b'OK',repr(answer);"
            "client.close()"
        )
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            listener.bind(str(SOCKET))
            os.chmod(SOCKET, 0o666)
            listener.listen(1)
            listener.settimeout(10)
            process = subprocess.Popen(
                ["/usr/bin/python3", "-B", "-c", child_code,
                 str(SOCKET), base64.b64encode(req_bytes).decode("ascii")],
                cwd="/", env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                user=user.pw_uid, group=user.pw_gid,
                extra_groups=[], umask=0o077)
            with listener.accept()[0] as peer:
                peer.settimeout(5)
                received = bytearray()
                while not received.endswith(b"\n") and len(received) < 65537:
                    fragment = peer.recv(8192)
                    require(fragment, "R1026_PEER_REQUEST_EOF")
                    received.extend(fragment)
                require(bytes(received) == req_bytes,
                        "R1026_EXTERNAL_CLIENT_REQUEST_DRIFT")
                with TrustedLinuxRootFD(DEST) as verified:
                    with LinuxProtectedReplayLedger(verified) as ledger:
                        no_policy = LinuxPinnedPeerReplayGate(
                            verified, ledger, plan, "0" * 64,
                            len(policy_bytes), ACTION, user.pw_uid)
                        try:
                            no_policy.reserve_live_peer(peer, req_bytes)
                        except EngineError as exc:
                            require(
                                "TRUSTED_FD_MEMBER_PIN_MISMATCH" in str(exc),
                                "R1026_TAMPERED_OUT_OF_BAND_POLICY_NOT_REFUSED")
                        else:
                            raise RuntimeError("R1026_INVALID_POLICY_ACCEPTED")
                        require(not (DEST / FILE).exists(),
                                "R1026_UNTRUSTED_POLICY_CREATED_LEDGER")
                        wrong_uid = LinuxPinnedPeerReplayGate(
                            verified, ledger, plan, policy_pin,
                            len(policy_bytes), ACTION, 0)
                        try:
                            wrong_uid.reserve_live_peer(peer, req_bytes)
                        except EngineError as exc:
                            require(str(exc) ==
                                    "R1026_KERNEL_PEER_UID_NOT_INSTALLED_PROFILE",
                                    "R1026_UNTRUSTED_UID_NOT_REFUSED")
                        else:
                            raise RuntimeError("R1026_FOREIGN_UID_ACCEPTED")
                        require(not (DEST / FILE).exists(),
                                "R1026_FOREIGN_UID_CREATED_LEDGER")
                        no_permission = LinuxPinnedPeerReplayGate(
                            verified, ledger, plan, policy_pin,
                            len(policy_bytes), MISSING_ACTION,
                            user.pw_uid)
                        try:
                            no_permission.reserve_live_peer(peer, req_bytes)
                        except EngineError as exc:
                            require(str(exc) ==
                                    "R1026_LIVE_POLKIT_AUTHORIZATION_REQUIRED",
                                    "R1026_UNAUTHORIZED_ACTION_WRONG_FAILURE")
                        else:
                            raise RuntimeError("R1026_UNKNOWN_ACTION_ACCEPTED")
                        require(not (DEST / FILE).exists(),
                                "R1026_UNAUTHORIZED_CLIENT_CREATED_LEDGER")
                        approved = LinuxPinnedPeerReplayGate(
                            verified, ledger, plan, policy_pin,
                            len(policy_bytes), ACTION, user.pw_uid)
                        result = approved.reserve_live_peer(peer, req_bytes)
                        require(
                            result["status"] ==
                                "R1026_OS_POLKIT_PEER_REPLAY_RESERVED_FIXTURE_ONLY"
                            and result["kernel_peer_uid"] == user.pw_uid
                            and result["request_id"] == request["request_id"]
                            and result["observed_polkit_allowed_for_fixture"] is True
                            and result["native_product_installation_accepted"] is False,
                            "R1026_REAL_KERNEL_PEER_POLKIT_ROOT_LEDGER_BINDING_FAIL")
                        ident = result["request_id"]
                        request_pin = hash_bytes(req_bytes)
                        require(ledger.recover(ident, request_pin, policy_pin)[
                                "phase"] == "reserved",
                                "R1026_ROOT_LEDGER_RECOVERY_LOST")
                        try:
                            approved.reserve_live_peer(peer, req_bytes)
                        except EngineError as exc:
                            require(str(exc) ==
                                    "BROKER_REPLAY_ACTIVE_FIRST_RECOVER",
                                    "R1026_REPEATED_IPC_GRANT_NOT_REJECTED")
                        else:
                            raise RuntimeError("R1026_DUPLICATE_IPC_ACCEPTED")
                        ledger.mark_staging_fixture(ident, request_pin, policy_pin)
                        ledger.mark_applying_fixture(ident, request_pin, policy_pin)
                        ledger.mark_terminal_fixture(
                            ident, request_pin, policy_pin,
                            outcome="completed_synthetic")
                        ledger.close_fixture(
                            ident, request_pin, policy_pin,
                            outcome="completed_synthetic",
                            expected_phase="completed_synthetic")
                        require(ledger.inspect_fixture()["used_ids"] == 1,
                                "R1026_ROOT_LEDGER_TOMBSTONE_LOST")
                        receipt = {
                            "schema": 1,
                            "status": "PASS_REAL_NONROOT_UNIX_PEER_POLKIT_ROOT_FD_LEDGER_FIXTURE",
                            "source": os.environ["GITHUB_SHA"],
                            "kernel_socket_peers": 1,
                            "nonroot_client_uid": user.pw_uid,
                            "fixed_qa_action": ACTION,
                            "protected_policy_sha256": policy_pin,
                            "request_id": request["request_id"],
                            "root_fd_native_ledger_sha256":
                                hashlib.sha256((DEST / FILE).read_bytes()).hexdigest(),
                            "out_of_band_policy_mismatch_rejected": True,
                            "kernel_peer_uid_mismatch_rejected": True,
                            "uninstalled_action_rejected_before_write": True,
                            "real_pkcheck_allowed_fixture": True,
                            "vendor_policy_dir_original_mode": format(
                                original_mode, "o"),
                            "vendor_policy_dir_hardened_only_during_qa":
                                original_mode == 0o777,
                            "pidfd_subject_alive_during_reservation": True,
                            "atomic_replay_request_reserved": True,
                            "duplicate_ipc_request_rejected": True,
                            "synthetic_request_id_tombstoned": True,
                            "root_policy_file_retired_after_qa": True,
                            "vendor_policy_action_retired_after_qa": True,
                            "publisher_authenticated": False,
                            "production_polkit_action_accepted": False,
                            "installed_broker_trust_proven": False,
                            "privileged_broker_implemented": False,
                            "native_product_installation_accepted": False,
                            "physical_machine_touched": False,
                            "hardware_power_cut_tested": False,
                        }
                peer.sendall(b"OK")
            out, err = process.communicate(timeout=8)
            require(process.returncode == 0,
                    "R1026_UNPRIVILEGED_CHILD_DID_NOT_FINISH:" +
                    err.decode("utf-8", errors="replace")[-400:])
        return receipt
    finally:
        if process is not None and process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        exact_owned_cleanup(original_mode)


if __name__ == "__main__":
    print(json.dumps(exercise(), sort_keys=True))
