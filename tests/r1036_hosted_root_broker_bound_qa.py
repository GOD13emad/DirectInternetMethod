#!/usr/bin/env python3
"""R1036 hosted disposable root-FD ledger -> SAME portable engine QA.

The native adapter is an isolated JSON fixture, NOT systemd, SCM or product.
This validates the formerly disconnected protected root replay port, not
an OS publisher principal, production polkit action, or native install.
Requires an exact GitHub-hosted ROOT identity; no direct host use.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from installer_engine.engine import EngineError, hash_bytes, require
from installer_engine.linux_trusted_fd import TrustedLinuxRootFD
from installer_engine.linux_protected_replay import (
    FILE, LOCK, LinuxProtectedReplayLedger,
)
from tests.r1025_hosted_root_fd_replay_qa import guarded as root_identity_guard
from tests.test_engine_universal_install import UniversalInstallCrossPlatform

DEST = Path("/run/dim-r1036-root-broker-bound-qa")


def _fresh_case() -> UniversalInstallCrossPlatform:
    case = UniversalInstallCrossPlatform(
        "test_broker_bound_dispatch_tombstones_and_denies_replay")
    case.setUp()
    require(case.platform == "linux-x86_64" and
            case.core.platform == "linux-x86_64",
            "R1036_ROOT_FIXTURE_PLATFORM_DRIFT")
    return case


def _second_request(args: tuple) -> tuple:
    plan, policy, pin, request, intent, sources = args
    new_id = "b" * 32
    req = json.loads(request)
    req["request_id"] = new_id
    raw_req = json.dumps(req, sort_keys=True).encode()
    pol = json.loads(policy)
    pol["request_sha256"] = hash_bytes(raw_req)
    raw_policy = json.dumps(pol, sort_keys=True).encode()
    return (plan, raw_policy, hash_bytes(raw_policy), raw_req,
            dict(intent, request_id=new_id), sources)


def run() -> dict:
    root_identity_guard()
    require(not DEST.exists() and not DEST.is_symlink(),
            "R1036_FOREIGN_PROTECTED_ROOT_PRESENT")
    require(os.geteuid() == 0 and os.getegid() == 0,
            "R1036_HOSTED_ROOT_REQUIRED")
    DEST.mkdir(mode=0o700)
    try:
        info = DEST.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and
                info.st_gid == 0 and stat.S_IMODE(info.st_mode) == 0o700,
                "R1036_PROTECTED_ROOT_NOT_0700")
        with TrustedLinuxRootFD(DEST) as verified:
            case = _fresh_case()
            try:
                args = case.broker_bound_install_inputs()
                with LinuxProtectedReplayLedger(verified) as ledger:
                    outcome = case.core.execute_broker_bound(ledger, *args)
                    require(outcome["version"] == "1.5.7" and
                            case.adapter.observed_version() == "1.5.7" and
                            set(case.state().values()) == {"1.5.7"} and
                            not case.core.journal.exists(),
                            "R1036_COMMON_ENGINE_ROOT_FD_INSTALL_DRIFT")
                    require(ledger.inspect_fixture()["used_ids"] == 1 and
                            ledger.inspect_fixture()["active_phase"] is None,
                            "R1036_ROOT_FD_INSTALL_TERMINAL_NOT_TOMBSTONED")
                    try:
                        case.core.execute_broker_bound(ledger, *args)
                    except EngineError as exc:
                        require(str(exc) == "BROKER_REPLAY_REQUEST_ID_ALREADY_USED",
                                "R1036_REPLAY_WRONG_FAILURE")
                    else:
                        raise RuntimeError("R1036_REPLAY_EXECUTED_NATIVE_TWICE")
            finally:
                case.doCleanups()
            failure_case = _fresh_case()
            try:
                args = _second_request(failure_case.broker_bound_install_inputs())
                # A fixture native error after the protected journal crosses
                # applying must be recovered, never retried or completed.
                failure_case.adapter.fail_after_apply = True
                with LinuxProtectedReplayLedger(verified) as ledger:
                    try:
                        failure_case.core.execute_broker_bound(ledger, *args)
                    except EngineError as exc:
                        require(str(exc) == "SYNTHETIC_NATIVE_POSTINSTALL_ERROR",
                                "R1036_NATIVE_FAILURE_REASON_DRIFT")
                    else:
                        raise RuntimeError("R1036_EXPECTED_NATIVE_FAILURE")
                    require(ledger.inspect_fixture()["used_ids"] == 2 and
                            ledger.inspect_fixture()["active_phase"] == "applying",
                            "R1036_ROOT_FD_APPLYING_BOUNDARY_NOT_DURABLE")
                    failure_case.adapter.fail_after_apply = False
                # Actually reopen a fresh protected Linux FD writer instance.
                with LinuxProtectedReplayLedger(verified) as restarted:
                    result = failure_case.new_engine().recover_broker_bound(
                        restarted, args[0], args[1], args[2], args[3])
                    require(result["version"] is None and
                            failure_case.adapter.observed_version() is None and
                            set(failure_case.state().values()) == {None} and
                            not failure_case.core.journal.exists(),
                            "R1036_NATIVE_FAILURE_OLD_CODE_RECOVERY_DRIFT")
                    final = restarted.inspect_fixture()
                    require(final["used_ids"] == 2 and
                            final["active_phase"] is None,
                            "R1036_ROOT_FD_REPLAY_TERMINAL_LOST")
                    try:
                        failure_case.core.execute_broker_bound(restarted, *args)
                    except EngineError as exc:
                        require(str(exc) == "BROKER_REPLAY_REQUEST_ID_ALREADY_USED",
                                "R1036_RECOVERED_REPLAY_WRONG_ERROR")
                    else:
                        raise RuntimeError("R1036_RECOVERED_REQUEST_REEXECUTED")
            finally:
                failure_case.doCleanups()
            proof = {
                "schema": 1,
                "status": "R1036_ROOT_FD_BROKER_COMMON_ENGINE_PASS_FIXTURE",
                "source": os.environ["GITHUB_SHA"],
                "protected_root_mode": "0700",
                "protected_fd_fsync_store_used": True,
                "one_broker_state_machine_reused": True,
                "same_cross_platform_transaction_engine_reused": True,
                "root_native_ledger_used_ids": 2,
                "one_successful_fixture_install_then_replay_denied": True,
                "one_failed_fixture_native_apply_recovered_after_fd_reopen": True,
                "root_replay_sha256": hashlib.sha256(
                    (DEST / FILE).read_bytes()).hexdigest(),
                "publisher_authenticated": False,
                "polkit_authorized_this_invocation": False,
                "privileged_broker_implemented": False,
                "native_product_installation_accepted": False,
                "physical_machine_touched": False,
                "hardware_power_cut_tested": False,
            }
        return proof
    finally:
        if DEST.exists() and not DEST.is_symlink():
            st = DEST.lstat()
            require(st.st_uid == 0 and st.st_gid == 0 and
                    stat.S_IMODE(st.st_mode) == 0o700,
                    "R1036_CLEANUP_ROOT_IDENTITY_DRIFT")
            leaves = {item.name for item in DEST.iterdir()}
            require(leaves <= {FILE, LOCK},
                    "R1036_UNEXPECTED_PROTECTED_ROOT_MEMBER")
            for name in sorted(leaves):
                entry = DEST / name
                node = entry.lstat()
                require(stat.S_ISREG(node.st_mode) and node.st_uid == 0 and
                        node.st_gid == 0 and node.st_nlink == 1 and
                        stat.S_IMODE(node.st_mode) == 0o600,
                        "R1036_UNSAFE_PROTECTED_LEDGER_CLEANUP")
                entry.unlink()
            DEST.rmdir()


if __name__ == "__main__":
    print(json.dumps(run(), sort_keys=True))