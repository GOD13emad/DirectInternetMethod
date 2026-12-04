#!/usr/bin/env python3
"""R1025 exact-owned GitHub Linux UID0 native root-FD replay custody test.

A direct invocation on a personal host MUST fail before any filesystem change.
The only path created by this QA is its literal fresh root-owned /run scratch.
This proves storage, not polkit, publisher authenticity or product mutation.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from installer_engine.broker_replay import MAX_USED_REQUEST_IDS
from installer_engine.engine import EngineError, hash_bytes, require
from installer_engine.linux_trusted_fd import TrustedLinuxRootFD
from installer_engine.linux_protected_replay import (
    FILE, LOCK, TEMP, LinuxProtectedReplayLedger,
)
from tests.test_engine_broker_intent import fixture_contract

DEST = Path("/run/dim-r1025-root-fd-replay-qa")
MOVED = Path("/run/dim-r1025-root-fd-replay-qa-moved")
WORKSPACE = Path(
    "/home/runner/work/DirectInternetMethod/DirectInternetMethod"
)


def guarded() -> None:
    e = os.environ
    require(
        sys.platform == "linux" and os.geteuid() == 0
        and e.get("CI") == "true"
        and e.get("GITHUB_ACTIONS") == "true"
        and e.get("GITHUB_REPOSITORY") ==
            "GOD13emad/DirectInternetMethod"
        and e.get("GITHUB_REF") ==
            "refs/heads/feature/universal-install-engine"
        and e.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
        and e.get("RUNNER_ENVIRONMENT") == "github-hosted"
        and e.get("R962_EXPECTED_SHA") == e.get("GITHUB_SHA")
        and e.get("GITHUB_WORKSPACE") == str(WORKSPACE)
        and ROOT == WORKSPACE
        and len(e.get("GITHUB_SHA", "")) == 40
        and all(c in "0123456789abcdef" for c in e["GITHUB_SHA"]),
        "R1025_DISPOSABLE_GITHUB_ROOT_ONLY",
    )
    actual = subprocess.run(
        ["/usr/bin/git", "-C", str(WORKSPACE), "rev-parse", "HEAD"],
        capture_output=True, check=True, text=True, timeout=6).stdout.strip()
    require(actual == e["GITHUB_SHA"],
            "R1025_REVIEWED_HEAD_MISMATCH")
    require(not DEST.exists() and not DEST.is_symlink() and
            not MOVED.exists() and not MOVED.is_symlink(),
            "R1025_FOREIGN_QA_ROOT_PRESENT")


def test_owned_replay() -> dict:
    guarded()  # No mutable effect before this guard.
    DEST.mkdir(mode=0o700)
    try:
        st = DEST.lstat()
        require(st.st_uid == 0 and st.st_gid == 0 and
                stat.S_IMODE(st.st_mode) == 0o700,
                "R1025_QA_OWNED_ROOT_INVALID")
        plan, policy, req, pb, rb = fixture_contract()
        ident = req["request_id"]
        pin = hash_bytes(pb)
        request_pin = hash_bytes(rb)
        with TrustedLinuxRootFD(DEST) as verified:
            with LinuxProtectedReplayLedger(verified) as ledger:
                proof = ledger.storage_evidence()
                require(
                    proof["root_owned_0700_directory"] is True and
                    proof["native_product_installation_accepted"] is False,
                    "R1025_WRITER_FALSE_AUTHORITY",
                )
                try:
                    ledger.reserve(plan, pb, pin, rb,
                                   fault_after_save=True)
                except EngineError as exc:
                    require(str(exc) ==
                            "FIXTURE_INJECTED_AFTER_DURABLE_RESERVE",
                            "R1025_WRONG_CRASH_BOUNDARY")
                else:
                    raise RuntimeError("R1025_RESERVE_DID_NOT_CRASH")
            # Exit and enter independently: reopens protected storage and
            # verifies the journal exists after the failed request process.
            with LinuxProtectedReplayLedger(verified) as ledger:
                require(ledger.recover(ident, request_pin, pin)["phase"] ==
                        "reserved", "R1025_DURABLE_REQUEST_LOST")
                require(ledger.inspect_fixture()["used_ids"] == 1,
                        "R1025_REQUEST_HISTORY_MISSING")
                with ledger.control.locked():
                    # Separate root process opens a new dirfd and lock file.
                    # Never inherit the same flock file description via fork.
                    script = (
                        "import sys;sys.path.insert(0,sys.argv[1]);"
                        "from installer_engine.engine import EngineError;"
                        "from installer_engine.linux_trusted_fd import "
                        "TrustedLinuxRootFD;"
                        "from installer_engine.linux_protected_replay import "
                        "LinuxProtectedReplayLedger;"
                        "from pathlib import Path;"
                        "root=TrustedLinuxRootFD(Path(sys.argv[2]));"
                        "journal=LinuxProtectedReplayLedger(root);"
                        "\ntry: journal.inspect_fixture()"
                        "\nexcept EngineError as exc:"
                        "\n assert str(exc) == "
                        "'R1025_NATIVE_LEDGER_CONCURRENT_WRITER',str(exc)"
                        "\nelse: raise RuntimeError('R1025_LOCK_NOT_EXCLUSIVE')"
                        "\nfinally: journal.close();root.close()"
                    )
                    child = subprocess.run(
                        [sys.executable, "-B", "-c", script,
                         str(ROOT), str(DEST)],
                        capture_output=True, text=True, timeout=8)
                    require(child.returncode == 0,
                            "R1025_CONCURRENT_ROOT_WRITER_NOT_REFUSED:" +
                            child.stderr[-500:])
                ledger.mark_staging_fixture(ident, request_pin, pin)
                ledger.mark_applying_fixture(ident, request_pin, pin)
            with LinuxProtectedReplayLedger(verified) as ledger:
                require(ledger.recover(ident, request_pin, pin)["phase"] ==
                        "applying", "R1025_APPLY_RECOVERY_LOST")
                ledger.mark_terminal_fixture(
                    ident, request_pin, pin, outcome="completed_synthetic")
                ledger.close_fixture(
                    ident, request_pin, pin, outcome="completed_synthetic",
                    expected_phase="completed_synthetic")
                require(ledger.inspect_fixture()["used_ids"] == 1,
                        "R1025_TOMBSTONE_MISSING")
                try:
                    ledger.reserve(plan, pb, pin, rb)
                except EngineError as exc:
                    require(str(exc) ==
                            "BROKER_REPLAY_REQUEST_ID_ALREADY_USED",
                            "R1025_DUPLICATE_REQUEST_WRONG_FAILURE")
                else:
                    raise RuntimeError("R1025_DUPLICATE_REQUEST_ACCEPTED")
                # The exact trusted path must not be replaced while its
                # descriptor is still open; otherwise reboot loses ledger.
                DEST.rename(MOVED)
                try:
                    try:
                        ledger.inspect_fixture()
                    except EngineError as exc:
                        require(str(exc) ==
                                "R1025_PROTECTED_ROOT_PATH_MISSING",
                                "R1025_MOVED_RECOVERY_ROOT_WRONG_FAILURE")
                    else:
                        raise RuntimeError("R1025_MOVED_ROOT_ACCEPTED")
                finally:
                    MOVED.rename(DEST)
                data = (DEST / FILE).read_bytes()
                require(data.endswith(b"\n") and
                        len(data) <= 65536,
                        "R1025_NONCANONICAL_JOURNAL")
                (DEST / FILE).chmod(0o666)
                try:
                    try:
                        ledger.inspect_fixture()
                    except EngineError as exc:
                        require(str(exc) ==
                                "R1025_ROOT_OWNED_REGULAR_0600_SINGLE_LINK_REQUIRED",
                                "R1025_WORLD_WRITABLE_NOT_REFUSED")
                    else:
                        raise RuntimeError("R1025_WRITABLE_LEDGER_ACCEPTED")
                finally:
                    (DEST / FILE).chmod(0o600)
                (DEST / "alias").hardlink_to(DEST / FILE)
                try:
                    try:
                        ledger.inspect_fixture()
                    except EngineError as exc:
                        require(str(exc) ==
                                "R1025_ROOT_OWNED_REGULAR_0600_SINGLE_LINK_REQUIRED",
                                "R1025_HARDLINK_NOT_REFUSED")
                    else:
                        raise RuntimeError("R1025_HARDLINK_ACCEPTED")
                finally:
                    (DEST / "alias").unlink()
                require((DEST / FILE).read_bytes() == data,
                        "R1025_LEDGER_CORRUPTED_DURING_NEGATIVE_TEST")
                report = {
                    "schema": 1,
                    "status": "PASS_REAL_ROOT_FD_FSYNCED_REPLAY_LEDGER_ONLY",
                    "source": os.environ["GITHUB_SHA"],
                    "platform": "linux-x86_64",
                    "pid1_systemd_required": False,
                    "root_owned_0700_directory": True,
                    "flock_concurrent_process_refused": True,
                    "restart_after_durable_reserve": True,
                    "transition_state_machine_reused": True,
                    "duplicate_request_id_refused": True,
                    "moved_directory_rejected": True,
                    "world_writable_ledger_refused": True,
                    "hardlinked_ledger_refused": True,
                    "used_ids": 1,
                    "ledger_sha256": hashlib.sha256(data).hexdigest(),
                    "publisher_authenticated": False,
                    "polkit_authorized": False,
                    "privileged_broker_implemented": False,
                    "native_product_installation_accepted": False,
                    "physical_machine_touched": False,
                    "hardware_power_cut_tested": False,
                }
        return report
    finally:
        if MOVED.exists() and not DEST.exists():
            MOVED.rename(DEST)
        # Exact child-owned scratch only; reject unknown entries, no rmtree.
        if DEST.exists() and not DEST.is_symlink():
            st = DEST.lstat()
            require(st.st_uid == 0 and st.st_gid == 0 and
                    stat.S_IMODE(st.st_mode) == 0o700,
                    "R1025_CLEANUP_ROOT_IDENTITY_DRIFT")
            leaves = {p.name for p in DEST.iterdir()}
            require(leaves <= {FILE, LOCK},
                    "R1025_UNEXPECTED_SCRATCH_MEMBER_RETAINED")
            for name in sorted(leaves):
                entry = DEST / name
                statinfo = entry.lstat()
                require(stat.S_ISREG(statinfo.st_mode) and
                        statinfo.st_uid == 0 and statinfo.st_nlink == 1,
                        "R1025_UNSAFE_CLEANUP_MEMBER")
                entry.unlink()
            DEST.rmdir()


if __name__ == "__main__":
    print(json.dumps(test_owned_replay(), sort_keys=True))
