"""R1021 disposable Ubuntu Firecracker systemd-only native-unit integration.

Runs exclusively inside the exact root-owned R1021 test service on an isolated
offline VM. This tests actual systemd registration, stop/start, and on-disk
unit rollback coordinated by the SAME two-scope universal transaction engine.
It does NOT authenticate publisher, authorize a production product broker,
validate a physical power cut, or install anything on the Linux host.
"""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

from installer_engine.engine import Engine, EngineError, atomic_json, validate_slot
from installer_engine.native_receipt import intent_sha256
from installer_engine.universal_install import UniversalFixtureInstaller

SOURCE = Path("/opt/dim/guest_roundtrip.py")
PHASE = Path("/state/r1021-phase.json")
STORE = Path("/state/r1021-native")
RECEIPT = STORE / "native-receipt.json"
RESTORED = STORE / "native-restored.json"
RESTORE_PLAN = STORE / "native-restore-plan.json"
UNIT = "dim-r1021-native-fixture.service"
UNIT_PATH = Path("/etc/systemd/system") / UNIT
UNIT_ENABLE = Path("/etc/systemd/system/dim-r1020.target.wants") / UNIT
PLATFORM = "linux-x86_64"
VERSION_LIST = ("1.5.6", "1.5.7")
USER_BYTES = b"R1017_OWNER_DATA_MUST_SURVIVE_ALL_COLD_BOOTS"


def require_guest() -> None:
    if (sys.platform != "linux" or os.geteuid() != 0 or
            Path("/proc/1/comm").read_text().strip() != "systemd" or
            not re.fullmatch(r"[a-f0-9]{32}", os.environ.get("INVOCATION_ID", "")) or
            "dim-r1020-managed-code.service" not in
            Path("/proc/self/cgroup").read_text()):
        raise RuntimeError("R1021_REAL_SYSTEMD_ROOT_SERVICE_GUEST_REQUIRED")
    if not SOURCE.is_file() or SOURCE.is_symlink() or SOURCE.stat().st_uid != 0:
        raise RuntimeError("R1021_SHARED_ENGINE_SOURCE_OWNER_INVALID")
    print("R1021_REAL_SYSTEMD_PID1_ROOT_CGROUP_VERIFIED", flush=True)


def call(*args: str, ok=(0,)) -> subprocess.CompletedProcess:
    result = subprocess.run(
        ["/usr/bin/systemctl", "--no-pager", *args],
        capture_output=True, text=True, timeout=16, check=False)
    if result.returncode not in ok:
        raise RuntimeError("R1021_SYSTEMCTL_FAILED:" + "/".join(args) +
                           ":" + result.stderr[-250:])
    return result


def fsync_dir(directory: Path) -> None:
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def unit_bytes(ver: str) -> bytes:
    if ver not in VERSION_LIST:
        raise RuntimeError("R1021_NOT_APPROVED_UNIT_VERSION")
    return ("""[Unit]
Description=R1021 isolated versioned native fixture """ + ver + """
DefaultDependencies=no
After=local-fs.target

[Service]
Type=simple
Environment=DIM_NATIVE_QA_VERSION=""" + ver + """
ExecStart=/usr/bin/sleep infinity
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes

[Install]
WantedBy=dim-r1020.target
""").encode("ascii")


class RealSystemdFixtureAdapter:
    """Actual kernel/systemd unit writer, WITHOUT production broker authority.

    Only the literal R1021 fixture unit is writable; caller input never
    selects a native pathname, service or systemctl command. The surrounding
    root service and guest image are independently fixed by R1021 QA.
    """
    def __init__(self) -> None:
        require_guest()
        STORE.mkdir(mode=0o700, parents=True, exist_ok=True)
        if (STORE.is_symlink() or STORE.stat().st_uid != 0 or
                stat.S_IMODE(STORE.stat().st_mode) != 0o700):
            raise RuntimeError("R1021_NATIVE_STORE_NOT_ROOT")
        self.complete_on_apply = True

    def observed_version(self) -> str | None:
        if UNIT_PATH.is_symlink():
            raise EngineError("R1021_NATIVE_UNIT_SYMLINK_REFUSED")
        if not UNIT_PATH.exists():
            return None
        if not UNIT_PATH.is_file():
            raise EngineError("R1021_NATIVE_UNIT_OWNER_REFUSED")
        st = UNIT_PATH.stat()
        if (st.st_uid != 0 or st.st_gid != 0 or st.st_nlink != 1 or
                stat.S_IMODE(st.st_mode) != 0o644):
            raise EngineError("R1023_NATIVE_UNIT_OWNER_MODE_LINK_DRIFT")
        contents = UNIT_PATH.read_bytes()
        for v in VERSION_LIST:
            if contents == unit_bytes(v):
                return v
        raise EngineError("R1021_NATIVE_UNIT_BYTES_NOT_PINNED")

    def active(self) -> bool:
        result = call("is-active", "--quiet", UNIT, ok=(0, 3, 4))
        return result.returncode == 0

    def enabled(self) -> bool:
        if UNIT_ENABLE.is_symlink():
            st = UNIT_ENABLE.lstat()
            if (st.st_uid != 0 or st.st_gid != 0 or
                    os.readlink(UNIT_ENABLE) != "/etc/systemd/system/" + UNIT):
                raise EngineError("R1021_NATIVE_ENABLE_SYMLINK_DRIFT")
            return True
        if UNIT_ENABLE.exists():
            raise EngineError("R1021_NATIVE_ENABLE_PATH_DRIFT")
        return False

    def snapshot(self) -> bytes:
        v = self.observed_version()
        enabled = self.enabled()
        active = self.active()
        if v is None and (enabled or active):
            raise EngineError("R1021_EMPTY_UNIT_NOT_EMPTY_NATIVE_STATE")
        if v is not None and not enabled:
            raise EngineError("R1021_INSTALLED_NATIVE_UNIT_NOT_ENABLED")
        raw = UNIT_PATH.read_bytes() if v else b""
        obj = {"schema": 1, "version": v,
               "unit_sha256": hashlib.sha256(raw).hexdigest(),
               "unit_b64": base64.b64encode(raw).decode("ascii"),
               "enabled": enabled, "active": active}
        return (json.dumps(obj, sort_keys=True, separators=(",", ":")) +
                "\n").encode("ascii")

    def quiesced(self) -> bool:
        return not self.active()

    def quiesce(self) -> None:
        if self.observed_version() is not None:
            call("stop", UNIT)
        if not self.quiesced():
            raise EngineError("R1021_NATIVE_UNIT_FAILED_TO_STOP")

    def _write(self, version: str | None) -> None:
        if UNIT_PATH.is_symlink() or (
                UNIT_PATH.exists() and
                (UNIT_PATH.stat().st_uid != 0 or not UNIT_PATH.is_file())):
            raise EngineError("R1021_NATIVE_TARGET_NOT_OWNED_FILE")
        if version is None:
            if self.enabled():
                call("disable", UNIT)
            UNIT_PATH.unlink(missing_ok=True)
            fsync_dir(UNIT_PATH.parent)
            call("daemon-reload")
            if self.observed_version() is not None or self.enabled():
                raise EngineError("R1021_NATIVE_UNINSTALL_NOT_REMOVED")
            return
        data = unit_bytes(version)
        tmp = UNIT_PATH.with_name(UNIT + ".r1021-pending")
        if tmp.exists() or tmp.is_symlink():
            raise EngineError("R1021_NATIVE_FOREIGN_TEMP")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), 0o644)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, UNIT_PATH)
        fsync_dir(UNIT_PATH.parent)
        call("daemon-reload")
        if not self.enabled():
            call("enable", UNIT)
        if self.observed_version() != version or not self.enabled():
            raise EngineError("R1021_NATIVE_VERSION_OR_ENABLE_DRIFT")

    @staticmethod
    def _receipt(intent: dict, result: str) -> bytes:
        return json.dumps(
            {"schema": 1, "status": result,
             "intent_sha256": intent_sha256(intent)}, sort_keys=True
        ).encode("ascii")

    def apply(self, target_version: str, intent: dict) -> None:
        if not self.quiesced():
            raise EngineError("R1021_NATIVE_NOT_QUIESCED")
        self._write(target_version)
        call("start", UNIT)
        if not self.active():
            raise EngineError("R1021_NATIVE_UNIT_DID_NOT_START")
        RECEIPT.unlink(missing_ok=True)
        RESTORED.unlink(missing_ok=True)
        if self.complete_on_apply:
            atomic_json(RECEIPT, json.loads(self._receipt(intent, "completed")))

    def completed(self, _intent: dict) -> bytes | None:
        return RECEIPT.read_bytes() if RECEIPT.exists() else None

    @staticmethod
    def _checked_preimage(snapshot: bytes, intent: dict) -> dict:
        # The whole original native unit registration and running/stopped
        # state are part of the durable common-engine preimage digest.
        # This is fixture custody, not OS publisher authentication.
        if (type(snapshot) is not bytes or
                not (1 <= len(snapshot) <= 8192) or
                hashlib.sha256(snapshot).hexdigest() != intent["preimage_sha256"]):
            raise EngineError("R1023_NATIVE_PREIMAGE_PIN_MISMATCH")
        from installer_engine.broker_intent import _unique_pairs
        try:
            doc = json.loads(snapshot.decode("ascii"),
                             object_pairs_hook=_unique_pairs)
        except (ValueError, UnicodeError, EngineError) as exc:
            raise EngineError("R1021_NATIVE_PREIMAGE_SCHEMA_INVALID") from exc
        if (type(doc) is not dict or set(doc) !=
                {"schema", "version", "unit_sha256", "unit_b64",
                 "enabled", "active"} or
                type(doc["schema"]) is not int or doc["schema"] != 1 or
                type(doc["enabled"]) is not bool or
                type(doc["active"]) is not bool or
                type(doc["unit_sha256"]) is not str or
                type(doc["unit_b64"]) is not str):
            raise EngineError("R1021_NATIVE_PREIMAGE_SCHEMA_INVALID")
        try:
            before = base64.b64decode(doc["unit_b64"].encode("ascii"),
                                      validate=True)
        except (ValueError, UnicodeError) as exc:
            raise EngineError("R1021_NATIVE_PREIMAGE_SCHEMA_INVALID") from exc
        if (doc["version"] not in (None, *VERSION_LIST) or
                before != (unit_bytes(doc["version"]) if doc["version"] else b"") or
                hashlib.sha256(before).hexdigest() != doc["unit_sha256"] or
                doc["version"] != intent["old"] or
                (doc["version"] is not None and doc["enabled"] is not True) or
                (doc["version"] is None and
                 (doc["enabled"] is not False or doc["active"] is not False))):
            raise EngineError("R1021_NATIVE_PREIMAGE_IDENTITY_DRIFT")
        return doc

    def restore(self, snapshot: bytes, intent: dict) -> None:
        doc = self._checked_preimage(snapshot, intent)
        # Journal must persist BEFORE native OS mutation. If this worker dies
        # after restoring the old unit but before restarting its old service,
        # a fresh worker must recover the ORIGINAL running/stopped state,
        # not silently start a previously stopped service.
        atomic_json(RESTORE_PLAN, {
            "schema": 1,
            "intent_sha256": intent_sha256(intent),
            "preimage_sha256": intent["preimage_sha256"],
            "snapshot_b64": base64.b64encode(snapshot).decode("ascii"),
        })
        self.quiesce()
        self._write(doc["version"])
        RECEIPT.unlink(missing_ok=True)
        RESTORED.unlink(missing_ok=True)
        if self.observed_version() != doc["version"]:
            raise EngineError("R1021_NATIVE_RESTORE_VERSION_DRIFT")

    def resume_restored(self, old_version: str | None, intent: dict) -> None:
        if (RESTORE_PLAN.is_symlink() or not RESTORE_PLAN.is_file() or
                RESTORE_PLAN.stat().st_uid != 0 or
                RESTORE_PLAN.stat().st_nlink != 1 or
                stat.S_IMODE(RESTORE_PLAN.stat().st_mode) != 0o600 or
                RESTORE_PLAN.stat().st_size > 16384):
            raise EngineError("R1023_NATIVE_RESTORE_PLAN_UNTRUSTED")
        from installer_engine.engine import load_json
        record = load_json(RESTORE_PLAN)
        if (type(record) is not dict or
                set(record) != {"schema", "intent_sha256",
                                "preimage_sha256", "snapshot_b64"} or
                type(record["schema"]) is not int or record["schema"] != 1 or
                record["intent_sha256"] != intent_sha256(intent) or
                record["preimage_sha256"] != intent["preimage_sha256"] or
                type(record["snapshot_b64"]) is not str):
            raise EngineError("R1023_NATIVE_RESTORE_PLAN_INTENT_MISMATCH")
        try:
            original = base64.b64decode(record["snapshot_b64"].encode("ascii"),
                                        validate=True)
        except (ValueError, UnicodeError) as exc:
            raise EngineError("R1023_NATIVE_RESTORE_PLAN_BYTES_INVALID") from exc
        doc = self._checked_preimage(original, intent)
        if self.observed_version() != old_version or doc["version"] != old_version:
            raise EngineError("R1021_NATIVE_RESTORED_VERSION_INVALID")
        if (old_version is not None and
                self.enabled() is not doc["enabled"]):
            raise EngineError("R1023_NATIVE_RESTORED_ENABLE_DRIFT")
        if doc["active"] and not self.active():
            call("start", UNIT)
        if self.active() is not doc["active"]:
            raise EngineError("R1023_NATIVE_RESTORED_RUN_STATE_DRIFT")
        atomic_json(RESTORED, json.loads(self._receipt(intent, "restored")))
        # Completion is durable BEFORE optional private preimage retirement.
        RESTORE_PLAN.unlink()
        fsync_dir(STORE)

    def restored(self, _intent: dict) -> bytes | None:
        return RESTORED.read_bytes() if RESTORED.exists() else None

    def unregister(self, intent: dict) -> None:
        self.quiesce()
        self._write(None)
        RECEIPT.unlink(missing_ok=True)
        atomic_json(RECEIPT, json.loads(self._receipt(intent, "completed")))

    def uninstall_completed(self, intent: dict) -> bytes | None:
        return self.completed(intent)


def main() -> None:
    require_guest()
    spec = importlib.util.spec_from_file_location("r1017_guest_pinned", SOURCE)
    if spec is None or spec.loader is None:
        raise RuntimeError("R1021_COMMON_SOURCE_NOT_LOADABLE")
    shared = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(shared)
    roots = shared.ROOTS
    engine_root = Path("/state/r1021-control")
    adapter = RealSystemdFixtureAdapter()
    engine = UniversalFixtureInstaller(engine_root, PLATFORM, roots, adapter)
    phase = (json.loads(PHASE.read_bytes())["phase"]
             if PHASE.exists() else "initial")
    print("R1021_BOOT_PHASE=" + phase, flush=True)

    def ensure(version: str | None, active: bool) -> None:
        # An activated update MUST have protected pending + previous slots.
        # Engine.verify() intentionally rejects that in-flight state; use
        # exact held scope registration, pending identity and byte validation.
        installed = {}
        for name, root in roots.items():
            slot = Engine(root, PLATFORM)
            with slot.locked():
                record = slot._installed()
                pending = slot._pending()
                if pending is not None:
                    if (record != pending["new"] or
                            not slot.previous.is_dir() or slot.staging.exists()):
                        raise EngineError("R1021_INFLIGHT_CODE_PENDING_DRIFT")
                elif slot.previous.exists() or slot.staging.exists():
                    raise EngineError("R1021_FINALIZED_CODE_ORPHANED_SLOT")
                if record is None:
                    if slot.current.exists():
                        raise EngineError("R1021_UNREGISTERED_CODE_PRESENT")
                    installed[name] = None
                else:
                    validate_slot(slot.current, record["manifest"])
                    installed[name] = record["manifest"]["version"]
        if set(installed.values()) != {version}:
            raise EngineError("R1021_CODE_VERSION_SPLIT")
        if adapter.observed_version() != version or adapter.active() != active:
            raise EngineError("R1021_NATIVE_UNIT_VERSION_OR_LIVENESS_DRIFT")
        if version is not None and not adapter.enabled():
            raise EngineError("R1021_NATIVE_SYSTEMD_UNIT_NOT_REGISTERED")
        if shared.USER_DATA.exists() and shared.USER_DATA.read_bytes() != USER_BYTES:
            raise EngineError("R1021_OWNER_DATA_CHANGED")

    # Separate R1023 opt-in native preimage test. The original R1021/R1022
    # four-boot phase protocol stays completely unchanged by default.
    if Path("/opt/dim/r1023_stopped_baseline.flag").is_file():
        if phase == "initial":
            engine.begin(shared.sources("1.5.6"))
            engine.activate()
            engine.commit()
            shared.USER_DATA.parent.mkdir(parents=True, exist_ok=True)
            shared.USER_DATA.write_bytes(USER_BYTES)
            adapter.quiesce()  # Original user requested the OS service STOPPED.
            ensure("1.5.6", False)
            engine.begin(shared.sources("1.5.7"))
            old_snapshot = json.loads(
                base64.b64decode(engine._load()["preimage_b64"]))
            if (old_snapshot["version"] != "1.5.6" or
                    old_snapshot["active"] is not False):
                raise EngineError("R1023_ORIGINAL_STOPPED_PREIMAGE_NOT_RECORDED")
            adapter.complete_on_apply = False
            engine.activate()
            ensure("1.5.7", True)
            if engine._load()["phase"] != "activated" or RECEIPT.exists():
                raise EngineError("R1023_INFLIGHT_NATIVE_RECEIPT_UNEXPECTED")
            atomic_json(PHASE, {
                "schema": 1, "phase": "stopped-rollback-required", "boot": 1,
                "native_os_authorized": False})
            os.sync()
            print("R1023_GUEST_BOOT1_STOPPED_BASELINE_NATIVE_UPDATE_PENDING",
                  flush=True)
        elif phase == "stopped-rollback-required":
            engine.recover()
            ensure("1.5.6", False)
            if engine.journal.exists() or engine.code.path.exists():
                raise EngineError("R1023_STOPPED_ROLLBACK_LEFT_JOURNAL")
            if RESTORE_PLAN.exists() or RESTORE_PLAN.is_symlink():
                raise EngineError("R1023_STOPPED_ROLLBACK_LEFT_PREIMAGE_COPY")
            engine.begin_uninstall()
            engine.apply_uninstall()
            engine.finish_uninstall()
            ensure(None, False)
            if adapter.enabled() or UNIT_PATH.exists() or engine.journal.exists():
                raise EngineError("R1023_STOPPED_UNINSTALL_NATIVE_RESIDUAL")
            atomic_json(PHASE, {
                "schema": 1, "phase": "complete", "boot": 2,
                "native_os_authorized": False,
                "physical_power_cut_tested": False,
                "real_linux_systemd_native_unit_tested": True,
                "original_stopped_native_state_restored": True,
                "os_native_product_installation_accepted": False})
            os.sync()
            print(
                "R1023_GUEST_BOOT2_STOPPED_NATIVE_BASELINE_RESTORED_AND_UNINSTALLED",
                flush=True)
        else:
            raise RuntimeError("R1023_UNEXPECTED_STOPPED_BASELINE_PHASE")
        print("R1023_NATIVE_ORIGINAL_STOPPED_STATE_RECOVERED_FIXTURE_ONLY",
              flush=True)
        return

    if phase == "initial":
        engine.begin(shared.sources("1.5.6"))
        engine.activate()
        engine.commit()
        ensure("1.5.6", True)
        shared.USER_DATA.parent.mkdir(parents=True, exist_ok=True)
        shared.USER_DATA.write_bytes(USER_BYTES)
        os.sync()
        engine.begin(shared.sources("1.5.7"))
        adapter.complete_on_apply = False
        engine.activate()
        ensure("1.5.7", True)
        if engine._load()["phase"] != "activated" or RECEIPT.exists():
            raise EngineError("R1021_UPGRADE_MISSING_RECEIPT_NOT_HELD")
        atomic_json(PHASE, {"schema": 1, "phase": "rollback-required",
                            "boot": 1, "native_os_authorized": False})
        os.sync()
        print("R1021_BOOT1_NATIVE_UNIT_UPDATED_WITHOUT_RECEIPT", flush=True)
    elif phase == "rollback-required":
        engine.recover()
        ensure("1.5.6", True)
        print("R1021_BOOT2_REAL_SYSTEMD_NATIVE_AND_TWO_SCOPE_ROLLBACK", flush=True)
        engine.begin(shared.sources("1.5.7"))
        engine.activate()
        try:
            engine.commit(fault_after="privileged")
        except EngineError as exc:
            if str(exc) != "FIXTURE_INJECTED_AFTER_FINALIZE_privileged":
                raise
        else:
            raise EngineError("R1021_COMMIT_FAILURE_NOT_INJECTED")
        if engine._load()["phase"] != "finalizing":
            raise EngineError("R1021_NATIVE_FORWARD_PHASE_MISSING")
        atomic_json(PHASE, {"schema": 1, "phase": "forward-required",
                            "boot": 2, "native_os_authorized": False})
        os.sync()
        print("R1021_BOOT2_NATIVE_RESTORED_FORWARD_COMMIT_CUT", flush=True)
    elif phase == "forward-required":
        engine.recover()
        ensure("1.5.7", True)
        if engine.journal.exists() or engine.code.path.exists():
            raise EngineError("R1021_FORWARD_LEFT_JOURNAL")
        atomic_json(PHASE, {"schema": 1, "phase": "remove-required",
                            "boot": 3, "native_os_authorized": False})
        os.sync()
        print("R1021_BOOT3_NATIVE_AND_COMMON_CODE_FORWARD_COMPLETE", flush=True)
    elif phase == "remove-required":
        engine.begin_uninstall()
        engine.apply_uninstall()
        engine.finish_uninstall()
        ensure(None, False)
        if adapter.enabled() or UNIT_PATH.exists() or engine.journal.exists():
            raise EngineError("R1021_UNINSTALL_NATIVE_RESIDUAL")
        atomic_json(PHASE, {"schema": 1, "phase": "complete",
                            "boot": 4, "native_os_authorized": False,
                            "physical_power_cut_tested": False,
                            "real_linux_systemd_native_unit_tested": True,
                            "os_native_product_installation_accepted": False})
        os.sync()
        print("R1021_BOOT4_NATIVE_UNIT_UNINSTALLED_DATA_RETAINED", flush=True)
    else:
        raise RuntimeError("R1021_UNEXPECTED_GUEST_PHASE")
    print("R1021_NATIVE_SYSTEMD_CODE_TRANSACTION_PASS_SCOPE_FIXTURE_ONLY",
          flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("R1021_NATIVE_GUEST_ERROR:" + repr(exc),
              file=sys.stderr, flush=True)
        raise
