"""R982 disposable Windows VM: REAL Inno install failure through shared R981 broker.

This is NOT a production privileged service or installer. The native adapter
here is test-only, cannot be invoked on a physical host, and the two managed
journal code scopes are synthetic. It intentionally reuses the existing single
universal coordinator and replay ledger, with no native commands from input.
"""
from __future__ import annotations

import base64
import ctypes
import hashlib
import json
import os
import re
import stat
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch
if os.name == "nt":
    import winreg

# Executed as a reviewed VM file, not an installed pip package.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from installer_engine.broker_replay import BrokerReplayFixtureLedger
from installer_engine.engine import EngineError, atomic_json, no_links, require
from installer_engine.broker_intent import _unique_pairs
from installer_engine.native_receipt import intent_sha256
from installer_engine.native_plan import NativePlan
from installer_engine.universal_install import UniversalFixtureInstaller
from tests.test_engine_universal_install import UniversalInstallCrossPlatform

APP_ID = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{B5388E8B-9AF3-41F4-87E2-01C9601A36CB}_is1"
SERVICE = "DirectInternetMethodSvc"
OLD_SETUP_SHA = "FFB9A2AE19C2E89338EE12EE8DA133F5A16DBF4DCF961678C33D77D0C3843133"
OLD_GUI_SHA = "BE9C78C0B5C007B4A46480D423079C219006B730D9589279AA466B0F14BCF00F"
OLD_SVC_SHA = "2AE7EA11A94BFA3187BC7CDF63A37CB5CD5B55C313C3966330FD280ECC9ECE41"
PRIVATE_157_SETUP_SHA = "D0E433FFAC6BFAFD1F049B8A1B3729291E1AC15FA7EE28850175200CAA90EEA5"
PRIVATE_157_GUI_SHA = "2CA03FB38BE65394405561EFC2164DC662158487D3327514FD447B937301E32A"
PRIVATE_157_SVC_SHA = "73A91E10AB93CBD3D7E2AE4116337FD200DEE9D51311E78460A9C1B321BF352B"
PRIVATE_157_MANIFEST_SHA = "31891E3FD101D99EABB1D46330C47B85A792D903F12D968FB80DCF595235E6A4"
STATUS = "R982_REAL_INNO_FAILED_OLD_RESTORED_VIA_COMMON_BROKER"
REPORT_NAME = "R982_REAL_NATIVE_BROKER_VM_RESULT.json"
WORKER_LEAF = "dim-universal-worker-inputs"
WORKER_SCRIPT = "tests/r982_windows_real_native_compensation_vm.py"
WORKER_TESTS = (
    WORKER_SCRIPT, "tests/test_engine_universal_install.py",
    "tests/r1044_windows_exact_157_preimage_vm.ps1",
    "tests/r850_windows_privileged_manifest_attestation.ps1",
    "tests/r993_windows_os_scheduled_recovery_vm.ps1",
)
WORKER_INPUTS = ("inputs/BUILD_FORWARD.json", "inputs/R982_RECOVERY_INPUTS.json")
WORKER_PROBE = ("acl/AclProbe.dll", "acl/AclProbe.deps.json",
                "acl/AclProbe.runtimeconfig.json")
WORKER_MANIFEST = "worker-manifest.json"
WORKER_MAX_BYTES = 8 * 1024 * 1024


def _guard() -> tuple[Path, Path, str]:
    # Do not construct mutable paths or load config until this exact host gate.
    expected = os.environ.get("GITHUB_SHA", "")
    required = {
        "CI": "true",
        "GITHUB_ACTIONS": "true",
        "RUNNER_ENVIRONMENT": "github-hosted",
        "GITHUB_REPOSITORY": "GOD13emad/DirectInternetMethod",
        "GITHUB_EVENT_NAME": "workflow_dispatch",
        "GITHUB_REF": "refs/heads/feature/universal-install-engine",
        "R980_EXPECTED_SHA": expected,
        "R982_EXPECTED_SHA": expected,
    }
    if (os.name != "nt" or len(expected) != 40
            or any(c not in "0123456789abcdef" for c in expected)
            or any(os.environ.get(k) != v for k, v in required.items())
            or not os.environ.get("GITHUB_WORKSPACE")
            or not os.environ.get("RUNNER_TEMP")):
        raise RuntimeError("R982_DISPOSABLE_REVIEWED_VM_ONLY")
    workspace = Path(os.environ["GITHUB_WORKSPACE"]).resolve(strict=True)
    temp = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    if (subprocess.run(["git", "-C", str(workspace), "rev-parse", "HEAD"],
                       capture_output=True, text=True, check=True).stdout.strip()
            != expected or not bool(ctypes.windll.shell32.IsUserAnAdmin())):
        raise RuntimeError("R982_DISPOSABLE_REVIEWED_VM_ONLY")
    qa = temp / "DIM_R980_REAL_POSTFAIL"
    if not qa.is_dir() or qa.is_symlink():
        raise RuntimeError("R982_DISPOSABLE_REVIEWED_VM_ONLY")
    return workspace, qa, expected


def _sha(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def _pin(path: Path, sha: str) -> None:
    if not path.is_file() or path.is_symlink() or _sha(path) != sha:
        raise EngineError("R982_RECOVERY_ASSET_SHA_MISMATCH")


def _version() -> str | None:
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE, APP_ID, 0,
            winreg.KEY_READ | winreg.KEY_WOW64_64KEY
        ) as key:
            return winreg.QueryValueEx(key, "DisplayVersion")[0]
    except FileNotFoundError:
        return None


def _service_state() -> str:
    result = subprocess.run(["sc.exe", "query", SERVICE], capture_output=True,
                            text=True, timeout=25)
    if result.returncode != 0:
        return "MISSING"
    output = result.stdout.upper()
    if "RUNNING" in output:
        return "RUNNING"
    if "STOPPED" in output:
        return "STOPPED"
    return "OTHER"


def _wait_state(state: str, *, seconds: float = 60) -> None:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if _service_state() == state:
            return
        time.sleep(1)
    raise EngineError("R982_REAL_NATIVE_SERVICE_STATE_" + state + "_NOT_REACHED")


def _stop_service() -> None:
    if _service_state() == "STOPPED":
        return
    subprocess.run(["sc.exe", "stop", SERVICE],
                   capture_output=True, text=True, timeout=30)
    _wait_state("STOPPED")


def _start_service() -> None:
    if _service_state() != "RUNNING":
        subprocess.run(["sc.exe", "start", SERVICE], capture_output=True,
                       text=True, timeout=30)
    _wait_state("RUNNING")


def _setup(path: Path) -> int:
    result = subprocess.run([
        str(path), "/VERYSILENT", "/SUPPRESSMSGBOXES",
        "/NORESTART", "/NORESTARTAPPLICATIONS", "/CLOSEAPPLICATIONS", "/SP-",
    ], timeout=600)
    return int(result.returncode)


def _exact_forward_mode() -> bool:
    mode = os.environ.get("R1049_EXACT_PRIVATE_FORWARD", "false")
    require(mode in ("true", "false", ""), "R1049_MODE_INVALID")
    if mode == "true":
        require(all(os.environ.get(key, "false") in ("false", "") for key in
                    ("R984_NATIVE_PREIMAGE",)),
                "R1049_LEGACY_CRASH_MODES_NOT_YET_SUPPORTED")
        media = os.environ.get("R992_PROTECTED_RECOVERY_MEDIA", "false")
        require(media in ("true", "false", "") and
                (media != "true" or os.environ.get("R983_CRASH_RECOVERY") == "true"),
                "R1053_EXACT_PROTECTED_MEDIA_REQUIRES_CRASH")
        scheduled = os.environ.get("R993_OS_SCHEDULED_RECOVERY", "false")
        registrar = os.environ.get("R994_REGISTRAR_EXIT", "false")
        require(scheduled in ("true", "false", "") and
                registrar in ("true", "false", "") and
                (scheduled != "true" or media == "true") and
                (registrar != "true" or scheduled == "true"),
                "R1054_EXACT_SCHEDULED_MODE_REQUIRES_PROTECTED_CHAIN")
    return mode == "true"


def _wait_inno_pair_retired(app: Path, *, seconds: float = 30,
                            interval: float = 0.25) -> dict:
    # Inno's launcher exits before its temporary clone deletes the original
    # EXE. Wait for the observable native postcondition, not a fixed delay.
    # This helper NEVER deletes, renames or repairs any file or registry key.
    deadline = time.monotonic() + seconds
    observed = set()
    clean_samples = 0
    polls = 0
    while time.monotonic() < deadline:
        no_links(app)
        require(_version() is None, "R1050_REGISTRATION_REAPPEARED")
        remaining = []
        if app.exists():
            require(app.is_dir(), "R1050_UNINSTALL_ROOT_NOT_DIRECTORY")
            for path in app.iterdir():
                if re.fullmatch(r"unins[0-9]{3}[.](exe|dat|msg)", path.name, re.I):
                    no_links(path)
                    # A deleting clone may retire this member between the
                    # enumeration and lstat. Retry only FileNotFoundError.
                    try:
                        mode = path.lstat().st_mode
                    except FileNotFoundError:
                        continue
                    require(stat.S_ISREG(mode), "R1050_UNINSTALL_MEMBER_NOT_FILE")
                    remaining.append(path.name.casefold())
        polls += 1
        observed.update(remaining)
        clean_samples = 0 if remaining else clean_samples + 1
        if clean_samples >= 2:
            return {"observed_residual_members": sorted(observed),
                    "polls": polls, "consecutive_clean_samples": clean_samples}
        time.sleep(interval)
    raise EngineError("R1050_INNO_NATIVE_SELF_CLEANUP_TIMEOUT:" +
                      ",".join(sorted(observed)))


def _remove_failed_forward_vm_install(app: Path, priv: Path) -> dict:
    # Only from guarded disposable VM, after exact failed target identity.
    # Never invoke an arbitrary registry command or remove a directory tree.
    no_links(app)
    no_links(priv)
    require(_version() == "1.5.8", "R1049_FAILED_TARGET_REGISTRATION")
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, APP_ID, 0,
                        winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
        command = winreg.QueryValueEx(key, "UninstallString")[0]
        install_location = winreg.QueryValueEx(key, "InstallLocation")[0]
    require(isinstance(install_location, str) and
            os.path.normcase(os.path.normpath(install_location)) ==
            os.path.normcase(os.path.normpath(str(app))),
            "R1049_FAILED_INSTALL_ROOT_DRIFT")
    for hive, view in ((winreg.HKEY_CURRENT_USER, winreg.KEY_WOW64_64KEY),
                       (winreg.HKEY_CURRENT_USER, winreg.KEY_WOW64_32KEY),
                       (winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_32KEY)):
        try:
            with winreg.OpenKey(hive, APP_ID, 0, winreg.KEY_READ | view):
                raise EngineError("R1049_AMBIGUOUS_NATIVE_REGISTRATION")
        except FileNotFoundError:
            pass
    entries = [p for p in app.iterdir()
               if re.fullmatch(r"unins[0-9]{3}[.](exe|dat|msg)", p.name, re.I)]
    exes = [p for p in entries if p.suffix.lower() == ".exe"]
    datas = [p for p in entries if p.suffix.lower() == ".dat"]
    require(len(exes) == len(datas) == 1 and len(entries) <= 3 and
            all(p.stem.casefold() == exes[0].stem.casefold() for p in entries),
            "R1049_FAILED_TARGET_UNINSTALL_PAIR")
    for p in entries:
        no_links(p)
        st = p.lstat()
        require(stat.S_ISREG(st.st_mode) and not
                (st.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT),
                "R1049_FAILED_TARGET_UNINSTALL_REPARSE")
    require(isinstance(command, str) and command.casefold() == ('"' + str(exes[0]) + '"').casefold(),
            "R1049_FAILED_TARGET_UNINSTALL_COMMAND_DRIFT")
    result = subprocess.run([str(exes[0]), "/VERYSILENT",
                             "/SUPPRESSMSGBOXES", "/NORESTART"], timeout=600)
    require(result.returncode == 0 and _version() is None,
            "R1049_FAILED_TARGET_UNINSTALL_NOT_COMPLETE")
    for member in ("engine", "engine-plan"):
        path = priv / member
        if path.exists():
            no_links(path)
            require(path.is_dir() and not any(p.is_file() for p in path.rglob("*")),
                    "R1049_FORWARD_RUNTIME_NOT_RETIRED")
    _wait_state("MISSING", seconds=30)
    retired = _wait_inno_pair_retired(app)
    print("R1050_INNO_NATIVE_SELF_CLEANUP=" +
          json.dumps(retired, sort_keys=True), flush=True)
    return retired


class RealInnoVmAdapter:
    """No added native authority. Only pinned test-VM SCM/Inno callbacks."""

    def __init__(self, qa: Path, *, new_gui: str, new_service: str,
                 failed_setup_sha: str, recovery_observation: dict | None = None,
                 forward_build: dict | None = None):
        self.qa = qa
        self.exact_forward = _exact_forward_mode()
        self.old_version = "1.5.7" if self.exact_forward else "1.5.4"
        self.target_version = "1.5.8" if self.exact_forward else "1.5.7"
        self.old_setup_sha = PRIVATE_157_SETUP_SHA if self.exact_forward else OLD_SETUP_SHA
        self.old_gui_sha = PRIVATE_157_GUI_SHA if self.exact_forward else OLD_GUI_SHA
        self.old_svc_sha = PRIVATE_157_SVC_SHA if self.exact_forward else OLD_SVC_SHA
        self.old_setup = qa / "DirectInternetMethod_1.5.4_Windows_Setup.exe"
        self.baseline_receipt = None
        self.baseline_receipt_pin = None
        self.selected_native_restore = None
        self.inno_retirement_observation = None
        self.prior_pair = {}
        self.owner_files = {}
        self.owner_hashes = {}
        self.forward_build = forward_build
        if self.exact_forward:
            require(os.environ.get("R951_EXPECTED_SHA") == os.environ.get("GITHUB_SHA")
                    and isinstance(forward_build, dict)
                    and all(isinstance(forward_build.get(k), str) and
                            re.fullmatch(r"[A-F0-9]{64}", forward_build[k])
                            for k in ("manifestSha", "runtimeManifestSha")),
                    "R1049_FORWARD_SOURCE_BUILD_PINS")

            baseline_dir = qa.parent / "DIM_R1044_EXACT_157"
            self.old_setup = baseline_dir / "DirectInternetMethod_1.5.7_Windows_Setup.exe"
            self.baseline_receipt = _baseline_preimage_root(qa) / "R1044_EXACT_157_VM_RESULT.json"
            require(self.baseline_receipt.is_file() and not self.baseline_receipt.is_symlink()
                    and self.baseline_receipt.stat().st_size < 65536,
                    "R1049_BASELINE_RECEIPT_REQUIRED")
            no_links(self.baseline_receipt)
            raw = self.baseline_receipt.read_bytes()
            baseline = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique_pairs)
            require(baseline["status"] == "PASS_R1048_EXACT_157_BASELINE_READY_VM_ONLY"
                    and baseline["source"] == os.environ["GITHUB_SHA"]
                    and baseline["originalSource"] == "ca6ea0926e4580e60fbba1b8701d4d863ded272e"
                    and baseline["artifactId"] == 15677791339
                    and baseline["baselineSetupSha"] == PRIVATE_157_SETUP_SHA
                    and baseline["baselineManifestSha"] == PRIVATE_157_MANIFEST_SHA
                    and baseline["originalNativePairRetained"] is True
                    and baseline["nativeFullPreimageAccepted"] is False
                    and baseline["productionBrokerAccepted"] is False,
                    "R1049_BASELINE_RECEIPT_IDENTITY")
            self.baseline_receipt_pin = hashlib.sha256(raw).hexdigest().upper()
            pair = baseline["firstUninstaller"]
            exe, dat = pair["name"], pair["datName"]
            require(re.fullmatch(r"unins[0-9]{3}[.]exe", exe) and
                    re.fullmatch(r"unins[0-9]{3}[.]dat", dat) and
                    exe[:-4] == dat[:-4] and
                    all(re.fullmatch(r"[A-F0-9]{64}", pair[key])
                        for key in ("exeSha", "datSha")),
                    "R1049_PRIOR_PAIR_BASENAME_OR_PIN")
            self.prior_pair = {exe: pair["exeSha"], dat: pair["datSha"]}
            self._verify_prior_pair_assets()
        if os.environ.get("R992_PROTECTED_RECOVERY_MEDIA") == "true":
            require(not self.old_setup.exists() and not self.old_setup.is_symlink(),
                    "R992_DUPLICATE_UNPROTECTED_PRIOR_MEDIA")
            self.old_setup = (Path(os.environ["ProgramFiles"]) /
                              "DirectInternetMethod" / "Privileged" /
                              "UpdateTransactions" /
                              ("DirectInternetMethod-recovery-1.5.7.exe"
                               if self.exact_forward else
                               "DirectInternetMethod-recovery-1.5.4.exe"))
        self.failed_setup = qa / "R980_FAILED_PRODUCT_SETUP.exe"
        self.gui = Path(os.environ["LOCALAPPDATA"]) / "Programs" / "DirectInternetMethod" / "app" / "DirectInternetMethod.exe"
        self.service = Path(os.environ["ProgramFiles"]) / "DirectInternetMethod" / "Privileged" / "app" / "DirectInternetMethod.Service.exe"
        self.new_gui = new_gui
        self.new_service = new_service
        self.failed_setup_sha = failed_setup_sha
        self.failed_exit = None
        self.after_failure = None
        self.restored_receipt = None
        self.old_setup_run = False
        if self.exact_forward:
            app = self.gui.parent.parent
            self.owner_files = {
                "provider": app / "app" / "router_gateway" / "providers.json",
                "unknown": app / "evidence" / "R980_KEEP.txt",
                "config": Path(os.environ["ProgramData"]) / "DirectInternetMethod" /
                          "UserConfig" / "r980-private-settings.txt",
            }
            if recovery_observation is None:
                self.owner_hashes = self._observe_owner_data()
                _pin(app / "manifest.json", PRIVATE_157_MANIFEST_SHA)
                self._verify_installed_prior_pair()
            # A fresh worker must not derive the old owner hashes from the
            # failed target. Bind the validated pending journal first.
            no_links(self.old_setup)
            no_links(self.failed_setup)
        # Exact public old Setup is independently pinned at two read boundaries.
        _pin(self.old_setup, self.old_setup_sha)
        _pin(self.failed_setup, failed_setup_sha)
        if recovery_observation is None:
            require(_version() == self.old_version and
                    _sha(self.gui) == self.old_gui_sha and
                    _sha(self.service) == self.old_svc_sha and
                    _service_state() == "RUNNING",
                    "R982_NATIVE_BASELINE_IDENTITY_INVALID")
            if self.exact_forward:
                self._verify_prior_managed()
        else:
            # The recovery process never executed the failed installation.
            # Its live native observations must match the durable failure
            # observation checked against the existing transaction intent.
            require(_version() == self.target_version and
                    _sha(self.gui) == self.new_gui and
                    _sha(self.service) == self.new_service,
                    "R983_NATIVE_STATE_CHANGED_AFTER_CHILD_EXIT")
            if self.exact_forward:
                self._verify_failed_forward_pins()
            self.failed_exit = recovery_observation["installer_exit_code"]
            self.after_failure = {
                key: recovery_observation[key] for key in (
                    "registered_version", "gui_sha256", "service_sha256",
                    "installer_exit_code")
            }

    def bind_recovery_preimage(self, snapshot: bytes, intent: dict) -> None:
        # Called only by the fresh fixture recovery worker, after existing
        # coordinator journal and dispatch intent validation. Not an OS grant.
        require(self.exact_forward and self.after_failure is not None
                and self.failed_exit == 67 and not self.owner_hashes
                and intent["old"] == self.old_version
                and intent["new"] == self.target_version
                and intent["operation"] == "upgrade"
                and hashlib.sha256(snapshot).hexdigest() == intent["preimage_sha256"],
                "R1051_RECOVERY_PREIMAGE_BIND_DENIED")
        doc = json.loads(snapshot, object_pairs_hook=_unique_pairs)
        require(type(doc) is dict, "R1051_RECOVERY_PREIMAGE_SCHEMA")
        hashes = doc.get("owner_data_sha256")
        require(type(hashes) is dict and set(hashes) == set(self.owner_files)
                and all(type(value) is str and re.fullmatch(r"[A-F0-9]{64}", value)
                        for value in hashes.values()),
                "R1051_RECOVERY_OWNER_HASH_SCHEMA")
        expected = {"schema": 1, "version": self.old_version,
                    "gui": self.old_gui_sha, "service": self.old_svc_sha,
                    "old_setup": self.old_setup_sha,
                    "selected_native_preimage_sha256": self.baseline_receipt_pin,
                    "original_uninstaller_pair_sha256": self.prior_pair,
                    "owner_data_sha256": hashes}
        require(snapshot == json.dumps(expected, sort_keys=True,
                                       separators=(",", ":")).encode(),
                "R1051_RECOVERY_PREIMAGE_IDENTITY_DRIFT")
        self._verify_prior_pair_assets()
        self._verify_failed_forward_pins()
        require(self._observe_owner_data() == hashes,
                "R1051_RECOVERY_OWNER_DATA_DRIFT")
        self.owner_hashes = dict(hashes)

    def _verify_prior_pair_assets(self) -> None:
        if _protected_journal_mode():
            qa = self.qa
            require(self.baseline_receipt.parent == _baseline_preimage_root(qa) and
                    _verify_protected_transaction_tree(qa, self.baseline_receipt.parent) == 5,
                    "R1056_PROTECTED_PREIMAGE_SCOPE")
        _pin(self.baseline_receipt, self.baseline_receipt_pin)
        escrow = self.baseline_receipt.parent / "r1045-native-pair"
        no_links(escrow)
        require(escrow.is_dir() and {p.name for p in escrow.iterdir()} == set(self.prior_pair),
                "R1049_PRIOR_PAIR_ESCROW_SCOPE")
        for name, digest in self.prior_pair.items():
            path = escrow / name
            no_links(path)
            _pin(path, digest)

    def _verify_installed_prior_pair(self) -> None:
        app = self.gui.parent.parent
        for name, digest in self.prior_pair.items():
            path = app / name
            no_links(path)
            _pin(path, digest)

    def _observe_owner_data(self) -> dict:
        result = {}
        for name, path in self.owner_files.items():
            no_links(path)
            require(path.is_file() and not path.is_symlink(),
                    "R1049_OWNER_SENTINEL_MISSING")
            result[name] = _sha(path)
        return result

    def _verify_prior_managed(self) -> None:
        from installer_engine.native_readiness import windows_flat_native_postflight
        prior = windows_flat_native_postflight(
            self.gui.parent.parent / "manifest.json", PRIVATE_157_MANIFEST_SHA,
            self.gui.parent.parent, self.service.parent.parent)
        require(prior["version"] == self.old_version and
                prior["verified_immutable_files"] == {"user": 6, "privileged": 674}
                and prior["native_installation_accepted"] is False
                and prior["publisher_authenticated"] is False,
                "R1049_PRIOR_680_IMMUTABLE_BYTES")

    def _verify_failed_forward_pins(self) -> None:
        app, priv = self.gui.parent.parent, self.service.parent.parent
        for path, digest in ((app / "manifest.json", self.forward_build["manifestSha"]),
                             (priv / "engine" / "manifest.json", self.forward_build["runtimeManifestSha"])):
            no_links(path)
            _pin(path, digest)

    def snapshot(self) -> bytes:
        # Bounded metadata preimage, NOT complete SCM/ACL/Inno OS preimage.
        doc = {"schema": 1, "version": _version(), "gui": _sha(self.gui),
               "service": _sha(self.service), "old_setup": self.old_setup_sha}
        if self.exact_forward:
            self._verify_prior_pair_assets()
            self._verify_installed_prior_pair()
            _pin(self.gui.parent.parent / "manifest.json", PRIVATE_157_MANIFEST_SHA)
            doc["selected_native_preimage_sha256"] = self.baseline_receipt_pin
            doc["original_uninstaller_pair_sha256"] = self.prior_pair
            doc["owner_data_sha256"] = self._observe_owner_data()
        return json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()

    def observed_version(self) -> str | None:
        return _version()

    def quiesce(self) -> None:
        _stop_service()

    def quiesced(self) -> bool:
        return _service_state() == "STOPPED"

    def apply(self, target_version: str, intent: dict) -> None:
        require(target_version == self.target_version and
                intent["old"] == self.old_version and
                intent["operation"] == "upgrade" and
                intent["new"] == target_version,
                "R982_NATIVE_APPLY_TARGET_INVALID")
        _pin(self.old_setup, self.old_setup_sha)
        _pin(self.failed_setup, self.failed_setup_sha)
        if self.exact_forward:
            self._verify_prior_pair_assets()
            self._verify_installed_prior_pair()
            require(self._observe_owner_data() == self.owner_hashes,
                    "R1049_OWNER_PREIMAGE_CHANGED_BEFORE_APPLY")
        self.failed_exit = _setup(self.failed_setup)
        self.after_failure = {
            "registered_version": _version(),
            "gui_sha256": _sha(self.gui),
            "service_sha256": _sha(self.service),
            "installer_exit_code": self.failed_exit,
        }
        require(self.failed_exit == 67 and
                self.after_failure["registered_version"] == self.target_version and
                self.after_failure["gui_sha256"] == self.new_gui and
                self.after_failure["service_sha256"] == self.new_service,
                "R982_REAL_INNO_POSTINSTALL_FAILURE_NOT_REPRODUCED")
        if self.exact_forward:
            self._verify_failed_forward_pins()
            require(self._observe_owner_data() == self.owner_hashes,
                    "R1049_OWNER_PREIMAGE_CHANGED_BY_FAILED_APPLY")
        # A candidate is installed partially despite the error.
        raise EngineError("R982_EXPECTED_INNO_POSTINSTALL_FAILURE")

    def completed(self, intent: dict) -> bytes | None:
        # A raised Inno postinstall exception did NOT issue ssDone.
        return None

    def restore(self, snapshot: bytes, intent: dict) -> None:
        doc = json.loads(snapshot)
        expected = {"schema": 1, "version": self.old_version,
                    "gui": self.old_gui_sha, "service": self.old_svc_sha,
                    "old_setup": self.old_setup_sha}
        if self.exact_forward:
            expected["selected_native_preimage_sha256"] = self.baseline_receipt_pin
            expected["original_uninstaller_pair_sha256"] = self.prior_pair
            expected["owner_data_sha256"] = self.owner_hashes
        require(doc == expected and
                intent["old"] == self.old_version and
                self.after_failure is not None,
                "R982_NATIVE_RESTORE_PREIMAGE_DRIFT")
        _pin(self.old_setup, self.old_setup_sha)
        if self.exact_forward:
            require(self.failed_exit == 67 and _version() == self.target_version and
                    _sha(self.gui) == self.new_gui and _sha(self.service) == self.new_service,
                    "R1049_FAILED_TARGET_IDENTITY_BEFORE_COMPENSATION")
            self._verify_prior_pair_assets()
            self._verify_failed_forward_pins()
            require(self._observe_owner_data() == self.owner_hashes,
                    "R1049_OWNER_PREIMAGE_CHANGED_BEFORE_COMPENSATION")
            self.inno_retirement_observation = _remove_failed_forward_vm_install(
                self.gui.parent.parent, self.service.parent.parent)
            require(self._observe_owner_data() == self.owner_hashes,
                    "R1049_OWNER_PREIMAGE_CHANGED_BY_NATIVE_UNINSTALL")
        if self.exact_forward and os.environ.get("R992_PROTECTED_RECOVERY_MEDIA") == "true":
            duplicate = self.qa.parent / "DIM_R1044_EXACT_157" / "DirectInternetMethod_1.5.7_Windows_Setup.exe"
            require(not duplicate.exists() and not duplicate.is_symlink(),
                    "R1053_UNPROTECTED_PRIOR_MEDIA_REAPPEARED")
            no_links(self.old_setup)
            _pin(self.old_setup, self.old_setup_sha)
        if _setup(self.old_setup) != 0:
            raise EngineError("R982_NATIVE_PINNED_OLD_SETUP_RESTORE_FAILED")
        self.old_setup_run = True
        if self.exact_forward:
            env = dict(os.environ, R1044_EXPECTED_SHA=os.environ["GITHUB_SHA"])
            require(not env.get("GH_TOKEN"), "R1049_ARTIFACT_TOKEN_MUST_BE_RETIRED")
            helper = Path(__file__).resolve().parent / "r1044_windows_exact_157_preimage_vm.ps1"
            result = subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-File",
                                     str(helper), "-RestorePreparedBaseline",
                                     "-BaselineReceiptSha256", self.baseline_receipt_pin],
                                    env=env, timeout=600)
            require(result.returncode == 0, "R1049_SELECTED_NATIVE_PAIR_RESTORE_FAILED")
            restored = json.loads((self.qa.parent / "DIM_R1044_EXACT_157" /
                "R1049_RESTORED_157_VM_RESULT.json").read_text(encoding="utf-8-sig"))
            require(restored["source"] == os.environ["GITHUB_SHA"] and
                    restored["status"] == "PASS_R1049_SELECTED_NATIVE_PAIR_RESTORED_VM_ONLY" and
                    restored["originalUninstallerByteRestored"] is True and
                    restored["selectedNativeSnapshotRestored"] is True and
                    restored["selectedAclSddlExact"] is True and not restored["errors"] and
                    restored["nativeFullPreimageAccepted"] is False and
                    restored["productionBrokerAccepted"] is False,
                    "R1049_SELECTED_NATIVE_RESTORE_RECEIPT")
            self._verify_installed_prior_pair()
            require(self._observe_owner_data() == self.owner_hashes,
                    "R1049_OWNER_PREIMAGE_CHANGED_BY_NATIVE_REINSTALL")
            self.selected_native_restore = True
        # Keep native old service quiescent while the ONE shared engine
        # restores both simulated code scopes; resume happens afterward.
        _stop_service()
        require(_version() == self.old_version and
                _sha(self.gui) == self.old_gui_sha and
                _sha(self.service) == self.old_svc_sha,
                "R982_NATIVE_OLD_BINARY_RESTORE_NOT_VERIFIED")

    def resume_restored(self, old_version: str | None, intent: dict) -> None:
        require(old_version == self.old_version and self.old_setup_run,
                "R982_NATIVE_PREIMAGE_NOT_REINSTATED")
        _start_service()
        require(_version() == self.old_version and
                _sha(self.gui) == self.old_gui_sha and
                _sha(self.service) == self.old_svc_sha,
                "R982_NATIVE_RESTORED_SERVICE_OR_BYTES_DRIFT")
        if self.exact_forward:
            self._verify_prior_managed()
            require(self._observe_owner_data() == self.owner_hashes and
                    self.selected_native_restore is True,
                    "R1049_RESTORED_680_IMMUTABLE_BYTES")
        self.restored_receipt = json.dumps(
            {"schema": 1, "status": "restored",
             "intent_sha256": intent_sha256(intent)},
            sort_keys=True, separators=(",", ":")
        ).encode()

    def restored(self, intent: dict) -> bytes | None:
        # This receipt is synthetic, minted by the guest QA adapter.
        # It is NOT publisher-authenticated or independently OS protected.
        return self.restored_receipt

    def unregister(self, intent: dict) -> None:
        raise EngineError("R982_UNINSTALL_NOT_SUPPORTED")

    def uninstall_completed(self, intent: dict) -> bytes | None:
        return None


def _validate_crash_observation(observation: dict, identity: str,
                                cfg: dict, target_version: str = "1.5.7") -> dict:
    """Test-only durable observation; this is NOT an OS-authenticated receipt."""
    expected = {
        "schema": 1, "intent_sha256": identity,
        "failed_setup_sha": cfg["failed_setup_sha"],
        "registered_version": target_version,
        "gui_sha256": cfg["new_gui"],
        "service_sha256": cfg["new_service"],
        "installer_exit_code": 67,
    }
    require(type(observation) is dict and
            type(observation.get("schema")) is int and
            type(observation.get("installer_exit_code")) is int and
            observation == expected, "R983_CRASH_OBSERVATION_INVALID")
    return observation


class CrashAfterApplyAdapter(RealInnoVmAdapter):
    """Exit this QA child without unwinding the broker's transaction stack."""

    def __init__(self, qa: Path, base: Path, **kwargs):
        super().__init__(qa, **kwargs)
        self.base = base

    def apply(self, target_version: str, intent: dict) -> None:
        try:
            super().apply(target_version, intent)
        except EngineError as exc:
            if str(exc) != "R982_EXPECTED_INNO_POSTINSTALL_FAILURE":
                raise
            observation = dict(self.after_failure, schema=1,
                               intent_sha256=intent_sha256(intent),
                               failed_setup_sha=self.failed_setup_sha)
            _validate_crash_observation(observation, intent_sha256(intent), {
                "new_gui": self.new_gui, "new_service": self.new_service,
                "failed_setup_sha": self.failed_setup_sha,
            }, self.target_version)
            atomic_json(self.base / "r983-native-failure.json", observation)
            # Deliberately bypass Python exception handlers and finally
            # blocks, only after the real installer has already exited.
            os._exit(79)
        raise EngineError("R983_CHILD_NATIVE_FAILURE_NOT_OBSERVED")


def _protected_journal_mode() -> bool:
    return _exact_forward_mode() and os.environ.get("R993_OS_SCHEDULED_RECOVERY") == "true"


def _transaction_parent(qa: Path) -> Path:
    if not _protected_journal_mode():
        return qa
    root = Path(os.environ["ProgramFiles"]) / "DirectInternetMethod" / "Privileged" / "UpdateTransactions"
    no_links(root)
    require(root.is_dir() and root.resolve() == root,
            "R1055_PROTECTED_JOURNAL_PARENT_REQUIRED")
    return root


def _worker_bundle_root(qa: Path) -> Path:
    return _transaction_parent(qa) / WORKER_LEAF


def _worker_member(name: str) -> bool:
    return name in (*WORKER_TESTS, *WORKER_INPUTS, *WORKER_PROBE) or (
        re.fullmatch(r"installer_engine/[a-zA-Z0-9_]+[.]py", name) is not None)


def _verify_worker_bundle(root: Path, source: str, pin: str) -> dict:
    no_links(root)
    manifest = root / WORKER_MANIFEST
    no_links(manifest)
    require(manifest.is_file() and 0 < manifest.stat().st_size <= 16384
            and re.fullmatch(r"[a-f0-9]{64}", pin) is not None
            and _sha(manifest).lower() == pin, "R1057_WORKER_MANIFEST_PIN")
    record = json.loads(manifest.read_bytes(), object_pairs_hook=_unique_pairs)
    require(type(record) is dict and set(record) == {"schema", "source", "files"}
            and record["schema"] == 1 and record["source"] == source,
            "R1057_WORKER_MANIFEST_IDENTITY")
    files = record["files"]
    require(type(files) is dict and 10 <= len(files) <= 64
            and set((*WORKER_TESTS, *WORKER_INPUTS, *WORKER_PROBE,
                     "installer_engine/__init__.py", "installer_engine/engine.py",
                     "installer_engine/universal_install.py")) <= set(files)
            and all(_worker_member(n) and type(h) is str and
                    re.fullmatch(r"[A-F0-9]{64}", h) for n, h in files.items()),
            "R1057_WORKER_MEMBER_SCOPE")
    found, dirs, total = set(), set(), 0
    for node in root.rglob("*"):
        no_links(node, until=root)
        name = node.relative_to(root).as_posix()
        if node.is_dir():
            dirs.add(name)
            require(name in {"installer_engine", "tests", "inputs", "acl"},
                    "R1057_WORKER_UNEXPECTED_DIRECTORY")
        else:
            require(node.is_file() and name in (set(files) | {WORKER_MANIFEST}),
                    "R1057_WORKER_UNEXPECTED_MEMBER")
            found.add(name)
            total += node.stat().st_size
            require(total <= WORKER_MAX_BYTES, "R1057_WORKER_SIZE_LIMIT")
    require(found == set(files) | {WORKER_MANIFEST} and
            dirs == {"installer_engine", "tests", "inputs", "acl"},
            "R1057_WORKER_INCOMPLETE_TREE")
    for name, digest in files.items():
        _pin(root / name, digest)
    return files


def _stage_worker_bundle(workspace: Path, qa: Path, source: str,
                         accepted_build: dict, accepted_inputs: dict) -> tuple[Path, str, int]:
    require(_protected_journal_mode(), "R1057_REVIEWED_SCHEDULER_ONLY")
    root = _worker_bundle_root(qa)
    no_links(root)
    require(not root.exists(), "R1057_WORKER_SLOT_ALREADY_EXISTS")
    names = subprocess.check_output(["git", "-C", str(workspace), "ls-tree", "-r",
                                     "--name-only", source, "--", "installer_engine"],
                                    text=True).splitlines()
    require(names and all(_worker_member(n) for n in names)
            and len(names) == len(set(names)) and len(names) <= 48,
            "R1057_WORKER_SOURCE_SCOPE")
    payload = {}
    for name in (*names, *WORKER_TESTS):
        path = workspace / name
        no_links(path, until=workspace)
        expected = subprocess.check_output(["git", "-C", str(workspace),
                                             "show", source + ":" + name])
        require(path.is_file() and path.stat().st_size <= 1024*1024,
                "R1057_WORKER_SOURCE_SIZE")
        data = path.read_bytes()
        require(data.replace(b"\r\n", b"\n") == expected.replace(b"\r\n", b"\n"),
                "R1057_WORKER_SOURCE_DRIFT:" + name)
        payload[name] = data
    build = qa.parent / "DIM_FORWARD_ENGINE_NATIVE" / "BUILD_FORWARD.json"
    inputs = qa / "R982_RECOVERY_INPUTS.json"
    probe = qa / "R992AclProbe" / "bin" / "Release" / "net10.0-windows"
    for name, path in [(WORKER_INPUTS[0], build), (WORKER_INPUTS[1], inputs),
                       *((n, probe / Path(n).name) for n in WORKER_PROBE)]:
        no_links(path)
        require(path.is_file() and 0 < path.stat().st_size <= 1024*1024,
                "R1057_WORKER_INPUT_SIZE")
        payload[name] = path.read_bytes()
    require(json.loads(payload[WORKER_INPUTS[0]], object_pairs_hook=_unique_pairs) == accepted_build
            and json.loads(payload[WORKER_INPUTS[1]], object_pairs_hook=_unique_pairs) == accepted_inputs,
            "R1057_ACCEPTED_BUILD_OR_INPUT_DRIFT")
    require(sum(map(len, payload.values())) <= WORKER_MAX_BYTES - 16384,
            "R1057_WORKER_SIZE_LIMIT")
    root.mkdir()
    for folder in ("installer_engine", "tests", "inputs", "acl"):
        (root / folder).mkdir()
    files = {}
    for name, data in payload.items():
        dest = root / name
        with dest.open("xb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        files[name] = hashlib.sha256(data).hexdigest().upper()
    atomic_json(root / WORKER_MANIFEST, {"schema": 1, "source": source, "files": files})
    pin = _sha(root / WORKER_MANIFEST).lower()
    require(_verify_worker_bundle(root, source, pin) == files and
            _verify_protected_transaction_tree(qa, root) == len(files) + 6,
            "R1057_WORKER_PROTECTED_TREE")
    return root, pin, len(files)


def _retire_worker_bundle(root: Path, source: str, pin: str) -> None:
    files = _verify_worker_bundle(root, source, pin)
    for name in files:
        (root / name).unlink()
    (root / WORKER_MANIFEST).unlink()
    for folder in ("installer_engine", "tests", "inputs", "acl"):
        (root / folder).rmdir()
    root.rmdir()
    require(not root.exists(), "R1057_WORKER_BUNDLE_NOT_RETIRED")


def _executing_protected_worker(qa: Path) -> Path | None:
    if not _protected_journal_mode():
        return None
    root = _worker_bundle_root(qa)
    if Path(__file__).resolve() != root / WORKER_SCRIPT:
        return None
    require(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
            and len(sys.argv) == 4 and sys.argv[1] == "--r986-recover",
            "R1057_ISOLATED_RECOVERY_WORKER_REQUIRED")
    return root


def _baseline_preimage_root(qa: Path) -> Path:
    original = qa.parent / "DIM_R1044_EXACT_157"
    if not _protected_journal_mode():
        return original
    for name in ("R1044_EXACT_157_VM_RESULT.json", "r1045-native-pair"):
        path = original / name
        require(not path.exists() and not path.is_symlink(),
                "R1056_UNPROTECTED_PREIMAGE_REAPPEARED")
    return _crash_base(qa, "dim-universal-native-preimage")


def _crash_base(qa: Path, name: str) -> Path:
    require(re.fullmatch(r"dim-universal-[a-zA-Z0-9_-]+", name) is not None
            and Path(name).name == name, "R983_CHILD_BASE_INVALID")
    parent = _transaction_parent(qa)
    base = parent / name
    no_links(base)
    require(base.is_dir() and not base.is_symlink() and
            base.resolve().parent == parent.resolve(), "R983_CHILD_BASE_INVALID")
    return base


def _verify_protected_transaction_tree(qa: Path, base: Path) -> int:
    # The existing compiled QA probe reuses the actual production ACL policy.
    # No claim of independent executable provenance or production authority.
    require(_protected_journal_mode() and _crash_base(qa, base.name) == base,
            "R1055_PROTECTED_JOURNAL_SCOPE")
    worker_root = _executing_protected_worker(qa)
    dll = (worker_root / "acl" / "AclProbe.dll" if worker_root else
           qa / "R992AclProbe" / "bin" / "Release" / "net10.0-windows" / "AclProbe.dll")
    no_links(dll)
    require(dll.is_file(), "R1055_EXISTING_ACL_PROBE_MISSING")
    result = subprocess.run(["dotnet", str(dll), "--check-tree", str(base)],
                            capture_output=True, text=True, timeout=30)
    match = re.fullmatch(r"R1055_PROTECTED_TREE_NODES=([1-9][0-9]{0,2})",
                         result.stdout.strip())
    require(result.returncode == 0 and match is not None and
            int(match.group(1)) <= 512,
            "R1055_PROTECTED_TREE_ACL_REJECTED:" + result.stderr[-400:])
    return int(match.group(1))


def _read_crash_dispatch(qa: Path, name: str, expected_pin: str | None = None):
    base = _crash_base(qa, name)
    inp = base / "r983-dispatch.json"
    require(inp.is_file() and not inp.is_symlink() and
            0 < inp.stat().st_size <= 65536, "R983_CHILD_DISPATCH_MISSING")
    raw = inp.read_bytes()
    if expected_pin is not None:
        require(hashlib.sha256(raw).hexdigest() == expected_pin,
                "R986_DISPATCH_PIN_MISMATCH")
    payload = json.loads(raw, object_pairs_hook=_unique_pairs)
    target_version = "1.5.8" if _exact_forward_mode() else "1.5.7"
    require(type(payload) is dict and set(payload) ==
            {"platform", "product", "version", "scopes", "pb", "pin",
             "rb", "intent", "sources"} and
            payload["platform"] == "windows-x86_64" and
            payload["product"] == "Direct Internet Method" and
            payload["version"] == target_version and
            set(payload["sources"]) == {"protected", "user"},
            "R983_CHILD_PLAN_INVALID")
    sources = {}
    for scope, row in payload["sources"].items():
        folder, digest = row
        require(folder == f"bundle-{scope}-{target_version}",
                "R983_CHILD_SOURCE_NAME_DRIFT")
        sources[scope] = (base / folder, digest)
    plan = NativePlan(payload["product"], payload["version"],
                      payload["platform"],
                      "PINNED_CODE_LAYOUT_REQUIRES_TRUSTED_NATIVE_ADAPTER",
                      tuple((name, manifest) for name, manifest in payload["scopes"]))
    pb, rb = bytes.fromhex(payload["pb"]), bytes.fromhex(payload["rb"])
    require(hashlib.sha256(pb).hexdigest() == payload["pin"],
            "R986_DISPATCH_PIN_MISMATCH")
    return base, plan, pb, payload["pin"], rb, payload["intent"], sources


def _run_crash_child(qa: Path, cfg: dict, name: str,
                     forward_build: dict | None = None) -> int:
    if _protected_journal_mode():
        _verify_protected_transaction_tree(qa, _crash_base(qa, name))
    base, plan, pb, pin, rb, intent, sources = _read_crash_dispatch(qa, name)
    adapter = CrashAfterApplyAdapter(qa, base,
        new_gui=cfg["new_gui"], new_service=cfg["new_service"],
        failed_setup_sha=cfg["failed_setup_sha"],
        forward_build=forward_build)
    core = UniversalFixtureInstaller(base / "managed-journal", plan.platform,
        {"protected": base / "managed-protected", "user": base / "managed-user"},
        adapter)
    ledger = BrokerReplayFixtureLedger(base / "r982-ledger", plan.platform)
    core.execute_broker_bound(ledger, plan, pb, pin, rb, intent, sources)
    raise EngineError("R983_CHILD_DID_NOT_EXIT_AT_NATIVE_FAILURE")


def _run_recovery_worker(qa: Path, cfg: dict, name: str,
                         dispatch_pin: str, forward_build: dict | None = None) -> int:
    # A fresh interpreter reconstructs every transaction argument from disk.
    # The parent pin is fixture integrity only, not OS/publisher authority.
    base, plan, pb, pin, rb, intent, _ = _read_crash_dispatch(
        qa, name, dispatch_pin)
    report = base / "r986-recovery.json"
    require(not report.exists() and not report.is_symlink(),
            "R986_RECOVERY_WORKER_REPLAY_DENIED")
    protected_nodes_before = (_verify_protected_transaction_tree(qa, base)
                              if _protected_journal_mode() else None)
    observation_path = base / "r983-native-failure.json"
    require(observation_path.is_file() and not observation_path.is_symlink() and
            0 < observation_path.stat().st_size <= 65536,
            "R983_CRASH_OBSERVATION_MISSING")
    observation = _validate_crash_observation(
        json.loads(observation_path.read_text(encoding="utf-8")),
        intent_sha256(intent), cfg, plan.version)
    recovery = RealInnoVmAdapter(qa, new_gui=cfg["new_gui"],
                                 new_service=cfg["new_service"],
                                 failed_setup_sha=cfg["failed_setup_sha"],
                                 recovery_observation=observation,
                                 forward_build=forward_build)
    roots = {"protected": base / "managed-protected", "user": base / "managed-user"}
    reopened = UniversalFixtureInstaller(base / "managed-journal", plan.platform,
                                        roots, recovery)
    ledger = BrokerReplayFixtureLedger(base / "r982-ledger", plan.platform)
    pending = reopened._load()
    require(pending["phase"] == "activated" and reopened._intent(pending) == intent and
            ledger.inspect_fixture()["active_phase"] == "applying",
            "R983_PERSISTED_INTENT_DRIFT")
    require(reopened._native_complete(pending) is False,
            "R983_UNEXPECTED_NATIVE_COMPLETION_RECEIPT")
    if recovery.exact_forward:
        recovery.bind_recovery_preimage(
            base64.b64decode(pending["preimage_b64"], validate=True), intent)
    result = reopened.recover_broker_bound(ledger, plan, pb, pin, rb)
    require(result["version"] == recovery.old_version and
            recovery.old_setup_run and recovery.failed_exit == 67 and
            not reopened.journal.exists() and
            ledger.inspect_fixture()["active_phase"] is None and
            ledger.inspect_fixture()["used_ids"] == 1,
            "R983_RECOVERY_NOT_FINAL")
    evidence = {"schema": 1, "worker_pid": os.getpid(),
                "dispatch_sha256": dispatch_pin,
                "intent_sha256": intent_sha256(intent),
                "old_setup_run": True, "after_failure": recovery.after_failure}
    if recovery.exact_forward:
        require(recovery.selected_native_restore is True and
                hashlib.sha256(recovery.snapshot()).hexdigest() == intent["preimage_sha256"],
                "R1051_WORKER_RESTORED_PREIMAGE_DRIFT")
        evidence["r1051_exact_forward"] = {
            "restored_preimage_sha256": intent["preimage_sha256"],
            "prior_receipt_sha256": recovery.baseline_receipt_pin,
            "selected_native_pair_restored": True,
            "native_self_cleanup": recovery.inno_retirement_observation}
    if _protected_journal_mode():
        evidence["r1055_protected_tree"] = {
            "before": protected_nodes_before,
            "after": _verify_protected_transaction_tree(qa, base)}
    atomic_json(report, evidence)
    print("R986_FRESH_RECOVERY_PROCESS_CONFIRMED")
    return 0




def _run_r994_registrar_exit(workspace: Path, qa: Path, source: str,
                             name: str, dispatch_pin: str) -> int:
    """Reviewed VM-only task registration in a disposable *separate* process.

    Crash exit is intentional AFTER OS Task Scheduler acknowledges registration.
    No native restore or privileged installer launch occurs in this process.
    """
    require(os.environ.get("R994_REGISTRAR_EXIT") == "true" and
            os.environ.get("R993_OS_SCHEDULED_RECOVERY") == "true" and
            os.environ.get("R992_PROTECTED_RECOVERY_MEDIA") == "true",
            "R994_HOSTED_OS_REGISTRAR_MODE_REQUIRED")
    base, *_ = _read_crash_dispatch(qa, name, dispatch_pin)
    protected = (Path(os.environ["ProgramFiles"]) /
                 "DirectInternetMethod" / "Privileged" / "UpdateTransactions")
    script = workspace / "tests" / "r993_windows_os_scheduled_recovery_vm.ps1"
    config = protected / "R993RecoveryConfig.json"
    require(protected.is_dir() and not protected.is_symlink() and
            config.is_file() and not config.is_symlink() and
            100 < config.stat().st_size <= 8192 and
            script.is_file() and not script.is_symlink(),
            "R994_PROTECTED_HANDBACK_IDENTITY_REQUIRED")
    record = json.loads(config.read_text(encoding="utf-8"), object_pairs_hook=_unique_pairs)
    require(type(record) is dict and
            record.get("exactForward") is _exact_forward_mode() and
            record.get("schema") == 1 and
            record.get("source") == source and
            record.get("name") == base.name and
            record.get("dispatchPin") == dispatch_pin and
            record.get("taskName") == "DIMR993VM-" + source[:12] and
            record.get("scriptSha") == _sha(script).lower() and
            record.get("pythonScriptSha") == _sha(Path(__file__)).lower() and
            record.get("workspace") == str(workspace) and
            record.get("runnerTemp") ==
                str(Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)) and
            record.get("python") == sys.executable and
            record.get("localAppData") == os.environ["LOCALAPPDATA"],
            "R994_REGISTRAR_CONFIGURATION_PIN_DRIFT")
    if _protected_journal_mode():
        staged = _worker_bundle_root(qa)
        files = _verify_worker_bundle(staged, source, record.get("workerManifestSha", ""))
        require(len(files) == record.get("workerFiles") and
                files[WORKER_SCRIPT] == record["pythonScriptSha"].upper() and
                files[WORKER_TESTS[-1]] == record["scriptSha"].upper(),
                "R1057_REGISTRAR_WORKER_INPUT_DRIFT")
    cmd = ["pwsh", "-NoProfile", "-NonInteractive", "-File",
           str(script), "-Mode", "Register", "-Config", str(config)]
    proc = subprocess.run(cmd, cwd=workspace, text=True,
                          capture_output=True, timeout=120)
    require(proc.returncode == 0 and
            "R993_TASK_CREATED" in proc.stdout,
            "R994_OS_TASK_REGISTRATION_UNVERIFIED:" + proc.stderr[-800:])
    # No finally-block, supervisor callback, or direct worker invocation:
    # the OS-owned Task Scheduler must trigger the recovery on its own.
    print("R994_OS_TASK_REGISTERED_BEFORE_REGISTRAR_EXIT",
          flush=True)
    os._exit(81)


def _run_os_scheduled_recovery(workspace: Path, qa: Path, base: Path,
                               dispatch_pin: str, source: str,
                               accepted_build: dict | None = None,
                               accepted_inputs: dict | None = None) -> dict:
    """One-shot original-user Windows scheduler VM probe, NOT a production broker.

    Do not run native Setup as SYSTEM: its user shell folders differ from the
    actual installed GUI owner. S4U preserves the original runner SID without
    storing a password; it cannot use network resources or encrypted files.
    """
    exact_forward = _exact_forward_mode()
    require(os.name == "nt" and
            os.environ.get("R992_PROTECTED_RECOVERY_MEDIA") == "true" and
            (exact_forward or os.environ.get("R984_NATIVE_PREIMAGE") == "true") and
            os.environ.get("R983_CRASH_RECOVERY") == "true" and
            os.environ.get("GITHUB_SHA") == source and
            base.resolve().parent == _transaction_parent(qa).resolve(),
            "R993_REQUIRES_REVIEWED_R992_NATIVE_VM")
    from csv import reader as csv_reader
    from re import fullmatch
    who = subprocess.run(["whoami.exe", "/user", "/fo", "csv", "/nh"],
                         capture_output=True, text=True, check=True, timeout=15)
    identity = list(csv_reader(who.stdout.strip().splitlines()))
    require(len(identity) == 1 and len(identity[0]) == 2 and
            bool(fullmatch(r"S-1-5-21-(?:\d+-){3}\d+", identity[0][1])),
            "R993_EXPECTED_OWNER_SID_MISSING")
    owner, owner_sid = identity[0]
    runner = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    protected = Path(os.environ["ProgramFiles"]) / "DirectInternetMethod" / "Privileged" / "UpdateTransactions"
    media = protected / ("DirectInternetMethod-recovery-1.5.7.exe" if exact_forward
                         else "DirectInternetMethod-recovery-1.5.4.exe")
    require(protected.is_dir() and not protected.is_symlink() and
            protected.resolve() == protected and media.is_file(),
            "R993_PROTECTED_RECOVERY_SOURCE_REQUIRED")
    no_links(media)
    _pin(media, PRIVATE_157_SETUP_SHA if exact_forward else OLD_SETUP_SHA)
    launcher = workspace / "tests" / "r993_windows_os_scheduled_recovery_vm.ps1"
    cfg = protected / "R993RecoveryConfig.json"
    task_script = protected / "R993ProtectedRecoveryHarness.ps1"
    receipt = base / "r993-system-task-receipt.json"
    require(launcher.is_file() and not launcher.is_symlink() and
            not cfg.exists() and not cfg.is_symlink() and
            not task_script.exists() and not task_script.is_symlink() and
            not receipt.exists() and not receipt.is_symlink(),
            "R993_FRESH_SCHEDULED_SLOT_REQUIRED")
    task_name = "DIMR993VM-" + source[:12]
    worker_binding = {}
    if exact_forward:
        require(type(accepted_build) is dict and type(accepted_inputs) is dict,
                "R1057_ACCEPTED_WORKER_INPUTS_REQUIRED")
        _, worker_pin, worker_count = _stage_worker_bundle(
            workspace, qa, source, accepted_build, accepted_inputs)
        worker_binding = {"workerManifestSha": worker_pin, "workerFiles": worker_count}
    atomic_json(cfg, {
        "schema": 1, "source": source, "exactForward": exact_forward,
        "name": base.name, "dispatchPin": dispatch_pin,
        "scriptSha": _sha(launcher).lower(),
        "pythonScriptSha": _sha(Path(__file__)).lower(),
        "taskName": task_name, "ownerSid": owner_sid, "ownerName": owner,
        "workspace": str(workspace), "runnerTemp": str(runner),
        "python": sys.executable, "localAppData": os.environ["LOCALAPPDATA"],
        **worker_binding,
    })
    cmd = ["pwsh", "-NoProfile", "-NonInteractive", "-File", str(launcher)]
    def task_call(mode: str, timeout: float = 55) -> subprocess.CompletedProcess:
        return subprocess.run(cmd + ["-Mode", mode, "-Config", str(cfg)],
                              cwd=workspace, text=True, capture_output=True,
                              timeout=timeout)
    success = False
    registrar_pid = None
    try:
        if os.environ.get("R994_REGISTRAR_EXIT") == "true":
            registrar = subprocess.Popen(
                [sys.executable, str(Path(__file__).resolve()),
                 "--r994-register-exit", base.name, dispatch_pin],
                cwd=workspace, text=True, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE)
            registrar_pid = registrar.pid
            stdout, stderr = registrar.communicate(timeout=120)
            require(registrar.returncode == 81 and
                    "R994_OS_TASK_REGISTERED_BEFORE_REGISTRAR_EXIT" in stdout and
                    registrar_pid != os.getpid() and
                    not receipt.exists(),
                    "R994_REGISTRAR_DIED_BEFORE_OS_TRIGGER:" + stderr[-1000:])
            print("R994_REGISTRAR_DIED_BEFORE_OS_TRIGGER", flush=True)
        else:
            registration = task_call("Register", 120)
            require(registration.returncode == 0 and
                    "R993_TASK_CREATED" in registration.stdout,
                    "R993_TASK_REGISTRATION_FAILED:" +
                    registration.stderr[-1200:])
        deadline = time.monotonic() + 540
        result = None
        while time.monotonic() < deadline:
            if receipt.is_file() and not receipt.is_symlink():
                status = task_call("Inspect")
                if (status.returncode == 0 and
                        "R993_TASK_STATUS" in status.stdout):
                    lines = [line for line in status.stdout.splitlines()
                             if line.startswith("{") and "lastTaskResult" in line]
                    if len(lines) == 1:
                        info = json.loads(lines[0])
                        if info["lastTaskResult"] == 0:
                            result = info
                            break
            time.sleep(1)
        require(result is not None, "R993_OS_TIMED_TASK_DID_NOT_RECOVER")
        require(result["identity"] == owner_sid and
                result["logonType"] == "S4U" and
                result["runLevel"] == "Highest",
                "R993_TASK_PRINCIPAL_DRIFT")
        require(receipt.is_file() and not receipt.is_symlink() and
                0 < receipt.stat().st_size <= 8192,
                "R993_TASK_RECEIPT_MISSING")
        observed = json.loads(receipt.read_text(encoding="utf-8"))
        expected_fields = {"schema", "source", "taskName", "sid",
                           "launcherPid", "workerExit", "dispatchPin", "action"}
        if exact_forward:
            expected_fields.update(worker_binding)
        require(type(observed) is dict and
                set(observed) == expected_fields and
                observed["schema"] == 1 and
                observed["source"] == source and
                observed["taskName"] == task_name and
                observed["sid"] == owner_sid and
                observed["sid"] != "S-1-5-18" and
                type(observed["launcherPid"]) is int and
                observed["launcherPid"] > 0 and
                observed["launcherPid"] != os.getpid() and
                observed["workerExit"] == 0 and
                observed["dispatchPin"] == dispatch_pin and
                observed["action"] == "R986_COMMON_RECOVER_BY_OS_TASK_S4U",
                "R993_OS_TASK_NOT_SAME_AS_OBSERVER")
        if exact_forward:
            require(all(observed[k] == v for k,v in worker_binding.items()),
                    "R1057_WORKER_TASK_RECEIPT_DRIFT")
            staged = _worker_bundle_root(qa)
            require(len(_verify_worker_bundle(staged, source, worker_pin)) == worker_count
                    and _verify_protected_transaction_tree(qa, staged) == worker_count + 6,
                    "R1057_WORKER_POSTFLIGHT_DRIFT")
        success = True
        if registrar_pid is not None:
            require(observed["launcherPid"] != registrar_pid,
                    "R994_LAUNCHER_MUST_OUTLIVE_REGISTRAR")
            observed["r994_registrar_pid"] = registrar_pid
            print("R994_OS_TASK_RECOVERY_AFTER_REGISTRAR_EXIT", flush=True)
        print("R993_SCHEDULED_OS_RECEIPT_VERIFIED")
        return observed
    except Exception as exc:
        # Always preserve the root failure even if a cleanup guard also fails.
        print("R993_ORIGINAL_VM_FAILURE=" + str(exc), file=sys.stderr)
        raise
    finally:
        # No orphaned task on the runner. Never silently remove a task with
        # a different SID or action to conceal a failed registration.
        cleanup = task_call("Remove", 55)
        if (cleanup.returncode != 0 or
                "R993_TASK_OWNED_CLEANUP_PASS" not in cleanup.stdout or
                cfg.exists() or task_script.exists()):
            print("R993_TASK_CLEANUP_FAILED:" + cleanup.stderr[-1200:],
                  file=sys.stderr)
            raise EngineError("R993_TASK_CLEANUP_FAILED")


def _recover_after_child_exit(workspace: Path, qa: Path, cfg: dict,
                              fixture, plan, pb, pin, rb, intent,
                              sources, ledger):
    base = fixture.base
    require(base.resolve().parent == _transaction_parent(qa).resolve(), "R983_CHILD_BASE_INVALID")
    dispatch = base / "r983-dispatch.json"
    atomic_json(dispatch, {
        "platform": plan.platform, "product": plan.product,
        "version": plan.version, "scopes": list(plan.scopes),
        "pb": pb.hex(), "pin": pin, "rb": rb.hex(), "intent": intent,
        "sources": {name: [folder.name, digest]
                    for name, (folder, digest) in sources.items()},
    })
    dispatch_pin = hashlib.sha256(dispatch.read_bytes()).hexdigest()
    before = (_verify_protected_transaction_tree(qa, base)
              if _protected_journal_mode() else None)
    child = subprocess.run(
        [sys.executable, str(Path(__file__).resolve()), "--r983-child", base.name],
        cwd=workspace, timeout=720)
    require(child.returncode == 79, "R983_CHILD_DID_NOT_EXIT_AT_NATIVE_FAILURE")
    # Validate dispatch and state before invoking the separate worker. The
    # parent does not call restore, resume_restored or recover_broker_bound.
    _read_crash_dispatch(qa, base.name, dispatch_pin)
    pending = fixture.core._load()
    require(pending["phase"] == "activated" and
            fixture.core._intent(pending) == intent and
            ledger.inspect_fixture()["active_phase"] == "applying",
            "R983_PERSISTED_INTENT_DRIFT")
    after_child = (_verify_protected_transaction_tree(qa, base)
                   if _protected_journal_mode() else None)
    command = [sys.executable, str(Path(__file__).resolve()), "--r986-recover",
               base.name, dispatch_pin]
    task_evidence = None
    if os.environ.get("R993_OS_SCHEDULED_RECOVERY") == "true":
        task_evidence = _run_os_scheduled_recovery(
            workspace, qa, base, dispatch_pin, os.environ["GITHUB_SHA"],
            getattr(fixture.core.adapter, "forward_build", None), cfg)
    else:
        worker = subprocess.run(command, cwd=workspace, timeout=720)
        require(worker.returncode == 0, "R986_RECOVERY_WORKER_FAILED")
    report = base / "r986-recovery.json"
    require(report.is_file() and not report.is_symlink() and
            0 < report.stat().st_size <= 65536, "R986_RECOVERY_REPORT_MISSING")
    evidence = json.loads(report.read_text(encoding="utf-8"))
    expected_fields = {"schema", "worker_pid", "dispatch_sha256", "intent_sha256",
                       "old_setup_run", "after_failure"}
    if _exact_forward_mode():
        expected_fields.add("r1051_exact_forward")
    if _protected_journal_mode():
        expected_fields.add("r1055_protected_tree")
    require(type(evidence) is dict and set(evidence) == expected_fields and
            type(evidence["schema"]) is int and evidence["schema"] == 1 and
            type(evidence["worker_pid"]) is int and evidence["worker_pid"] > 0 and
            evidence["worker_pid"] != os.getpid() and
            evidence["dispatch_sha256"] == dispatch_pin and
            evidence["intent_sha256"] == intent_sha256(intent) and
            evidence["old_setup_run"] is True,
            "R986_RECOVERY_REPORT_INVALID")
    expected = _validate_crash_observation(
        json.loads((base / "r983-native-failure.json").read_text(encoding="utf-8")),
        intent_sha256(intent), cfg, plan.version)
    require(evidence["after_failure"] == {k: expected[k] for k in
            ("registered_version", "gui_sha256", "service_sha256", "installer_exit_code")},
            "R986_RECOVERY_REPORT_OBSERVATION_DRIFT")
    if _exact_forward_mode():
        recovered = evidence["r1051_exact_forward"]
        adapter = fixture.core.adapter
        require(type(recovered) is dict and set(recovered) == {
                    "restored_preimage_sha256", "prior_receipt_sha256",
                    "selected_native_pair_restored", "native_self_cleanup"}
                and recovered["restored_preimage_sha256"] == intent["preimage_sha256"]
                and recovered["prior_receipt_sha256"] == adapter.baseline_receipt_pin
                and recovered["selected_native_pair_restored"] is True
                and type(recovered["native_self_cleanup"]) is dict
                and recovered["native_self_cleanup"].get("consecutive_clean_samples") == 2,
                "R1051_FRESH_WORKER_EVIDENCE_INVALID")
        require(hashlib.sha256(adapter.snapshot()).hexdigest() == intent["preimage_sha256"],
                "R1051_PARENT_RESTORED_PREIMAGE_DRIFT")
        adapter._verify_prior_managed()
        restore_receipt = qa.parent / "DIM_R1044_EXACT_157" / "R1049_RESTORED_157_VM_RESULT.json"
        no_links(restore_receipt)
        require(restore_receipt.is_file() and restore_receipt.stat().st_size < 65536,
                "R1051_RESTORE_RECEIPT_MISSING")
        selected = json.loads(restore_receipt.read_text(encoding="utf-8-sig"),
                              object_pairs_hook=_unique_pairs)
        require(selected["source"] == os.environ["GITHUB_SHA"] and
                selected["status"] == "PASS_R1049_SELECTED_NATIVE_PAIR_RESTORED_VM_ONLY"
                and selected["originalUninstallerByteRestored"] is True
                and selected["selectedNativeSnapshotRestored"] is True
                and selected["selectedAclSddlExact"] is True
                and not selected["errors"] and selected["nativeFullPreimageAccepted"] is False
                and selected["productionBrokerAccepted"] is False,
                "R1051_PARENT_SELECTED_RESTORE_NOT_VERIFIED")
        adapter.selected_native_restore = True
        adapter.inno_retirement_observation = recovered["native_self_cleanup"]
    # Independently confirm tombstone, code state and native postflight in
    # main. A second recovery request must fail without repeating Inno.
    worker_root = None
    if _protected_journal_mode():
        worker_root = _worker_bundle_root(qa)
        worker_pin = task_evidence["workerManifestSha"]
        require(len(_verify_worker_bundle(worker_root, os.environ["GITHUB_SHA"], worker_pin))
                == task_evidence["workerFiles"], "R1057_REPLAY_WORKER_DRIFT")
        command = [sys.executable, "-I", "-S", "-B", str(worker_root / WORKER_SCRIPT),
                   "--r986-recover", base.name, dispatch_pin]
    replay = subprocess.run(command, cwd=worker_root or workspace, timeout=30,
                            capture_output=True, text=True)
    require(replay.returncode == 31 and
            "R986_RECOVERY_WORKER_REPLAY_DENIED" in replay.stderr,
            "R986_RECOVERY_REPLAY_NOT_DENIED")
    require(not fixture.core.journal.exists() and
            ledger.inspect_fixture()["active_phase"] is None and
            ledger.inspect_fixture()["used_ids"] == 1,
            "R983_RECOVERY_NOT_FINAL")
    if _protected_journal_mode():
        counts = evidence["r1055_protected_tree"]
        require(type(counts) is dict and set(counts) == {"before", "after"}
                and all(type(n) is int and 0 < n <= 512 for n in counts.values()),
                "R1055_PROTECTED_TREE_EVIDENCE_INVALID")
        evidence["r1055_protected_tree"] = dict(
            counts, parent_before=before, parent_after_child=after_child,
            parent_after=_verify_protected_transaction_tree(qa, base))
    if worker_root is not None:
        _retire_worker_bundle(worker_root, os.environ["GITHUB_SHA"], worker_pin)
        evidence["r1057_worker_bundle_retired"] = True
    if task_evidence is not None:
        evidence["r993_task"] = task_evidence
    print("R983_REAL_NATIVE_CHILD_EXIT_RESTORED")
    return evidence


def main() -> int:
    workspace, qa, source = _guard()
    report = qa / REPORT_NAME
    if report.exists() or report.is_symlink():
        raise EngineError("R982_RECOVERY_REPORT_REPLAY_REFUSED")
    exact_forward = _exact_forward_mode()
    worker_root = _executing_protected_worker(qa)
    build_path = (worker_root / WORKER_INPUTS[0] if worker_root else
                  Path(os.environ["RUNNER_TEMP"]) /
                  ("DIM_FORWARD_ENGINE_NATIVE" if exact_forward else "DIM_R846_NATIVE") /
                  ("BUILD_FORWARD.json" if exact_forward else "BUILD_R846.json"))
    build = json.loads(build_path.read_text(), object_pairs_hook=_unique_pairs)
    if exact_forward:
        require(build["status"] == "PASS_PRIVATE_FORWARD_ENGINE_BUILD_ONLY" and
                build["version"] == "1.5.8",
                "R1049_EXACT_FORWARD_BUILD_OR_MODE_INVALID")
    config_file = worker_root / WORKER_INPUTS[1] if worker_root else qa / "R982_RECOVERY_INPUTS.json"
    if config_file.is_symlink() or not config_file.is_file():
        raise EngineError("R982_RECOVERY_INPUTS_NOT_PINNED")
    cfg = json.loads(config_file.read_text(), object_pairs_hook=_unique_pairs)
    require(set(cfg) == {"source", "new_gui", "new_service", "failed_setup_sha"}
            and cfg["source"] == source and build["head"] == source and
            cfg["new_gui"] == build["guiSha"] and
            cfg["new_service"] == build["serviceSha"] and
            all(isinstance(cfg[x], str) and len(cfg[x]) == 64 and
                all(c in "0123456789ABCDEF" for c in cfg[x])
                for x in ("new_gui", "new_service", "failed_setup_sha")),
            "R982_NATIVE_CANDIDATE_PINS_DRIFT")
    crash_mode = os.environ.get("R983_CRASH_RECOVERY", "false")
    require(crash_mode in ("true", "false"), "R983_CRASH_MODE_INVALID")
    media_mode = os.environ.get("R992_PROTECTED_RECOVERY_MEDIA", "false")
    require(media_mode in ("true", "false", ""), "R992_MEDIA_MODE_INVALID")
    require(media_mode != "true" or
            (crash_mode == "true" and (exact_forward or
             os.environ.get("R984_NATIVE_PREIMAGE") == "true")),
            "R992_REQUIRES_REVIEWED_R983_R984_NATIVE_MODE")
    scheduler_mode = os.environ.get("R993_OS_SCHEDULED_RECOVERY", "false")
    require(scheduler_mode in ("true", "false", ""), "R993_MODE_INVALID")
    require(scheduler_mode != "true" or
            (media_mode == "true" and crash_mode == "true"),
            "R993_REQUIRES_R992_PROTECTED_MEDIA")
    registrar_mode = os.environ.get("R994_REGISTRAR_EXIT", "false")
    require(registrar_mode in ("true", "false", ""), "R994_MODE_INVALID")
    require(registrar_mode != "true" or
            (scheduler_mode == "true" and media_mode == "true" and
             crash_mode == "true"),
            "R994_REQUIRES_R993_OS_TASK_AND_PROTECTED_MEDIA")
    if len(sys.argv) != 1:
        require(crash_mode == "true", "R983_CHILD_MODE_DENIED")
        if len(sys.argv) == 3 and sys.argv[1] == "--r983-child":
            return _run_crash_child(qa, cfg, sys.argv[2],
                                    build if exact_forward else None)
        if len(sys.argv) == 4 and sys.argv[1] == "--r986-recover":
            return _run_recovery_worker(qa, cfg, sys.argv[2], sys.argv[3],
                                        build if exact_forward else None)
        if len(sys.argv) == 4 and sys.argv[1] == "--r994-register-exit":
            require(registrar_mode == "true",
                    "R994_REGISTRAR_MODE_NOT_REVIEWED")
            return _run_r994_registrar_exit(
                workspace, qa, source, sys.argv[2], sys.argv[3])
        raise EngineError("R983_CHILD_MODE_DENIED")
    adapter = RealInnoVmAdapter(
        qa, new_gui=cfg["new_gui"],
        new_service=cfg["new_service"],
        failed_setup_sha=cfg["failed_setup_sha"],
        forward_build=build if exact_forward else None)
    # Disposable code scopes are synthetic. The REAL native callbacks above
    # are used only by the already accepted R981 single-writer broker.
    fixture = UniversalInstallCrossPlatform(
        "test_policy_bound_request_survives_real_coordinator_journal")
    if crash_mode == "true":
        # Child paths are restricted to one disposable, existing QA root.
        with patch.object(tempfile, "tempdir", str(_transaction_parent(qa))):
            fixture.setUp()
    else:
        fixture.setUp()
    try:
        fixture.cycle(adapter.old_version)
        require(isinstance(fixture.core, UniversalFixtureInstaller),
                "R982_SHARED_TRANSACTION_ENGINE_REQUIRED")
        fixture.adapter = adapter
        fixture.core.adapter = adapter
        fixture.adapter.check_code_restored = lambda old: set(fixture.state().values()) == {old}
        plan, pb, pin, rb, intent, sources = fixture.broker_bound_install_inputs(adapter.target_version)
        native_sha = hashlib.sha256(adapter.snapshot()).hexdigest()
        intent = dict(intent, old=adapter.old_version, operation="upgrade",
                      preimage_sha256=native_sha)
        request = json.loads(rb)
        request["operation"] = "upgrade"
        rb = json.dumps(request, sort_keys=True).encode()
        policy = json.loads(pb)
        policy["operation"] = "upgrade"
        policy["request_sha256"] = hashlib.sha256(rb).hexdigest()
        pb = json.dumps(policy, sort_keys=True).encode()
        pin = hashlib.sha256(pb).hexdigest()
        ledger = BrokerReplayFixtureLedger(fixture.base / "r982-ledger",
                                           fixture.platform)
        fail_closed = False
        recovery_evidence = None
        if crash_mode == "true":
            recovery_evidence = _recover_after_child_exit(
                workspace, qa, cfg, fixture, plan, pb, pin, rb, intent,
                sources, ledger)
            fail_closed = True
        else:
            try:
                fixture.core.execute_broker_bound(
                    ledger, plan, pb, pin, rb, intent, sources)
            except EngineError as exc:
                if str(exc) == "UNIVERSAL_BROKER_NATIVE_FAILURE_AUTO_ABORTED_FIXTURE_ONLY":
                    fail_closed = True
                else:
                    raise
        after_failure = (recovery_evidence["after_failure"] if recovery_evidence
                         else adapter.after_failure)
        old_setup_run = (recovery_evidence["old_setup_run"] if recovery_evidence
                         else adapter.old_setup_run)
        require(fail_closed and old_setup_run and
                after_failure is not None and
                after_failure["installer_exit_code"] == 67 and
                _service_state() == "RUNNING" and
                _version() == adapter.old_version and
                _sha(adapter.gui) == adapter.old_gui_sha and
                _sha(adapter.service) == adapter.old_svc_sha and
                set(fixture.state().values()) == {adapter.old_version} and
                not fixture.core.journal.exists() and
                ledger.inspect_fixture()["used_ids"] == 1 and
                ledger.inspect_fixture()["active_phase"] is None,
                "R982_COMMON_BROKER_NATIVE_COMPENSATION_INCOMPLETE")
        data = {
            "schema": 1, "status": STATUS, "source": source,
            "real_product_failed_setup_exit": after_failure["installer_exit_code"],
            "after_failure": after_failure,
            "old_restore_setup_sha256": adapter.old_setup_sha,
            "r992_protected_recovery_media": media_mode == "true",
            "old_restored_version": _version(),
            "old_restored_gui_sha256": _sha(adapter.gui),
            "old_restored_service_sha256": _sha(adapter.service),
            "service_running": _service_state() == "RUNNING",
            "common_broker_replay_tombstoned": True,
            "common_code_scopes": "SYNTHETIC_ONLY",
            "real_inno_native_restore_invoked_by_common_fixture": True,
            "publisher_authenticated": False,
            "native_production_broker_accepted": False,
            "native_full_preimage_accepted": False,
            "powercut_accepted": False,
            "physical_host_tested": False,
        }
        if exact_forward:
            require(adapter.selected_native_restore is True,
                    "R1049_SELECTED_NATIVE_RESTORE_MISSING")
            data["r1049_exact_private_forward"] = True
            data["r1049_selected_native_pair_restored"] = True
            data["r1049_prior_receipt_sha256"] = adapter.baseline_receipt_pin
            data["r1049_restored_immutable_files"] = 680
            data["r1050_inno_native_self_cleanup"] = adapter.inno_retirement_observation
            if crash_mode == "true":
                data["r1051_exact_forward_process_recovery"] = True
                data["r1051_restored_preimage_sha256"] = recovery_evidence[
                    "r1051_exact_forward"]["restored_preimage_sha256"]
        if crash_mode == "true":
            data["r983_child_exit"] = 79
            data["r983_reopened_common_broker_recovered"] = True
            data["r983_crash_scope"] = "AFTER_REAL_INNO_EXIT_BEFORE_COMPENSATION"
            data["r983_os_service_supervisor_accepted"] = False
            data["r983_reboot_accepted"] = False
            data["r986_fresh_recovery_process"] = True
            data["r986_recovery_worker_pid"] = recovery_evidence["worker_pid"]
            data["r986_observer_pid"] = os.getpid()
            data["r986_recovery_replay_denied"] = True
            data["r986_dispatch_sha256"] = recovery_evidence["dispatch_sha256"]
            data["r986_os_supervisor_accepted"] = False
            if scheduler_mode == "true":
                task = recovery_evidence["r993_task"]
                data["r993_os_scheduled_recovery"] = True
                data["r993_task_name"] = task["taskName"]
                data["r993_task_sid"] = task["sid"]
                data["r993_task_launcher_pid"] = task["launcherPid"]
                data["r993_task_worker_exit"] = task["workerExit"]
                data["r993_os_supervisor_accepted"] = False
                data["r993_reboot_accepted"] = False
                if exact_forward:
                    data["r1054_exact_forward_os_scheduled_recovery"] = True
                    data["r1055_protected_journal_tree"] = recovery_evidence["r1055_protected_tree"]
                    data["r1057_worker_manifest_sha256"] = task["workerManifestSha"]
                    data["r1057_worker_files"] = task["workerFiles"]
                    data["r1057_worker_bundle_retired"] = recovery_evidence["r1057_worker_bundle_retired"]
                if registrar_mode == "true":
                    require(type(task.get("r994_registrar_pid")) is int and
                            task["r994_registrar_pid"] !=
                            task["launcherPid"] and
                            task["r994_registrar_pid"] != os.getpid(),
                            "R994_REGISTRAR_PROCESS_ISOLATION_DRIFT")
                    data["r994_registrar_exit"] = 81
                    data["r994_registrar_pid"] = task["r994_registrar_pid"]
                    data["r994_os_trigger_after_registrar_exit"] = True
                    data["r994_production_authority_accepted"] = False
                    data["r994_reboot_accepted"] = False
        report.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
        print("R982_REAL_NATIVE_STATUS=" + STATUS)
        return 0
    finally:
        fixture.doCleanups()


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        # Do not suppress real failed or uncertain transactions.
        print("R982_DISPOSABLE_VM_FAILURE=" + str(exc), file=sys.stderr)
        raise SystemExit(31)
