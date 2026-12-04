"""R1021: ACTUAL systemd native-unit rollback with common file transaction.

Four fresh real Linux Kernels on the same disposable ext4 disk: native unit
install, unreceipted native upgrade, OS-native unit rollback on next kernel,
forward replay after partial code commit, and native uninstall retaining data.
No guest network, host service change, sudo, publisher grant or physical cut.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import signal
import time
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import r1017_firecracker_coldboot_qa as core
from tools import r1020_firecracker_systemd_coldboot_qa as systemd

GUEST_SCRIPT_SHA256 = "c45893b92d20ecbb5983e03e0bf6cc983ee487bb05ee26dc42c7cc9ce7d88063"
MARKERS = (
    "R1021_BOOT1_NATIVE_UNIT_UPDATED_WITHOUT_RECEIPT",
    "R1021_BOOT2_NATIVE_RESTORED_FORWARD_COMMIT_CUT",
    "R1021_BOOT3_NATIVE_AND_COMMON_CODE_FORWARD_COMPLETE",
    "R1021_BOOT4_NATIVE_UNIT_UNINSTALLED_DATA_RETAINED",
)
PHASES = ("rollback-required", "forward-required", "remove-required", "complete")
STOP_MARKERS = (
    "R1023_GUEST_BOOT1_STOPPED_BASELINE_NATIVE_UPDATE_PENDING",
    "R1023_GUEST_BOOT2_STOPPED_NATIVE_BASELINE_RESTORED_AND_UNINSTALLED",
)
STOP_PHASES = ("stopped-rollback-required", "complete")


def terminate_owned_vmm_after_guest_sync(
        binary: Path, config: Path, scratch: Path, boot: int, marker: str,
        success: str) -> str:
    """Model the guest VMM exiting abruptly after native + code durable sync.

    The guest's OS-backed native systemd unit is written and verified before
    its journal is fsynced, and prints marker only after os.sync(). The host
    owns and can signal solely the child Firecracker process spawned here.
    """
    logpath = scratch / f"r1022-forced-vmm-boot{boot}.log"
    with logpath.open("wb") as output:
        child = subprocess.Popen(
            [str(binary), "--no-api", "--config-file", str(config)],
            cwd=scratch, stdout=output, stderr=subprocess.STDOUT)
        try:
            for _ in range(550):
                output.flush()
                current = logpath.read_text("utf-8", errors="replace")
                if all(token in current for token in (
                        "R1020_ACTUAL_SYSTEMD_ROOT_SERVICE_SUPERVISOR_VERIFIED",
                        "R1021_REAL_SYSTEMD_PID1_ROOT_CGROUP_VERIFIED",
                        success,
                        marker)):
                    break
                if child.poll() is not None:
                    raise RuntimeError("R1022_VM_EXITED_BEFORE_DURABLE_GUEST_BOUNDARY")
                time.sleep(0.1)
            else:
                raise RuntimeError(
                    "R1022_DURABLE_GUEST_BOUNDARY_NOT_REACHED:" + current[-3500:])
        finally:
            if child.poll() is None:
                child.kill()
            returncode = child.wait(timeout=5)
    if returncode != -signal.SIGKILL:
        raise RuntimeError("R1022_VM_EXIT_NOT_HOST_SIGKILL")
    return logpath.read_text("utf-8", errors="replace")


def run(source: Path, fc_archive: Path, kernel: Path, rootfs: Path,
        reviewed_sha: str, *, abrupt_vm_exit: bool = False,
        stopped_baseline: bool = False) -> dict:
    if (sys.platform != "linux" or platform.machine() != "x86_64" or
            os.geteuid() == 0 or not os.access("/dev/kvm", os.R_OK | os.W_OK)):
        raise RuntimeError("R1021_UNPRIVILEGED_LINUX_KVM_ONLY")
    if (re.fullmatch(r"[a-f0-9]{40}", reviewed_sha) is None or
            core.command(["git", "-C", str(source), "rev-parse", "HEAD"]).strip() != reviewed_sha):
        raise RuntimeError("R1021_EXACT_SOURCE_SHA_REQUIRED")
    watched = ["installer_engine",
               "tests/r1017_linux_kvm_guest.py",
               "tests/r1021_linux_native_unit_roundtrip.py",
               "tools/native_fixtures/linux",
               "tools/r1020_firecracker_systemd_coldboot_qa.py",
               "tools/r1021_firecracker_systemd_native_rollback_qa.py"]
    if core.command(["git", "-C", str(source), "status", "--porcelain",
                     "--", *watched]).strip():
        raise RuntimeError("R1021_DIRTY_EXECUTABLE_SOURCE")
    assets = (
        (fc_archive, core.FIRECRACKER_ARCHIVE_SHA256),
        (kernel, core.GUEST_KERNEL_SHA256),
        (rootfs, systemd.SQUASHFS_SHA256),
        (source / "tests/r1017_linux_kvm_guest.py", core.GUEST_TEST_SHA256),
        (source / "tests/r1021_linux_native_unit_roundtrip.py", GUEST_SCRIPT_SHA256),
    )
    for file, pin in assets:
        if not file.is_file() or file.is_symlink() or core.sha256(file) != pin:
            raise RuntimeError("R1021_EXECUTABLE_OR_OFFICIAL_ASSET_SHA_DRIFT")

    with tempfile.TemporaryDirectory(
            prefix="dim-r1021-native-systemd-", dir="/var/tmp") as tmp:
        scratch = Path(tmp)
        guest = systemd.build_guest(scratch, source, rootfs)
        if stopped_baseline:
            with (guest / "opt/dim/r1023_stopped_baseline.flag").open("xb") as f:
                f.write(b"R1023_AUTHORIZED_DISPOSABLE_GUEST_ONLY\n")
        if abrupt_vm_exit:
            # Owned guest-only unit; hold after the worker finishes syncing
            # journal and native systemd state, so host SIGKILL is deterministic.
            parent_unit = guest / "etc/systemd/system/dim-r1020-managed-code.service"
            unit_bytes = parent_unit.read_text("utf-8")
            anchor = "ExecStartPost=/usr/bin/systemctl --no-block reboot"
            if unit_bytes.count(anchor) != 1:
                raise RuntimeError("R1022_GUEST_SYSTEMD_REBOOT_UNIT_SOURCE_DRIFT")
            parent_unit.write_text(unit_bytes.replace(
                anchor, "ExecStartPost=/usr/bin/sleep 3600"), encoding="utf-8")
        worker = guest / "opt/dim/r1020_service_worker.py"
        body = worker.read_text("utf-8")
        old = 'runpy.run_path("/opt/dim/guest_roundtrip.py",run_name="__main__")'
        new = 'runpy.run_path("/opt/dim/r1021_native_unit_roundtrip.py",run_name="__main__")'
        if body.count(old) != 1:
            raise RuntimeError("R1021_SYSTEMD_SUPERVISOR_SOURCE_DRIFT")
        worker.write_text(body.replace(old, new), encoding="utf-8")
        child = guest / "opt/dim/r1021_native_unit_roundtrip.py"
        with child.open("xb") as dest:
            dest.write((source / "tests/r1021_linux_native_unit_roundtrip.py").read_bytes())
        disk = scratch / "systemd-r1021.ext4"
        with disk.open("xb") as stream:
            stream.truncate(768 << 20)
        core.command(["mkfs.ext4", "-q", "-F", "-d", str(guest), str(disk)],
                     timeout=120)
        firecracker = core.firecracker_binary(fc_archive, scratch)
        cfg = {
            "boot-source": {
                "kernel_image_path": str(kernel),
                "boot_args": (
                    "console=ttyS0 reboot=k panic=1 pci=off "
                    "root=/dev/vda rw rootfstype=ext4 init=/init")},
            "drives": [{
                "drive_id": "rootfs",
                "path_on_host": str(disk),
                "is_root_device": True,
                "is_read_only": False,
            }],
            "machine-config": {
                "vcpu_count": 1, "mem_size_mib": 384, "smt": False},
        }
        cfg_path = scratch / "fc.json"
        cfg_path.write_text(json.dumps(cfg, sort_keys=True), encoding="utf-8")
        boots = []
        markers = STOP_MARKERS if stopped_baseline else MARKERS
        phases = STOP_PHASES if stopped_baseline else PHASES
        success = (
            "R1023_NATIVE_ORIGINAL_STOPPED_STATE_RECOVERED_FIXTURE_ONLY"
            if stopped_baseline else
            "R1021_NATIVE_SYSTEMD_CODE_TRANSACTION_PASS_SCOPE_FIXTURE_ONLY")
        for boot, (marker, phase) in enumerate(zip(markers, phases), 1):
            try:
                serial = (
                    terminate_owned_vmm_after_guest_sync(
                        firecracker, cfg_path, scratch, boot, marker, success)
                    if abrupt_vm_exit else
                    core.command(
                        [str(firecracker), "--no-api", "--config-file", str(cfg_path)],
                        cwd=scratch, timeout=70))
            except subprocess.TimeoutExpired as exc:
                captured = exc.stdout or b""
                if isinstance(captured, bytes):
                    captured = captured.decode("utf-8", errors="replace")
                raise RuntimeError(
                    f"R1021_KERNEL_{boot}_TIMED_OUT_SERIAL_TAIL:" + chr(10)
                    + captured[-9500:]) from exc
            for needed in (
                "R1020_ACTUAL_SYSTEMD_ROOT_SERVICE_SUPERVISOR_VERIFIED",
                "R1021_REAL_SYSTEMD_PID1_ROOT_CGROUP_VERIFIED",
                success,
                marker,
                ("R1021_REAL_SYSTEMD_PID1_ROOT_CGROUP_VERIFIED" if abrupt_vm_exit
                 else "Firecracker exiting successfully")):
                if needed not in serial:
                    raise RuntimeError(
                        f"R1021_KERNEL_BOOT_{boot}_FAILED:{needed}:{serial[-3000:]}")
            offline = core.command(
                ["debugfs", "-R", "cat /state/r1021-phase.json", str(disk)])
            state = json.loads(offline)
            if (state.get("schema") != 1 or state.get("phase") != phase or
                    state.get("boot") != boot or
                    state.get("native_os_authorized") is not False):
                raise RuntimeError("R1021_OFFLINE_NATIVE_PHASE_DRIFT")
            boots.append({
                "boot": boot, "phase": phase, "status": "PASS",
                "real_systemd_pid1_root_service": True,
                "actual_systemd_native_unit_writes": True,
                "console_sha256": hashlib.sha256(serial.encode()).hexdigest(),
            })
        after = json.loads(core.command(
            ["debugfs", "-R", "cat /state/r1021-phase.json", str(disk)]))
        expected_final = {
            "schema": 1, "phase": "complete",
            "boot": 2 if stopped_baseline else 4,
            "native_os_authorized": False,
            "physical_power_cut_tested": False,
            "real_linux_systemd_native_unit_tested": True,
            "os_native_product_installation_accepted": False}
        if stopped_baseline:
            expected_final["original_stopped_native_state_restored"] = True
        if after != expected_final:
            raise RuntimeError("R1021_FINAL_NATIVE_RECEIPT_DRIFT")
        owner = core.command(
            ["debugfs", "-R",
             "cat /state/owner-code/data/owner-settings.txt", str(disk)])
        if owner.encode() != core.EXPECTED_OWNER_DATA:
            raise RuntimeError("R1021_OWNER_DATA_CHANGED")
        # debugfs reports ENOENT on STDERR (often exit 0), not STDOUT.
        # Fail closed on any other diagnostic, present inode, or IO failure.
        observed = subprocess.run(
            ["debugfs", "-R",
             "stat /etc/systemd/system/dim-r1021-native-fixture.service",
             str(disk)], capture_output=True, text=True, timeout=15)
        exact_missing = (
            "/etc/systemd/system/dim-r1021-native-fixture.service: "
            "File not found by ext2_lookup"
        )
        errors = observed.stderr.splitlines()
        if (observed.returncode != 0 or observed.stdout.strip() or
                len(errors) != 2 or not errors[0].startswith("debugfs ") or
                errors[1].strip() != exact_missing):
            raise RuntimeError(
                "R1021_NATIVE_UNINSTALL_LEFT_UNIT_FILE_OR_BAD_EXT4_STATE:" +
                repr((observed.returncode, observed.stdout[-400:],
                      observed.stderr[-400:])))
        return {
            "schema": 1,
            "status": (
                "PASS_REAL_SYSTEMD_ORIGINAL_STOPPED_PREIMAGE_AFTER_VM_RESTART_FIXTURE"
                if stopped_baseline else
                ("PASS_REAL_SYSTEMD_NATIVE_UNIT_AFTER_FORCED_VM_EXITS_FIXTURE"
                 if abrupt_vm_exit else
                 "PASS_REAL_SYSTEMD_NATIVE_UNIT_AND_COMMON_CODE_RECOVERY_FIXTURE")),
            "source": reviewed_sha,
            "firecracker_sha256": core.FIRECRACKER_ARCHIVE_SHA256,
            "kernel_sha256": core.GUEST_KERNEL_SHA256,
            "ubuntu_rootfs_sha256": systemd.SQUASHFS_SHA256,
            "guest_script_sha256": GUEST_SCRIPT_SHA256,
            "boots": boots,
            "final_journal": after,
            "owner_data_preserved": True,
            "os_native_systemd_unit_changed_and_restored": True,
            "vmm_process_sigkill_after_guest_sync": abrupt_vm_exit,
            "graceful_guest_shutdown": not abrupt_vm_exit,
            "original_stopped_native_state_restored": stopped_baseline,
            "native_product_installation_accepted": False,
            "publisher_authenticated": False,
            "hardware_power_cut_tested": False,
            "physical_machine_touched": False,
        }


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--firecracker-tgz", required=True, type=Path)
    p.add_argument("--kernel", required=True, type=Path)
    p.add_argument("--ubuntu-squashfs", required=True, type=Path)
    p.add_argument("--expected-source-sha", required=True)
    p.add_argument("--abrupt-vm-exit", action="store_true",
                   help="SIGKILL owned Firecracker child AFTER guest os.sync")
    p.add_argument("--stopped-baseline", action="store_true",
                   help="Run R1023: restore an initially STOPPED native unit")
    a = p.parse_args()
    source = Path(__file__).resolve().parents[1]
    result = run(source, a.firecracker_tgz.resolve(), a.kernel.resolve(),
                 a.ubuntu_squashfs.resolve(), a.expected_source_sha,
                 abrupt_vm_exit=a.abrupt_vm_exit,
                 stopped_baseline=a.stopped_baseline)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
        print("R1021_FAIL_CLOSED:" + str(exc), file=sys.stderr)
        raise SystemExit(3)
