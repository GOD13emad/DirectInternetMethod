"""R1020: real Ubuntu systemd PID1 supervised, three-kernel-cold-boot QA.

Fixture ONLY. Executes the existing OS-neutral two-scope file coordinator
from a systemd unit in a DISPOSABLE offline Firecracker VM; no product install,
OS authorization, publisher claim, native rollback or hardware power-cut proof.

Requires locally available SHA-pinned Firecracker release, Firecracker CI
kernel and Ubuntu squashfs images. Never installs host packages, changes a
service, or uses sudo. All temporary VM files remain in owned /var/tmp.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile

# Works both when invoked as a script and as an imported test module.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import r1017_firecracker_coldboot_qa as core

SQUASHFS_SHA256 = "6d9c3698d2234b9179f7936f8bd681b093ffa612badee2c2a64f7ab3e4bb6a7d"
STATIC_GUEST_PINS = {
    "r1020_guest_init.sh":
        "f9567499854b4fe71df271c0cf780e07138dd89f93f02903e6b073dc0bba8ed0",
    "r1020_managed_code.service":
        "37133095d9f038a3b252707406049ffa49b8ce26d04c5a42ccfdc721e4f2b11c",
    "r1020_guest.target":
        "a5e6ab38c6ab96f5093cf6b36456ed94be9192f1efd7a18dee1385d7da019215",
    "r1020_service_worker.py":
        "b32fb12e37af86e3f50c36d824f8fe4249dc48ba83d5c27ff3f8285fe2b76f35",
}
FIXTURE = Path("tools/native_fixtures/linux")
SYSTEMD_MARKER = "R1020_ACTUAL_SYSTEMD_ROOT_SERVICE_SUPERVISOR_VERIFIED"


def secure_directory(root: Path, relative: str) -> Path:
    """Never allow a squashfs-owned symlink to select an external host path."""
    current = root
    for part in relative.split("/"):
        current = current / part
        if current.is_symlink():
            raise RuntimeError("R1020_GUEST_DIRECTORY_SYMLINK_DENIED")
        if not current.exists():
            current.mkdir()
        if not current.is_dir():
            raise RuntimeError("R1020_GUEST_DIRECTORY_NOT_DIR")
    if not current.resolve().is_relative_to(root.resolve()):
        raise RuntimeError("R1020_GUEST_DIRECTORY_ESCAPE")
    return current


def build_guest(scratch: Path, source: Path, squash: Path) -> Path:
    root = scratch / "guestroot"
    core.command([
        "unsquashfs", "-f", "-no-progress", "-d", str(root), str(squash)],
        timeout=120)
    if not (root.is_dir() and not root.is_symlink() and
            (root / "usr/lib/systemd/systemd").is_file() and
            (root / "usr/bin/python3").is_file()):
        raise RuntimeError("R1020_OFFICIAL_SYSTEMD_GUEST_NOT_FOUND")
    secure_directory(root, "opt/dim")
    secure_directory(root, "state")
    secure_directory(root, "packages")
    units = secure_directory(root, "etc/systemd/system")
    # Keep engine code exactly the same package as the accepted prior
    # guest; only the real systemd PID1 supervisor changes.
    shutil.copytree(source / "installer_engine",
                    root / "opt/dim/installer_engine")
    shutil.copyfile(source / "tests/r1017_linux_kvm_guest.py",
                    root / "opt/dim/guest_roundtrip.py")
    filenames = {
        "r1020_guest_init.sh": root / "init",
        "r1020_managed_code.service":
            units / "dim-r1020-managed-code.service",
        "r1020_guest.target": units / "dim-r1020.target",
        "r1020_service_worker.py":
            root / "opt/dim/r1020_service_worker.py",
    }
    for name, dest in filenames.items():
        src = source / FIXTURE / name
        if core.sha256(src) != STATIC_GUEST_PINS[name]:
            raise RuntimeError("R1020_GUEST_FIXTURE_SHA_DRIFT:" + name)
        if dest.exists() or dest.is_symlink():
            raise RuntimeError("R1020_EXISTING_GUEST_FIXTURE_REFUSED:" + name)
        shutil.copyfile(src, dest)
    filenames["r1020_guest_init.sh"].chmod(0o755)
    if core.sha256(root / "opt/dim/guest_roundtrip.py") != core.GUEST_TEST_SHA256:
        raise RuntimeError("R1020_ENGINE_GUEST_SOURCE_DRIFT")
    return root


def run_guest(source: Path, archive: Path, kernel: Path,
              squashfs: Path, expected_source: str) -> dict:
    if (sys.platform != "linux" or platform.machine() != "x86_64" or
            os.geteuid() == 0 or not os.access("/dev/kvm", os.R_OK | os.W_OK)):
        raise RuntimeError("R1020_CURRENT_UNPRIVILEGED_LINUX_KVM_REQUIRED")
    current = core.command(["git", "-C", str(source), "rev-parse", "HEAD"]).strip()
    if (current != expected_source or
            re.fullmatch(r"[a-f0-9]{40}", expected_source) is None):
        raise RuntimeError("R1020_EXACT_SOURCE_HEAD_REQUIRED")
    watched = ["installer_engine", "tests/r1017_linux_kvm_guest.py",
               str(FIXTURE), "tools/r1020_firecracker_systemd_coldboot_qa.py"]
    if core.command(["git", "-C", str(source), "status", "--porcelain",
                     "--", *watched]).strip():
        raise RuntimeError("R1020_DIRTY_QA_SOURCE_DENIED")
    pins = (
        (archive, core.FIRECRACKER_ARCHIVE_SHA256),
        (kernel, core.GUEST_KERNEL_SHA256),
        (squashfs, SQUASHFS_SHA256),
    )
    for file, pin in pins:
        if not file.is_file() or file.is_symlink() or core.sha256(file) != pin:
            raise RuntimeError("R1020_OFFICIAL_EXACT_IMAGE_SHA_DRIFT")
    if core.sha256(source / "tests/r1017_linux_kvm_guest.py") != core.GUEST_TEST_SHA256:
        raise RuntimeError("R1020_GUEST_SCRIPT_SHA_DRIFT")

    with tempfile.TemporaryDirectory(
            prefix="dim-r1020-systemd-", dir="/var/tmp") as tmp:
        scratch = Path(tmp)
        guest = build_guest(scratch, source, squashfs)
        disk = scratch / "guest.ext4"
        with disk.open("xb") as writer:
            writer.truncate(768 << 20)
        core.command(["mkfs.ext4", "-q", "-F", "-d", str(guest), str(disk)],
                     timeout=120)
        firecracker = core.firecracker_binary(archive, scratch)
        config = {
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
        cfg = scratch / "fc.json"
        cfg.write_text(json.dumps(config, sort_keys=True), encoding="utf-8")
        boots = []
        for boot, marker in enumerate(core.EXPECTED_BOOT_MARKERS, start=1):
            output = core.command(
                [str(firecracker), "--no-api", "--config-file", str(cfg)],
                cwd=scratch, timeout=60)
            for needed in (
                    "R1020_GUEST_INITIAL_PID1_HANDOFF_TO_REAL_SYSTEMD",
                    SYSTEMD_MARKER,
                    "R1017_GUEST_PHASE_SUCCESS native_os_authorized=false",
                    "EXT4-fs (vda)", "Firecracker exiting successfully",
                    marker):
                if needed not in output:
                    raise RuntimeError(
                        f"R1020_SYSTEMD_BOOT{boot}_MISSING:{needed}:{output[-2000:]}")
            pending = core.command(
                ["debugfs", "-R", "cat /state/r1017-phase.json", str(disk)])
            stage = json.loads(pending)
            expected_stage = ("activated-cut", "finalizing-cut", "complete")[boot - 1]
            if (stage.get("boot") != boot or
                    stage.get("phase") != expected_stage or
                    stage.get("native_os_authorized") is not False):
                raise RuntimeError("R1020_DISK_STAGE_DRIFT")
            boots.append({
                "boot": boot, "phase": stage["phase"], "status": "PASS",
                "console_sha256": hashlib.sha256(output.encode()).hexdigest(),
                "systemd_real_pid1": True,
                "systemd_root_service_cgroup_verified": True,
            })
        last = core.command(
            ["debugfs", "-R", "cat /state/r1017-phase.json", str(disk)])
        owner = core.command(
            ["debugfs", "-R",
             "cat /state/owner-code/data/owner-settings.txt", str(disk)])
        if json.loads(last) != core.EXPECTED_FINAL or \
                owner.encode() != core.EXPECTED_OWNER_DATA:
            raise RuntimeError("R1020_FINAL_JOURNAL_OR_OWNER_BYTES_DRIFT")
        return {
            "schema": 1,
            "status": "PASS_THREE_REAL_LINUX_SYSTEMD_KERNEL_COLD_BOOTS_FILE_ONLY",
            "source": current,
            "firecracker_sha256": core.FIRECRACKER_ARCHIVE_SHA256,
            "guest_kernel_sha256": core.GUEST_KERNEL_SHA256,
            "ubuntu_squashfs_sha256": SQUASHFS_SHA256,
            "guest_script_sha256": core.GUEST_TEST_SHA256,
            "boots": boots,
            "final_journal": json.loads(last),
            "owner_data_preserved": True,
            "systemd_native_process_supervision_observed": True,
            "os_native_installation_authorized": False,
            "native_rollback_accepted": False,
            "publisher_authenticated": False,
            "physical_power_loss_tested": False,
            "same_vm_in_guest_reboot_tested": False,
            "no_guest_network_configured": True,
        }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--firecracker-tgz", type=Path, required=True)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--ubuntu-squashfs", type=Path, required=True)
    parser.add_argument("--expected-source-sha", required=True)
    args = parser.parse_args()
    source = Path(__file__).resolve().parents[1]
    result = run_guest(
        source, args.firecracker_tgz.resolve(),
        args.kernel.resolve(), args.ubuntu_squashfs.resolve(),
        args.expected_source_sha)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
        print("R1020_FAIL_CLOSED: " + str(exc), file=sys.stderr)
        raise SystemExit(3)
