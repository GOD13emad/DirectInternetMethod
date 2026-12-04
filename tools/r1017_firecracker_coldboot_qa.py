"""Repeatable Linux KVM cold-boot QA of the portable two-scope file engine.

Only an isolated no-network Firecracker microVM is touched. Not an OS-native
installer, a publisher check, a hard power-loss test or a product release gate.
The Firecracker tarball and kernel MUST already be fetched and SHA-pinned.
No sudo, host mount, system installation, or persistent host artifact.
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
import shutil
import subprocess
import sys
import tarfile
import tempfile

FIRECRACKER_VERSION = "v1.18.0"
FIRECRACKER_ARCHIVE_SHA256 = "1ac8eec866dd5eea14efecf6323e22b23eea24054545338a5b34bc5bca6623cd"
GUEST_KERNEL_SHA256 = "ac04d058115f86026dc74018f3c9593eb05a0344f5c25c88e445b2e72b937832"
GUEST_TEST_SHA256 = "49fea5da01420bf1d15ef02cfc15e2951006bf286df347334543c51801d9c87f"
EXPECTED_BOOT_MARKERS = (
    "R1017_GUEST_BOOT1_ACTIVATING_CUT_PERSISTED",
    "R1017_GUEST_BOOT2_ROLLBACK_AND_FORWARD_CUT_PERSISTED",
    "R1017_GUEST_BOOT3_FORWARD_REPLAY_COMPLETE_OWNER_PRESERVED",
)
EXPECTED_FINAL = {
    "schema": 1, "phase": "complete", "boot": 3,
    "guest_cold_boots": 3, "native_os_authorized": False,
    "power_cut_accepted": False,
}
EXPECTED_OWNER_DATA = b"R1017_OWNER_DATA_MUST_SURVIVE_ALL_COLD_BOOTS"


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as file:
        while chunk := file.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def command(argv: list[str], *, cwd: Path | None = None,
            timeout: int = 60) -> str:
    result = subprocess.run(argv, cwd=cwd, capture_output=True,
                            timeout=timeout, text=True, errors="replace")
    if result.returncode:
        raise RuntimeError(
            f"R1017_COMMAND_FAILED:{argv[0]}:{result.returncode}:"
            f"{(result.stdout + result.stderr)[-1800:]}")
    return result.stdout


def copy_dependencies(binary: Path, guest: Path) -> None:
    # Preserve absolute ELF soname locations: /lib64/ld-linux and libraries
    # referenced by the interpreter and all stdlib extension modules.
    raw = command(["ldd", str(binary)], timeout=15)
    for name in set(re.findall(r"(?:=>\s*)?(/[\w.+\-/]+)\s*\(", raw)):
        src = Path(name)
        if not src.is_file():
            raise RuntimeError("R1017_MISSING_ELF_DEPENDENCY:" + name)
        dest = guest / name.lstrip("/")
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dest)
        dest.chmod(0o755)


def guest_tree(guest: Path, source: Path) -> None:
    python = Path("/usr/bin/python3")
    busybox = Path("/usr/bin/busybox")
    standard = Path(f"/usr/lib/python{sys.version_info.major}.{sys.version_info.minor}")
    if not (python.is_file() and busybox.is_file() and standard.is_dir()):
        raise RuntimeError("R1017_UBUNTU_PYTHON_BUSYBOX_BASELINE_REQUIRED")
    # Guest init is PID 1; BusyBox must not need a dynamic loader.
    if "statically linked" not in command(["file", str(busybox)]):
        raise RuntimeError("R1017_GUEST_INIT_MUST_BE_STATIC")
    for folder in ("bin", "usr/bin", "usr/lib", "app", "state",
                   "packages", "proc", "sys", "dev", "tmp", "root",
                   "run", "lib64", "lib/x86_64-linux-gnu"):
        (guest / folder).mkdir(parents=True, exist_ok=True)
    shutil.copyfile(busybox, guest / "bin/busybox")
    (guest / "bin/busybox").chmod(0o755)
    (guest / "bin/sh").symlink_to("busybox")
    shutil.copyfile(python, guest / "usr/bin/python3")
    (guest / "usr/bin/python3").chmod(0o755)
    shutil.copytree(standard, guest / standard.relative_to("/"))
    shutil.copytree(source / "installer_engine", guest / "app/installer_engine")
    shutil.copyfile(source / "tests/r1017_linux_kvm_guest.py",
                    guest / "app/guest_roundtrip.py")
    copy_dependencies(python, guest)
    for shared in (standard / "lib-dynload").glob("*.so"):
        copy_dependencies(shared, guest)
    init = """#!/bin/sh
export PATH=/bin:/usr/bin
/bin/busybox mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sysfs /sys
export PYTHONHOME=/usr
export PYTHONPATH=/app
export PYTHONDONTWRITEBYTECODE=1
export LD_LIBRARY_PATH=/lib/x86_64-linux-gnu
export TMPDIR=/tmp
/bin/busybox echo R1017_LINUX_GUEST_KERNEL_STARTED
/usr/bin/python3 /app/guest_roundtrip.py
rc=$?
/bin/busybox sync
/bin/busybox echo "R1017_GUEST_INIT_PYTHON_EXIT=$rc"
/bin/busybox reboot -f
"""
    (guest / "init").write_text(init, encoding="utf-8")
    (guest / "init").chmod(0o755)


def firecracker_binary(archive: Path, scratch: Path) -> Path:
    member_name = (
        f"release-{FIRECRACKER_VERSION}-x86_64/"
        f"firecracker-{FIRECRACKER_VERSION}-x86_64")
    path = scratch / "firecracker"
    # Exact-member extraction avoids tar symlink and path traversal effects.
    with tarfile.open(archive, "r:gz") as tar:
        try:
            member = tar.getmember(member_name)
        except KeyError as exc:
            raise RuntimeError("R1017_FIRECRACKER_MEMBER_MISSING") from exc
        if not member.isfile() or not (1 << 20) <= member.size <= (50 << 20):
            raise RuntimeError("R1017_FIRECRACKER_MEMBER_INVALID")
        reader = tar.extractfile(member)
        if reader is None:
            raise RuntimeError("R1017_FIRECRACKER_MEMBER_UNREADABLE")
        with reader, path.open("xb") as writer:
            shutil.copyfileobj(reader, writer)
    path.chmod(0o700)
    return path


def abruptly_terminate_after_guest_fsync(fc: Path, cfg: Path, scratch: Path,
                                          marker: str, index: int) -> str:
    """Kill only the owned Firecracker process after exact guest sync marker.

    The guest itself fsyncs its journal and calls sync before the sentinel.
    This models VMM process exit, NOT interruption of physical disk power.
    """
    logpath = scratch / f"r1018-forced-exit-boot{index}.log"
    with logpath.open("w", encoding="utf-8") as output:
        child = subprocess.Popen(
            [str(fc), "--no-api", "--config-file", str(cfg)],
            cwd=scratch, stdout=output, stderr=subprocess.STDOUT)
        try:
            for _ in range(400):
                output.flush()
                log = logpath.read_text("utf-8", errors="replace")
                if all(token in log for token in (
                        marker, "R1018_GUEST_READY_FOR_HOST_FORCED_TERMINATION",
                        "R1017_GUEST_PHASE_SUCCESS native_os_authorized=false",
                        "R1017_GUEST_INIT_PYTHON_EXIT=0")):
                    break
                if child.poll() is not None:
                    raise RuntimeError("R1018_GUEST_EXITED_BEFORE_FORCED_BOUNDARY")
                time.sleep(0.1)
            else:
                raise RuntimeError("R1018_GUEST_FSYNC_BOUNDARY_NOT_REACHED")
        finally:
            if child.poll() is None:
                child.kill()
            code = child.wait(timeout=5)
        if code != -signal.SIGKILL:
            raise RuntimeError("R1018_VM_FORCED_EXIT_CODE_NOT_SIGKILL")
        output.flush()
    return logpath.read_text("utf-8", errors="replace")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--firecracker-tgz", type=Path, required=True)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--expected-source-sha", required=True)
    parser.add_argument("--abrupt-vm-exit", action="store_true",
                        help="Model host VMM SIGKILL after guest fsync, not power cut")
    args = parser.parse_args()
    source = Path(__file__).resolve().parents[1]
    if (os.name != "posix" or platform.system() != "Linux"
            or platform.machine() != "x86_64"
            or os.geteuid() == 0
            or not os.access("/dev/kvm", os.R_OK | os.W_OK)):
        raise RuntimeError("R1017_LINUX_X86_64_KVM_CURRENT_USER_REQUIRED")
    version = command(["git", "-C", str(source), "rev-parse", "HEAD"]).strip()
    if (len(args.expected_source_sha) != 40 or
            not re.fullmatch(r"[a-f0-9]{40}", args.expected_source_sha) or
            version != args.expected_source_sha):
        raise RuntimeError("R1017_EXACT_SOURCE_SHA_DRIFT")
    # No uncommitted runtime/test modifications may enter the guest.
    dirty = command(["git", "-C", str(source), "status", "--porcelain",
                     "--", "installer_engine",
                     "tests/r1017_linux_kvm_guest.py"])
    if dirty:
        raise RuntimeError("R1017_GUEST_SOURCE_NOT_CLEAN")
    guest_script = source / "tests/r1017_linux_kvm_guest.py"
    if sha256(guest_script) != GUEST_TEST_SHA256:
        raise RuntimeError("R1017_GUEST_SCRIPT_PIN_DRIFT")
    archive, kernel = args.firecracker_tgz.resolve(), args.kernel.resolve()
    if (sha256(archive) != FIRECRACKER_ARCHIVE_SHA256 or
            sha256(kernel) != GUEST_KERNEL_SHA256):
        raise RuntimeError("R1017_OFFICIAL_ASSET_SHA_DRIFT")
    # Managed ephemeral root only; no mount or host service manipulation.
    with tempfile.TemporaryDirectory(
            prefix="dim-r1017-firecracker-", dir="/var/tmp") as tmp:
        scratch = Path(tmp)
        guest = scratch / "guestroot"
        guest_tree(guest, source)
        if args.abrupt_vm_exit:
            init = guest / "init"
            before = init.read_text("utf-8")
            anchor = "/bin/busybox reboot -f" + chr(10)
            if before.count(anchor) != 1:
                raise RuntimeError("R1018_GUEST_INIT_REBOOT_SOURCE_DRIFT")
            init.write_text(before.replace(anchor,
                "/bin/busybox echo R1018_GUEST_READY_FOR_HOST_FORCED_TERMINATION" +
                chr(10) + "/bin/busybox sleep 3600" + chr(10)), encoding="utf-8")
        disk = scratch / "guest.ext4"
        with disk.open("xb") as file:
            file.truncate(256 << 20)
        command(["mkfs.ext4", "-q", "-F", "-d", str(guest), str(disk)],
                timeout=60)
        fc = firecracker_binary(archive, scratch)
        settings = {
            "boot-source": {
                "kernel_image_path": str(kernel),
                "boot_args": (
                    "console=ttyS0 reboot=k panic=1 pci=off "
                    "root=/dev/vda rw rootfstype=ext4 init=/init"),
            },
            "drives": [{
                "drive_id": "rootfs",
                "path_on_host": str(disk),
                "is_root_device": True,
                "is_read_only": False,
            }],
            "machine-config": {
                "vcpu_count": 1, "mem_size_mib": 256, "smt": False,
            },
        }
        cfg = scratch / "firecracker.json"
        cfg.write_text(json.dumps(settings, sort_keys=True),
                       encoding="utf-8")
        boots = []
        for index, marker in enumerate(EXPECTED_BOOT_MARKERS, start=1):
            log = (abruptly_terminate_after_guest_fsync(
                fc, cfg, scratch, marker, index) if args.abrupt_vm_exit
                else command([str(fc), "--no-api", "--config-file", str(cfg)],
                             cwd=scratch, timeout=75))
            required_tokens = (
                "Run /init as init process", "EXT4-fs (vda)",
                "R1017_LINUX_GUEST_KERNEL_STARTED",
                "R1017_GUEST_PHASE_SUCCESS native_os_authorized=false",
                "R1017_GUEST_INIT_PYTHON_EXIT=0", marker,
                ("R1018_GUEST_READY_FOR_HOST_FORCED_TERMINATION"
                 if args.abrupt_vm_exit else "Firecracker exiting successfully"),
            )
            for required in required_tokens:
                if required not in log:
                    raise RuntimeError(
                        f"R1017_REAL_GUEST_BOOT_{index}_FAILED:{required}:"
                        f"{log[-2500:]}")
            boots.append({"boot": index, "status": "PASS",
                          "marker": marker,
                          "console_sha256": hashlib.sha256(log.encode()).hexdigest()})
        final = command(
            ["debugfs", "-R", "cat /state/r1017-phase.json", str(disk)])
        if json.loads(final) != EXPECTED_FINAL:
            raise RuntimeError("R1017_FINAL_DURABLE_PHASE_OR_AUTHORITY_DRIFT")
        owner = command(
            ["debugfs", "-R",
             "cat /state/owner-code/data/owner-settings.txt", str(disk)])
        if owner.encode() != EXPECTED_OWNER_DATA:
            raise RuntimeError("R1017_OWNER_DATA_CHANGED")
        receipt = {
            "schema": 1,
            "status": ("PASS_THREE_LINUX_KVM_FORCED_VMM_EXITS_CODE_ONLY"
                       if args.abrupt_vm_exit else
                       "PASS_THREE_LINUX_KVM_COLD_BOOTS_CODE_ONLY"),
            "source": version,
            "firecracker": FIRECRACKER_VERSION,
            "firecracker_archive_sha256": FIRECRACKER_ARCHIVE_SHA256,
            "guest_kernel_sha256": GUEST_KERNEL_SHA256,
            "guest_test_sha256": GUEST_TEST_SHA256,
            "boots": boots,
            "final_journal": json.loads(final),
            "owner_data_preserved": True,
            "native_systemd_authorized": False,
            "native_installation_accepted": False,
            "native_rollback_accepted": False,
            "hardware_power_cut_tested": False,
            "same_vm_in_guest_reboot_tested": False,
            "vmm_process_sigkill_after_guest_fsync": args.abrupt_vm_exit,
            "guest_clean_shutdown": not args.abrupt_vm_exit,
        }
        print(json.dumps(receipt, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired,
            tarfile.TarError) as exc:
        print("R1017_FAIL_CLOSED: " + str(exc), file=sys.stderr)
        raise SystemExit(3)
