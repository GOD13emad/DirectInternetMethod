"""R1025 Linux root-owned, dirfd-bound replay storage for ONE existing broker
state machine. No privileged installer, publisher authorization, or native
product acceptance. Only an independently provisioned root-owned 0700
directory is eligible; no directory creation or arbitrary path-based writes.

The guarded fixture/replay policy itself remains BrokerReplayFixtureLedger.
This supplies its missing native storage *port*, not another state machine.
"""
from __future__ import annotations

from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import stat
import sys

from .broker_replay import (
    BrokerReplayFixtureLedger, parse_replay_snapshot,
    validate_replay_document,
)
from .engine import EngineError, require
from .linux_trusted_fd import TrustedLinuxRootFD

FILE = "broker-replay.json"
TEMP = "broker-replay.json.writing"
LOCK = "broker-replay.lock"
MAX = 65536


def _root_file(fd: int) -> None:
    st = os.fstat(fd)
    require(
        stat.S_ISREG(st.st_mode) and st.st_uid == 0 and st.st_gid == 0
        and st.st_nlink == 1 and stat.S_IMODE(st.st_mode) == 0o600,
        "R1025_ROOT_OWNED_REGULAR_0600_SINGLE_LINK_REQUIRED",
    )


class _RootLedgerStorage:
    def __init__(self, root: TrustedLinuxRootFD):
        require(
            sys.platform == "linux" and os.geteuid() == 0,
            "R1025_REAL_LINUX_ROOT_REQUIRED",
        )
        require(type(root) is TrustedLinuxRootFD,
                "R1025_TRUSTED_DIRECTORY_HANDLE_REQUIRED")
        # Root directory descriptor is opened through openat/O_NOFOLLOW
        # and validated component-by-component by the existing root reader.
        self._fd = root.duplicate_verified_directory_fd()
        self._path = root.path  # Only for identity checking; never a write target.
        self._held = False
        try:
            st = os.fstat(self._fd)
            require(
                st.st_gid == 0 and stat.S_IMODE(st.st_mode) == 0o700,
                "R1025_PRIVATE_ROOT_DIRECTORY_0700_REQUIRED",
            )
        except BaseException:
            os.close(self._fd)
            self._fd = -1
            raise

    def close(self) -> None:
        require(not self._held, "R1025_CANNOT_CLOSE_DURING_LEDGER_WRITE")
        if self._fd >= 0:
            os.close(self._fd)
            self._fd = -1

    def _active(self) -> None:
        require(self._fd >= 0 and self._held,
                "R1025_ROOT_FD_LEDGER_LOCK_REQUIRED")
        st = os.fstat(self._fd)
        require(st.st_uid == 0 and st.st_gid == 0
                and stat.S_IMODE(st.st_mode) == 0o700,
                "R1025_PROTECTED_DIRECTORY_CHANGED")
        # A valid held FD must still represent the *installed* path after
        # restart. A moved/tombstoned directory is not a recoverable journal.
        try:
            live = self._path.lstat()
        except OSError as exc:
            raise EngineError("R1025_PROTECTED_ROOT_PATH_MISSING") from exc
        require(
            stat.S_ISDIR(live.st_mode) and not stat.S_ISLNK(live.st_mode)
            and (live.st_dev, live.st_ino) == (st.st_dev, st.st_ino),
            "R1025_PROTECTED_ROOT_PATH_REPLACED",
        )

    @contextmanager
    def locked(self):
        require(self._fd >= 0 and not self._held,
                "R1025_LEDGER_ALREADY_LOCKED_OR_CLOSED")
        flags = os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW
        try:
            try:
                fd = os.open(LOCK, flags | os.O_CREAT | os.O_EXCL,
                             0o600, dir_fd=self._fd)
            except FileExistsError:
                fd = os.open(LOCK, flags | os.O_NONBLOCK,
                             dir_fd=self._fd)
        except OSError as exc:
            raise EngineError("R1025_LOCK_FILE_UNTRUSTED_OR_INACCESSIBLE") from exc
        try:
            _root_file(fd)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                raise EngineError("R1025_NATIVE_LEDGER_CONCURRENT_WRITER") from exc
            self._held = True
            try:
                self._active()
                yield
            finally:
                self._held = False
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

    def read_locked(self) -> bytes | None:
        self._active()
        try:
            fd = os.open(FILE, os.O_RDONLY | os.O_CLOEXEC |
                         os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=self._fd)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise EngineError("R1025_PROTECTED_LEDGER_OPEN_REFUSED") from exc
        try:
            _root_file(fd)
            before = os.fstat(fd)
            require(0 < before.st_size <= MAX,
                    "R1025_LEDGER_SIZE_INVALID")
            raw = bytearray()
            while len(raw) <= MAX:
                block = os.read(fd, min(8192, MAX + 1 - len(raw)))
                if not block:
                    break
                raw.extend(block)
            after = os.fstat(fd)
            require(len(raw) == before.st_size and len(raw) <= MAX and
                    (before.st_dev, before.st_ino, before.st_size,
                     before.st_mtime_ns, before.st_ctime_ns) ==
                    (after.st_dev, after.st_ino, after.st_size,
                     after.st_mtime_ns, after.st_ctime_ns),
                    "R1025_LEDGER_INODE_CHANGED_DURING_READ")
            return bytes(raw)
        finally:
            os.close(fd)

    def save_locked(self, doc: dict) -> None:
        self._active()
        validate_replay_document(doc, "linux-x86_64")
        raw = (json.dumps(doc, sort_keys=True, separators=(",", ":")) +
               "\n").encode("utf-8")
        require(0 < len(raw) <= MAX, "R1025_LEDGER_TOO_LARGE")
        # Fail closed if a protected but invalid ledger is present. Never
        # replace a foreign object or create a fresh ledger over corruption.
        prior = self.read_locked()
        if prior is not None:
            parse_replay_snapshot(prior, "linux-x86_64")
        created = False
        try:
            fd = os.open(TEMP, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                         os.O_CLOEXEC | os.O_NOFOLLOW, 0o600,
                         dir_fd=self._fd)
            created = True
        except OSError as exc:
            raise EngineError("R1025_STALE_OR_UNTRUSTED_TEMP_REFUSED") from exc
        try:
            with os.fdopen(fd, "wb") as stream:
                _root_file(stream.fileno())
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            self._active()
            # Same verified root dirfd is used at every access and replace.
            # Only root may modify this 0700 directory while lock is held.
            os.replace(TEMP, FILE, src_dir_fd=self._fd,
                       dst_dir_fd=self._fd)
            created = False
            os.fsync(self._fd)
            require(self.read_locked() == raw,
                    "R1025_PROTECTED_LEDGER_READBACK_DRIFT")
        finally:
            if created:
                os.unlink(TEMP, dir_fd=self._fd)


class _ProtectedController:
    platform = "linux-x86_64"

    def __init__(self, store: _RootLedgerStorage):
        self._store = store

    def locked(self):
        return self._store.locked()


class LinuxProtectedReplayLedger(BrokerReplayFixtureLedger):
    """Reuse the SAME replay request/transition rules with root fd storage.

    The upstream policy bytes and digest are still caller-supplied. Neither
    a root-owned ledger nor correct kernel identity authenticates a publisher.
    Only a trusted OS-installed broker can attach independently approved
    policy, live polkit subject, source identity and native effects.
    """

    def __init__(self, protected_root: TrustedLinuxRootFD):
        self._storage = _RootLedgerStorage(protected_root)
        self.control = _ProtectedController(self._storage)
        # Informational only: all opens, renames, locking and fsyncs use FDs.
        self.path = protected_root.path / FILE

    def _load(self) -> dict:
        raw = self._storage.read_locked()
        if raw is None:
            return {"schema": 1, "platform": "linux-x86_64",
                    "used_request_ids": [], "active": None}
        return parse_replay_snapshot(raw, "linux-x86_64")

    def _save(self, doc: dict) -> None:
        self._storage.save_locked(doc)

    def close(self) -> None:
        self._storage.close()

    def __enter__(self) -> "LinuxProtectedReplayLedger":
        return self

    def __exit__(self, _typ, _value, _tb) -> None:
        self.close()

    def storage_evidence(self) -> dict:
        with self.control.locked():
            self._load()
            return {
                "status": "ROOT_FD_DURABLE_REPLAY_STORAGE_ONLY_NOT_OS_BROKER",
                "root_owned_0700_directory": True,
                "root_owned_0600_ledger_lock": True,
                "cross_process_nonblocking_flock": True,
                "fsynced_atomic_rename": True,
                "publisher_authenticated": False,
                "polkit_authorized": False,
                "privileged_broker_implemented": False,
                "native_product_installation_accepted": False,
            }
