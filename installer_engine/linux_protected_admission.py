"""R1026: bound Linux native replay *admission*, not an installed broker.

The source of policy SHA, size, action ID, plan and allowed UID must be
independently provisioned in the root-owned broker before exposing an IPC
endpoint. None may originate from the request or socket payload. This module
reuses R899 protected policy preflight, R924 kernel peer identity, R930 real
pkcheck subject and R1025 root-FD replay ledger; it never installs a product,
creates an OS service, issues privileged native actions or certifies a signer.

Until trusted provisioning and a production client endpoint exist, this
interface is deliberately acceptance=False even on a successful polkit result.
"""
from __future__ import annotations

import os
import select
import socket
import sys
import time

from .broker_intent import compare_pinned_policy_intent, MAX_REQUEST_BYTES
from .engine import EngineError, SHA_RE, require
from .linux_peer_credential import observe_linux_peer_credentials
from .linux_polkit_authorization import (
    ACTION_RE, _subject_proc, observe_linux_polkit_authorization,
)
from .linux_protected_replay import LinuxProtectedReplayLedger
from .linux_trusted_fd import TrustedLinuxRootFD
from .native_plan import NativePlan

POLICY_NAME = "broker-policy.json"


class LinuxPinnedPeerReplayGate:
    """Single fixed startup identity, no caller-selected trust inputs.

    This is only a library prerequisite for an independently installed and
    authenticated native broker; do not expose this class to user CLI flags.
    """

    def __init__(
        self, protected_root: TrustedLinuxRootFD,
        ledger: LinuxProtectedReplayLedger, plan: NativePlan,
        installed_policy_sha256: str, installed_policy_bytes: int,
        installed_action_id: str, installed_client_uid: int,
    ):
        require(sys.platform == "linux" and os.geteuid() == 0,
                "R1026_BROKER_ROOT_PROCESS_REQUIRED")
        require(type(protected_root) is TrustedLinuxRootFD and
                type(ledger) is LinuxProtectedReplayLedger,
                "R1026_PROTECTED_ROOT_AND_LEDGER_REQUIRED")
        require(isinstance(plan, NativePlan) and
                plan.platform == "linux-x86_64" and
                plan.native_adapter_accepted is False,
                "R1026_CODE_PLAN_NOT_INSTALLED")
        require(type(installed_policy_sha256) is str and
                SHA_RE.fullmatch(installed_policy_sha256) is not None and
                type(installed_policy_bytes) is int and
                0 < installed_policy_bytes <= 65536,
                "R1026_INSTALLED_POLICY_PIN_REQUIRED")
        require(type(installed_action_id) is str and
                ACTION_RE.fullmatch(installed_action_id) is not None and
                len(installed_action_id) <= 160,
                "R1026_INSTALLED_ACTION_REQUIRED")
        require(type(installed_client_uid) is int and
                0 <= installed_client_uid <= 2**31 - 1,
                "R1026_INSTALLED_CLIENT_UID_REQUIRED")
        # Same already-verified parent and inode for both the read-only
        # policy and the protected writer. Never accept two different roots.
        descriptor = protected_root.duplicate_verified_directory_fd()
        try:
            a = os.fstat(descriptor)
            b = os.fstat(ledger._storage._fd)
            require((a.st_dev, a.st_ino) == (b.st_dev, b.st_ino),
                    "R1026_POLICY_LEDGER_ROOT_INODE_MISMATCH")
        finally:
            os.close(descriptor)
        self._root = protected_root
        self._ledger = ledger
        self._plan = plan
        self._pin = installed_policy_sha256.lower()
        self._size = installed_policy_bytes
        self._action = installed_action_id
        self._uid = installed_client_uid

    def reserve_connected_peer(self, peer: socket.socket) -> dict:
        """Read one bounded request from the verified peer, never caller bytes.

        The client must end its one-shot request with LF and shutdown(SHUT_WR).
        The peer remains connected to receive the response. A peer holding
        the write side open, extra bytes or a timeout is not a valid request.
        This binds bytes to the socket, not to an arbitrary detached argument.
        SO_PEERCRED is connect-time identity; this does not authenticate a
        publisher, prevent explicit FD delegation, or grant native authority.
        """
        identity = observe_linux_peer_credentials(peer)
        require(identity["kernel_peer_uid"] == self._uid,
                "R1027_KERNEL_PEER_UID_NOT_INSTALLED_PROFILE")
        previous_timeout = peer.gettimeout()
        deadline = time.monotonic() + 3.0
        data = bytearray()
        try:
            while len(data) < MAX_REQUEST_BYTES:
                remaining = deadline - time.monotonic()
                require(remaining > 0, "R1027_PEER_REQUEST_TOTAL_DEADLINE")
                peer.settimeout(remaining)
                try:
                    fragment = peer.recv(min(4096, MAX_REQUEST_BYTES - len(data)))
                except (TimeoutError, OSError) as exc:
                    raise EngineError("R1027_PEER_REQUEST_READ_FAILED") from exc
                require(fragment, "R1027_PEER_REQUEST_EOF")
                data.extend(fragment)
                require(data.count(b"\n") <= 1 and
                        (b"\n" not in data or data.endswith(b"\n")),
                        "R1027_PEER_REQUEST_TRAILING_BYTES")
                if data.endswith(b"\n"):
                    break
            require(data.endswith(b"\n"),
                    "R1027_PEER_REQUEST_MISSING_TERMINATOR")
            remaining = deadline - time.monotonic()
            require(remaining > 0, "R1027_PEER_REQUEST_TOTAL_DEADLINE")
            peer.settimeout(remaining)
            try:
                extra = peer.recv(1)
            except (TimeoutError, OSError) as exc:
                raise EngineError("R1027_PEER_REQUEST_READ_FAILED") from exc
            require(not extra, "R1027_PEER_REQUEST_TRAILING_BYTES")
        finally:
            peer.settimeout(previous_timeout)
        after = observe_linux_peer_credentials(peer)
        require((identity["kernel_peer_pid"], identity["kernel_peer_uid"],
                 identity["kernel_peer_gid"]) ==
                (after["kernel_peer_pid"], after["kernel_peer_uid"],
                 after["kernel_peer_gid"]),
                "R1027_PEER_IDENTITY_DRIFT")
        return self.reserve_live_peer(peer, bytes(data))

    def reserve_live_peer(self, peer: socket.socket, request: bytes) -> dict:
        """Reserve only after OS peer + true polkit approval, never execute.

        Pin/select action, plan, UID and source identity at broker startup;
        request bytes are the sole variable supplied over the socket.
        """
        require(type(request) is bytes and
                0 < len(request) <= MAX_REQUEST_BYTES,
                "R1026_CLIENT_REQUEST_BYTES_INVALID")
        ident = observe_linux_peer_credentials(peer)
        pid, uid = ident["kernel_peer_pid"], ident["kernel_peer_uid"]
        require(uid == self._uid,
                "R1026_KERNEL_PEER_UID_NOT_INSTALLED_PROFILE")
        # pidfd is a kernel-held reference to this exact peer PID; it prevents
        # silent success after process death or PID recycling.
        require(hasattr(os, "pidfd_open"),
                "R1026_KERNEL_PIDFD_NOT_SUPPORTED")
        try:
            pidfd = os.pidfd_open(pid, 0)
        except OSError as exc:
            raise EngineError("R1026_KERNEL_PIDFD_UNAVAILABLE") from exc
        try:
            poll = select.poll()
            poll.register(pidfd, select.POLLIN | select.POLLHUP | select.POLLERR)
            require(not poll.poll(0), "R1026_KERNEL_PEER_ALREADY_EXITED")
            start, observed_uid = _subject_proc(pid)
            require(observed_uid == uid,
                    "R1026_KERNEL_PEER_PROC_UID_DRIFT")
            raw_policy = self._root.read_pinned_small_file(
                POLICY_NAME, self._pin, self._size)
            intended = compare_pinned_policy_intent(
                self._plan, raw_policy, self._pin, request)
            # Polkit uses the three-part PID,start-time,UID subject, not a
            # client-asserted pid/uid. No internal agent and no GUI prompt.
            decision = observe_linux_polkit_authorization(
                peer, self._action, allow_user_interaction=False)
            require(decision.get("polkit_authorized") is True and
                    decision.get("kernel_peer_pid") == pid and
                    decision.get("kernel_peer_uid") == uid and
                    decision.get("pid_start_time_ticks") == start,
                    "R1026_LIVE_POLKIT_AUTHORIZATION_REQUIRED")
            require(_subject_proc(pid) == (start, uid) and not poll.poll(0),
                    "R1026_AUTHORIZED_CLIENT_EXITED_OR_CHANGED")
            # Existing common replay machine reserves only ONE request ID.
            # Its own root FD lock/atomic fsync writer persists the record.
            stored = self._ledger.reserve(
                self._plan, raw_policy, self._pin, request)
            require(stored["phase"] == "reserved" and
                    stored["request_id"] == intended["request_id"],
                    "R1026_PROTECTED_REPLAY_RESERVATION_DRIFT")
            return {
                "status": "R1026_OS_POLKIT_PEER_REPLAY_RESERVED_FIXTURE_ONLY",
                "request_id": intended["request_id"],
                "kernel_peer_uid": uid,
                "kernel_peer_pid": pid,
                "polkit_action": self._action,
                "observed_polkit_allowed_for_fixture": True,
                "policy_sha256": self._pin,
                "replay_reserved": True,
                "publisher_authenticated": False,
                "installed_broker_trust_proven": False,
                "privileged_broker_implemented": False,
                "native_product_installation_accepted": False,
                "native_installation_performed": False,
            }
        finally:
            os.close(pidfd)
