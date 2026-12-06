"""Durable *fixture-only* broker request-id ledger; no privilege authority.

This narrow state machine supplements the read-only broker policy/intent
contract. It does not execute native installation, create services, elevate,
authenticate a publisher, or authorize a user to write to a protected root.
In a real broker the ledger directory MUST be installed under an independently
trusted OS-protected identity and all reads/writes must be handle-bound and
OS-authorized; pathname-based Engine locking alone is NOT that identity.

A request cannot be run twice; a crash after durable reserve/applying instead
requires explicit exact request+policy identity recovery. Used IDs are never
silently evicted. When 256 slots are used the fixture fails closed and needs
a separately authenticated policy epoch rotation (NOT implemented here).

The atomic_json primitive uses fsync and directory fsync on POSIX; Windows
power-loss crash consistency, hostile path replacement and host hard reboot
remain open distinct acceptance gates.
"""
from __future__ import annotations

from pathlib import Path
import re

from .broker_intent import compare_pinned_policy_intent
from .engine import Engine, EngineError, SHA_RE, atomic_json, load_json, require
from .native_plan import NativePlan

MAX_USED_REQUEST_IDS = 256
_ID = re.compile(r"[a-f0-9]{32}(?:[a-f0-9]{32})?\Z")
_SHA = re.compile(r"[a-f0-9]{64}\Z")
_TERMINAL_PHASES = frozenset(("completed_synthetic", "aborted_synthetic"))
_PHASES = frozenset(("reserved", "staging", "applying")) | _TERMINAL_PHASES
STATUS = "REPLAY_FIXTURE_STATE_ONLY_NO_OS_AUTHORIZATION"



def validate_replay_document(doc: object, platform: str) -> dict:
    """Same single strict schema for native observations and fixture ledger."""
    require(type(doc) is dict and
            set(doc) == {"schema", "platform", "used_request_ids", "active"} and
            type(doc["schema"]) is int and doc["schema"] == 1 and
            doc["platform"] == platform,
            "BROKER_REPLAY_SCHEMA_OR_PLATFORM")
    used = doc["used_request_ids"]
    require(type(used) is list and len(used) <= MAX_USED_REQUEST_IDS and
            all(type(key) is str and _ID.fullmatch(key) for key in used) and
            len(set(used)) == len(used),
            "BROKER_REPLAY_USED_IDS_INVALID")
    active = doc["active"]
    if active is not None:
        require(type(active) is dict and
                set(active) == {"request_id", "request_sha256",
                                "policy_sha256", "version", "operation",
                                "phase"},
                "BROKER_REPLAY_ACTIVE_SCHEMA")
        require(type(active["request_id"]) is str and
                _ID.fullmatch(active["request_id"]) and
                active["request_id"] in used,
                "BROKER_REPLAY_ACTIVE_ID_NOT_RESERVED")
        require(all(type(active[name]) is str and
                    _SHA.fullmatch(active[name])
                    for name in ("request_sha256", "policy_sha256")),
                "BROKER_REPLAY_ACTIVE_PIN_INVALID")
        require(type(active["phase"]) is str and
                active["phase"] in _PHASES,
                "BROKER_REPLAY_PHASE_INVALID")
        require(type(active["operation"]) is str and
                active["operation"] in ("install", "upgrade", "uninstall"),
                "BROKER_REPLAY_OPERATION_INVALID")
        from .engine import version
        require(type(active["version"]) is str,
                "BROKER_REPLAY_VERSION_INVALID")
        version(active["version"])
        require(active["phase"] != "staging" or
                active["operation"] in ("install", "upgrade"),
                "BROKER_REPLAY_STAGE_OPERATION_INVALID")

    return doc


def parse_replay_snapshot(raw: bytes, platform: str) -> dict:
    """Bounded, duplicate-key rejecting parse of an already verified FD byte read.

    This API does NOT certify OS ownership, publisher policy, or authority.
    """
    require(type(raw) is bytes and 0 < len(raw) <= 65536,
            "BROKER_REPLAY_SNAPSHOT_BYTES_INVALID")
    import json
    from .broker_intent import _unique_pairs
    try:
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_pairs)
    except (UnicodeError, ValueError) as exc:
        raise EngineError("BROKER_REPLAY_SNAPSHOT_JSON_INVALID") from exc
    return validate_replay_document(doc, platform)


class BrokerReplayFixtureLedger:
    """Single-writer, user-owned test replay ledger, NOT a privileged adapter."""

    def __init__(self, root: str | Path, platform: str):
        self.control = Engine(root, platform)
        self.path = self.control.state / "broker-replay.json"

    def _load(self) -> dict:
        require(not self.path.is_symlink(), "BROKER_REPLAY_SYMLINK_STATE")
        if not self.path.exists():
            return {"schema": 1, "platform": self.control.platform,
                    "used_request_ids": [], "active": None}
        doc = load_json(self.path)
        return validate_replay_document(doc, self.control.platform)

    def _save(self, doc: dict) -> None:
        """One existing state machine; storage is a replaceable native port."""
        atomic_json(self.path, doc)

    @staticmethod
    def _report(status: str, request_id: str, phase: str) -> dict:
        return {"status": status, "request_id": request_id, "phase": phase,
                "native_installation_accepted": False,
                "publisher_authenticated": False,
                "privileged_broker_implemented": False}

    def reserve(self, plan: NativePlan, policy_bytes: bytes,
                externally_trusted_policy_sha256: str, request_bytes: bytes,
                *, fault_after_save: bool = False) -> dict:
        """Durably reserve a synthetically policy-bound ID *once*.

        Caller-provided policy pin is not a trusted publisher or OS authority.
        A crash AFTER atomic save must be recovered, NOT rerun as a new job.
        """
        intent = compare_pinned_policy_intent(
            plan, policy_bytes, externally_trusted_policy_sha256,
            request_bytes)
        require(intent["native_installation_accepted"] is False,
                "BROKER_REPLAY_NATIVE_ACCEPTANCE_NOT_ALLOWED")
        with self.control.locked():
            doc = self._load()
            require(doc["active"] is None, "BROKER_REPLAY_ACTIVE_FIRST_RECOVER")
            rid = intent["request_id"]
            require(rid not in doc["used_request_ids"],
                    "BROKER_REPLAY_REQUEST_ID_ALREADY_USED")
            require(len(doc["used_request_ids"]) < MAX_USED_REQUEST_IDS,
                    "BROKER_REPLAY_HISTORY_CAPACITY_EXHAUSTED")
            doc["used_request_ids"].append(rid)
            doc["active"] = {
                "request_id": rid,
                "request_sha256": intent["request_sha256"],
                "policy_sha256": intent["policy_sha256"],
                "operation": intent["operation"],
                "version": intent["version"],
                "phase": "reserved",
            }
            self._save(doc)
            if fault_after_save:
                raise EngineError("FIXTURE_INJECTED_AFTER_DURABLE_RESERVE")
            return self._report(STATUS, rid, "reserved")

    def _active_exact(self, doc: dict, request_id: str,
                      request_sha256: str, policy_sha256: str) -> dict:
        require(type(request_id) is str and
                _ID.fullmatch(request_id) is not None,
                "BROKER_REPLAY_ID_REQUIRED")
        require(type(request_sha256) is str and
                _SHA.fullmatch(request_sha256) is not None and
                type(policy_sha256) is str and
                _SHA.fullmatch(policy_sha256) is not None,
                "BROKER_REPLAY_EXACT_PINS_REQUIRED")
        active = doc["active"]
        require(active is not None and
                active["request_id"] == request_id and
                active["request_sha256"] == request_sha256 and
                active["policy_sha256"] == policy_sha256,
                "BROKER_REPLAY_EXACT_ACTIVE_IDENTITY_REQUIRED")
        return active

    def recover(self, request_id: str, request_sha256: str,
                policy_sha256: str) -> dict:
        with self.control.locked():
            doc = self._load()
            active = self._active_exact(
                doc, request_id, request_sha256, policy_sha256)
            return self._report("RECOVERY_REQUIRED_NOT_NEW_PRIVILEGED_WORK",
                                request_id, active["phase"])

    def mark_staging_fixture(self, request_id: str, request_sha256: str,
                             policy_sha256: str) -> dict:
        """Claim broker-owned CODE staging before any native operation.

        Phase ownership distinguishes a fixture-dispatched stage from an
        unrelated reserved ID with a matching journal. This is not OS trust.
        """
        with self.control.locked():
            doc = self._load()
            active = self._active_exact(
                doc, request_id, request_sha256, policy_sha256)
            require(active["phase"] == "reserved" and
                    active["operation"] in ("install", "upgrade"),
                    "BROKER_REPLAY_CODE_STAGE_NOT_RESERVED")
            active["phase"] = "staging"
            self._save(doc)
            return self._report(STATUS, request_id, "staging")

    def mark_applying_fixture(self, request_id: str, request_sha256: str,
                              policy_sha256: str, *,
                              fault_after_save: bool = False) -> dict:
        with self.control.locked():
            doc = self._load()
            active = self._active_exact(
                doc, request_id, request_sha256, policy_sha256)
            require(active["phase"] in ("reserved", "staging"),
                    "BROKER_REPLAY_ALREADY_APPLYING_USE_RECOVER")
            active["phase"] = "applying"
            self._save(doc)
            if fault_after_save:
                raise EngineError("FIXTURE_INJECTED_AFTER_DURABLE_APPLYING")
            return self._report(STATUS, request_id, "applying")

    def mark_terminal_fixture(self, request_id: str, request_sha256: str,
                              policy_sha256: str, *, outcome: str) -> dict:
        """Persist a coordinator-verified synthetic result BEFORE journal removal.

        Only a serialized coordinator that has finished its existing state
        machine may call this fixture API. It is not a native receipt or
        independent proof of product completion.
        """
        require(type(outcome) is str and outcome in _TERMINAL_PHASES,
                "BROKER_REPLAY_FIXTURE_OUTCOME_INVALID")
        with self.control.locked():
            doc = self._load()
            active = self._active_exact(
                doc, request_id, request_sha256, policy_sha256)
            require(active["phase"] in ("applying", outcome),
                    "BROKER_REPLAY_TERMINAL_OUTCOME_DRIFT")
            if active["phase"] != outcome:
                active["phase"] = outcome
                self._save(doc)
            return self._report(STATUS, request_id, outcome)

    def close_fixture(self, request_id: str, request_sha256: str,
                      policy_sha256: str, *, outcome: str,
                      expected_phase: str | None = None) -> dict:
        """Tombstone request ID in bounded synthetic history; no native PASS.

        When provided, expected_phase is checked under the ledger lock.
        """
        require(type(outcome) is str and
                outcome in ("completed_synthetic", "aborted_synthetic"),
                "BROKER_REPLAY_FIXTURE_OUTCOME_INVALID")
        with self.control.locked():
            doc = self._load()
            active = self._active_exact(
                doc, request_id, request_sha256, policy_sha256)
            require(expected_phase is None or
                    (type(expected_phase) is str and expected_phase in _PHASES and active["phase"] == expected_phase),
                    "BROKER_REPLAY_CLOSE_PHASE_DRIFT")
            require(active["phase"] == "applying" or
                    active["phase"] == outcome or
                    (active["phase"] in ("reserved", "staging") and outcome == "aborted_synthetic"),
                    "BROKER_REPLAY_SYNTHETIC_COMPLETION_NOT_APPLYING")
            doc["active"] = None
            self._save(doc)
            return self._report(
                "FIXTURE_REQUEST_TOMBSTONED_NO_NATIVE_ACCEPTANCE",
                request_id, outcome)

    def inspect_fixture(self) -> dict:
        with self.control.locked():
            doc = self._load()
            return {"status": STATUS,
                    "used_ids": len(doc["used_request_ids"]),
                    "active_phase": None if doc["active"] is None
                    else doc["active"]["phase"],
                    "native_installation_accepted": False}
