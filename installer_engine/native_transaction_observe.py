"""Strict portable correlation of *existing* protected Windows update evidence.

The OS Service must independently obtain these exact bytes from protected
handles and establish native publisher, file custody, registry/SCM and source
trust. Matching bytes here never authorizes a native transaction, rollback,
cleanup, or creation of a new receipt. No writes or external commands.
"""
from __future__ import annotations

import ntpath
from .archive_import import _strict_json
from .engine import SHA_RE, hash_bytes, require
from .native_handoff import preflight_native_manifest


STATUS = "READONLY_NATIVE_FINALIZATION_CORRELATED_NOT_AUTHORIZED"
MAX_PENDING = 65536
RECEIPT_LENGTH = 141
HEX = frozenset("0123456789ABCDEF")


def correlate_windows_pending_inno(
    source: bytes, source_pin: str, pending: bytes, receipt: bytes | None,
) -> dict:
    plan = preflight_native_manifest(source, source_pin, "windows-x86_64")
    require(type(pending) is bytes and 0 < len(pending) <= MAX_PENDING,
            "NATIVE_TRANSACTION_PENDING_SIZE_INVALID")
    require(receipt is None or type(receipt) is bytes,
            "NATIVE_TRANSACTION_SS_DONE_TYPE")
    if receipt is not None:
        require(len(receipt) == RECEIPT_LENGTH,
                "NATIVE_TRANSACTION_SS_DONE_LENGTH")
    doc = _strict_json(pending)
    fields = {"schema", "transactionId", "targetVersion", "tag",
              "installer", "sha256", "installDir", "preparedUtc"}
    allowed = (fields, fields | {"cleanupPhase"})
    require(type(doc) is dict and set(doc) in allowed and
            type(doc["schema"]) is int and doc["schema"] == 2,
            "NATIVE_TRANSACTION_PENDING_SCHEMA")
    committed = doc.get("cleanupPhase") == "receipt-consumed"
    require("cleanupPhase" not in doc or committed,
            "NATIVE_TRANSACTION_CLEANUP_PHASE")
    # Only the OS-owned native journal may carry this transition, after the
    # native service verified ssDone and retired the exact stage. This parser
    # observes the record; it cannot independently authenticate the writer.
    require(receipt is not None or committed,
            "NATIVE_TRANSACTION_MISSING_RECEIPT_REQUIRES_COMMITTED_PHASE")
    ident = doc["transactionId"]
    installer_sha = doc["sha256"]
    require(type(ident) is str and len(ident) == 64 and
            all(ch in HEX for ch in ident),
            "NATIVE_TRANSACTION_IDENTITY")
    require(type(installer_sha) is str and len(installer_sha) == 64 and
            all(ch in HEX for ch in installer_sha),
            "NATIVE_TRANSACTION_INSTALLER_PIN")
    release = plan["version"]
    require(doc["targetVersion"] == release and
            type(doc["tag"]) is str and doc["tag"] == "v" + release,
            "NATIVE_TRANSACTION_RELEASE_TAG_DRIFT")
    staged = doc["installer"]
    require(type(staged) is str and len(staged) <= 2048 and
            ntpath.basename(staged).lower() in {
                "directinternetmethod-update-stage.exe",
                ("directinternetmethod_" + release + "_windows_setup.exe").lower()
            } and ntpath.isabs(staged) and
            not staged.startswith(("\\", "\\?\\")) and
            ntpath.normpath(staged) == staged and
            ntpath.basename(ntpath.dirname(staged)).lower() == "updatetransactions",
            "NATIVE_TRANSACTION_STAGE_FILENAME")
    require(type(doc["installDir"]) is str and
            0 < len(doc["installDir"]) <= 2048 and
            type(doc["preparedUtc"]) is str and
            1 <= len(doc["preparedUtc"]) <= 80,
            "NATIVE_TRANSACTION_METADATA_INVALID")
    expected = ("DIM-INNO-V1|" + ident + "|" + installer_sha).encode("ascii")
    if receipt is not None:
        require(receipt == expected, "NATIVE_TRANSACTION_SS_DONE_MISMATCH")
    return {
        "status": STATUS,
        "platform": plan["platform"],
        "version": release,
        "source_manifest_sha256": plan["source_manifest_sha256"],
        "pending_sha256": hash_bytes(pending),
        "transaction_id": ident.lower(),
        "installer_sha256": installer_sha.lower(),
        "cleanup_committed": committed,
        "receipt_present": receipt is not None,
        "scope_files": plan["scope_files"],
        "native_installation_accepted": False,
        "publisher_authenticated": False,
        "native_rollback_accepted": False,
        "privileged_broker_implemented": False,
    }
