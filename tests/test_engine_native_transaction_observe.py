"""Shared native handoff observes real Inno schema, never native authority."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from installer_engine.engine import EngineError
from installer_engine.native_transaction_observe import (
    STATUS, correlate_windows_pending_inno,
)

ROOT = Path(__file__).resolve().parents[1]


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


class TransactionObservation(unittest.TestCase):
    def setUp(self):
        manifest = json.loads((ROOT / "windows/manifest.json").read_text("utf-8-sig"))
        manifest["version"] = "1.5.8"
        self.source = (json.dumps(manifest, separators=(",", ":"), sort_keys=True) +
                       "\n").encode()
        self.pin = digest(self.source)
        self.txn = "A" * 64
        self.sha = "B" * 64
        self.pending = {
            "schema": 2, "transactionId": self.txn, "targetVersion": "1.5.8",
            "tag": "v1.5.8",
            "installer": r"C:\Program Files\DirectInternetMethod\Privileged\UpdateTransactions\DirectInternetMethod-update-stage.exe",
            "sha256": self.sha,
            "installDir": r"C:\Program Files\DirectInternetMethod",
            "preparedUtc": "2026-12-03T08:13:52.425Z",
        }
        self.receipt = ("DIM-INNO-V1|" + self.txn + "|" + self.sha).encode()

    def invoke(self, doc=None, receipt=None, *, source=None, pin=None,
               receipt_missing=False):
        pending = (json.dumps(self.pending if doc is None else doc,
                              separators=(",", ":"), sort_keys=True) + "\n").encode()
        return correlate_windows_pending_inno(
            self.source if source is None else source,
            self.pin if pin is None else pin,
            pending, None if receipt_missing else
            (self.receipt if receipt is None else receipt))

    def test_exact_native_pending_and_ssdone_are_observation_not_authority(self):
        result = self.invoke()
        self.assertEqual(result["status"], STATUS)
        self.assertEqual(result["platform"], "windows-x86_64")
        self.assertEqual(result["version"], "1.5.8")
        self.assertEqual(result["scope_files"]["user"], 7)
        self.assertEqual(result["source_manifest_sha256"], self.pin)
        self.assertEqual(result["transaction_id"], self.txn.lower())
        self.assertEqual(result["installer_sha256"], self.sha.lower())
        for field in ("native_installation_accepted", "publisher_authenticated",
                      "native_rollback_accepted", "privileged_broker_implemented"):
            self.assertIs(result[field], False)
        done = dict(self.pending, cleanupPhase="receipt-consumed")
        self.assertEqual(self.invoke(done)["status"], STATUS)
        committed = self.invoke(done, receipt_missing=True)
        self.assertEqual(committed["status"], STATUS)
        self.assertIs(committed["cleanup_committed"], True)
        self.assertIs(committed["receipt_present"], False)
        self.assertIs(result["cleanup_committed"], False)
        self.assertIs(result["receipt_present"], True)
        with self.assertRaisesRegex(EngineError,
                "NATIVE_TRANSACTION_MISSING_RECEIPT_REQUIRES_COMMITTED_PHASE"):
            self.invoke(receipt_missing=True)
        with self.assertRaisesRegex(EngineError, "NATIVE_TRANSACTION_CLEANUP_PHASE"):
            self.invoke(dict(self.pending, cleanupPhase="completed"),receipt_missing=True)

    def test_mutated_pending_fields_fail_without_authorization(self):
        bad = [
            (dict(self.pending, schema=True), "PENDING_SCHEMA"),
            (dict(self.pending, transactionId="A"*63), "IDENTITY"),
            (dict(self.pending, transactionId="a"*64), "IDENTITY"),
            (dict(self.pending, sha256="b"*64), "INSTALLER_PIN"),
            (dict(self.pending, targetVersion="1.5.9"), "RELEASE_TAG_DRIFT"),
            (dict(self.pending, tag="v1.5.7"), "RELEASE_TAG_DRIFT"),
            (dict(self.pending, cleanupPhase="pending"), "CLEANUP_PHASE"),
            (dict(self.pending, unknown=True), "PENDING_SCHEMA"),
            (dict(self.pending, installer=r"\\server\UpdateTransactions\DirectInternetMethod-update-stage.exe"), "STAGE_FILENAME"),
            (dict(self.pending, installer=r"C:\Temp\..\UpdateTransactions\DirectInternetMethod-update-stage.exe"), "STAGE_FILENAME"),
            (dict(self.pending, installer=r"C:\x\elsewhere\DirectInternetMethod-update-stage.exe"), "STAGE_FILENAME"),
            (dict(self.pending, installer=r"C:\x\UpdateTransactions\foreign.exe"), "STAGE_FILENAME"),
            (dict(self.pending, installDir=""), "METADATA_INVALID"),
            (dict(self.pending, preparedUtc=""), "METADATA_INVALID"),
        ]
        for doc, reason in bad:
            with self.subTest(reason=reason, doc=doc):
                with self.assertRaisesRegex(EngineError, "NATIVE_TRANSACTION_" + reason):
                    self.invoke(doc)

    def test_wrong_receipt_source_and_duplicates_fail(self):
        with self.assertRaisesRegex(EngineError, "SS_DONE_MISMATCH"):
            self.invoke(receipt=("DIM-INNO-V1|" + "0"*64 + "|" + self.sha).encode())
        with self.assertRaisesRegex(EngineError, "SS_DONE_LENGTH"):
            self.invoke(receipt=self.receipt + b"\n")
        with self.assertRaisesRegex(EngineError, "MANIFEST_PIN_MISMATCH"):
            self.invoke(pin="0"*64)
        raw = json.dumps(self.pending).encode().replace(b'{"schema": 2',
                                 b'{"schema": 2, "schema": 2', 1)
        with self.assertRaisesRegex(EngineError, "DUPLICATE_JSON_KEY"):
            correlate_windows_pending_inno(self.source,self.pin,raw,self.receipt)

    def test_disposable_native_vm_requires_real_service_negative_and_exact_restore(self):
        vm = (ROOT / "tests/r846_windows_native_rollback.ps1").read_text(
            encoding="utf-8-sig")
        self.assertIn("R1014_REAL_SERVICE_REFUSED_PENDING_METADATA",vm)
        self.assertIn("R1014_REJECTED_PENDING_PRESERVED_NATIVE_EVIDENCE",vm)
        self.assertIn("R1014_EXACT_PENDING_BYTES_RESTORED",vm)
        self.assertIn("$originalPending=[IO.File]::ReadAllBytes($pending)",vm)
        self.assertIn("[IO.File]::WriteAllBytes($pending,$originalPending)",vm)
        self.assertIn("installed-common-native-transaction-readonly-correlated",vm)
        self.assertLess(vm.index("R1014_EXACT_PENDING_BYTES_RESTORED"),
                        vm.index("R1013_REAL_SERVICE_COMMON_NATIVE_TRANSACTION_CORRELATED"))

    def test_native_committed_recovery_vm_requires_real_journal_and_service(self):
        vm=(ROOT/"tests/r846_windows_native_rollback.ps1").read_text(
            encoding="utf-8-sig")
        for marker in (
            "R1015_REAL_SERVICE_COMMITTED_BEFORE_RECEIPT_REMOVAL",
            "R1015_PROTECTED_COMMITTED_IDENTITY",
            "R1015_COMMITTED_STAGE_RETIRED_RECEIPT_HELD",
            "R1015_REAL_SERVICE_COMMITTED_JOURNAL_RECOVERED",
            "R1015_REAL_SERVICE_COMMON_COMMITTED_RECOVERY_MARKER"):
            self.assertIn(marker,vm)
        self.assertIn("[IO.FileShare]::Read",vm)
        self.assertIn("receiptRemovalSimulatedAfterCommit=$true",vm)
        self.assertIn("powerCutTested=$false",vm)
        self.assertLess(vm.index("R1015_PROTECTED_COMMITTED_IDENTITY"),
                        vm.index("Remove-Item -LiteralPath $receipt -ErrorAction Stop"))
        self.assertLess(vm.index("R1015_REAL_SERVICE_COMMON_COMMITTED_RECOVERY_MARKER"),
                        vm.index("R955_NATIVE_SERVICE_CONSUMED_TRANSACTION"))

    @unittest.skipUnless(os.name == "nt", "Windows CLI target only")
    def test_actual_cli_is_readonly_and_all_other_actions_reject_native_paths(self):
        with tempfile.TemporaryDirectory(prefix="dim-r1013-reconcile-") as temp:
            root = Path(temp)
            source = root / "manifest.json"
            pending = root / "pending.json"
            receipt = root / "receipt.dat"
            source.write_bytes(self.source)
            pending.write_bytes((json.dumps(self.pending, separators=(",", ":"), sort_keys=True)+"\n").encode())
            receipt.write_bytes(self.receipt)
            args = ["--platform", "windows-x86_64",
                    "--source-manifest", str(source),
                    "--expected-manifest-sha256", self.pin,
                    "--native-pending", str(pending),
                    "--native-receipt", str(receipt)]
            before = {p.name:(p.read_bytes(),p.stat().st_mtime_ns) for p in root.iterdir()}
            cmd = [sys.executable, "-B", "-m", "installer_engine"]
            good = subprocess.run(cmd + ["native-reconcile", *args], cwd=ROOT,
                                  capture_output=True,text=True,timeout=20)
            self.assertEqual(good.returncode,0,good.stderr)
            self.assertEqual(json.loads(good.stdout),self.invoke())
            # Missing receipt requires a prior committed, protected OS journal.
            without_receipt = args[:-2]
            prepared = subprocess.run(cmd + ["native-reconcile", *without_receipt],
                                     cwd=ROOT,capture_output=True,text=True,timeout=20)
            self.assertEqual(prepared.returncode,3)
            self.assertIn("MISSING_RECEIPT_REQUIRES_COMMITTED_PHASE", prepared.stderr)
            self.assertEqual(before,{p.name:(p.read_bytes(),p.stat().st_mtime_ns)
                                     for p in root.iterdir()})
            committed = dict(self.pending, cleanupPhase="receipt-consumed")
            pending.write_bytes((json.dumps(committed, separators=(",", ":"),sort_keys=True)+chr(10)).encode())
            committed_before={p.name:(p.read_bytes(),p.stat().st_mtime_ns)
                              for p in root.iterdir()}
            recovered = subprocess.run(cmd + ["native-reconcile", *without_receipt],
                                     cwd=ROOT,capture_output=True,text=True,timeout=20)
            self.assertEqual(recovered.returncode,0,recovered.stderr)
            self.assertEqual(json.loads(recovered.stdout),self.invoke(committed,receipt_missing=True))
            self.assertFalse(json.loads(recovered.stdout)["native_installation_accepted"])
            self.assertEqual(committed_before,{p.name:(p.read_bytes(),p.stat().st_mtime_ns)
                                               for p in root.iterdir()})
            pending.write_bytes((json.dumps(self.pending, separators=(",", ":"),sort_keys=True)+chr(10)).encode())
            for action, error in (("native-preflight","NATIVE_RECONCILE_READONLY_OPTIONS_ONLY"),
                                  ("stage","SOURCE_MANIFEST_ONLY_FOR_NATIVE_PREFLIGHT")):
                bad = subprocess.run(cmd + [action,*args], cwd=ROOT,capture_output=True,
                                     text=True,timeout=20)
                self.assertEqual(bad.returncode,3)
                self.assertIn(error,bad.stderr)
            self.assertEqual(pending.read_bytes(),before["pending.json"][0])
            self.assertEqual(
                {k:v for k,v in before.items() if k != "pending.json"},
                {p.name:(p.read_bytes(),p.stat().st_mtime_ns)
                 for p in root.iterdir() if p.name != "pending.json"})


if __name__ == "__main__":
    unittest.main()
