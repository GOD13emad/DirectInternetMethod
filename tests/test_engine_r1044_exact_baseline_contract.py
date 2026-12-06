"""R1044 is exact historical owner-build VM evidence, never release authority."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tests" / "r1044_windows_exact_157_preimage_vm.ps1"
CI = ROOT / ".github" / "workflows" / "ci.yml"


class ExactPrivate157Baseline(unittest.TestCase):
    def test_exact_host_identity_before_any_external_or_native_action(self):
        src = SCRIPT.read_text(encoding="utf-8-sig")
        for marker in (
            "R1044_REVIEWED_GITHUB_VM_ONLY",
            "RUNNER_ENVIRONMENT -cne 'github-hosted'",
            "GITHUB_EVENT_NAME -cne 'workflow_dispatch'",
            "GITHUB_REF -cne 'refs/heads/feature/universal-install-engine'",
            "R1044_EXPECTED_SHA -cne $env:GITHUB_SHA",
            "R1044_DISPOSABLE_VM_ADMIN_REQUIRED",
            "R1044_EXACT_GIT_SHA_REQUIRED",
            "R1044_NOT_A_FRESH_VM",
        ):
            self.assertIn(marker, src)
        self.assertLess(src.index("R1044_DISPOSABLE_VM_ADMIN_REQUIRED"),
                        src.index("New-Item -ItemType Directory -Path $qa"))
        self.assertLess(src.index("R1044_EXACT_GIT_SHA_REQUIRED"),
                        src.index("New-Item -ItemType Directory -Path $qa"))

    def test_pinned_original_media_and_precise_native_acceptance_limit(self):
        src = SCRIPT.read_text(encoding="utf-8-sig")
        for marker in (
            "15677791339", "47015217170",
            "ca6ea0926e4580e60fbba1b8701d4d863ded272e",
            "c5cae30b5a4f7838a1350d8a1bdde1469608c4da3bb268067665b65fb651c606",
            "D0E433FFAC6BFAFD1F049B8A1B3729291E1AC15FA7EE28850175200CAA90EEA5",
            "31891E3FD101D99EABB1D46330C47B85A792D903F12D968FB80DCF595235E6A4",
            "73A91E10AB93CBD3D7E2AE4116337FD200DEE9D51311E78460A9C1B321BF352B",
            "r850_windows_privileged_manifest_attestation.ps1",
            "OWNER_DATA_SURVIVED_UNINSTALL", "OWNER_DATA_SURVIVED_REINSTALL",
            "RESTORED_681_MANAGED_AND_674_PRIVILEGED_SHA",
            "ONE_INNO_UNINSTALLER_PAIR", "MATCHED_UNINSTALL_SERIAL",
            "SERVICE_SD_SHOW", "metadataDifferences",
            "nativeFullPreimageAccepted=$false",
            "powercutAccepted=$false", "productionBrokerAccepted=$false",
        ):
            self.assertIn(marker, src)
        self.assertLess(src.index("EXACT_PRIVATE_SETUP_HASH"),
                        src.index("EXACT_ORIGINAL_157_NATIVE_INSTALL"))
        self.assertLess(src.index("$before=Snapshot"), src.index("EXACT_157_NATIVE_UNINSTALL"))
        self.assertLess(src.index("EXACT_157_NATIVE_UNINSTALL"),
                        src.index("REINSTALL_SAME_PINNED_ORIGINAL_SETUP"))

    def test_r1045_original_log_restore_precedes_use(self):
        src = SCRIPT.read_text(encoding="utf-8-sig")
        for marker in (
            "R1045_ORIGINAL_PAIR_CUSTODY", "R1045_SAME_REGISTERED_PAIR_REQUIRED",
            "R1045_VM_ESCROW_ONLY_ADMIN_SYSTEM", "R1045_ESCROW_RECHECK_BEFORE_RESTORE",
            "R1047_GENERATED_LOG_BACKUP_SHA", "R1047_EXISTING_LOG_BYTES_RESTORED",
            "R1045_SELECTED_PREIMAGE_EQUAL_", "R1045_RESTORED_UNINSTALLER_EXIT_AND_REGISTRATION",
            "R1045_RESTORED_UNINSTALLER_PRESERVED_UNKNOWN_DATA", "R1045_VM_ESCROW_REMOVED",
            "nativeFullPreimageAccepted=$false",
        ):
            self.assertIn(marker, src)
        self.assertLess(src.index("R1045_ORIGINAL_PAIR_CUSTODY"), src.index("EXACT_157_NATIVE_UNINSTALL"))
        self.assertLess(src.index("R1047_GENERATED_LOG_BACKUP_SHA"), src.index("$inStream.CopyTo($outStream)"))
        self.assertLess(src.index("R1045_SELECTED_PREIMAGE_EQUAL_"), src.index("R1045_RESTORED_UNINSTALLER_EXIT_AND_REGISTRATION"))
        self.assertLess(src.index("SetEnvironmentVariable('GH_TOKEN',$null,'Process')"), src.index("EXACT_ORIGINAL_157_NATIVE_INSTALL"))

    def test_r1047_exact_existing_object_data_restore(self):
        src = SCRIPT.read_text(encoding="utf-8-sig")
        for marker in (
            "R1047_DAT_ONLY_NO_EXE_WRITE",
            "R1047_PRE_WRITE_ACL_EXACT", "R1047_POST_WRITE_ACL_EXACT",
            "R1047_GENERATED_LOG_BACKUP_SHA",
            "[IO.File]::Open($dst,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)",
            "$outStream.SetLength($inStream.Length)", "$outStream.Flush($true)",
            "R1047_ACL_SDDL_EXACT_", "aclControlFlagDifferences",
            "$report.selectedNativeSnapshotRestored=$report.selectedAclSddlExact",
            "nativeFullPreimageAccepted=$false",
        ):
            self.assertIn(marker, src)
        self.assertNotIn("[IO.File]::Replace(", src)
        self.assertNotIn("DACL_AUTO_INHERITED_ADDED_ONLY", src)
        self.assertLess(src.index("R1047_PRE_WRITE_ACL_EXACT"), src.index("$inStream.CopyTo($outStream)"))
        self.assertLess(src.index("R1047_ACL_SDDL_EXACT_"), src.index("R1045_RESTORED_UNINSTALLER_EXIT_AND_REGISTRATION"))

    def test_r1048_forward_reuses_original_baseline_preparation(self):
        src = SCRIPT.read_text(encoding="utf-8-sig")
        vm = (ROOT / "tests/r846_windows_native_rollback.ps1").read_text(encoding="utf-8-sig")
        workflow = CI.read_text(encoding="utf-8-sig")
        self.assertIn("R1048_BASELINE_ONLY_REQUIRES_EXACT_FORWARD_SOURCE", src)
        self.assertLess(src.index("EXACT_681_MANAGED_AND_674_PRIVILEGED_SHA"),
                        src.index("PASS_R1048_EXACT_157_BASELINE_READY_VM_ONLY"))
        self.assertLess(src.index("PASS_R1048_EXACT_157_BASELINE_READY_VM_ONLY"),
                        src.index("EXACT_157_NATIVE_UNINSTALL"))
        for marker in ("-BaselineOnly", "R1048_PINNED_BASELINE_RECEIPT",
                       "R1048_ORIGINAL_SETUP_AND_MANIFEST_RECHECK",
                       "'--baseline-version',$baselineVersion",
                       "R1048_PRIOR_SETUP_RECHECK_BEFORE_REINSTALL",
                       "R1048_RESTORED_680_IMMUTABLE_NATIVE_BYTES",
                       "R1048_PROVIDER_PRESERVED_ON_REINSTALL"):
            self.assertIn(marker, vm)
        self.assertIn("R1048_EXACT_BASELINE_REQUIRES_REVIEWED_FORWARD_VM", vm)
        self.assertIn("-ForwardVersion 1.5.8 -ExactPrivateBaseline", workflow)
        self.assertLess(vm.index("R1048_PINNED_BASELINE_RECEIPT"),
                        vm.index("R955_REAL_HANDOFF_EXIT_ZERO"))
        self.assertLess(vm.index("ONE_UNINSTALLER_REMOVED_REGISTRY"),
                        vm.index("R1048_PRIOR_SETUP_RECHECK_BEFORE_REINSTALL"))

    def test_dispatch_requires_exact_sha_and_uploads_receipt_not_binaries(self):
        workflow = CI.read_text(encoding="utf-8-sig")
        block = workflow.split("  windows-r1044-exact-original-v157-baseline:", 1)[1]
        block = block.split("\n  windows-private-r848-v156-forward:", 1)[0]
        for marker in (
            "inputs.native_exact_157_baseline_sha == github.sha",
            "github.event_name == 'workflow_dispatch'",
            "runs-on: windows-2025", "needs: windows-source",
            "persist-credentials: false", "GH_TOKEN:",
            "actions: read", "R1044_EXACT_ORIGINAL_157_NATIVE_BASELINE_FAILED",
            "DIM_R1044_EXACT_157/R1044_EXACT_157_VM_RESULT.json",
        ):
            self.assertIn(marker, block)
        self.assertNotIn("delivery/DirectInternetMethod", block)
        self.assertNotIn("nativeFullPreimageAccepted: true", block)


if __name__ == "__main__":
    unittest.main()
