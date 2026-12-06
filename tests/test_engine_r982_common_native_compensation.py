"""R982 source guards: genuine hosted Inno restore through the SAME shared broker fixture.

No installed system or native installer is exercised by these local tests.
"""
from pathlib import Path
import subprocess
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
VM=ROOT/"tests/r982_windows_real_native_compensation_vm.py"
R980=ROOT/"tests/r980_windows_real_product_postfailure_vm.ps1"
CI=ROOT/".github/workflows/ci.yml"
ENGINE=ROOT/"installer_engine/universal_install.py"

class R982CommonBrokerNativeScope(unittest.TestCase):
    def test_real_windows_fixture_is_hard_denied_on_unreviewed_host(self):
        result=subprocess.run([sys.executable,str(VM)],
                              cwd=ROOT,capture_output=True,text=True,timeout=8)
        self.assertNotEqual(result.returncode,0)
        self.assertIn("R982_DISPOSABLE_REVIEWED_VM_ONLY",
                      result.stdout+result.stderr)

    def test_r981_common_broker_consumes_real_native_adapter_not_new_installer(self):
        src=VM.read_text("utf-8")
        for s in ("UniversalFixtureInstaller","BrokerReplayFixtureLedger",
                  "execute_broker_bound", "R982_RECOVERY_ASSET_SHA_MISMATCH",
                  "RealInnoVmAdapter","observed_version","def restore(",
                  "restored","R982_REAL_INNO_FAILED_OLD_RESTORED_VIA_COMMON_BROKER",
                  "publisher_authenticated", "native_production_broker_accepted"):
            self.assertIn(s,src)
        self.assertNotIn("shell=True",src)
        self.assertIn("UNIVERSAL_BROKER_NATIVE_FAILURE_AUTO_ABORTED_FIXTURE_ONLY",
                      ENGINE.read_text("utf-8"))

    def test_existing_original_r980_experiment_preserved_and_optin_r982(self):
        src=R980.read_text("utf-8-sig")
        for s in ("param([switch]$CommonBrokerRecovery)",
                  "R982_EXPECTED_SHA", "R982_DISPOSABLE_REVIEWED_VM_ONLY",
                  "tests/r982_windows_real_native_compensation_vm.py",
                  "R982_REAL_NATIVE_BROKER_VM_RESULT.json",
                  "PASS_R982_REAL_PRODUCT_NATIVE_COMPENSATION_VM_ONLY",
                  "if(-not $CommonBrokerRecovery)"):
            self.assertIn(s,src)
        self.assertIn("EXPLICIT_PINNED_OLD_SETUP_REINSTALL",src)
        self.assertIn("PASS_REAL_PRODUCT_INNO_POSTINSTALL_FAILURE_REQUIRES_EXTERNAL_RECOVERY",src)
        self.assertIn("nativeAutomaticRollbackAccepted=$false",src)

    def test_vm_final_exit_condition_accepts_only_matching_mode_success(self):
        source=R980.read_text("utf-8-sig")
        self.assertIn("$expectedStatus=if($CommonBrokerRecovery){", source)
        self.assertIn("'PASS_R982_REAL_PRODUCT_NATIVE_COMPENSATION_VM_ONLY'", source)
        self.assertIn("if($observed.status -cne $expectedStatus){exit 31}", source)
        self.assertIn("if($CommonBrokerRecovery){", source)
        self.assertIn("nativeAutomaticRollbackAccepted=$false", source)

    def test_crash_recovery_is_separate_reviewed_vm_mode(self):
        source=VM.read_text("utf-8")
        workflow=CI.read_text("utf-8")
        for marker in ("R983_CRASH_RECOVERY", "--r983-child",
                       "os._exit(79)", "recover_broker_bound",
                       "R983_CHILD_DID_NOT_EXIT_AT_NATIVE_FAILURE",
                       "R983_PERSISTED_INTENT_DRIFT",
                       "R983_REAL_NATIVE_CHILD_EXIT_RESTORED"):
            self.assertIn(marker,source)
        self.assertIn("native_broker_crash_recovery:",workflow)
        self.assertIn("R983_CRASH_RECOVERY:",workflow)
        self.assertIn("default: false",workflow)

    def test_crash_observation_rejects_wrong_identity_and_bytes(self):
        from tests import r982_windows_real_native_compensation_vm as vm
        from installer_engine.engine import EngineError
        identity = "a" * 64
        cfg = {"new_gui": "B" * 64, "new_service": "C" * 64,
               "failed_setup_sha": "D" * 64}
        observation = {"schema": 1, "intent_sha256": identity,
                       "failed_setup_sha": cfg["failed_setup_sha"],
                       "registered_version": "1.5.7",
                       "gui_sha256": cfg["new_gui"],
                       "service_sha256": cfg["new_service"],
                       "installer_exit_code": 67}
        self.assertEqual(vm._validate_crash_observation(
            observation, identity, cfg), observation)
        for key, wrong in (("intent_sha256", "f"*64),
                           ("failed_setup_sha", "E"*64),
                           ("gui_sha256", "A"*64),
                           ("service_sha256", "A"*64),
                           ("registered_version", "1.5.4"),
                           ("installer_exit_code", 0),
                           ("schema", True)):
            with self.subTest(key=key):
                with self.assertRaisesRegex(EngineError,"R983_CRASH_OBSERVATION_INVALID"):
                    vm._validate_crash_observation(
                        dict(observation, **{key: wrong}), identity, cfg)

    def test_r986_recovery_worker_is_fresh_process_and_bound_to_disk(self):
        source=VM.read_text("utf-8")
        for marker in ("--r986-recover", "def _run_recovery_worker(",
                       "R986_DISPATCH_PIN_MISMATCH", "r986-recovery.json",
                       "R986_RECOVERY_WORKER_REPLAY_DENIED",
                       "R986_FRESH_RECOVERY_PROCESS_CONFIRMED"):
            self.assertIn(marker,source)
        self.assertIn("R986_FRESH_RECOVERY_PROCESS_CONFIRMED",
                      R980.read_text("utf-8-sig"))

    def test_r986_disk_dispatch_pin_and_worker_replay_fail_before_native(self):
        import hashlib
        import json
        import tempfile
        from unittest.mock import patch
        from tests import r982_windows_real_native_compensation_vm as vm
        from installer_engine.engine import EngineError
        with tempfile.TemporaryDirectory() as td:
            qa = Path(td)
            base = qa / "dim-universal-r986"
            base.mkdir()
            policy = b'{}'
            payload = {"platform": "windows-x86_64",
                       "product": "Direct Internet Method", "version": "1.5.7",
                       "scopes": [], "pb": policy.hex(), "rb": "7b7d",
                       "pin": hashlib.sha256(policy).hexdigest(), "intent": {},
                       "sources": {name: [f"bundle-{name}-1.5.7", "a"*64]
                                   for name in ("protected", "user")}}
            raw = json.dumps(payload).encode()
            path = base / "r983-dispatch.json"
            path.write_bytes(raw)
            pin = hashlib.sha256(raw).hexdigest()
            self.assertEqual(vm._read_crash_dispatch(qa, base.name, pin)[0], base)
            path.write_bytes(raw + b" ")
            with self.assertRaisesRegex(EngineError, "R986_DISPATCH_PIN_MISMATCH"):
                vm._read_crash_dispatch(qa, base.name, pin)
            path.write_bytes(raw)
            (base / "r986-recovery.json").write_text("existing", encoding="utf-8")
            with patch.object(vm, "RealInnoVmAdapter") as native:
                with self.assertRaisesRegex(EngineError, "R986_RECOVERY_WORKER_REPLAY_DENIED"):
                    vm._run_recovery_worker(qa, {}, base.name, pin)
                native.assert_not_called()

    def test_r984_opt_in_native_metadata_and_held_media_gate(self):
        source=R980.read_text("utf-8-sig")
        workflow=CI.read_text("utf-8")
        for marker in ("R984_NATIVE_PREIMAGE", "Get-R984NativePreimage",
                       "Compare-R984NativePreimage", "Win32_Service",
                       "Get-Acl -LiteralPath", "sdshow",
                       "[IO.FileShare]::Read",
                       "R984_HELD_OLD_SETUP_WRITE_DENIED",
                       "R984_HELD_OLD_SETUP_SHA_UNCHANGED",
                       "R984_SELECTED_NATIVE_PREIMAGE_EQUAL",
                       "R984_NATIVE_METADATA_OBSERVED_NOT_FULL_PREIMAGE"):
            self.assertIn(marker, source)
        self.assertIn("native_broker_native_preimage:", workflow)
        self.assertIn("R984_NATIVE_PREIMAGE:", workflow)

    def test_r994_os_task_survives_registrar_crash_mode_gated(self):
        vm = VM.read_text("utf-8")
        ps = R980.read_text("utf-8-sig")
        ci = CI.read_text("utf-8")
        for token in ("R994_REGISTRAR_EXIT", "--r994-register-exit",
                      "R994_REGISTRAR_DIED_BEFORE_OS_TRIGGER",
                      "R994_OS_TASK_RECOVERY_AFTER_REGISTRAR_EXIT",
                      "def _run_r994_registrar_exit("):
            self.assertIn(token, vm)
        for token in ("R994_REGISTRAR_EXIT",
                      "R994_REAL_NATIVE_REGISTRAR_EXIT_RECOVERY"):
            self.assertIn(token, ps)
        self.assertIn("native_broker_registrar_exit:", ci)
        self.assertIn("R994_REGISTRAR_EXIT:", ci)
        self.assertNotIn("Start-ScheduledTask", (
            ROOT / "tests/r993_windows_os_scheduled_recovery_vm.ps1"
        ).read_text("utf-8-sig"))

    def test_r993_os_scheduled_native_recovery_requires_exact_vm_mode(self):
        vm=VM.read_text("utf-8")
        ps=R980.read_text("utf-8-sig")
        ci=CI.read_text("utf-8")
        scheduler=(ROOT/"tests/r993_windows_os_scheduled_recovery_vm.ps1")
        self.assertTrue(scheduler.is_file())
        task=scheduler.read_text("utf-8-sig")
        for marker in ("R993_OS_SCHEDULED_RECOVERY", "def _run_os_scheduled_recovery(",
                       "R993_SCHEDULED_OS_RECEIPT_VERIFIED",
                       "R993_OS_TASK_NOT_SAME_AS_OBSERVER"):
            self.assertIn(marker,vm)
        for marker in ("R993_OS_SCHEDULED_RECOVERY",
                       "R993_REAL_NATIVE_OS_SCHEDULED_RECOVERY",
                       "R993_REQUIRES_R992_PROTECTED_MEDIA"):
            self.assertIn(marker,ps)
        for marker in ("Register-ScheduledTask", "New-ScheduledTaskTrigger",
                       "New-ScheduledTaskPrincipal", "S-1-5-18",
                       "R993_TASK_CREATED", "R993_TASK_STATUS",
                       "Unregister-ScheduledTask", "R993_PROTECTED_HARNESS",
                       "R993_FIXED_ACTION_ONLY"):
            self.assertIn(marker,task)
        self.assertNotIn("Start-ScheduledTask",task)
        self.assertIn("native_broker_os_scheduled_recovery:",ci)
        self.assertIn("R993_OS_SCHEDULED_RECOVERY:",ci)

    @unittest.skipUnless(sys.platform == "win32", "PowerShell native identity validator needs Windows")
    def test_r993_windows_actual_powershell_temp_identity_and_negatives(self):
        path = ROOT / "tests/r993_windows_os_scheduled_recovery_vm.ps1"
        command = "$p='" + str(path).replace("'", "''") + "';" + r"""
$ErrorActionPreference='Stop'
$t=$null;$err=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile($p,[ref]$t,[ref]$err)
if($err.Count){throw 'PS_PARSE'}
foreach($name in @('Need','Hex','Assert-R993Identity')){
  $nodes=@($ast.FindAll({param($n)
    $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name
  },$true))
  if($nodes.Count -ne 1){throw ('FUNCTION_'+$name)}
  . ([scriptblock]::Create($nodes[0].Extent.Text))
}
$sha='a'*40
$obj=[pscustomobject]@{
  schema=1;source=$sha;exactForward=$true;dispatchPin='b'*64;scriptSha='c'*64;pythonScriptSha='d'*64;
  workerManifestSha='e'*64;workerFiles=[long]36;
  name='dim-universal-test_ab12';taskName=('DIMR993VM-'+$sha.Substring(0,12));
  ownerSid='S-1-5-21-3414932011-3134797172-3625386099-513';
  ownerName='RUNNER\runneradmin'
}
if(($obj.name -cmatch '^dim-universal-[0-9a-zA-Z-]+$') -or
   !($obj.name -cmatch '^dim-universal-[a-zA-Z0-9_-]+$')){throw 'ROOT_NOT_REPRODUCED'}
Assert-R993Identity $obj
foreach($case in @(
  @('exactForward','true','R1054_EXACT_FORWARD_MODE_SCHEMA'),
  @('workerManifestSha',('z'*64),'R1057_WORKER_BINDING_SCHEMA'),
  @('workerFiles',[long]65,'R1057_WORKER_BINDING_SCHEMA'),
  @('name','dim-universal-test/../bad','R993_TEMP_BASE_NAME_DRIFT'),
  @('name','dim-universal','R993_TEMP_BASE_NAME_DRIFT'),
  @('ownerSid','S-1-5-18','R993_OWNER_SID_DRIFT'),
  @('scriptSha',('z'*64),'R993_SCRIPT_PIN_DRIFT'),
  @('taskName','DIMR993VM-another','R993_TASK_NAME_DRIFT')
)){
  $copy=($obj|ConvertTo-Json -Compress|ConvertFrom-Json)
  $copy.PSObject.Properties[$case[0]].Value=$case[1]
  $denied=$false
  try{Assert-R993Identity $copy}
  catch{$denied=$_.Exception.Message -ceq $case[2]}
  if(!$denied){throw ('NEGATIVE_MISSED_'+$case[0])}
}
'R993_WIN32_TEMPFILE_UNDERSCORE_AND_5_NEGATIVE_PASS'
"""
        result=subprocess.run(["pwsh","-NoProfile","-NonInteractive","-Command",command],
                              cwd=ROOT,capture_output=True,text=True,timeout=15)
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)
        self.assertIn("R993_WIN32_TEMPFILE_UNDERSCORE_AND_5_NEGATIVE_PASS",result.stdout)

    @unittest.skipUnless(sys.platform == "win32", "native task principal normalization needs Windows")
    def test_r993_native_task_sid_normalization_and_exact_action(self):
        path = ROOT / "tests/r993_windows_os_scheduled_recovery_vm.ps1"
        command = "$p='" + str(path).replace("'", "''") + "';" + r"""
$ErrorActionPreference='Stop'
$tok=$null;$errors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile($p,[ref]$tok,[ref]$errors)
if($errors.Count){throw 'R993_SOURCE_PARSE'}
foreach($name in @('Test-R993OwnerPrincipal','Test-R993OwnedAction')){
 $f=@($ast.FindAll({param($n)
   $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name
 },$true))
 if($f.Count -ne 1){throw ('FUNCTION_'+$name)}
 . ([scriptblock]::Create($f[0].Extent.Text))
}
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$owner=$identity.User.Value
$c=[pscustomobject]@{ownerSid=$owner;ownerName=$identity.Name}
$script='C:\VM\DirectInternetMethod\Privileged\UpdateTransactions\R993ProtectedRecoveryHarness.ps1'
$config='C:\VM\DirectInternetMethod\Privileged\UpdateTransactions\R993RecoveryConfig.json'
$execute=Join-Path $PSHOME 'pwsh.exe'
$args='-NoLogo -NoProfile -NonInteractive -File "'+$script+'" -Mode Recover -Config "'+$config+'"'
$task=[pscustomobject]@{
 Principal=[pscustomobject]@{UserId=$owner;LogonType='S4U';RunLevel='Highest'}
 Actions=@([pscustomobject]@{Execute=$execute;Arguments=$args})
 Triggers=@([pscustomobject]@{StartBoundary='2026-11-24T19:20:00'})
}
if(!(Test-R993OwnerPrincipal $owner $c) -or
   !(Test-R993OwnerPrincipal $identity.Name $c) -or
   !(Test-R993OwnedAction $task $c $script $config)){throw 'R993_VALID_NORMALIZED_TASK_REJECTED'}
foreach($field in @('UserId','LogonType','RunLevel')){
 $copy=($task|ConvertTo-Json -Depth 8|ConvertFrom-Json)
 $copy.Principal.$field=if($field -eq 'UserId'){'S-1-5-18'}else{'Invalid'}
 if(Test-R993OwnedAction $copy $c $script $config){throw ('R993_INVALID_'+$field+'_ACCEPTED')}
}
foreach($field in @('Execute','Arguments')){
 $copy=($task|ConvertTo-Json -Depth 8|ConvertFrom-Json)
 $copy.Actions[0].$field='C:\Windows\not-reviewed.exe'
 if(Test-R993OwnedAction $copy $c $script $config){throw ('R993_INVALID_'+$field+'_ACCEPTED')}
}
$copy=($task|ConvertTo-Json -Depth 8|ConvertFrom-Json)
$copy.Triggers=@()
if(Test-R993OwnedAction $copy $c $script $config){throw 'R993_NO_TRIGGER_ACCEPTED'}
'R993_NATIVE_SID_ORIGINAL_OWNER_AND_EXACT_ACTION_PASS'
"""
        result=subprocess.run(["pwsh","-NoProfile","-NonInteractive","-Command",command],
                              cwd=ROOT,capture_output=True,text=True,timeout=15)
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)
        self.assertIn("R993_NATIVE_SID_ORIGINAL_OWNER_AND_EXACT_ACTION_PASS",result.stdout)

    def test_r992_recovery_media_uses_actual_protected_store(self):
        ps = R980.read_text("utf-8-sig")
        vm = VM.read_text("utf-8")
        workflow = CI.read_text("utf-8")
        for marker in ("R992_PROTECTED_RECOVERY_MEDIA", "PrepareProtectedTransactionDirectory",
                       "NativeProtectedUpdateAcl.cs", "Get-R992MediaAcl",
                       "R992_PROTECTED_PRIOR_MEDIA_PIN", "R992_PROTECTED_PRIOR_MEDIA_UNCHANGED",
                       "R992_PROTECTED_MEDIA_SOURCE_RETIRED"):
            self.assertIn(marker, ps)
        self.assertIn('DirectInternetMethod-recovery-1.5.4.exe', vm)
        self.assertIn("R992_PROTECTED_RECOVERY_MEDIA", vm)
        self.assertIn("native_broker_protected_recovery_media:", workflow)
        self.assertIn("R992_PROTECTED_RECOVERY_MEDIA:", workflow)

    def test_r1049_forward_mode_is_pinned_and_reuses_coordinator(self):
        from unittest.mock import patch
        from tests import r982_windows_real_native_compensation_vm as vm
        from installer_engine.engine import EngineError
        import os
        with patch.dict(os.environ, {"R1049_EXACT_PRIVATE_FORWARD": "true"}, clear=True):
            self.assertTrue(vm._exact_forward_mode())
            with patch.dict(os.environ, {"R983_CRASH_RECOVERY": "true"}):
                self.assertTrue(vm._exact_forward_mode())
            with patch.dict(os.environ, {"R992_PROTECTED_RECOVERY_MEDIA":"true"}):
                with self.assertRaisesRegex(EngineError,"R1053_EXACT_PROTECTED_MEDIA_REQUIRES_CRASH"):
                    vm._exact_forward_mode()
                with patch.dict(os.environ, {"R983_CRASH_RECOVERY":"true"}):
                    self.assertTrue(vm._exact_forward_mode())
            with patch.dict(os.environ, {"R984_NATIVE_PREIMAGE": "true"}):
                with self.assertRaisesRegex(EngineError, "R1049_LEGACY_CRASH_MODES"):
                    vm._exact_forward_mode()
            for key in ("R993_OS_SCHEDULED_RECOVERY", "R994_REGISTRAR_EXIT"):
                with patch.dict(os.environ, {key: "true"}):
                    with self.assertRaisesRegex(EngineError, "R1054_EXACT_SCHEDULED_MODE_REQUIRES_PROTECTED_CHAIN"):
                        vm._exact_forward_mode()
            with patch.dict(os.environ, {"R983_CRASH_RECOVERY":"true",
                   "R992_PROTECTED_RECOVERY_MEDIA":"true",
                   "R993_OS_SCHEDULED_RECOVERY":"true",
                   "R994_REGISTRAR_EXIT":"true"}):
                self.assertTrue(vm._exact_forward_mode())
        with patch.dict(os.environ, {"R1049_EXACT_PRIVATE_FORWARD": "bad"}, clear=True):
            with self.assertRaisesRegex(EngineError, "R1049_MODE_INVALID"):
                vm._exact_forward_mode()
        src=VM.read_text("utf-8")
        ps=R980.read_text("utf-8-sig")
        baseline=(ROOT/"tests/r1044_windows_exact_157_preimage_vm.ps1").read_text("utf-8-sig")
        for marker in ("selected_native_preimage_sha256", "owner_data_sha256",
                       "original_uninstaller_pair_sha256", "_remove_failed_forward_vm_install",
                       "R1049_FAILED_TARGET_UNINSTALL_COMMAND_DRIFT", "R1049_FORWARD_RUNTIME_NOT_RETIRED",
                       "-RestorePreparedBaseline", "R1049_SELECTED_NATIVE_RESTORE_RECEIPT",
                       "R1049_RESTORED_680_IMMUTABLE_BYTES",
                       "fixture.broker_bound_install_inputs(adapter.target_version)"):
            self.assertIn(marker,src)
        self.assertIn("-BaselineOnly -RetainOriginalNativePair",ps)
        self.assertIn("R1049_COMMON_COMPENSATION_NATIVE_PREIMAGE_AND_PROVIDER",ps)
        self.assertIn("R1049_JOURNAL_BOUND_BASELINE_RECEIPT",baseline)
        self.assertIn("PASS_R1049_SELECTED_NATIVE_PAIR_RESTORED_VM_ONLY",baseline)
        self.assertIn("native_broker_exact_private_forward:",CI.read_text("utf-8"))
        self.assertNotIn("shutil.rmtree",src.split("def _remove_failed_forward_vm_install",1)[1].split("class RealInnoVmAdapter",1)[0])

    def test_r1049_actual_synthetic_preimage_pair_and_owner_bytes_are_bound(self):
        from unittest.mock import patch
        from tests import r982_windows_real_native_compensation_vm as vm
        from installer_engine.engine import EngineError
        import json
        import tempfile
        with tempfile.TemporaryDirectory(prefix="dim-r1049-preimage-") as tmp:
            root=Path(tmp)
            app=root/"app"
            app.mkdir()
            (app/"app").mkdir()
            priv=root/"priv"
            (priv/"app").mkdir(parents=True)
            a=object.__new__(vm.RealInnoVmAdapter)
            a.exact_forward=True
            a.gui=app/"app"/"gui.exe"
            a.service=priv/"app"/"svc.exe"
            a.baseline_receipt=root/"receipt.json"
            a.old_setup_sha="A"*64
            a.owner_files={"provider":app/"provider.json"}
            escrow=root/"r1045-native-pair"
            escrow.mkdir()
            for p in (a.gui,a.service,a.baseline_receipt,app/"manifest.json",
                      a.owner_files["provider"]):
                p.write_bytes(p.name.encode())
            a.baseline_receipt_pin=vm._sha(a.baseline_receipt)
            a.prior_pair={}
            for name in ("unins000.exe","unins000.dat"):
                (escrow/name).write_bytes(name.encode())
                (app/name).write_bytes(name.encode())
                a.prior_pair[name]=vm._sha(escrow/name)
            with patch.object(vm,"_version",return_value="1.5.7"), patch.object(
                    vm,"PRIVATE_157_MANIFEST_SHA",vm._sha(app/"manifest.json")):
                first=json.loads(a.snapshot())
                self.assertEqual(first["original_uninstaller_pair_sha256"],a.prior_pair)
                self.assertEqual(first["selected_native_preimage_sha256"],a.baseline_receipt_pin)
                a.owner_files["provider"].write_bytes(b"changed")
                self.assertNotEqual(json.loads(a.snapshot())["owner_data_sha256"],first["owner_data_sha256"])
                (app/"unins000.dat").write_bytes(b"drift")
                with self.assertRaisesRegex(EngineError,"R982_RECOVERY_ASSET_SHA_MISMATCH"):
                    a.snapshot()
                (app/"unins000.dat").write_bytes(b"unins000.dat")
                (escrow/"unins000.dat").write_bytes(b"drift")
                with self.assertRaisesRegex(EngineError,"R982_RECOVERY_ASSET_SHA_MISMATCH"):
                    a.snapshot()

    def test_r1049_common_fixture_target_version_is_not_hardcoded(self):
        from tests.test_engine_universal_install import UniversalInstallCrossPlatform
        import json
        case=UniversalInstallCrossPlatform("test_policy_bound_request_survives_real_coordinator_journal")
        case.setUp()
        try:
            plan,pb,pin,rb,intent,sources=case.broker_bound_install_inputs("1.5.8")
            self.assertEqual(plan.version,"1.5.8")
            self.assertEqual(json.loads(pb)["version"],"1.5.8")
            self.assertEqual(json.loads(rb)["version"],"1.5.8")
            self.assertEqual(intent["new"],"1.5.8")
            self.assertEqual(set(sources),{"user","protected"})
        finally:
            case.doCleanups()

    def test_r1050_wait_for_native_pair_retirement_without_mutating_owner_data(self):
        from unittest.mock import patch
        from tests import r982_windows_real_native_compensation_vm as vm
        from installer_engine.engine import EngineError
        import tempfile
        with tempfile.TemporaryDirectory(prefix="dim-r1050-inno-") as tmp:
            app=Path(tmp)
            residual=app/"unins000.exe"
            residual.write_bytes(b"synthetic clone pending self-cleanup")
            owner=app/"owner.txt"
            owner.write_bytes(b"keep")
            real_sleep=vm.time.sleep
            sleeps=[]
            def clone_cleanup(delay):
                sleeps.append(delay)
                if len(sleeps)==1:
                    residual.unlink()
                real_sleep(delay)
            with patch.object(vm,"_version",return_value=None), patch.object(
                    vm.time,"sleep",side_effect=clone_cleanup):
                observation=vm._wait_inno_pair_retired(app,seconds=2,interval=0.01)
            self.assertEqual(observation["observed_residual_members"],["unins000.exe"])
            self.assertGreaterEqual(observation["polls"],3)
            self.assertEqual(observation["consecutive_clean_samples"],2)
            self.assertEqual(owner.read_bytes(),b"keep")
            residual.write_bytes(b"persistent residual")
            with patch.object(vm,"_version",return_value=None):
                with self.assertRaisesRegex(EngineError,"R1050_INNO_NATIVE_SELF_CLEANUP_TIMEOUT"):
                    vm._wait_inno_pair_retired(app,seconds=0.05,interval=0.01)
            self.assertEqual(residual.read_bytes(),b"persistent residual")
            with patch.object(vm,"_version",return_value="1.5.8"):
                with self.assertRaisesRegex(EngineError,"R1050_REGISTRATION_REAPPEARED"):
                    vm._wait_inno_pair_retired(app,seconds=1,interval=0.01)
            residual.unlink()
            (app/"unins000.dat").mkdir()
            with patch.object(vm,"_version",return_value=None):
                with self.assertRaisesRegex(EngineError,"R1050_UNINSTALL_MEMBER_NOT_FILE"):
                    vm._wait_inno_pair_retired(app,seconds=1,interval=0.01)
            self.assertEqual(owner.read_bytes(),b"keep")

    def test_r1051_fresh_worker_binds_only_original_journal_preimage(self):
        import hashlib
        import json
        import tempfile
        from unittest.mock import patch
        from tests import r982_windows_real_native_compensation_vm as vm
        from installer_engine.engine import EngineError
        with tempfile.TemporaryDirectory() as td:
            a = object.__new__(vm.RealInnoVmAdapter)
            a.exact_forward = True
            a.after_failure = {"registered_version":"1.5.8"}
            a.failed_exit = 67
            a.old_version, a.target_version = "1.5.7", "1.5.8"
            a.old_gui_sha, a.old_svc_sha, a.old_setup_sha = "A"*64,"B"*64,"C"*64
            a.baseline_receipt_pin = "D"*64
            a.prior_pair = {"unins000.exe":"E"*64,"unins000.dat":"F"*64}
            owner = Path(td)/"provider.json"
            owner.write_bytes(b"original owner bytes")
            a.owner_files = {"provider":owner}
            a.owner_hashes = {}
            doc = {"schema":1,"version":a.old_version,"gui":a.old_gui_sha,
                   "service":a.old_svc_sha,"old_setup":a.old_setup_sha,
                   "selected_native_preimage_sha256":a.baseline_receipt_pin,
                   "original_uninstaller_pair_sha256":a.prior_pair,
                   "owner_data_sha256":{"provider":vm._sha(owner)}}
            def pack(d):
                raw=json.dumps(d,sort_keys=True,separators=(",",":")).encode()
                return raw, {"old":"1.5.7","new":"1.5.8","operation":"upgrade",
                             "preimage_sha256":hashlib.sha256(raw).hexdigest()}
            raw,intent=pack(doc)
            with patch.object(a,"_verify_prior_pair_assets") as pair, patch.object(
                    a,"_verify_failed_forward_pins") as target:
                with self.assertRaisesRegex(EngineError,"R1051_RECOVERY_PREIMAGE_BIND_DENIED"):
                    a.bind_recovery_preimage(raw+b" ",intent)
                wrong,wrong_intent=pack(dict(doc,version="1.5.8"))
                with self.assertRaisesRegex(EngineError,"R1051_RECOVERY_PREIMAGE_IDENTITY_DRIFT"):
                    a.bind_recovery_preimage(wrong,wrong_intent)
                wrong,wrong_intent=pack(dict(doc,selected_native_preimage_sha256="0"*64))
                with self.assertRaisesRegex(EngineError,"R1051_RECOVERY_PREIMAGE_IDENTITY_DRIFT"):
                    a.bind_recovery_preimage(wrong,wrong_intent)
                pair.assert_not_called()
                target.assert_not_called()
                owner.write_bytes(b"changed by failed target")
                with self.assertRaisesRegex(EngineError,"R1051_RECOVERY_OWNER_DATA_DRIFT"):
                    a.bind_recovery_preimage(raw,intent)
                self.assertEqual(a.owner_hashes,{})
                owner.write_bytes(b"original owner bytes")
                a.bind_recovery_preimage(raw,intent)
                self.assertEqual(a.owner_hashes,doc["owner_data_sha256"])
                with self.assertRaisesRegex(EngineError,"R1051_RECOVERY_PREIMAGE_BIND_DENIED"):
                    a.bind_recovery_preimage(raw,intent)

    def test_r1051_crash_dispatch_observation_use_exact_target(self):
        import hashlib
        import json
        import os
        import tempfile
        from unittest.mock import patch
        from tests import r982_windows_real_native_compensation_vm as vm
        from installer_engine.engine import EngineError
        cfg={"new_gui":"B"*64,"new_service":"C"*64,"failed_setup_sha":"D"*64}
        observation={"schema":1,"intent_sha256":"a"*64,"failed_setup_sha":cfg["failed_setup_sha"],
                     "registered_version":"1.5.8","gui_sha256":cfg["new_gui"],
                     "service_sha256":cfg["new_service"],"installer_exit_code":67}
        self.assertEqual(vm._validate_crash_observation(observation,"a"*64,cfg,"1.5.8"),observation)
        with self.assertRaisesRegex(EngineError,"R983_CRASH_OBSERVATION_INVALID"):
            vm._validate_crash_observation(observation,"a"*64,cfg)
        with tempfile.TemporaryDirectory() as td, patch.dict(os.environ,
                {"R1049_EXACT_PRIVATE_FORWARD":"true","R983_CRASH_RECOVERY":"true"},clear=True):
            qa=Path(td)
            base=qa/"dim-universal-r1051"
            base.mkdir()
            policy=b"{}"
            payload={"platform":"windows-x86_64","product":"Direct Internet Method","version":"1.5.8",
                     "scopes":[],"pb":policy.hex(),"rb":"7b7d","pin":hashlib.sha256(policy).hexdigest(),
                     "intent":{},"sources":{name:[f"bundle-{name}-1.5.8","a"*64]
                                          for name in ("protected","user")}}
            path=base/"r983-dispatch.json"
            path.write_text(json.dumps(payload),encoding="utf-8")
            self.assertEqual(vm._read_crash_dispatch(qa,base.name)[1].version,"1.5.8")
            payload["sources"]["user"][0]="bundle-user-1.5.7"
            path.write_text(json.dumps(payload),encoding="utf-8")
            with self.assertRaisesRegex(EngineError,"R983_CHILD_SOURCE_NAME_DRIFT"):
                vm._read_crash_dispatch(qa,base.name)
        src=VM.read_text("utf-8")
        self.assertLess(src.index("recovery.bind_recovery_preimage("),
                        src.index("result = reopened.recover_broker_bound"))
        self.assertIn("R1051_PARENT_RESTORED_PREIMAGE_DRIFT",src)
        self.assertIn("R1051_EXACT_FORWARD_PROCESS_RECOVERY",R980.read_text("utf-8-sig"))

    def test_r1053_exact_protected_media_reuses_existing_policy_and_hold(self):
        src=VM.read_text("utf-8")
        ps=R980.read_text("utf-8-sig")
        self.assertIn("DirectInternetMethod-recovery-1.5.7.exe",src)
        self.assertIn("R1053_UNPROTECTED_PRIOR_MEDIA_REAPPEARED",src)
        self.assertIn("DirectInternetMethod-recovery-1.5.7.exe",ps)
        self.assertIn("154317211",ps)
        self.assertIn("if($r984Mode -or $r992Mode)",ps)
        self.assertIn("R984_HELD_OLD_SETUP_WRITE_DENIED",ps)
        self.assertIn("r1053ExactPriorProtectedMediaHeld",ps)
        self.assertIn("R992_PROTECTED_PRIOR_MEDIA_UNCHANGED",ps)
        self.assertIn("R992_OWNED_PRIOR_MEDIA_RETIRED",ps)
        self.assertLess(ps.index("R992_PROTECTED_PRIOR_MEDIA_PIN"),
                        ps.index("R992_PROTECTED_MEDIA_SOURCE_RETIRED"))

    def test_r1054_exact_forward_scheduler_reuses_bound_offline_mode(self):
        vm=VM.read_text("utf-8")
        ps=R980.read_text("utf-8-sig")
        task=(ROOT/"tests/r993_windows_os_scheduled_recovery_vm.ps1").read_text("utf-8-sig")
        for marker in ('"exactForward": exact_forward',
                       'record.get("exactForward") is _exact_forward_mode()',
                       'r1054_exact_forward_os_scheduled_recovery',
                       'R1054_EXACT_SCHEDULED_MODE_REQUIRES_PROTECTED_CHAIN'):
            self.assertIn(marker,vm)
        for marker in ("R1054_EXACT_FORWARD_MODE_SCHEMA","R1054_REGISTRATION_MODE_DRIFT",
                       "R1054_REVIEWED_FORWARD_S4U_ONLY","R1054_REGISTERED_ACTION_REQUIRED",
                       "$env:R951_EXPECTED_SHA=[string]$c.source",
                       "$env:R1049_EXACT_PRIVATE_FORWARD=if($c.exactForward)",
                       "$env:R984_NATIVE_PREIMAGE=if($c.exactForward)",
                       "SetEnvironmentVariable('GH_TOKEN',$null,'Process')"):
            self.assertIn(marker,task)
        self.assertIn("R1054_EXACT_FORWARD_OS_SCHEDULED_RECOVERY",ps)
        self.assertNotIn("Start-ScheduledTask",task)

    def test_r1055_protected_transaction_path_and_scope(self):
        import os
        import tempfile
        from unittest.mock import patch
        from tests import r982_windows_real_native_compensation_vm as vm
        from installer_engine.engine import EngineError
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve()
            qa=root/"qa"
            qa.mkdir()
            store=root/"DirectInternetMethod"/"Privileged"/"UpdateTransactions"
            store.mkdir(parents=True)
            name="dim-universal-test_1"
            (store/name).mkdir()
            (qa/name).mkdir()
            with patch.dict(os.environ, {"ProgramFiles":str(root),
                    "R1049_EXACT_PRIVATE_FORWARD":"true",
                    "R983_CRASH_RECOVERY":"true",
                    "R992_PROTECTED_RECOVERY_MEDIA":"true",
                    "R993_OS_SCHEDULED_RECOVERY":"true"},clear=True):
                self.assertEqual(vm._crash_base(qa,name),store/name)
                with self.assertRaisesRegex(EngineError,"R983_CHILD_BASE_INVALID"):
                    vm._crash_base(qa,"dim-universal-../wrong")
                with self.assertRaisesRegex(EngineError,"R1055_PROTECTED_JOURNAL_SCOPE"):
                    vm._verify_protected_transaction_tree(qa,qa/name)
                with patch.dict(os.environ,{"R993_OS_SCHEDULED_RECOVERY":"false"}):
                    self.assertEqual(vm._crash_base(qa,name),qa/name)
        ps=R980.read_text("utf-8-sig")
        self.assertIn('NativeProtectedUpdateAcl.IsProtectedExistingDirectory(node)',ps)
        self.assertIn('NativeProtectedUpdateAcl.IsProtectedExistingFile(node)',ps)
        self.assertIn("R1055_PROTECTED_JOURNAL_NODE_COUNT",ps)

    def test_r1056_protected_preimage_path_rejects_reappearing_source(self):
        import os
        import tempfile
        from unittest.mock import patch
        from tests import r982_windows_real_native_compensation_vm as vm
        from installer_engine.engine import EngineError
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve()
            qa=root/"qa"
            qa.mkdir()
            original=root/"DIM_R1044_EXACT_157"
            original.mkdir()
            protected=root/"DirectInternetMethod"/"Privileged"/"UpdateTransactions"/"dim-universal-native-preimage"
            protected.mkdir(parents=True)
            with patch.dict(os.environ, {"ProgramFiles":str(root),
                    "R1049_EXACT_PRIVATE_FORWARD":"true",
                    "R983_CRASH_RECOVERY":"true",
                    "R992_PROTECTED_RECOVERY_MEDIA":"true",
                    "R993_OS_SCHEDULED_RECOVERY":"true"},clear=True):
                self.assertEqual(vm._baseline_preimage_root(qa),protected)
                receipt=original/"R1044_EXACT_157_VM_RESULT.json"
                receipt.write_bytes(b"unexpected duplicate")
                with self.assertRaisesRegex(EngineError,"R1056_UNPROTECTED_PREIMAGE_REAPPEARED"):
                    vm._baseline_preimage_root(qa)
                receipt.unlink()
                (original/"r1045-native-pair").mkdir()
                with self.assertRaisesRegex(EngineError,"R1056_UNPROTECTED_PREIMAGE_REAPPEARED"):
                    vm._baseline_preimage_root(qa)
                with patch.dict(os.environ,{"R993_OS_SCHEDULED_RECOVERY":"false"}):
                    self.assertEqual(vm._baseline_preimage_root(qa),original)
        ps=R980.read_text("utf-8-sig")
        self.assertIn("R1056_PROTECTED_PREIMAGE_TREE",ps)
        self.assertIn("R1056_HELD_PREIMAGE_WRITE_DENIED",ps)
        self.assertIn("R1056_PREIMAGE_SHA_ACL_UNCHANGED",ps)
        self.assertIn("R1056_OWNED_PREIMAGE_RETIRED",ps)

    def test_r1057_actual_bounded_stage_and_isolated_imports(self):
        import hashlib
        import json
        import os
        import shutil
        import tempfile
        from unittest.mock import patch
        from tests import r982_windows_real_native_compensation_vm as vm
        from installer_engine.engine import EngineError
        with tempfile.TemporaryDirectory(prefix="dim-r1057-test-") as td:
            root=Path(td).resolve()
            repo=root/"repo"
            repo.mkdir()
            names=[p.relative_to(ROOT).as_posix()
                   for p in (ROOT/"installer_engine").glob("*.py")]
            for name in (*names,*vm.WORKER_TESTS):
                dst=repo/name
                dst.parent.mkdir(exist_ok=True,parents=True)
                shutil.copyfile(ROOT/name,dst)
            def git(*args):
                return subprocess.check_output(["git","-C",str(repo),*args],
                                               stderr=subprocess.STDOUT)
            git("init","-q")
            git("add","--","installer_engine","tests")
            git("-c","user.name=DIM QA","-c","user.email=qa@example.invalid",
                "-c","commit.gpgsign=false","commit","-qm","isolated synthetic fixture")
            source=git("rev-parse","HEAD").decode().strip()
            qa=root/"DIM_R980_REAL_POSTFAIL"
            qa.mkdir()
            store=root/"store"
            store.mkdir()
            build=root/"DIM_FORWARD_ENGINE_NATIVE"
            build.mkdir()
            (build/"BUILD_FORWARD.json").write_text("{}",encoding="utf-8")
            (qa/"R982_RECOVERY_INPUTS.json").write_text("{}",encoding="utf-8")
            probe=qa/"R992AclProbe"/"bin"/"Release"/"net10.0-windows"
            probe.mkdir(parents=True)
            for name in vm.WORKER_PROBE:
                (probe/Path(name).name).write_bytes(b"synthetic probe file")
            with patch.object(vm,"_protected_journal_mode",return_value=True), patch.object(
                    vm,"_transaction_parent",return_value=store), patch.object(
                    vm,"_verify_protected_transaction_tree",
                    side_effect=lambda qa,base:1+sum(1 for _ in base.rglob("*"))):
                with self.assertRaisesRegex(EngineError,"R1057_ACCEPTED_BUILD_OR_INPUT_DRIFT"):
                    vm._stage_worker_bundle(repo,qa,source,{"different":True},{})
                self.assertFalse((store/vm.WORKER_LEAF).exists())
                staged,pin,count=vm._stage_worker_bundle(repo,qa,source,{},{})
                self.assertEqual(staged,store/vm.WORKER_LEAF)
                self.assertEqual(count,len(names)+len(vm.WORKER_TESTS)+5)
                files=vm._verify_worker_bundle(staged,source,pin)
                self.assertEqual(len(files),count)
                poison=root/"poison"
                poison.mkdir()
                (poison/"installer_engine.py").write_text("raise RuntimeError('wrong import')")
                env=dict(os.environ,PYTHONPATH=str(poison))
                code=("import runpy,sys,pathlib; "
                      "runpy.run_path(sys.argv[1]); "
                      "p=pathlib.Path(sys.argv[1]).resolve().parents[1]; "
                      "assert pathlib.Path(sys.modules['installer_engine.engine'].__file__).resolve().is_relative_to(p); "
                      "assert pathlib.Path(sys.modules['tests.test_engine_universal_install'].__file__).resolve().is_relative_to(p); "
                      "assert sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode; "
                      "print('R1057_ISOLATED_IMPORTS_PASS')")
                result=subprocess.run([sys.executable,"-I","-S","-B","-c",code,
                                       str(staged/vm.WORKER_SCRIPT)],cwd=poison,env=env,
                                      capture_output=True,text=True,timeout=20)
                self.assertEqual(result.returncode,0,result.stdout+result.stderr)
                self.assertIn("R1057_ISOLATED_IMPORTS_PASS",result.stdout)
                if sys.platform=="win32":
                    harness=ROOT/"tests/r993_windows_os_scheduled_recovery_vm.ps1"
                    ps=r"""
$ErrorActionPreference='Stop'
$t=$null;$e=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile($env:R1057_HARNESS,[ref]$t,[ref]$e)
if($e.Count){throw 'PS_PARSE'}
foreach($n in @('Need','Hex','Verify-R1057WorkerBundle')){
 $f=@($ast.FindAll({param($x)
  $x -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -eq $n
 },$true))
 if($f.Count -ne 1){throw ('MISSING_'+$n)}
 . ([scriptblock]::Create($f[0].Extent.Text))
}
$c=$env:R1057_TEST_CONFIG|ConvertFrom-Json
Verify-R1057WorkerBundle $env:R1057_STAGE $c
$target=Join-Path $env:R1057_STAGE 'inputs/BUILD_FORWARD.json'
$raw=[IO.File]::ReadAllBytes($target)
try{
 [IO.File]::WriteAllText($target,'tampered')
 $denied=$false
 try{Verify-R1057WorkerBundle $env:R1057_STAGE $c}catch{$denied=$_.Exception.Message -ceq 'R1057_WORKER_FILE_PIN'}
 if(!$denied){throw 'R1057_TAMPER_ACCEPTED'}
}finally{[IO.File]::WriteAllBytes($target,$raw)}
'R1057_ACTUAL_POWERSHELL_MANIFEST_POSITIVE_NEGATIVE_PASS'
"""
                    config={"source":source,"workerManifestSha":pin,"workerFiles":count,
                            "pythonScriptSha":files[vm.WORKER_SCRIPT].lower(),
                            "scriptSha":files[vm.WORKER_TESTS[-1]].lower()}
                    env.update(R1057_HARNESS=str(harness),R1057_STAGE=str(staged),
                               R1057_TEST_CONFIG=json.dumps(config))
                    result=subprocess.run(["pwsh","-NoProfile","-NonInteractive","-Command",ps],
                                          env=env,capture_output=True,text=True,timeout=30)
                    self.assertEqual(result.returncode,0,result.stdout+result.stderr)
                    self.assertIn("R1057_ACTUAL_POWERSHELL_MANIFEST_POSITIVE_NEGATIVE_PASS",result.stdout)
                extra=staged/"tests"/"extra.py"
                extra.write_bytes(b"unexpected")
                with self.assertRaisesRegex(EngineError,"R1057_WORKER_UNEXPECTED_MEMBER"):
                    vm._verify_worker_bundle(staged,source,pin)
                extra.unlink()
                target=staged/vm.WORKER_INPUTS[0]
                original=target.read_bytes()
                target.write_bytes(b"tamper")
                with self.assertRaisesRegex(EngineError,"R982_RECOVERY_ASSET_SHA_MISMATCH"):
                    vm._verify_worker_bundle(staged,source,pin)
                target.write_bytes(original)
                with self.assertRaisesRegex(EngineError,"R1057_WORKER_MANIFEST_PIN"):
                    vm._verify_worker_bundle(staged,source,"0"*64)
                vm._retire_worker_bundle(staged,source,pin)
                self.assertFalse(staged.exists())
                (repo/vm.WORKER_SCRIPT).write_bytes(b"working tree drift")
                with self.assertRaisesRegex(EngineError,"R1057_WORKER_SOURCE_DRIFT"):
                    vm._stage_worker_bundle(repo,qa,source,{},{})
                self.assertFalse(staged.exists())

    def test_explicit_hosted_exact_source_dispatch_only(self):
        s=CI.read_text("utf-8")
        self.assertIn("native_broker_recovery_candidate_sha:",s)
        block=s.split("  windows-r982-common-broker-native-compensation:",1)[1].split(
            "  windows-private-r848-v156-forward:",1)[0]
        for required in ("runs-on: windows-2025",
                        "github.event_name == 'workflow_dispatch'",
                        "github.repository == 'GOD13emad/DirectInternetMethod'",
                        "inputs.native_broker_recovery_candidate_sha == github.sha",
                        "R982_EXPECTED_SHA:",
                        "R980_EXPECTED_SHA:",
                        "tests/r980_windows_real_product_postfailure_vm.ps1 -CommonBrokerRecovery",
                        "actions/upload-artifact@"):
            self.assertIn(required,block)
        self.assertNotIn("gh release",block)

if __name__=="__main__":
    unittest.main()
