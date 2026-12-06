"""R1039: one native Inno version preflight, shared via include, before mutations.

No DIM installer, real AppId, SCM, registry or owner files are executed/changed.
When available, only compile a disposable synthetic Inno setup to prove the
PascalScript/include actually compiles on a native Windows compiler.
"""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
ISS = ROOT / "windows/installer/DirectInternetMethod.iss"
INCLUDE = ROOT / "windows/installer/VersionGuard.inc"


class NativeWindowsMonotonicGuard(unittest.TestCase):
    def test_one_reused_guard_not_a_host_specific_patch(self):
        source = ISS.read_bytes().decode("utf-8-sig")
        guard = INCLUDE.read_text(encoding="utf-8")
        self.assertIn('#include "VersionGuard.inc"', source)
        self.assertEqual(source.count("DIMMonotonicVersionGuard("), 1)
        self.assertEqual(guard.count("function DIMMonotonicVersionGuard("), 1)
        self.assertIn("Key := DIMInstallRegKey;", source)
        self.assertIn("DIMInstallRegKey = 'SOFTWARE", source)
        self.assertNotIn("DirectInternetMethodSvc", guard)
        self.assertNotIn("Exec(", guard)

    def test_preflight_happens_before_native_stop_or_files(self):
        script = ISS.read_bytes().decode("utf-8-sig")
        prepare = script.split(
            "function PrepareToInstall(var NeedsRestart: Boolean): String;", 1
        )[1].split("procedure CompletePendingDirectUpdate", 1)[0]
        self.assertLess(prepare.index("DIMMonotonicVersionGuard("),
                        prepare.index("StopCtrldServiceIfOwned();"))
        self.assertLess(prepare.index("DIMMonotonicVersionGuard("),
                        prepare.index("StopServiceIfPresent();"))
        self.assertIn("if Result <> '' then", prepare)

    def test_ambiguous_equal_downgrade_and_malformed_are_refused(self):
        guard = INCLUDE.read_text(encoding="utf-8")
        for marker in (
            "if RegKeyExists(HKCU, Key)",
            "if not RegKeyExists(HKLM, Key)",
            "if RegKeyExists(HKEY_LOCAL_MACHINE_32, Key)",
            "if not RegQueryStringValue(HKLM, Key, 'DisplayVersion', Previous)",
            "if (not DIMVersionSyntaxSafe(Previous))",
            "if (not DIMVersionSyntaxSafe(Target))",
            "DotCount > 3",
            "StrToVersion(Previous, OldPacked)",
            "StrToVersion(Target, NewPacked)",
            "ComparePackedVersion(OldPacked, NewPacked) < 0",
            "if not DIMVersionStrictlyNewer(Previous, Target)",
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, guard)

    def test_genuine_inno_compiler_compiles_same_guard_disposable_fixture(self):
        if os.name != "nt":
            self.skipTest("Inno compiler is Windows only")
        candidates = [
            Path(os.environ.get("LOCALAPPDATA", ""))
            / "Programs/Inno Setup 6/ISCC.exe",
            Path("C:/Program Files (x86)/Inno Setup 6/ISCC.exe"),
            Path("C:/Program Files/Inno Setup 6/ISCC.exe"),
        ]
        compiler = next((p for p in candidates if p.is_file()), None)
        if compiler is None:
            self.skipTest("No genuine Inno compiler available")
        with tempfile.TemporaryDirectory(prefix="dim-r1039-inno-compiler-") as owned:
            temporary = Path(owned)
            shutil.copyfile(INCLUDE, temporary / "VersionGuard.inc")
            script = temporary / "SyntheticMonotonicGuard.iss"
            script.write_text(
                """[Setup]
AppId={{52575243-30A9-4323-BA17-3EAC68D902A1}
AppName=R1039 Synthetic Monotonic Guard
AppVersion=1.5.8
PrivilegesRequired=lowest
CreateAppDir=no
Uninstallable=no
OutputDir=.
OutputBaseFilename=R1039-SYNTHETIC-NEVER-RUN
DisableProgramGroupPage=yes
[Code]
#include "VersionGuard.inc"
function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := DIMMonotonicVersionGuard(
    'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{52575243-30A9-4323-BA17-3EAC68D902A1}_is1',
    '1.5.8');
end;
""", encoding="utf-8")
            process = subprocess.run(
                [str(compiler), "/Qp", str(script)],
                cwd=temporary, text=True, capture_output=True,
                timeout=60, check=False,
            )
            self.assertEqual(process.returncode, 0,
                             (process.stdout + process.stderr)[-3500:])
            self.assertTrue(
                (temporary / "R1039-SYNTHETIC-NEVER-RUN.exe").is_file()
            )


    def test_entire_real_production_pascal_compiles_using_synthetic_setup(self):
        if os.name != "nt":
            self.skipTest("Inno compiler is Windows only")
        compiler = next((p for p in (
            Path(os.environ.get("LOCALAPPDATA", ""))
            / "Programs/Inno Setup 6/ISCC.exe",
            Path("C:/Program Files (x86)/Inno Setup 6/ISCC.exe"),
            Path("C:/Program Files/Inno Setup 6/ISCC.exe"),
        ) if p.is_file()), None)
        if compiler is None:
            self.skipTest("No genuine Inno compiler available")
        source = ISS.read_bytes().decode("utf-8-sig")
        self.assertEqual(source.count("[Code]"), 1)
        real_code = source.split("[Code]", 1)[1]
        header = (
            '#define MyAppVersion "1.5.8"\n'
            '[Setup]\n'
            'AppId={{59D95C56-1BE4-4139-8E9C-DF8B346A1B24}\n'
            'AppName=R1039 Source Code Compile Only\n'
            'AppVersion=1.5.8\n'
            'PrivilegesRequired=lowest\n'
            'CreateAppDir=no\n'
            'Uninstallable=no\n'
            'OutputDir=.\n'
            'OutputBaseFilename=R1039-PRODUCTION-CODE-COMPILE-ONLY\n'
            '[Code]\n'
        )
        with tempfile.TemporaryDirectory(prefix="dim-r1039-prod-code-") as owned:
            temporary = Path(owned)
            shutil.copyfile(INCLUDE, temporary / "VersionGuard.inc")
            script = temporary / "ProductionCodeOnly.iss"
            script.write_text(header + real_code, encoding="utf-8")
            process = subprocess.run(
                [str(compiler), "/Qp", str(script)], cwd=temporary,
                text=True, capture_output=True, timeout=60, check=False,
            )
            self.assertEqual(process.returncode, 0,
                             (process.stdout + process.stderr)[-3500:])
            self.assertTrue((temporary /
                "R1039-PRODUCTION-CODE-COMPILE-ONLY.exe").is_file())


    def test_native_inno_runtime_numeric_decisions_abort_before_any_install(self):
        if os.name != "nt":
            self.skipTest("Native Inno runtime is Windows only")
        compiler = next((p for p in (
            Path(os.environ.get("LOCALAPPDATA", ""))
            / "Programs/Inno Setup 6/ISCC.exe",
            Path("C:/Program Files (x86)/Inno Setup 6/ISCC.exe"),
            Path("C:/Program Files/Inno Setup 6/ISCC.exe"),
        ) if p.is_file()), None)
        if compiler is None:
            self.skipTest("No genuine Inno compiler available")
        with tempfile.TemporaryDirectory(prefix="dim-r1039-inno-runtime-") as owned:
            temporary = Path(owned)
            shutil.copyfile(INCLUDE, temporary / "VersionGuard.inc")
            marker = temporary / "synthetic-only-receipt.txt"
            receipt = str(marker).replace("'", "''")
            # This fixture has NO [Files], no uninstaller or admin rights,
            # and ALWAYS returns False in InitializeSetup before installation.
            script = '''[Setup]
AppId={{6287A020-AF66-430A-993A-0C61F5597C99}
AppName=R1039 No-Install Numeric Guard
AppVersion=1.5.8
PrivilegesRequired=lowest
CreateAppDir=no
Uninstallable=no
OutputDir=.
OutputBaseFilename=R1039-NO-INSTALL-GUARD-RUNTIME
DisableProgramGroupPage=yes
[Code]
#include "VersionGuard.inc"
function InitializeSetup(): Boolean;
var
  Accepted: Boolean;
begin
  Accepted :=
    DIMVersionStrictlyNewer('1.5.7', '1.5.8') and
    DIMVersionStrictlyNewer('1.5.9', '1.5.10') and
    DIMVersionStrictlyNewer('1.5.7', '1.5.7.1') and
    (not DIMVersionStrictlyNewer('1.5.7', '1.5.7')) and
    (not DIMVersionStrictlyNewer('1.5.7', '1.5.7.0')) and
    (not DIMVersionStrictlyNewer('1.5.8', '1.5.7')) and
    (not DIMVersionStrictlyNewer('1.5..7', '1.5.8')) and
    (not DIMVersionStrictlyNewer('1.5.7.0.8', '1.5.8')) and
    (not DIMVersionStrictlyNewer('1.5.7-alpha', '1.5.8')) and
    (not DIMVersionStrictlyNewer('', '1.5.8')) and
    (not DIMVersionStrictlyNewer('1.5.65536', '1.5.8'));
  if Accepted then
    SaveStringToFile('RECEIPT_PATH',
      'PASS_R1039_NATIVE_INNO_RUNTIME_NUMERIC_GUARD', False);
  Result := False;
end;
'''.replace('RECEIPT_PATH', receipt)
            source = temporary / "NativeInnoGuardOnly.iss"
            source.write_text(script, encoding="utf-8")
            compile_result = subprocess.run(
                [str(compiler), "/Qp", str(source)], cwd=temporary,
                text=True, capture_output=True, timeout=60, check=False,
            )
            self.assertEqual(compile_result.returncode, 0,
                             (compile_result.stdout + compile_result.stderr)[-3000:])
            executable = temporary / "R1039-NO-INSTALL-GUARD-RUNTIME.exe"
            self.assertTrue(executable.is_file())
            run = subprocess.run(
                [str(executable), "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART"],
                cwd=temporary, text=True, capture_output=True,
                timeout=20, check=False,
            )
            self.assertEqual(run.returncode, 1, "Synthetic setup must abort")
            self.assertTrue(marker.is_file(), "Native comparator receipt missing")
            self.assertEqual(marker.read_text(encoding="utf-8"),
                             "PASS_R1039_NATIVE_INNO_RUNTIME_NUMERIC_GUARD")



    def test_native_inno_runtime_hkcu_registry_ambiguity_fails_closed(self):
        # Exactly one fresh synthetic current-user uninstall key, never the DIM AppId.
        # Setup always aborts in InitializeSetup without installing anything.
        if os.name != "nt":
            self.skipTest("Requires Windows native Inno and Winreg")
        import uuid
        import winreg
        compiler = next((p for p in (
            Path(os.environ.get("LOCALAPPDATA", ""))
            / "Programs/Inno Setup 6/ISCC.exe",
            Path("C:/Program Files (x86)/Inno Setup 6/ISCC.exe"),
            Path("C:/Program Files/Inno Setup 6/ISCC.exe"),
        ) if p.is_file()), None)
        if compiler is None:
            self.skipTest("Genuine Inno compiler unavailable")
        guid = str(uuid.uuid4()).upper()
        subkey = (r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
                  + "\\" + "{" + guid + "}_is1")
        with self.assertRaises(FileNotFoundError):
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey):
                pass
        with tempfile.TemporaryDirectory(prefix="dim-r1040-hkcu-native-") as owned:
            temporary = Path(owned)
            shutil.copyfile(INCLUDE, temporary / "VersionGuard.inc")
            marker = temporary / "readback.txt"
            receipt = str(marker).replace("'", "''")
            script = r'''[Setup]
AppId=@@APPID@@
AppName=R1040 Synthetic HKCU Registry Guard
AppVersion=1.5.8
PrivilegesRequired=lowest
CreateAppDir=no
Uninstallable=no
OutputDir=.
OutputBaseFilename=R1040-NO-INSTALL-HKCU-REGISTRY
DisableProgramGroupPage=yes
[Code]
#include "VersionGuard.inc"
function InitializeSetup(): Boolean;
var Decision: String;
begin
  Decision := DIMMonotonicVersionGuard('@@SUBKEY@@', '1.5.8');
  if Decision = '' then
    SaveStringToFile('@@RECEIPT@@', 'FRESH_VERSION_PREFLIGHT_ONLY', False)
  else if Pos('per-user DIM registration', Decision) > 0 then
    SaveStringToFile('@@RECEIPT@@', 'HKCU_AMBIGUITY_DENIED', False);
  Result := False;
end;
'''.replace('@@APPID@@', '{{' + guid + '}').replace('@@SUBKEY@@', subkey).replace('@@RECEIPT@@', receipt)
            source = temporary / "NativeHKCURegistry.iss"
            source.write_text(script, encoding="utf-8")
            build = subprocess.run([str(compiler), "/Qp", str(source)],
                                   cwd=temporary, text=True, capture_output=True,
                                   timeout=60, check=False)
            self.assertEqual(build.returncode, 0,
                             (build.stdout + build.stderr)[-3000:])
            executable = temporary / "R1040-NO-INSTALL-HKCU-REGISTRY.exe"
            self.assertTrue(executable.is_file())
            def run_once() -> str:
                outcome = subprocess.run(
                    [str(executable), "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART"],
                    cwd=temporary, text=True, capture_output=True,
                    timeout=20, check=False)
                self.assertEqual(outcome.returncode, 1,
                                 "A synthetic executable must not enter setup")
                self.assertTrue(marker.is_file())
                return marker.read_text(encoding="utf-8")
            self.assertEqual(run_once(), "FRESH_VERSION_PREFLIGHT_ONLY")
            # Even an error during synthetic value creation must retire the key.
            created = False
            try:
                with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, subkey) as key:
                    created = True
                    winreg.SetValueEx(key, "DisplayVersion", 0, winreg.REG_SZ, "1.5.7")
                self.assertEqual(run_once(), "HKCU_AMBIGUITY_DENIED")
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey) as key:
                    self.assertEqual(winreg.QueryValueEx(key, "DisplayVersion")[0],
                                     "1.5.7")
            finally:
                if created:
                    winreg.DeleteKey(winreg.HKEY_CURRENT_USER, subkey)
            with self.assertRaises(FileNotFoundError):
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey):
                    pass


if __name__ == "__main__":
    unittest.main()
