"""R1041: native Inno SetupMutex serializes *PrepareToInstall*, not early InitializeSetup.

The reusable product-native Inno adapter is checked against genuine Inno
compiler/runtime, not a bespoke host-side mutex. Test executes disposable
synthetic installers that always abort before [Files] or registration.
"""
from __future__ import annotations

import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
import uuid

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "windows" / "installer" / "DirectInternetMethod.iss"
MUTEX = (
    "DirectInternetMethodNativeSetup_B5388E8B_9AF3_41F4_87E2_01C9601A36CB"
)


def _compiler() -> Path | None:
    if os.name != "nt":
        return None
    return next((p for p in (
        Path(os.environ.get("LOCALAPPDATA", "")) /
        "Programs/Inno Setup 6/ISCC.exe",
        Path("C:/Program Files (x86)/Inno Setup 6/ISCC.exe"),
        Path("C:/Program Files/Inno Setup 6/ISCC.exe"),
    ) if p.is_file()), None)


class NativeInnoSetupMutex(unittest.TestCase):
    def test_one_fixed_cross_session_mutex_before_any_preinstall_callback(self):
        src = SCRIPT.read_text(encoding="utf-8-sig")
        self.assertIn("[Setup]", src)
        self.assertEqual(src.count("SetupMutex="), 1)
        self.assertIn("SetupMutex=" + MUTEX + ",Global\\" + MUTEX, src)
        self.assertLess(src.index("SetupMutex="),
                        src.index("function PrepareToInstall("))
        # This is only Inno-Setup serialization. The OS-owned broker lock
        # and its publisher/identity policy remain an independent HOLD.
        self.assertNotIn("AppMutex=", src)

    def test_genuine_inno_runtime_serializes_preinstall_native_stop_boundary(self):
        compiler = _compiler()
        if compiler is None:
            self.skipTest("Genuine Inno compiler and Windows are required")
        with tempfile.TemporaryDirectory(prefix="dim-r1041-setupmutex-") as owned:
            root = Path(owned)
            observations = {}
            for protected in (False, True):
                token = str(uuid.uuid4()).upper()
                marker = root / ("with" if protected else "without")
                output = "R1041_" + ("WITH" if protected else "WITHOUT")
                mutex = "DIM_R1041_" + token
                directive = (
                    "SetupMutex=" + mutex + ",Global\\" + mutex + "\n"
                    if protected else ""
                )
                source = (
                    "[Setup]\nAppId={{" + token + "}\n"
                    "AppName=R1041 Synthetic NoInstall PrepareGuard\n"
                    "AppVersion=1.5.8\nPrivilegesRequired=lowest\n"
                    "CreateAppDir=no\nUninstallable=no\n"
                    "OutputDir=.\nOutputBaseFilename=" + output + "\n"
                    "DisableProgramGroupPage=yes\n" + directive +
                    "[Code]\n"
                    "function PrepareToInstall(var NeedsRestart: Boolean): String;\n"
                    "begin\n"
                    "  SaveStringToFile('" + str(marker).replace("'", "''") +
                    "', 'PREPARE|', True);\n"
                    "  Sleep(6500);\n"
                    "  Result := 'R1041 deliberate synthetic abort';\n"
                    "end;\n"
                )
                iss = root / (output + ".iss")
                iss.write_text(source, encoding="utf-8")
                compiled = subprocess.run(
                    [str(compiler), "/Qp", str(iss)], cwd=root,
                    capture_output=True, text=True, timeout=40, check=False,
                )
                self.assertEqual(compiled.returncode, 0,
                                 (compiled.stdout + compiled.stderr)[-2300:])
                executable = root / (output + ".exe")
                self.assertTrue(executable.is_file())
                argv = [str(executable), "/VERYSILENT",
                        "/SUPPRESSMSGBOXES", "/NORESTART"]
                first = subprocess.Popen(
                    argv, cwd=root, stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE, text=True)
                second = None
                try:
                    deadline = time.monotonic() + 9
                    while not marker.is_file() and time.monotonic() < deadline:
                        time.sleep(0.12)
                    self.assertTrue(marker.is_file(),
                                    "First fixture never entered PrepareToInstall")
                    second = subprocess.Popen(
                        argv, cwd=root, stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE, text=True)
                    second.communicate(timeout=18)
                    first.communicate(timeout=18)
                    self.assertNotEqual(first.returncode, 0)
                    self.assertNotEqual(second.returncode, 0)
                    observations[protected] = marker.read_text(encoding="utf-8")
                finally:
                    for process in (first, second):
                        if process is not None and process.poll() is None:
                            process.kill()
                            process.communicate()
            # Negative-first discriminator: absent directive actually allows
            # two concurrent callbacks. The *same* native code with the
            # official directive admits exactly one PrepareToInstall.
            self.assertEqual(observations[False], "PREPARE|PREPARE|")
            self.assertEqual(observations[True], "PREPARE|")


if __name__ == "__main__":
    unittest.main()
