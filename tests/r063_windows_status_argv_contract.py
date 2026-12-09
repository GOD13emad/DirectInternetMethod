#!/usr/bin/env python3
"""Offline status-process argv regression, including hostile source mutations.

This checks the exact fixed status-only caller and typed ProcessStartInfo argv.
The hosted Windows GUI build checks real C# compilation separately. This
source contract does not execute PowerShell or test installed privilege paths.
"""
from pathlib import Path
import sys

SOURCE = Path(__file__).resolve().parents[1] / "windows/gui/MainWindow.xaml.cs"


def check(source: str) -> None:
    signature = "async Task<string> RunPwshCaptureAsync()"
    if source.count(signature) != 1 or source.count("await RunPwshCaptureAsync();") != 1:
        raise AssertionError("STATUS_CALL_MUST_HAVE_NO_DYNAMIC_PARAMETERS")
    start = source.index(signature)
    stop = source.find("\n    static string ReadStringList(", start)
    if stop < 0:
        raise AssertionError("STATUS_METHOD_BOUNDARY_MISSING")
    method = source[start:stop]
    required = (
        "new ProcessStartInfo(bundledPwshPath)",
        "UseShellExecute = false",
        "psi.ArgumentList.Add(argument);",
        'Path.Combine(appDir, "Status.ps1")',
    )
    for fragment in required:
        if fragment not in method:
            raise AssertionError("MISSING_FIXED_STATUS_ARGV:" + fragment)
    sequence = (
        '"-NoLogo"', '"-NoProfile"', '"-NonInteractive"',
        '"-ExecutionPolicy"', '"Bypass"', '"-File"',
        'Path.Combine(appDir, "Status.ps1")', '"-Json"',
    )
    pos = -1
    for fragment in sequence:
        idx = method.find(fragment, pos + 1)
        if idx < 0:
            raise AssertionError("MISSING_OR_REORDERED_STATUS_ARGUMENT:" + fragment)
        pos = idx
    if "new ProcessStartInfo(bundledPwshPath," in source or "psi.Arguments" in method:
        raise AssertionError("UNSAFE_STRING_ARGUMENT_BUILDER")
    if "RunPwshCaptureAsync(string " in source:
        raise AssertionError("CALLER_CONTROLLED_STATUS_SCRIPT")


def main() -> int:
    source = SOURCE.read_text(encoding="utf-8")
    check(source)
    mutations = (
        source.replace("psi.ArgumentList.Add(argument);", "psi.Arguments += argument;", 1),
        source.replace('"-File",', '"-Command",', 1),
        source.replace('Path.Combine(appDir, "Status.ps1")', 'Path.Combine(appDir, script)', 1),
        source.replace("await RunPwshCaptureAsync();", 'await RunPwshCaptureAsync("Status.ps1", "-Json");', 1),
    )
    for i, mutated in enumerate(mutations, start=1):
        try:
            check(mutated)
        except AssertionError:
            continue
        raise AssertionError("HOSTILE_MUTATION_UNDETECTED:" + str(i))
    print("R063_STATUS_PWSH_ARGV_STATIC_PASS: 1 positive, 4 expected negative; no process spawned")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (AssertionError, OSError) as exc:
        print("R063_STATUS_PWSH_ARGV_FAIL:", exc, file=sys.stderr)
        sys.exit(1)
