"""Build a Windows onedir engine candidate, not an installed privileged broker.

PyInstaller documents that onefile must not be run as Administrator on Windows.
Build in a fresh user-local workspace; reuse the engine's portable package
manifest and no-clobber publication. Never deploy to an installed product or grant privileges.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from installer_engine.engine import (hash_file, manifest_schema, no_links,
                                     read_package, regular, require)
from installer_engine.publish import publish_new_directory


def seal_runtime(bundle: Path, version: str) -> dict:
    """Seal an owned build tree, without executing anything from it."""
    no_links(bundle)
    payload = bundle / "payload"
    require(payload.is_dir() and not payload.is_symlink(), "RUNTIME_PAYLOAD_MISSING")
    require(set(p.name for p in bundle.iterdir()) == {"payload"},
            "RUNTIME_BUNDLE_NOT_FRESH")
    rows = []
    for path in sorted(payload.rglob("*")):
        no_links(path)
        if path.is_dir():
            continue
        require(regular(path), "RUNTIME_MEMBER_NOT_REGULAR")
        rows.append({"path": path.relative_to(payload).as_posix(),
                     "bytes": path.stat().st_size, "sha256": hash_file(path),
                     "mode": 0o644})
    names = {row["path"] for row in rows}
    require("dim-universal-engine.exe" in names and
            any(n.startswith("_internal/") and n.endswith(".dll") for n in names),
            "RUNTIME_NOT_WINDOWS_ONEDIR")
    doc = manifest_schema({"schema": 1, "product": "Direct Internet Method",
                           "version": version, "platform": "windows-x86_64",
                           "files": rows}, platform="windows-x86_64")
    manifest = bundle / "manifest.json"
    with manifest.open("xb") as stream:
        stream.write((json.dumps(doc, sort_keys=True, separators=(",", ":")) + "\n").encode())
    pin = hash_file(manifest)
    read_package(bundle, pin, "windows-x86_64")
    return {"status": "WINDOWS_ONEDIR_BUILD_ONLY_NOT_PRIVILEGED_DEPLOYMENT",
            "manifest_sha256": pin, "files": len(rows),
            "bytes": sum(row["bytes"] for row in rows),
            "native_installation_accepted": False, "publisher_authenticated": False}


def build(output: Path, version: str) -> dict:
    require(sys.platform == "win32", "WINDOWS_BUILD_HOST_REQUIRED")
    output = output.absolute()
    no_links(output)
    require(output.parent.is_dir() and not output.exists(), "RUNTIME_DESTINATION_NOT_FRESH")
    # The only cleanup targets are fresh directories owned by this invocation.
    work = Path(tempfile.mkdtemp(prefix="dim-native-build-", dir=output.parent))
    bundle = Path(tempfile.mkdtemp(prefix="dim-native-bundle-", dir=output.parent))
    try:
        subprocess.run([sys.executable, "-m", "PyInstaller", "--onedir", "--clean",
                        "--noconfirm", "--paths", str(ROOT), "--name", "dim-universal-engine",
                        "--distpath", str(work / "dist"), "--workpath", str(work / "build"),
                        "--specpath", str(work), str(ROOT / "tools/dim_universal_engine_entry.py")],
                       cwd=ROOT, env=dict(os.environ, PYINSTALLER_CONFIG_DIR=str(work / "cache")),
                       check=True, timeout=180)
        (work / "dist/dim-universal-engine").rename(bundle / "payload")
        receipt = seal_runtime(bundle, version)
        # Do not publish even a private candidate until its standalone CLI works.
        subprocess.run([sys.executable, str(ROOT / "tools/test_universal_engine_frozen_smoke.py"),
                        str(bundle / "payload/dim-universal-engine.exe")],
                       cwd=ROOT, check=True, timeout=180)
        read_package(bundle, receipt["manifest_sha256"], "windows-x86_64")
        publish_new_directory(bundle, output)
        return receipt
    finally:
        for path in (work, bundle):
            if path.exists() and not path.is_symlink():
                shutil.rmtree(path)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--version", required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.output, args.version), sort_keys=True))
