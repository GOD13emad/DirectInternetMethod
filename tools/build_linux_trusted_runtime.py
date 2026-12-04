"""Build an independently reviewable Linux bootstrap candidate, not provision it.

Reuse the exact R965 frozen-package reader and native entry, plus the shared
native preflight compiler in one deterministic Python executable ZIP archive.
The approved legacy script and Linux product ZIP remain byte-identical.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
from pathlib import Path
import tempfile
import zipfile
import sys
import shutil

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from installer_engine.engine import no_links, require
from installer_engine.publish import publish_new_directory

SOURCE_PIN = "452d7bf28865a376b25ea7b87bddcd73ba66a406be1c90b6a45b7ad09f5acba4"
LAYOUT_PIN = "b423f13fb8c03ade801fe09ad70aaf64ca485d3f6b9e51092108a083d3f5e1b8"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def candidate_bytes():
    raw = (ROOT / "tools/security/privileged_entry.py").read_bytes()
    layout = (ROOT / "linux/native_layout.json").read_bytes()
    require(digest(raw) == SOURCE_PIN, "TRUSTED_RUNTIME_BASELINE_PIN")
    require(digest(layout) == LAYOUT_PIN, "TRUSTED_RUNTIME_LAYOUT_PIN")
    source = raw.decode("utf-8").replace("\r\n", "\n")

    def change(old, new):
        nonlocal source
        require(source.count(old) == 1, "TRUSTED_RUNTIME_SOURCE_ANCHOR")
        source = source.replace(old, new)

    change("    m=strict_json(manifest)", """    # Already bound by the independently provisioned entry's immutable pin.
    # Shared compiler is part of this same trusted archive, not downloaded code.
    from installer_engine.native_handoff import preflight_native_manifest
    from installer_engine.engine import EngineError
    try:
        receipt = preflight_native_manifest(manifest, MANIFEST_SHA256,
            "linux-x86_64", layout=EMBEDDED_LAYOUT, layout_pin=EMBEDDED_LAYOUT_SHA)
    except EngineError as exc:
        raise AdmissionError("R781_REJECT_SHARED_PREFLIGHT:" + str(exc)) from exc
    require(receipt["version"] == VERSION and
            receipt["scope_files"] == {"privileged": 13, "user": 8} and
            receipt["native_installation_accepted"] is False,
            "SHARED_PREFLIGHT_IDENTITY")
    m=strict_json(manifest)""")
    # Python zipapp __file__ names an internal member, not the outer archive.
    # argv[0] is the actual script supplied to the unchanged python3 -I entry.
    change("    require(Path(__file__).absolute()==TRUSTED_ENTRY,",
           "    require(sys.flags.isolated and Path(sys.argv[0]).absolute()==TRUSTED_ENTRY,")
    change("MAX_ITEM = 16 * 1024 * 1024",
           "EMBEDDED_LAYOUT = " + repr(layout) + "\nEMBEDDED_LAYOUT_SHA = " +
           repr(LAYOUT_PIN) + "\nMAX_ITEM = 16 * 1024 * 1024")
    files = {"dim_trusted_bootstrap.py": source.encode("utf-8"),
             "__main__.py": b"""import sys
if not sys.flags.isolated:
    print("R781_REJECT_ISOLATED_PYTHON_REQUIRED", file=sys.stderr)
    raise SystemExit(86)
from dim_trusted_bootstrap import main, AdmissionError
try:
    main()
except AdmissionError as exc:
    print(str(exc), file=sys.stderr)
    raise SystemExit(86)
"""}
    for path in sorted((ROOT / "installer_engine").glob("*.py")):
        require(path.is_file() and not path.is_symlink(), "TRUSTED_RUNTIME_MODULE_TYPE")
        content = path.read_bytes().replace(b"\r\n", b"\n")
        compile(content, path.name, "exec")
        files["installer_engine/" + path.name] = content
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_STORED) as z:
        for name, content in sorted(files.items()):
            zi = zipfile.ZipInfo(name, (2026, 10, 14, 0, 0, 0))
            zi.create_system = 3
            zi.external_attr = 0o644 << 16
            z.writestr(zi, content)
    return stream.getvalue()


def build(output: Path):
    output = output.absolute()
    no_links(output)
    require(output.parent.is_dir() and not output.exists(),
            "TRUSTED_RUNTIME_DESTINATION_NOT_FRESH")
    blob = candidate_bytes()
    work = Path(tempfile.mkdtemp(prefix="dim-linux-trusted-", dir=output.parent))
    try:
        path = work / "privileged_entry.py"
        with path.open("xb") as f:
            f.write(blob)
        require(path.read_bytes() == blob, "TRUSTED_RUNTIME_READBACK")
        receipt = {"status": "PRIVATE_BOOTSTRAP_CANDIDATE_NOT_PROVISIONED",
                   "version": "1.5.7", "bytes": len(blob),
                   "sha256": digest(blob), "baseline_sha256": SOURCE_PIN,
                   "layout_sha256": LAYOUT_PIN,
                   "native_installation_accepted": False,
                   "publisher_authenticated": False}
        (work / "BUILD_TRUSTED_RUNTIME.json").write_text(
            json.dumps(receipt, sort_keys=True) + "\n", encoding="utf-8")
        publish_new_directory(work, output)
        return receipt
    finally:
        if work.exists() and not work.is_symlink():
            shutil.rmtree(work)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output", type=Path, required=True)
    print(json.dumps(build(p.parse_args().output), sort_keys=True))
