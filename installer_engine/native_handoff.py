"""Read-only native manifest handoff for future OS-owned installer adapters.

Exact byte pins bind metadata, not publisher identity or payload presence.
The caller must independently obtain authenticated pins and trusted handles.
No code installation, broker authorization, native receipt or path mutation.
"""
from pathlib import Path

from .archive_import import _strict_json
from .broker_intent import _plan_pins
from .engine import MAX_MANIFEST_BYTES, SHA_RE, hash_bytes, regular, require
from .native_plan import windows_scoped_plan
from .scoped_layout import compile_scoped_layout


def read_metadata(path: Path, limit: int = MAX_MANIFEST_BYTES) -> bytes:
    """Bounded non-authorizing file read; not an OS-protected handle."""
    require(regular(path) and 0 < path.stat().st_size <= limit,
            "NATIVE_HANDOFF_METADATA_NOT_REGULAR_OR_SIZE")
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    require(0 < len(raw) <= limit, "NATIVE_HANDOFF_METADATA_SIZE")
    return raw


def preflight_native_manifest(raw: bytes, pin: str, platform: str, *,
                              layout: bytes | None = None,
                              layout_pin: str | None = None) -> dict:
    require(type(raw) is bytes and 0 < len(raw) <= MAX_MANIFEST_BYTES,
            "NATIVE_HANDOFF_MANIFEST_SIZE")
    require(type(pin) is str and SHA_RE.fullmatch(pin),
            "NATIVE_HANDOFF_MANIFEST_PIN_REQUIRED")
    require(hash_bytes(raw) == pin.lower(), "NATIVE_HANDOFF_MANIFEST_PIN_MISMATCH")
    source = _strict_json(raw)
    if platform == "windows-x86_64":
        require(layout is None and layout_pin is None, "NATIVE_HANDOFF_WINDOWS_NO_LAYOUT")
        plan = windows_scoped_plan(source)
    else:
        require(platform == "linux-x86_64", "NATIVE_HANDOFF_PLATFORM")
        require(layout is not None and layout_pin is not None, "NATIVE_HANDOFF_LINUX_LAYOUT_REQUIRED")
        plan = compile_scoped_layout(source, layout, layout_pin)
    require(plan.platform == platform, "NATIVE_HANDOFF_PLATFORM_DRIFT")
    pins = _plan_pins(plan)
    require([row["name"] for row in pins] == ["privileged", "user"],
            "NATIVE_HANDOFF_SCOPE_IDENTITY")
    return {"status": "READONLY_NATIVE_SOURCE_PLAN_NOT_AUTHORIZED",
            "platform": platform, "version": plan.version,
            "source_kind": plan.source_kind, "source_manifest_sha256": hash_bytes(raw),
            "layout_sha256": hash_bytes(layout) if layout is not None else None,
            "scope_files": {name: len(doc["files"]) for name, doc in plan.scopes},
            "scope_pins": list(pins), "native_installation_accepted": False,
            "publisher_authenticated": False, "source_payload_verified": False,
            "privileged_broker_implemented": False}
