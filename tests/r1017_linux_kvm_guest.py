"""ONLY isolated Firecracker guest; tests portable dual-scope file fixture.

No native OS registration, broker publisher, preimage trust or power-cut claim.
"""
from pathlib import Path
import hashlib, json, os, sys
from installer_engine.engine import Engine, EngineError, atomic_json
from installer_engine.two_scope import TwoScopeFixtureCoordinator

BASE = Path("/state")
PLATFORM = "linux-x86_64"
ROOTS = {"privileged": BASE / "protected-code", "user": BASE / "owner-code"}
PHASE = BASE / "r1017-phase.json"
USER_DATA = ROOTS["user"] / "data" / "owner-settings.txt"
ORIGINAL = b"R1017_OWNER_DATA_MUST_SURVIVE_ALL_COLD_BOOTS"

def pack(scope, ver):
    folder = Path("/packages") / (scope + "-" + ver)
    blob = ("R1017_CODE_ONLY:" + scope + ":" + ver).encode("ascii")
    payload = folder / "payload" / "app" / "code.bin"
    payload.parent.mkdir(parents=True, exist_ok=True)
    payload.write_bytes(blob)
    doc = {"schema": 1, "product": "Direct Internet Method",
           "version": ver, "platform": PLATFORM, "files": [
               {"path": "app/code.bin", "bytes": len(blob),
                "sha256": hashlib.sha256(blob).hexdigest(),
                "mode": 0o644}]}
    mf = folder / "manifest.json"
    mf.write_text(json.dumps(doc, sort_keys=True) + "\n", encoding="utf-8")
    return folder, hashlib.sha256(mf.read_bytes()).hexdigest()

def coordinator():
    return TwoScopeFixtureCoordinator(BASE / "shared-journal", PLATFORM, ROOTS)

def versions():
    return {name: Engine(root, PLATFORM).verify().get("version")
            for name, root in ROOTS.items()}

def owner_check():
    assert USER_DATA.read_bytes() == ORIGINAL, "R1017_USER_DATA_CHANGED"

def sources(ver):
    return {name: pack(name, ver) for name in ROOTS}

def main():
    phase = json.loads(PHASE.read_bytes())["phase"] if PHASE.exists() else "initial"
    print("R1017_GUEST_PHASE=" + phase, flush=True)
    if phase == "initial":
        co = coordinator()
        assert co.prepare(sources("1.5.6"))["status"] == "PASS_BOTH_SCOPES_STAGED"
        co.activate(lambda: True)
        co.finalize(lambda: True)
        assert set(versions().values()) == {"1.5.6"}
        USER_DATA.parent.mkdir(parents=True, exist_ok=True)
        USER_DATA.write_bytes(ORIGINAL)
        os.sync()
        co.prepare(sources("1.5.7"))
        try:
            co.activate(lambda: True, fault_after="privileged")
        except EngineError as e:
            assert str(e) == "FIXTURE_INJECTED_AFTER_ACTIVATE_privileged"
        else:
            raise AssertionError("R1017_EXPECTED_FIRST_SCOPE_INTERRUPTION")
        assert co._journal()["phase"] == "activating"
        owner_check()
        atomic_json(PHASE, {"schema": 1, "phase": "activated-cut",
                            "boot": 1, "native_os_authorized": False})
        os.sync()
        print("R1017_GUEST_BOOT1_ACTIVATING_CUT_PERSISTED", flush=True)
    elif phase == "activated-cut":
        co = coordinator()
        assert co._journal()["phase"] == "activating"
        assert co.abort(lambda: True)["status"] == "PASS_BOTH_SCOPES_ROLLED_BACK"
        assert set(versions().values()) == {"1.5.6"}
        owner_check()
        co.prepare(sources("1.5.7"))
        co.activate(lambda: True)
        try:
            co.finalize(lambda: True, fault_after="privileged")
        except EngineError as e:
            assert str(e) == "FIXTURE_INJECTED_AFTER_FINALIZE_privileged"
        else:
            raise AssertionError("R1017_EXPECTED_FIRST_SCOPE_FINALIZE_CUT")
        assert co._journal()["phase"] == "finalizing"
        owner_check()
        atomic_json(PHASE, {"schema": 1, "phase": "finalizing-cut",
                            "boot": 2, "native_os_authorized": False})
        os.sync()
        print("R1017_GUEST_BOOT2_ROLLBACK_AND_FORWARD_CUT_PERSISTED", flush=True)
    elif phase == "finalizing-cut":
        co = coordinator()
        assert co._journal()["phase"] == "finalizing"
        try:
            co.abort(lambda: True)
        except EngineError as e:
            assert "FORWARD_RECOVERY_REQUIRED" in str(e)
        else:
            raise AssertionError("R1017_IRREVERSIBLE_PHASE_WRONGLY_ABORTED")
        assert co.finalize(lambda: True)["status"] == "PASS_BOTH_SCOPES_COMMITTED_CODE_ONLY"
        assert set(versions().values()) == {"1.5.7"}
        assert not co.path.exists()
        assert all(not Engine(root, PLATFORM).previous.exists()
                   for root in ROOTS.values())
        owner_check()
        atomic_json(PHASE, {"schema": 1, "phase": "complete",
                            "boot": 3, "native_os_authorized": False,
                            "power_cut_accepted": False,
                            "guest_cold_boots": 3})
        os.sync()
        print("R1017_GUEST_BOOT3_FORWARD_REPLAY_COMPLETE_OWNER_PRESERVED", flush=True)
    else:
        raise AssertionError("R1017_UNEXPECTED_EXTRA_BOOT_PHASE")
    print("R1017_GUEST_PHASE_SUCCESS native_os_authorized=false", flush=True)

if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("R1017_GUEST_ASSERTION_FAILURE: " + repr(exc), file=sys.stderr,
              flush=True)
        raise
