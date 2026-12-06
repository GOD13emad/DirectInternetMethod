"""Exercise the actual manifest builder against disposable, non-executable input."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from installer_engine.engine import hash_file
from tools.build_native_engine_bundle import seal_runtime

ROOT = Path(__file__).resolve().parents[1]


class ForwardWindowsPackaging(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="dim-forward-package-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.windows = self.root / "windows"
        (self.root / "tests").mkdir()
        shutil.copyfile(ROOT / "tests/build_windows_manifest.py",
                        self.root / "tests/build_windows_manifest.py")
        shutil.copytree(ROOT / "installer_engine", self.root / "installer_engine",
                        ignore=shutil.ignore_patterns("__pycache__"))
        self.release = json.loads((ROOT / "windows/RELEASE.json").read_text("utf-8-sig"))
        original = json.loads((ROOT / "windows/manifest.json").read_text("utf-8-sig"))
        for row in original["files"]:
            src = self.windows / row["source"]
            src.parent.mkdir(parents=True, exist_ok=True)
            src.write_bytes(("SYNTHETIC " + row["source"]).encode())
        self.metadata = self.windows / "RELEASE.json"
        self.manifest = self.windows / "manifest.json"
        self.runtime = self.windows / "engine-runtime"
        self.payload = self.runtime / "payload"
        (self.payload / "_internal").mkdir(parents=True)
        (self.payload / "dim-universal-engine.exe").write_bytes(b"NOT EXECUTABLE")
        self.dll = self.payload / "_internal/python.dll"
        self.dll.write_bytes(b"NOT A DLL")
        self.pin = seal_runtime(self.runtime, "1.5.8")["manifest_sha256"]
        self.set_version("1.5.8")

    def set_version(self, value):
        self.release["version"] = value
        self.metadata.write_text(json.dumps(self.release), encoding="utf-8")

    def invoke(self, *args):
        return subprocess.run([sys.executable, "-B",
            str(self.root / "tests/build_windows_manifest.py"), *args],
            cwd=self.root, capture_output=True, text=True, timeout=30)

    def test_exact_runtime_inventory_and_legacy_mode(self):
        r = self.invoke("--forward-runtime-sha256", self.pin)
        self.assertEqual(r.returncode, 0, r.stderr)
        d = json.loads(self.manifest.read_text())
        self.assertEqual(d["version"], "1.5.8")
        rows = [x for x in d["files"] if x["file"].startswith("engine/")]
        self.assertEqual(len(rows), 3)
        self.assertTrue(all(x["scope"] == "privileged" for x in rows))
        self.assertEqual({x["file"] for x in rows}, {
            "engine/manifest.json", "engine/payload/dim-universal-engine.exe",
            "engine/payload/_internal/python.dll"})
        self.assertEqual(next(x for x in rows if x["file"] == "engine/manifest.json")["sha256"].lower(), self.pin)
        self.set_version("1.5.7")
        r = self.invoke()
        self.assertEqual(r.returncode, 0, r.stderr)
        d = json.loads(self.manifest.read_text())
        self.assertEqual(d["version"], "1.5.7")
        self.assertFalse(any(x["file"].startswith("engine/") for x in d["files"]))

    def test_pin_required_wrong_pin_and_modified_dependency(self):
        self.manifest.write_bytes(b"original")
        for args, reason in [((), "FORWARD_RUNTIME_PIN_REQUIRED"),
             (("--forward-runtime-sha256", "0"*64), "MANIFEST_PIN_MISMATCH")]:
            r = self.invoke(*args)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn(reason, r.stderr)
            self.assertEqual(self.manifest.read_bytes(), b"original")
        self.dll.write_bytes(b"tampered")
        r = self.invoke("--forward-runtime-sha256", self.pin)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("PACKAGE_FILE_SHA_MISMATCH", r.stderr)
        self.assertEqual(self.manifest.read_bytes(), b"original")

    def test_runtime_version_binding(self):
        for v, reason in [("1.5.7", "FORWARD_VERSION_REQUIRED"),
                          ("1.5.9", "FORWARD_RUNTIME_VERSION_DRIFT")]:
            self.set_version(v)
            r = self.invoke("--forward-runtime-sha256", self.pin)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn(reason, r.stderr)
            self.assertFalse(self.manifest.exists())


class ForwardBuildProvenance(unittest.TestCase):
    def test_exact_artifact_binding_and_negative_controls(self):
        import hashlib
        import os
        import re
        import textwrap
        from unittest.mock import patch
        ci=(ROOT/".github/workflows/ci.yml").read_text("utf-8-sig")
        job=ci.split("  windows-forward-engine-provenance:\n",1)[1].split(
            "  windows-forward-engine-attested-native:\n",1)[0]
        self.assertIn("needs: windows-forward-engine-build",job)
        self.assertIn("inputs.forward_engine_attestation && inputs.forward_engine_candidate_sha == github.sha",job)
        self.assertNotIn("actions/checkout@",job)
        self.assertNotIn("contents: write",job)
        self.assertNotIn("packages: write",job)
        self.assertIn("digest-mismatch: error",job)
        self.assertIn("id-token: write",job)
        self.assertIn("attestations: write",job)
        self.assertIn("subject-digest:",job)
        self.assertIn("create-storage-record: false",job)
        self.assertIn("--deny-self-hosted-runners",job)
        self.assertIn("--source-digest",job)
        self.assertIn("R1058_WRONG_SOURCE_ACCEPTED",job)
        self.assertIn("R1058_WRONG_WORKFLOW_ACCEPTED",job)
        self.assertIn("R1058_WRONG_SUBJECT_ACCEPTED",job)
        self.assertLess(job.index("Require nonempty exact archive outputs"),job.index("actions/download-artifact@"))
        code=re.search(r"python3 -I -S -B - <<'PY'\n(.*?)\n          PY",job,re.S).group(1)
        code=compile(textwrap.dedent(code),"R1058 exact artifact binder","exec")
        with tempfile.TemporaryDirectory(prefix="dim-r1058-contract-") as td:
            root=Path(td)
            folder=root/"DIM_R1058_PROVENANCE"
            folder.mkdir()
            setup=folder/"DirectInternetMethod_1.5.8_Windows_Setup.exe"
            with setup.open("xb") as f:
                f.seek(50_000_000-1)
                f.write(b"x")
            with setup.open("rb") as f:
                digest=hashlib.file_digest(f,"sha256").hexdigest()
            receipt=folder/"BUILD_FORWARD.json"
            manifest=folder/"manifest.json"
            mb=json.dumps({"version":"1.5.8","files":[{"file":"fixture"}]}).encode()
            manifest.write_bytes(mb)
            manifest_sha=hashlib.sha256(mb).hexdigest()
            source="a"*40
            build=dict(head=source,version="1.5.8",status="PASS_PRIVATE_FORWARD_ENGINE_BUILD_ONLY",
                       unsigned=True,publicReleaseUnchanged=True,installerBytes=setup.stat().st_size,
                       installerSha=digest.upper(),manifestSha=manifest_sha.upper(),manifestCount=1)
            receipt.write_text(json.dumps(build))
            output=root/"github-output"
            env=dict(GITHUB_REPOSITORY="GOD13emad/DirectInternetMethod",
                     GITHUB_EVENT_NAME="workflow_dispatch",GITHUB_REF="refs/heads/feature/universal-install-engine",
                     RUNNER_ENVIRONMENT="github-hosted",GITHUB_SHA=source,GITHUB_RUN_ID="42",
                     ARCHIVE_ID="12",ARCHIVE_DIGEST="b"*64,RUNNER_TEMP=td,GITHUB_OUTPUT=str(output))
            artifact=dict(id=12,expired=False,name="windows-forward-engine-v158-build-only-42",
                          workflow_run=dict(id=42,head_sha=source),digest="sha256:"+"b"*64)
            def run():
                with patch.dict(os.environ,env,clear=True),patch(
                    "subprocess.check_output",return_value=json.dumps(artifact).encode()):
                    exec(code,{})
            run()
            self.assertIn("subject_digest=sha256:"+digest,output.read_text())
            self.assertIn("manifest_sha="+manifest_sha,output.read_text())
            output.unlink()
            artifact["digest"]="sha256:"+"c"*64
            with self.assertRaisesRegex(SystemExit,"R1058_ARTIFACT_IDENTITY_DRIFT"):
                run()
            self.assertFalse(output.exists())
            artifact["digest"]="sha256:"+"b"*64
            receipt.write_text(json.dumps(dict(build,head="0"*40)))
            with self.assertRaisesRegex(SystemExit,"R1058_BUILD_RECEIPT_MISMATCH"):
                run()
            self.assertFalse(output.exists())
            receipt.write_text(json.dumps(build))
            manifest.write_bytes(mb+b" ")
            with self.assertRaisesRegex(SystemExit,"R1059_BUILD_MANIFEST_MISMATCH"):
                run()
            self.assertFalse(output.exists())
            manifest.write_bytes(mb)
            extra=folder/"unexpected.py"
            extra.write_bytes(b"not authorized")
            with self.assertRaisesRegex(SystemExit,"R1058_ARTIFACT_MEMBER_SCOPE"):
                run()
            extra.unlink()
            with setup.open("r+b") as f:
                f.write(b"changed")
            with self.assertRaisesRegex(SystemExit,"R1058_BUILD_RECEIPT_MISMATCH"):
                run()
            self.assertFalse(output.exists())


    def test_attested_native_consumer_never_rebuilds_or_uses_checkout_manifest(self):
        ci=(ROOT/".github/workflows/ci.yml").read_text("utf-8-sig")
        build=ci.split("  windows-forward-engine-build:\n",1)[1].split(
            "  windows-forward-engine-provenance:\n",1)[0]
        consumer=ci.split("  windows-forward-engine-attested-native:\n",1)[1].split(
            "  windows-forward-offline-provenance:\n",1)[0]
        self.assertIn("inputs.forward_engine_native && !inputs.forward_engine_attestation",build)
        self.assertIn("windows/manifest.json",build)
        self.assertIn("needs: [windows-forward-engine-build, windows-forward-engine-provenance]",consumer)
        self.assertIn("artifact-ids:",consumer)
        self.assertIn("digest-mismatch: error",consumer)
        self.assertIn("attestations: read",consumer)
        self.assertNotIn("id-token: write",consumer)
        self.assertNotIn("attestations: write",consumer)
        self.assertNotIn("r846_windows_candidate_hosted_build.ps1",consumer)
        self.assertIn("-ExactPrivateBaseline -AttestedForwardArtifact",consumer)
        src=(ROOT/"tests/r846_windows_native_rollback.ps1").read_text("utf-8-sig")
        for marker in ("R1059_EXACT_REVIEWED_ATTESTED_VM_ONLY","R1059_ARTIFACT_IDENTITY_DRIFT",
                       "R1059_SIGNED_BUILD_OR_MANIFEST_DRIFT","R1059_INDEPENDENT_GITHUB_ATTESTATION_REQUIRED",
                       "--signer-digest $env:GITHUB_SHA","R1059_VERIFIED_ATTESTED_BUILD_BEFORE_NATIVE_INSTALL",
                       "publisherOwnerPolicyAccepted=$false"):
            self.assertIn(marker,src)
        self.assertLess(src.index("gh attestation verify"),src.index("-BaselineOnly"))
        self.assertLess(src.index("R1059_VERIFIED_SETUP_DRIFT"),src.index("-BaselineOnly"))
        self.assertIn("'--manifest',$SourceManifest",src)
        self.assertIn("$SourceManifest $build.manifestSha $App $Priv",src)


    def test_offline_consumer_reuses_approved_artifact_and_requires_actual_network_isolation(self):
        import os
        import re
        import textwrap
        from unittest.mock import patch
        ci=(ROOT/".github/workflows/ci.yml").read_text("utf-8-sig")
        job=ci.split("  windows-forward-offline-provenance:\n",1)[1].split(
            "  windows-r980-real-postinstall-failure:\n",1)[0]
        self.assertIn("inputs.offline_provenance_candidate_sha == github.sha",job)
        self.assertIn("inputs.forward_engine_candidate_sha == ''",job)
        for forbidden in ("actions/checkout@", "id-token: write", "attestations: write",
                          "contents: write", "r846_windows_candidate_hosted_build.ps1"):
            self.assertNotIn(forbidden,job)
        for marker in ("attestations: read","digest-mismatch: error",
                       "gh attestation trusted-root > trusted_root.jsonl",
                       "gh attestation download","unshare --net --setgid",
                       "/usr/bin/env -i","/proc/self/ns/net",
                       "R1060_OFFLINE_ISOLATION_PASS","R1060_NONEMPTY_ROUTE_TABLE",
                       "R1060_EXTERNAL_OR_ACTIVE_LINK","--custom-trusted-root",
                       "--bundle","--signer-digest","--deny-self-hosted-runners",
                       "R1060_WRONG_SOURCE_ACCEPTED","R1060_WRONG_SUBJECT_ACCEPTED",
                       "owner_trust_root_provisioned=False"):
            self.assertIn(marker,job)
        code=re.search(r"python3 -I -S -B - <<'PY'\n(.*?)\n          PY",job,re.S).group(1)
        code=compile(textwrap.dedent(code),"R1060 approved artifact identity","exec")
        repo="GOD13emad/DirectInternetMethod"
        env=dict(GITHUB_REPOSITORY=repo,RUNNER_ENVIRONMENT="github-hosted",
                 APPROVED_RUN="42",APPROVED_ARTIFACT="12",APPROVED_SOURCE="a"*40,
                 APPROVED_ARCHIVE="b"*64,APPROVED_SUBJECT="c"*64)
        run=dict(id=42,head_sha="a"*40,head_branch="feature/universal-install-engine",
                 path=".github/workflows/ci.yml",event="workflow_dispatch",status="completed",
                 conclusion="success",repository={"full_name":repo},head_repository={"full_name":repo})
        jobs={"jobs":[{"name":n,"conclusion":"success"} for n in (
            "windows-forward-engine-candidate","windows-forward-engine-provenance",
            "windows-forward-engine-attested-native")]}
        artifact=dict(id=12,expired=False,name="windows-forward-engine-v158-build-only-42",
                      workflow_run=dict(id=42,head_sha="a"*40),
                      digest="sha256:"+"b"*64,size_in_bytes=160000000)
        def check():
            with patch.dict(os.environ,env,clear=True),patch(
                "subprocess.check_output",side_effect=[json.dumps(x).encode()
                for x in (run,jobs,artifact)]):
                exec(code,{})
        check()
        run["conclusion"]="failure"
        with self.assertRaisesRegex(SystemExit,"R1060_APPROVED_RUN_DRIFT"):
            check()
        run["conclusion"]="success"
        jobs["jobs"][-1]["conclusion"]="skipped"
        with self.assertRaisesRegex(SystemExit,"R1060_ACCEPTED_NATIVE_AND_PROVENANCE_REQUIRED"):
            check()
        jobs["jobs"][-1]["conclusion"]="success"
        artifact["digest"]="sha256:"+"d"*64
        with self.assertRaisesRegex(SystemExit,"R1060_APPROVED_ARTIFACT_DRIFT"):
            check()
        artifact["digest"]="sha256:"+"b"*64
        artifact["expired"]=True
        with self.assertRaisesRegex(SystemExit,"R1060_APPROVED_ARTIFACT_DRIFT"):
            check()
        isolation=re.search(r"python3 -I -S -B - \"\$host_net\" \"\$uid\" \"\$gid\" <<'PY'\n(.*?)\n          PY",job,re.S).group(1)
        isolation=compile(textwrap.dedent(isolation),"R1060 network namespace guard","exec")
        def observe(links, v4, v6, namespace="net:[2]", uid=1000, token=""):
            with patch.dict(os.environ, {"GH_TOKEN":token}, clear=True),patch(
                "sys.argv",["-","net:[1]","1000","1000"]),patch(
                "os.readlink",return_value=namespace),patch("os.getuid",return_value=uid,create=True),patch(
                "os.getgid",return_value=1000,create=True),patch(
                "subprocess.check_output",side_effect=[json.dumps(x).encode()
                for x in (links,v4,v6)]):
                exec(isolation,{})
        lo={"ifname":"lo","flags":["LOOPBACK"]}
        observe([lo],[],[])
        with self.assertRaisesRegex(SystemExit,"R1060_NETWORK_NAMESPACE_NOT_ISOLATED"):
            observe([lo],[],[],namespace="net:[1]")
        with self.assertRaisesRegex(SystemExit,"R1060_EXTERNAL_OR_ACTIVE_LINK"):
            observe([lo,{"ifname":"eth0","flags":["UP"]}],[],[])
        with self.assertRaisesRegex(SystemExit,"R1060_NONEMPTY_ROUTE_TABLE"):
            observe([lo],[],[{"dst":"default"}])
        with self.assertRaisesRegex(SystemExit,"R1060_RUNNER_IDENTITY_MISMATCH"):
            observe([lo],[],[],uid=0)
        with self.assertRaisesRegex(SystemExit,"R1060_TOKEN_NOT_CLEARED"):
            observe([lo],[],[],token="fixture")
        upload=job.split("      - name: Retain small public verification material",1)[1]
        self.assertNotIn("Setup.exe",upload)


if __name__ == "__main__":
    unittest.main()
