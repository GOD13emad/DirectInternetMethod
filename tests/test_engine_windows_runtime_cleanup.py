"""Compile the actual read-only service runtime verifier; no installed mutation."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parents[1]
SERVICE = ROOT / "windows/service"
PROBE = r"""
using System.Reflection;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace DirectInternetMethod.Service;

internal static class Probe
{
    static void Need(bool condition) { if (!condition) throw new Exception("ASSERT"); }
    static void Denied(Action f)
    {
        try { f(); }
        catch (InvalidDataException) { return; }
        catch (IOException) { return; }
        catch (UnauthorizedAccessException) { return; }
        throw new Exception("UNEXPECTED_ACCEPT");
    }
    static string Sha(byte[] b) => Convert.ToHexString(SHA256.HashData(b));
    static int Main(string[] args)
    {
        var v = new Version(1,5,8,0);
        // R1033: exercise the SAME production native-upgrade fence in
        // compiled Windows code; no synthetic release or native install.
        // A legacy source must not auto-promote a future target that has
        // no protected policy/rollback/broker. Older 1.5.4 -> 1.5.7 stays valid.
        NativeInstalledEngine.RefuseUnprovisionedForwardNativeApply(
            new Version(1,5,4,0), new Version(1,5,7,0));
        NativeInstalledEngine.RefuseUnprovisionedForwardNativeApply(
            new Version(1,5,6,0), new Version(1,5,7,0));
        Denied(() => NativeInstalledEngine.RefuseUnprovisionedForwardNativeApply(
            new Version(1,5,7,0), new Version(1,5,8,0)));
        Denied(() => NativeInstalledEngine.RefuseUnprovisionedForwardNativeApply(
            new Version(1,5,7,0), new Version(1,5,9,0)));
        Denied(() => NativeInstalledEngine.RefuseUnprovisionedForwardNativeApply(
            v, new Version(1,5,9,0)));
        Denied(() => NativeInstalledEngine.RefuseUnprovisionedForwardNativeApply(
            new Version(1,5,9,0), new Version(1,5,10,0)));
        Need(NativeInstalledEngine.RequiredPin(new Version(1,5,7,0), typeof(string).Assembly) == null);
        Denied(() => NativeInstalledEngine.RequiredPin(v, typeof(string).Assembly));
        Need(NativeInstalledEngine.RequiredPin(v, typeof(Probe).Assembly) == new string('A',64));
        var member = new { path="dim-universal-engine.exe", bytes=1, sha256=Sha(new byte[]{1}), mode=420 };
        var dll = new { path="_internal/python.dll", bytes=1, sha256=Sha(new byte[]{1}), mode=420 };
        var empty = new { path="_internal/empty.txt", bytes=0, sha256=Sha(Array.Empty<byte>()), mode=420 };
        byte[] Manifest(params object[] files) => JsonSerializer.SerializeToUtf8Bytes(
            new { schema=1, product="Direct Internet Method", version="1.5.8", platform="windows-x86_64", files });
        var raw=Manifest(member,dll,empty);
        Need(NativeInstalledEngine.ReadManifest(raw,Sha(raw),v).Count == 3);
        Denied(() => NativeInstalledEngine.ReadManifest(raw,new string('0',64),v));
        Denied(() => NativeInstalledEngine.ReadManifest(raw,Sha(raw),new Version(1,5,9,0)));
        foreach (var name in new[]{"../bad.dll","_internal/CON.dll","_internal/python.dll","_INTERNAL/PYTHON.DLL","x:stream","data/x",".git/x"})
        {
            var bad=Manifest(member,dll,new { path=name, bytes=1, sha256=Sha(new byte[]{1}), mode=420 });
            Denied(() => NativeInstalledEngine.ReadManifest(bad,Sha(bad),v));
        }
        var duplicate=Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(raw).Replace("\"schema\":1","\"schema\":1,\"schema\":1"));
        Denied(() => NativeInstalledEngine.ReadManifest(duplicate,Sha(duplicate),v));
        // Source-plan metadata is distinct from the user copy and is bound
        // to the independently pinned runtime manifest and its full inventory.
        var members=NativeInstalledEngine.ReadManifest(raw,Sha(raw),v);
        byte[] Plan(string runtimeSha, int length, bool omitMember=false)
        {
            var files = new List<object>{
                new {scope="privileged",file="engine/manifest.json",source="engine-runtime/manifest.json",bytes=length,sha256=runtimeSha},
                new {scope="user",file="app/GUI.exe",source="app/GUI.exe",bytes=1,sha256=Sha(new byte[]{1})}};
            foreach (var m in members.Values)
                if (!omitMember || m.Path!="dim-universal-engine.exe")
                    files.Add(new {scope="privileged",file="engine/payload/"+m.Path,
                        source="engine-runtime/payload/"+m.Path,bytes=m.Bytes,sha256=m.Sha256});
            return JsonSerializer.SerializeToUtf8Bytes(
                new { schema=2, product="Direct Internet Method", version="1.5.8",
                    architecture="test", offlineRuntime=true, normalRunRequiresAdmin=false,
                    installOrPrivilegedUpgradeRequiresAdmin=true, directUpdate=new object(),
                    bundledPowerShellVersion="test", bundledPowerShellArchiveSha256=new string('A',64), files });
        }
        var plan=Plan(Sha(raw),raw.Length);
        NativeInstalledEngine.VerifySourcePlan(plan,Sha(plan),v,Sha(raw),raw.Length,members);
        Denied(() => NativeInstalledEngine.VerifySourcePlan(plan,new string('0',64),v,Sha(raw),raw.Length,members));
        Denied(() => NativeInstalledEngine.VerifySourcePlan(plan,Sha(plan),new Version(1,5,9,0),Sha(raw),raw.Length,members));
        Denied(() => NativeInstalledEngine.VerifySourcePlan(plan,Sha(plan),v,new string('B',64),raw.Length,members));
        Denied(() => NativeInstalledEngine.VerifySourcePlan(plan,Sha(plan),v,Sha(raw),raw.Length+1,members));
        var missing=Plan(Sha(raw),raw.Length,true);
        Denied(() => NativeInstalledEngine.VerifySourcePlan(missing,Sha(missing),v,Sha(raw),raw.Length,members));
        var changed=Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(plan).Replace("engine/payload/_internal/python.dll","engine/payload/other.dll"));
        Denied(() => NativeInstalledEngine.VerifySourcePlan(changed,Sha(changed),v,Sha(raw),raw.Length,members));
        // The child's result is a read-only observation, never authorization.
        string Receipt(bool authorized=false, int count=4) => JsonSerializer.Serialize(new {
            status="READONLY_NATIVE_SOURCE_PLAN_NOT_AUTHORIZED", platform="windows-x86_64",
            version="1.5.8", source_kind="INSTALLED_SCOPES_NEED_INNO_SCM",
            source_manifest_sha256=Sha(plan).ToLowerInvariant(), layout_sha256=(string?)null,
            scope_files=new {privileged=count,user=1},
            scope_pins=new[]{
                new{name="privileged",manifest_sha256=new string('a',64)},
                new{name="user",manifest_sha256=new string('b',64)}},
            native_installation_accepted=authorized, publisher_authenticated=false,
            source_payload_verified=false, privileged_broker_implemented=false});
        var response=Receipt();
        NativeInstalledEngine.VerifyPreflightResult(response,v,Sha(plan),4,1);
        Denied(() => NativeInstalledEngine.VerifyPreflightResult(Receipt(true),v,Sha(plan),4,1));
        Denied(() => NativeInstalledEngine.VerifyPreflightResult(Receipt(false,3),v,Sha(plan),4,1));
        Denied(() => NativeInstalledEngine.VerifyPreflightResult(response,v,new string('0',64),4,1));
        Denied(() => NativeInstalledEngine.VerifyPreflightResult(response,new Version(1,5,9),Sha(plan),4,1));
        Denied(() => NativeInstalledEngine.VerifyPreflightResult(response.Replace("NOT_AUTHORIZED","AUTHORIZED"),v,Sha(plan),4,1));
        Denied(() => NativeInstalledEngine.VerifyPreflightResult(response.Replace(new string('a',64),new string('A',64)),v,Sha(plan),4,1));
        Denied(() => NativeInstalledEngine.VerifyPreflightResult(new string('x',8193),v,Sha(plan),4,1));
        // The shared observer cannot turn exact native evidence into a
        // privilege token. Exercise the real compiled return schema.
        string Correlation(bool authorized=false, int count=4,
                           bool committed=false, bool hasReceipt=true) => JsonSerializer.Serialize(new {
            status="READONLY_NATIVE_FINALIZATION_CORRELATED_NOT_AUTHORIZED",
            platform="windows-x86_64",version="1.5.8",
            source_manifest_sha256=Sha(plan).ToLowerInvariant(),
            pending_sha256=new string('b',64),transaction_id=new string('a',64),
            installer_sha256=new string('c',64),
            cleanup_committed=committed, receipt_present=hasReceipt,
            scope_files=new {privileged=count,user=1},
            native_installation_accepted=authorized,publisher_authenticated=false,
            native_rollback_accepted=false,privileged_broker_implemented=false});
        var observed=Correlation();
        NativeInstalledEngine.VerifyReconcileResult(observed,v,Sha(plan),
            new string('B',64),new string('A',64),new string('C',64),4,1,false,true);
        Denied(() => NativeInstalledEngine.VerifyReconcileResult(Correlation(true),v,Sha(plan),
            new string('B',64),new string('A',64),new string('C',64),4,1,false,true));
        Denied(() => NativeInstalledEngine.VerifyReconcileResult(Correlation(false,3),v,Sha(plan),
            new string('B',64),new string('A',64),new string('C',64),4,1,false,true));
        Denied(() => NativeInstalledEngine.VerifyReconcileResult(observed,v,Sha(plan),
            new string('0',64),new string('A',64),new string('C',64),4,1,false,true));
        NativeInstalledEngine.VerifyReconcileResult(Correlation(false,4,true,false),v,Sha(plan),
            new string('B',64),new string('A',64),new string('C',64),4,1,true,false);
        Denied(() => NativeInstalledEngine.VerifyReconcileResult(Correlation(false,4,false,false),v,Sha(plan),
            new string('B',64),new string('A',64),new string('C',64),4,1,false,false));
        Denied(() => NativeInstalledEngine.VerifyReconcileResult(Correlation(false,4,true,true),v,Sha(plan),
            new string('B',64),new string('A',64),new string('C',64),4,1,true,false));
        var one=Manifest(member);
        Denied(() => NativeInstalledEngine.ReadManifest(one,Sha(one),v));
        // Hosted TEMP can use a DOS short-name alias or mixed separators.
        // Match the canonical-path contract used by the real installed service.
        var root=Path.GetFullPath(args[0]);
        var file=Path.GetFullPath(Path.Combine(root,"synthetic.bin"));
        File.WriteAllBytes(file,new byte[]{1});
        Denied(() => NativeInnoCompletionReceipt.OpenHeldRuntimeMember(
            Path.Combine(root,"..",Path.GetFileName(root),"synthetic.bin"),1).Dispose());
        using (var held=NativeInnoCompletionReceipt.OpenHeldRuntimeMember(file,1))
        {
            Need(held.ReadByte()==1);
            Denied(() => File.OpenWrite(file).Dispose());
        }
        Denied(() => NativeInnoCompletionReceipt.OpenHeldRuntimeMember(file,2).Dispose());
        var second=Path.Combine(root,"synthetic-second.bin");
        File.WriteAllBytes(second,new byte[]{2});
        using (var lease=new NativeInstalledEngine.RuntimeReadLease())
        {
            Need(lease.Open(file,1).ReadByte()==1);
            Need(lease.Open(second,1).ReadByte()==2);
            Denied(() => File.OpenWrite(file).Dispose());
            Denied(() => File.OpenWrite(second).Dispose());
            Denied(() => File.Delete(second));
        }
        File.WriteAllBytes(file,Array.Empty<byte>());
        File.Delete(second);
        Need(!File.Exists(second));
        using (var held=NativeInnoCompletionReceipt.OpenHeldRuntimeMember(file,0))
            Need(held.Length==0);
        Denied(() => NativeInnoCompletionReceipt.OpenHeldRuntimeMember(file,1,bounded:true).Dispose());
        var safe=new FileSecurity();
        safe.SetSecurityDescriptorSddlForm("O:BAG:BAD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)");
        var unsafeFile=new FileSecurity();
        unsafeFile.SetSecurityDescriptorSddlForm("O:BAG:BAD:(A;;FW;;;BU)(A;;FA;;;SY)");
        Need(NativeProtectedUpdateAcl.IsProtectedDescriptor(safe));
        Need(!NativeProtectedUpdateAcl.IsProtectedDescriptor(unsafeFile));
        // Real .NET security descriptors; no changes to any filesystem ACL.
        foreach (var (ace, accepted) in new (string,bool)[]{
            ("(A;;GW;;;BU)",false), ("(A;;GA;;;BU)",false),
            ("(A;OICIIO;GA;;;BU)",false), ("(A;;GA;;;CO)",false),
            ("(A;OICIIO;GA;;;CO)",true), ("(A;;GR;;;BU)",true),
            ("(A;;GX;;;BU)",true), ("(A;;GA;;;SY)",true)})
        {
            var directory = new DirectorySecurity();
            directory.SetSecurityDescriptorSddlForm("O:BAG:BAD:(A;;FA;;;SY)"+ace);
            Need(NativeProtectedUpdateAcl.IsProtectedDescriptor(directory)==accepted);
        }
        foreach (var ace in new[]{"(A;;GW;;;BU)", "(A;;GA;;;BU)"})
        {
            var descriptor = new FileSecurity();
            descriptor.SetSecurityDescriptorSddlForm("O:BAG:BAD:(A;;FA;;;SY)"+ace);
            Need(!NativeProtectedUpdateAcl.IsProtectedDescriptor(descriptor));
        }
        Denied(() => NativeInstalledEngine.VerifyForCleanup(v,args[0]));
        Console.WriteLine("R1007_COMPILED_PIN_MANIFEST_ACL_HANDLE_PASS");
        return 0;
    }
}
"""


class RuntimeCleanup(unittest.TestCase):
    def test_hosted_real_scm_update_rejects_runtime_drift_before_network(self):
        src = (ROOT / "tests/r846_windows_native_rollback.ps1").read_text(
            encoding="utf-8-sig")
        start = src.index("R1031_REAL_SCM_PREUPDATE_DRIFT_BEGIN")
        end = src.index("R1031_REAL_SCM_PREUPDATE_DRIFT_END")
        body = src[start:end]
        for marker in ('sc.exe control', '131', 'R1031_REAL_SCM_REFUSED_TAMPER',
                       'action-exception:update:InvalidDataException:',
                       'R1031_NO_UPDATE_NETWORK_HANDOFF',
                       'R1031_EXACT_RUNTIME_RESTORED',
                       'R1031_OWNER_DATA_UNCHANGED'):
            self.assertIn(marker, body)
        self.assertLess(body.index('sc.exe control'),
                        body.index('R1031_REAL_SCM_REFUSED_TAMPER'))
        self.assertIn('finally {', body)
        self.assertIn('preUpdateAdmission', body)
    def test_hosted_real_scm_update_healthy_runtime_no_newer_release(self):
        src = (ROOT / "tests/r846_windows_native_rollback.ps1").read_text(
            encoding="utf-8-sig")
        begin = src.index("R1032_REAL_SCM_HEALTHY_NO_UPDATE_BEGIN")
        end = src.index("R1032_REAL_SCM_HEALTHY_NO_UPDATE_END")
        body = src[begin:end]
        for marker in ('Invoke-RestMethod', 'releases/latest',
                       'R1032_LATEST_NOT_NEWER_BEFORE_CONTROL',
                       'sc.exe control', '131',
                       'installed-common-preupdate-readonly-verified:',
                       'action-end:update:already-current',
                       'R1032_NO_STAGE_OR_INNO',
                       'R1032_OWNER_DATA_UNCHANGED',
                       'productionBrokerAccepted=$false'):
            self.assertIn(marker, body)
        self.assertLess(body.index('R1032_LATEST_NOT_NEWER_BEFORE_CONTROL'),
                        body.index('sc.exe control'))
        self.assertLess(body.index('sc.exe control'),
                        body.index('action-end:update:already-current'))
    def test_forward_windows_upgrade_requires_trusted_native_broker_before_stage(self):
        src = (SERVICE / "Program.cs").read_text("utf-8-sig")
        update = src.split("static async Task RunUpdateAsync()", 1)[1].split(
            "// Registration consistency is a prerequisite", 1)[0]
        good = update.index("if (package is null)")
        stage = update.index("PrepareProtectedTransactionDirectory(")
        self.assertIn("NativeInstalledEngine.RefuseUnprovisionedForwardNativeApply(CurrentVersion, package.Version)", update[good:stage])
        policy = (SERVICE / "NativeInstalledEngine.cs").read_text("utf-8-sig")
        fence = update.index("RefuseUnprovisionedForwardNativeApply(CurrentVersion, package.Version)")
        self.assertIn("if (installed >= new Version(1, 5, 8, 0) || target >= new Version(1, 5, 8, 0))", policy)
        self.assertIn("R1033_FORWARD_APPLY_BROKER_AND_PREIMAGE_NOT_PROVISIONED", policy)
        self.assertIn("UnauthorizedAccessException", policy)
        self.assertLess(good, fence)
        for marker in ("PrepareProtectedTransactionDirectory(",
                       "DownloadWithSystemCurlAsync(", "WriteJsonAtomic(PendingUpdatePath,",
                       "Process.Start(psi)"):
            self.assertLess(fence, update.index(marker))
        self.assertLess(fence, stage)
    def test_existing_service_live_update_preflights_common_runtime_before_network(self):
        src = (SERVICE / "Program.cs").read_text("utf-8-sig")
        update = src.split("static async Task RunUpdateAsync()", 1)[1].split(
            "// Registration consistency is a prerequisite", 1)[0]
        preflight = update.index("NativeInstalledEngine.VerifyForCleanup(")
        self.assertIn("CurrentVersion, AppContext.BaseDirectory", update)
        self.assertIn("new Version(1, 5, 8, 0)", update)
        self.assertIn("protectedRuntimeFiles < 1", update)
        for marker in ("GetLatestUpdateAsync(", "PrepareProtectedTransactionDirectory(",
                       "WriteJsonAtomic(PendingUpdatePath,", "Process.Start(psi)"):
            self.assertLess(preflight, update.index(marker))
    def test_service_gate_precedes_irreversible_cleanup(self):
        src=(SERVICE/"Program.cs").read_text("utf-8-sig")
        final=src.split("static void FinalizePendingUpdate()",1)[1]
        verify=final.index("NativeInstalledEngine.VerifyForCleanup(")
        for action in ("NativeInnoCompletionReceipt.RetireVerifiedStage(stage, expectedSha, target, tag)", "CommitReceiptConsumed(", "File.Delete(receiptPath)", "File.Delete(PendingUpdatePath)"):
            self.assertLess(verify,final.index(action))
        builder=(ROOT/"tests/r846_windows_candidate_hosted_build.ps1").read_text("utf-8-sig")
        self.assertLess(builder.index("tools/build_native_engine_bundle.py"),builder.index("dotnet publish windows/service/"))
        self.assertIn("-p:DimRuntimeManifestSha256=$runtimePin",builder)

    def test_source_plan_authority_is_protected_installer_metadata(self):
        inc=(ROOT/"windows/installer/ForwardEngineFiles.inc").read_text("utf-8-sig")
        self.assertIn(r'Privileged\engine-plan',inc)
        self.assertIn('DestName: "manifest.sha256"',inc)
        inno=(ROOT/"windows/installer/DirectInternetMethod.iss").read_text("utf-8-sig")
        marker=inno.index("Shared native manifest pin metadata mismatch.")
        self.assertLess(marker,inno.index("  StopCtrldServiceIfOwned();",marker))
        native=(SERVICE/"NativeInstalledEngine.cs").read_text("utf-8-sig")
        self.assertIn('Path.Combine(root, "engine-plan")',native)
        self.assertIn("VerifyProtectedSourcePlan(root, installed, pin, raw.Length, rows, lease)",native)
        self.assertIn("lease.Open(pinPath, 64)",native)
        self.assertIn("lease.Open(manifest, 1 << 21, bounded: true)",native)

    def test_only_fixed_readonly_invocation_with_verified_live_lease(self):
        native=(SERVICE/"NativeInstalledEngine.cs").read_text("utf-8-sig")
        body=native.split("internal static int VerifyForCleanup(",1)[1].split(
            "internal sealed class RuntimeReadLease",1)[0]
        self.assertLess(body.index("using var lease"),body.index("Walk(payload)"))
        self.assertLess(body.index("Runtime members missing."),body.index("RunReadOnlyPreflight(payload"))
        self.assertIn("lease.Open(path, row.Bytes)",body)
        run=native.split("private static void RunReadOnlyPreflight(",1)[1].split(
            "private static async Task<string>",1)[0]
        self.assertIn("identity.IsSystem",run)
        self.assertIn("UseShellExecute = false",run)
        self.assertIn("psi.Environment.Clear()",run)
        self.assertIn('"native-preflight", "--platform", "windows-x86_64"',run)
        self.assertIn('Path.Combine(payload, "dim-universal-engine.exe")',run)
        self.assertIn("VerifyPreflightResult(output",run)
        self.assertIn("VerifyReconcileResult(reconciliation",run)
        self.assertIn('"native-reconcile", "--platform", "windows-x86_64"',run)
        self.assertIn('"--native-pending", pending',run)
        self.assertIn('psi.ArgumentList.Add("--native-receipt")',run)
        self.assertIn("if (receipt is not null)",run)
        self.assertIn("cleanupCommitted, receipt is not null",run)
        self.assertIn("cleanupCommitted: cleanupCommitted",
                      (SERVICE/"Program.cs").read_text("utf-8-sig"))
        self.assertIn("RunFixedReadOnlyNative(psi)",run)
        self.assertNotIn('"--accepted"',run)
        self.assertNotIn('"--root"',run)

    @unittest.skipUnless(os.name=="nt","Win32 handle/ACL behavior")
    def test_actual_compiled_runtime_verifier(self):
        dotnet=shutil.which("dotnet")
        if not dotnet:
            self.skipTest("dotnet SDK unavailable")
        with tempfile.TemporaryDirectory(prefix="dim-r1007-runtime-probe-") as tmp:
            d=Path(tmp).resolve(strict=True)
            includes="".join(f'<Compile Include="{escape(str(SERVICE/name))}"/>' for name in
                ("NativeInstalledEngine.cs","NativeInnoCompletionReceipt.cs","NativeProtectedUpdateAcl.cs"))
            project=d/"Probe.csproj"
            project.write_text('<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup>'
                '<OutputType>Exe</OutputType><TargetFramework>net10.0-windows</TargetFramework>'
                '<ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable></PropertyGroup>'
                '<ItemGroup>'+includes+'<AssemblyMetadata Include="DimRuntimeManifestSha256" Value="'+
                'A'*64+'"/></ItemGroup></Project>',encoding="utf-8")
            (d/"Program.cs").write_text(PROBE,encoding="utf-8")
            run=subprocess.run([dotnet,"run","--project",str(project),"-c","Release","-p:NuGetAudit=false","--",str(d)],
                cwd=ROOT,capture_output=True,text=True,timeout=110)
            self.assertEqual(run.returncode,0,run.stdout+run.stderr)
            self.assertIn("R1007_COMPILED_PIN_MANIFEST_ACL_HANDLE_PASS",run.stdout)


if __name__=="__main__":
    unittest.main()
