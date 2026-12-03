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
        File.WriteAllBytes(file,Array.Empty<byte>());
        using (var held=NativeInnoCompletionReceipt.OpenHeldRuntimeMember(file,0))
            Need(held.Length==0);
        Denied(() => NativeInnoCompletionReceipt.OpenHeldRuntimeMember(file,1,bounded:true).Dispose());
        var safe=new FileSecurity();
        safe.SetSecurityDescriptorSddlForm("O:BAG:BAD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)");
        var unsafeFile=new FileSecurity();
        unsafeFile.SetSecurityDescriptorSddlForm("O:BAG:BAD:(A;;FW;;;BU)(A;;FA;;;SY)");
        Need(NativeProtectedUpdateAcl.IsProtectedDescriptor(safe));
        Need(!NativeProtectedUpdateAcl.IsProtectedDescriptor(unsafeFile));
        Denied(() => NativeInstalledEngine.VerifyForCleanup(v,args[0]));
        Console.WriteLine("R1007_COMPILED_PIN_MANIFEST_ACL_HANDLE_PASS");
        return 0;
    }
}
"""


class RuntimeCleanup(unittest.TestCase):
    def test_service_gate_precedes_irreversible_cleanup(self):
        src=(SERVICE/"Program.cs").read_text("utf-8-sig")
        final=src.split("static void FinalizePendingUpdate()",1)[1]
        verify=final.index("NativeInstalledEngine.VerifyForCleanup(CurrentVersion, AppContext.BaseDirectory)")
        for action in ("NativeInnoCompletionReceipt.RetireVerifiedStage(stage, expectedSha, target, tag)", "CommitReceiptConsumed(", "File.Delete(receiptPath)", "File.Delete(PendingUpdatePath)"):
            self.assertLess(verify,final.index(action))
        builder=(ROOT/"tests/r846_windows_candidate_hosted_build.ps1").read_text("utf-8-sig")
        self.assertLess(builder.index("tools/build_native_engine_bundle.py"),builder.index("dotnet publish windows/service/"))
        self.assertIn("-p:DimRuntimeManifestSha256=$runtimePin",builder)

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
