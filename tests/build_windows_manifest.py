#!/usr/bin/env python3
import hashlib,json,pathlib,sys
R=pathlib.Path(__file__).resolve().parent.parent
forward_pin = None
if len(sys.argv) == 3 and sys.argv[1] == "--forward-runtime-sha256":
 forward_pin = sys.argv[2]
elif sys.argv[1:] not in ([], ["--check-scoped-plan"]):
 raise SystemExit("WINDOWS_MANIFEST_UNKNOWN_ACTION_REFUSED")
sys.path.insert(0,str(R))
from installer_engine.native_plan import windows_scoped_plan
W=R/"windows"
# Read-only source-manifest inspection: does not assert real binary digests,
# and cannot authorize a production native install.
if sys.argv[1:] == ["--check-scoped-plan"]:
 m=json.loads((W/"manifest.json").read_text(encoding="utf-8-sig"))
 plan=windows_scoped_plan(m)
 print(json.dumps({
  "status":"PASS_SHARED_WINDOWS_TWO_SCOPE_MANIFEST_PREFLIGHT_ONLY",
  "scope_files":{name:len(doc["files"]) for name,doc in plan.scopes},
  "native_installation_accepted":False,
  "source_bytes_verified":False
 },sort_keys=True))
 raise SystemExit(0)
FILES=[
("user","app/DirectInternetMethod.exe","app/DirectInternetMethod.exe"),
("user","app/DirectInternetMethod.ico","app/DirectInternetMethod.ico"),
("user","app/Status.ps1","app/Status.ps1"),
("user","../router_gateway/providers.json","app/router_gateway/providers.json"),
("user","docs/README-FA.md","docs/README-FA.md"),
("user","docs/ARCHITECTURE.md","docs/ARCHITECTURE.md"),
("user","RELEASE.json","RELEASE.json"),
("privileged","app/DirectInternetMethod.Service.exe","app/DirectInternetMethod.Service.exe"),
("privileged","app/Start-Direct.ps1","app/Start-Direct.ps1"),
("privileged","app/Stop-Direct.ps1","app/Stop-Direct.ps1"),
("privileged","app/Recovery.ps1","app/Recovery.ps1"),
("privileged","app/SafeLegacyProviderRollback.ps1","app/SafeLegacyProviderRollback.ps1"),
("privileged","bin/ctrld/ctrld.exe","bin/ctrld/ctrld.exe"),
("privileged","bin/ctrld/ctrld.toml","bin/ctrld/ctrld.toml"),
("privileged","bin/ctrld/LICENSE.txt","bin/ctrld/LICENSE.txt"),
("privileged","bin/zapret/winws.exe","bin/zapret/winws.exe"),
("privileged","bin/zapret/WinDivert.dll","bin/zapret/WinDivert.dll"),
("privileged","bin/zapret/WinDivert64.sys","bin/zapret/WinDivert64.sys"),
("privileged","bin/zapret/cygwin1.dll","bin/zapret/cygwin1.dll"),
("privileged","bin/zapret/hosts.txt","bin/zapret/hosts.txt"),
("privileged","bin/zapret/adult-fallback-hosts.txt","bin/zapret/adult-fallback-hosts.txt"),
("privileged","bin/zapret/strong-override-hosts.txt","bin/zapret/strong-override-hosts.txt"),
("privileged","bin/zapret/LICENSE.txt","bin/zapret/LICENSE.txt"),
]
vendor=W/"vendor"/"pwsh"
if not vendor.is_dir(): raise SystemExit("MISSING:vendor/pwsh")
for p in sorted(x for x in vendor.rglob("*") if x.is_file()):
    rel=p.relative_to(W).as_posix()
    dst="runtime/pwsh/"+p.relative_to(vendor).as_posix()
    FILES.append(("privileged",rel,dst))
release=json.loads((W/"RELEASE.json").read_text(encoding="utf-8-sig"))
if forward_pin is not None:
 from installer_engine.engine import read_package, version, require
 runtime = W/"engine-runtime"
 require(version(release["version"]) > version("1.5.7"), "FORWARD_VERSION_REQUIRED")
 doc = read_package(runtime, forward_pin, "windows-x86_64")
 require(doc["version"] == release["version"], "FORWARD_RUNTIME_VERSION_DRIFT")
 names = {row["path"] for row in doc["files"]}
 require("dim-universal-engine.exe" in names and
         any(n.startswith("_internal/") and n.endswith(".dll") for n in names),
         "FORWARD_RUNTIME_ONEDIR_REQUIRED")
 FILES.append(("privileged", "engine-runtime/manifest.json", "engine/manifest.json"))
 for row in doc["files"]:
  name = row["path"]
  FILES.append(("privileged", "engine-runtime/payload/"+name, "engine/payload/"+name))
elif release["version"] != "1.5.7":
 raise SystemExit("FORWARD_RUNTIME_PIN_REQUIRED")
def h(p): return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest().upper()
rows=[]
for scope,src,dst in FILES:
 p=W/src
 if not p.is_file(): raise SystemExit("MISSING:"+src)
 rows.append({"scope":scope,"file":dst,"source":src,"bytes":p.stat().st_size,"sha256":h(p)})
if forward_pin is not None:
 expected = {"engine/payload/"+x["path"]:(x["bytes"],x["sha256"].lower()) for x in doc["files"]}
 expected["engine/manifest.json"] = ((runtime/"manifest.json").stat().st_size,forward_pin.lower())
 actual = {x["file"]:(x["bytes"],x["sha256"].lower()) for x in rows if x["scope"]=="privileged" and x["file"].startswith("engine/")}
 require(actual == expected,"FORWARD_RUNTIME_PINNED_INVENTORY_DRIFT")
m={
 "schema":2,
 "product":"Direct Internet Method",
 "version":release["version"],
 "architecture":release["architecture"],
 "offlineRuntime":True,
 "normalRunRequiresAdmin":False,
 "installOrPrivilegedUpgradeRequiresAdmin":True,
 "directUpdate":{
   "transport":"GitHub latest release HTTPS",
   "privilegeModel":"DirectInternetMethodSvc performs download/verification/installer handoff",
   "userUacRequired":False,
   "integrity":"GitHub asset SHA-256 digest must equal SHA256SUMS.txt and downloaded installer SHA-256"
 },
 "bundledPowerShellVersion":"7.6.6",
 "bundledPowerShellArchiveSha256":"02FE458BE20493FBDF43F61EA20610B811EE6C738AB1676C61B9CFCD1A33C860",
 "files":rows
}
# The real Windows builder now calls the SAME cross-platform source plan
# validator before publishing its managed two-scope manifest for Inno.
# SCM, UAC, publisher and native rollback remain separate acceptance gates.
windows_scoped_plan(m)
(W/"manifest.json").write_text(json.dumps(m,indent=2,ensure_ascii=False)+"\n",encoding="utf-8")
print(json.dumps({"status":"PASS","count":len(rows),"manifestSha256":h(W/"manifest.json")},indent=2))
