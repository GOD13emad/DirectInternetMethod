# Real product, QA-only postinstall failure on a disposable hosted Windows VM.
# Production Inno and installer are NEVER modified; the failure is injected
# ONLY into a private Inno script copy inside this ephemeral VM checkout.
[CmdletBinding()]
param([switch]$CommonBrokerRecovery)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest

# NO environment-derived path is evaluated until the original-repository,
# exact-SHA, hosted-VM authorization has passed. This also safely denies
# ordinary Windows/PowerShell shells where RUNNER_TEMP is unset.
if($env:CI -cne 'true' -or $env:GITHUB_ACTIONS -cne 'true' -or
 $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or
 $env:GITHUB_REPOSITORY -cne 'GOD13emad/DirectInternetMethod' -or
 $env:GITHUB_EVENT_NAME -cne 'workflow_dispatch' -or
 $env:GITHUB_REF -cne 'refs/heads/feature/universal-install-engine' -or
 [string]::IsNullOrWhiteSpace($env:GITHUB_WORKSPACE) -or
 [string]::IsNullOrWhiteSpace($env:RUNNER_TEMP) -or
 $env:GITHUB_SHA -cnotmatch '^[0-9a-f]{40}$' -or
 $env:R980_EXPECTED_SHA -cne $env:GITHUB_SHA){
 throw 'R980_DISPOSABLE_REVIEWED_VM_ONLY'
}
if((git -C $env:GITHUB_WORKSPACE rev-parse HEAD).Trim() -cne $env:GITHUB_SHA){
 throw 'R980_EXACT_SOURCE_SHA_REQUIRED'
}

if($CommonBrokerRecovery -and $env:R982_EXPECTED_SHA -cne $env:GITHUB_SHA){
 throw 'R982_DISPOSABLE_REVIEWED_VM_ONLY'
}
$exactForward=($env:R1049_EXACT_PRIVATE_FORWARD -ceq 'true')
$r984Mode=($env:R984_NATIVE_PREIMAGE -ceq 'true')
if($r984Mode -and (!$CommonBrokerRecovery -or $env:R983_CRASH_RECOVERY -cne 'true')){
 throw 'R984_REQUIRES_REVIEWED_R983_NATIVE_CRASH_MODE'
}
$r992Mode=($env:R992_PROTECTED_RECOVERY_MEDIA -ceq 'true')
if($r992Mode -and ((!$r984Mode -and !$exactForward) -or !$CommonBrokerRecovery -or $env:R983_CRASH_RECOVERY -cne 'true')){
 throw 'R992_REQUIRES_REVIEWED_R983_R984_NATIVE_MODE'
}
$r993Mode=($env:R993_OS_SCHEDULED_RECOVERY -ceq 'true')
if($r993Mode -and (!$r992Mode -or !$CommonBrokerRecovery -or
                   $env:R983_CRASH_RECOVERY -cne 'true')){
 throw 'R993_REQUIRES_R992_PROTECTED_MEDIA'
}
$r994Mode=($env:R994_REGISTRAR_EXIT -ceq 'true')
if($r994Mode -and !$r993Mode){
 throw 'R994_REQUIRES_REVIEWED_R993_OS_SCHEDULED_RECOVERY'
}
if($env:R1049_EXACT_PRIVATE_FORWARD -cnotin @('true','false','',$null)){
 throw 'R1049_MODE_INVALID'
}
if($exactForward -and (!$CommonBrokerRecovery -or $r984Mode -or
   [string]::IsNullOrWhiteSpace($env:GH_TOKEN))){
 throw 'R1051_REVIEWED_FORWARD_MODE_ONLY'
}
# Do not pass an artifact read token to the compiler/native children.
$artifactReadToken=$null
if($exactForward){
 $artifactReadToken=$env:GH_TOKEN
 [Environment]::SetEnvironmentVariable('GH_TOKEN',$null,'Process')
}
$Root=$env:GITHUB_WORKSPACE
$Sha=$env:GITHUB_SHA
$BuildDir=Join-Path $env:RUNNER_TEMP $(if($exactForward){'DIM_FORWARD_ENGINE_NATIVE'}else{'DIM_R846_NATIVE'})
$Build=Join-Path $BuildDir $(if($exactForward){'BUILD_FORWARD.json'}else{'BUILD_R846.json'})
$QaDir=Join-Path $env:RUNNER_TEMP 'DIM_R980_REAL_POSTFAIL'
$Report=Join-Path $QaDir 'R980_REAL_POSTFAIL.json'
$Old=Join-Path $QaDir 'DirectInternetMethod_1.5.4_Windows_Setup.exe'
$targetVersion=if($exactForward){'1.5.8'}else{'1.5.7'}
$priorVersion=if($exactForward){'1.5.7'}else{'1.5.4'}
$ProductInstaller=Join-Path $Root ('delivery\DirectInternetMethod_'+$targetVersion+'_Windows_Setup.exe')
$ScriptSource=Join-Path $Root 'windows\installer\DirectInternetMethod.iss'
$QaScript=Join-Path $Root 'windows\installer\R980_REAL_POSTFAIL_VM_ONLY.iss'
$QaInstaller=Join-Path $QaDir 'R980_FAILED_PRODUCT_SETUP.exe'
$App=Join-Path $env:LOCALAPPDATA 'Programs\DirectInternetMethod'
$Priv=Join-Path $env:ProgramFiles 'DirectInternetMethod\Privileged'
$Reg='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{B5388E8B-9AF3-41F4-87E2-01C9601A36CB}_is1'
$OldSetupSha='FFB9A2AE19C2E89338EE12EE8DA133F5A16DBF4DCF961678C33D77D0C3843133'
$OldGuiSha='BE9C78C0B5C007B4A46480D423079C219006B730D9589279AA466B0F14BCF00F'
$OldSvcSha='2AE7EA11A94BFA3187BC7CDF63A37CB5CD5B55C313C3966330FD280ECC9ECE41'
$Gui=Join-Path $App 'app\DirectInternetMethod.exe'
$ServiceExe=Join-Path $Priv 'app\DirectInternetMethod.Service.exe'
$OwnerFile=Join-Path $env:ProgramData 'DirectInternetMethod\UserConfig\r980-private-settings.txt'
$UserEvidence=Join-Path $App 'evidence\R980_KEEP.txt'
$steps=New-Object 'System.Collections.Generic.List[string]'
$observed=[ordered]@{
 schema=1;source=$Sha;revision='R980';status='NOT_TESTED'
 realProductPostinstallFailureObserved=$false;nativeAutomaticRollbackAccepted=$false
 powercutAccepted=$false;publisherAuthenticated=$false
 separatelyProvisionedNativeBrokerAccepted=$false
 noPhysicalMachines=$true;noReboot=$true;checks=@();errors=@()
}
function Need([bool]$pass,[string]$label) {
 if(!$pass){throw ('R980_FAIL_CLOSED_'+$label)}
 [void]$steps.Add($label)
}
function ShaFile([string]$p) { (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash }
function NativeVersion {
 if(!(Test-Path -LiteralPath $Reg)){return $null}
 return [string](Get-ItemProperty -LiteralPath $Reg).DisplayVersion
}
function Setup([string]$p) {
 $process=Start-Process -FilePath $p -ArgumentList @(
  '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART',
  '/NORESTARTAPPLICATIONS','/CLOSEAPPLICATIONS','/SP-') -Wait -PassThru -NoNewWindow
 return [int]$process.ExitCode
}
# Observe stable, selected native metadata. No ACL/registry writes or repair
# are performed here. This is a VM acceptance comparison, not a full backup.
function Get-R984NativePreimage {
 $svc=Get-CimInstance -ClassName Win32_Service -Filter "Name='DirectInternetMethodSvc'"
 if($null -eq $svc){throw 'R984_NATIVE_SCM_MISSING'}
 $sd=@(& sc.exe sdshow DirectInternetMethodSvc)
 if($LASTEXITCODE -ne 0){throw 'R984_NATIVE_SCM_SDDL_UNAVAILABLE'}
 $sddl=@($sd|ForEach-Object{$_.Trim()}|Where-Object{$_ -match '^[OGDS]:'})
 if($sddl.Count -ne 1){throw 'R984_NATIVE_SCM_SDDL_INVALID'}
 $key=Get-Item -LiteralPath $Reg -ErrorAction Stop
 $regValues=[ordered]@{}
 foreach($name in @('DisplayName','DisplayVersion','InstallLocation','UninstallString','QuietUninstallString','Publisher','DisplayIcon','NoModify','NoRepair')){
  if($key.GetValueNames() -ccontains $name){
   $regValues[$name]=[ordered]@{kind=[string]$key.GetValueKind($name);value=$key.GetValue($name,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)}
  }else{$regValues[$name]=$null}
 }
 $acl=[ordered]@{}
 $paths=[ordered]@{app=$App;privileged=$Priv;gui=$Gui;service=$ServiceExe;uninstallKey=$Reg;serviceKey='HKLM:\SYSTEM\CurrentControlSet\Services\DirectInternetMethodSvc'}
 foreach($name in $paths.Keys){
  $entry=Get-Acl -LiteralPath $paths[$name] -ErrorAction Stop
  if([string]::IsNullOrWhiteSpace($entry.Sddl)){throw ('R984_NATIVE_ACL_UNAVAILABLE_'+$name)}
  $acl[$name]=[string]$entry.Sddl
 }
 $deps=@((Get-Service -Name DirectInternetMethodSvc -ErrorAction Stop).RequiredServices|ForEach-Object{$_.Name}|Sort-Object)
 return [ordered]@{
  scm=[ordered]@{name=[string]$svc.Name;displayName=[string]$svc.DisplayName;pathName=[string]$svc.PathName;startMode=[string]$svc.StartMode;startName=[string]$svc.StartName;serviceType=[string]$svc.ServiceType;errorControl=[string]$svc.ErrorControl;dependencies=$deps;sddl=$sddl[0]}
  registry=$regValues;acl=$acl
 }
}
function Compare-R984NativePreimage($before,$after) {
 $different=@()
 foreach($section in @('scm','registry','acl')){
  if(($before[$section]|ConvertTo-Json -Compress -Depth 8) -cne ($after[$section]|ConvertTo-Json -Compress -Depth 8)){
   $different += $section
  }
 }
 return $different
}
function Get-R984HeldMediaSha([IO.FileStream]$stream) {
 $stream.Position=0
 $hasher=[Security.Cryptography.SHA256]::Create()
 try { return [Convert]::ToHexString($hasher.ComputeHash($stream)) }
 finally { $hasher.Dispose();$stream.Position=0 }
}
# QA only: exercise the unmodified production protected store policy.
# Do not add ACEs or relax ACLs to make the check pass.
function Get-R992MediaAcl([string]$Path) {
 $item=Get-Item -LiteralPath $Path -ErrorAction Stop
 if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'R992_REPARSE_DENIED'}
 $acl=Get-Acl -LiteralPath $Path -ErrorAction Stop
 $trusted=@('S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
 $owner=$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
 if($owner -cnotin $trusted){throw 'R992_UNTRUSTED_OWNER'}
 $rights=[Security.AccessControl.FileSystemRights]
 $danger=($rights::WriteData -bor $rights::AppendData -bor $rights::WriteExtendedAttributes -bor
          $rights::WriteAttributes -bor $rights::DeleteSubdirectoriesAndFiles -bor $rights::Delete -bor
          $rights::ChangePermissions -bor $rights::TakeOwnership)
 foreach($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
  if($rule.AccessControlType -eq 'Allow' -and ($rule.FileSystemRights -band $danger) -ne 0 -and
     $rule.IdentityReference.Value -cnotin $trusted){throw 'R992_UNTRUSTED_WRITE_ACE'}
 }
 return [ordered]@{owner=$owner;sddl=$acl.Sddl}
}
function Initialize-R992ProtectedMedia {
 $transactions=Join-Path $Priv 'UpdateTransactions'
 $mediaName=if($exactForward){'DirectInternetMethod-recovery-1.5.7.exe'}else{'DirectInternetMethod-recovery-1.5.4.exe'}
 $media=Join-Path $transactions $mediaName
 $priorBytes=if($exactForward){154317211}else{154270907}
 Need (!(Test-Path -LiteralPath $transactions) -and !(Test-Path -LiteralPath $media)) 'R992_FRESH_PROTECTED_SLOT'
 # Compile only the exact already-reviewed ACL policy into a disposable QA
 # probe, so the production store selection is not reimplemented here.
 $probe=Join-Path $QaDir 'R992AclProbe'
 Need (!(Test-Path -LiteralPath $probe)) 'R992_FRESH_POLICY_PROBE'
 [void](New-Item -ItemType Directory -Path $probe)
 $helper=Join-Path $Root 'windows\service\NativeProtectedUpdateAcl.cs'
 $project=Join-Path $probe 'AclProbe.csproj'
 $source=Join-Path $probe 'Program.cs'
 $escaped=[Security.SecurityElement]::Escape($helper)
 $xml='<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net10.0-windows</TargetFramework><Nullable>enable</Nullable></PropertyGroup><ItemGroup><Compile Include="'+$escaped+'" Link="NativeProtectedUpdateAcl.cs" /></ItemGroup></Project>'
 [IO.File]::WriteAllText($project,$xml,[Text.UTF8Encoding]::new($false))
 $code=@'
using System;
using System.IO;
using System.Collections.Generic;
using System.Text.RegularExpressions;
using DirectInternetMethod.Service;
internal static class Probe
{
    public static int Main(string[] args)
    {
        if (!OperatingSystem.IsWindows()) return 90;
        if (args.Length == 2 && args[0] == "--check-tree")
        {
            var store = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                "DirectInternetMethod", "Privileged", "UpdateTransactions");
            var root = Path.GetFullPath(args[1]);
            if (!string.Equals(Path.GetDirectoryName(root), store, StringComparison.OrdinalIgnoreCase) ||
                !Regex.IsMatch(Path.GetFileName(root), @"^dim-universal-[a-zA-Z0-9_-]+$") ||
                !NativeProtectedUpdateAcl.IsProtectedExistingDirectory(store)) return 91;
            var queue = new Stack<string>();
            queue.Push(root);
            int nodes = 0;
            while (queue.Count != 0)
            {
                var node = queue.Pop();
                if (++nodes > 512) return 92;
                var attrs = File.GetAttributes(node);
                if ((attrs & FileAttributes.ReparsePoint) != 0) return 93;
                if ((attrs & FileAttributes.Directory) != 0)
                {
                    if (!NativeProtectedUpdateAcl.IsProtectedExistingDirectory(node)) return 94;
                    foreach (var child in Directory.EnumerateFileSystemEntries(node))
                    {
                        if (queue.Count + nodes >= 512) return 92;
                        queue.Push(child);
                    }
                }
                else if (!NativeProtectedUpdateAcl.IsProtectedExistingFile(node)) return 95;
            }
            Console.WriteLine("R1055_PROTECTED_TREE_NODES=" + nodes);
            return 0;
        }
        if (args.Length != 1) return 90;
        var p = NativeProtectedUpdateAcl.PrepareProtectedTransactionDirectory(args[0]);
        Console.WriteLine(p);
        return 0;
    }
}
'@
 [IO.File]::WriteAllText($source,$code,[Text.UTF8Encoding]::new($false))
 & dotnet build $project --configuration Release --nologo --verbosity quiet -p:NuGetAudit=false | Out-Host
 Need ($LASTEXITCODE -eq 0) 'R992_PRODUCTION_ACL_POLICY_COMPILED'
 $dll=Join-Path $probe 'bin\Release\net10.0-windows\AclProbe.dll'
 $result=& dotnet $dll (Join-Path $Priv 'app')
 Need ($LASTEXITCODE -eq 0 -and ([string]$result).Trim() -ceq $transactions) 'R992_ACTUAL_PRODUCTION_STORE_SELECTED'
 $directoryAcl=Get-R992MediaAcl $transactions
 $free=[IO.DriveInfo]::new([IO.Path]::GetPathRoot($transactions)).AvailableFreeSpace
 Need ($free -ge 220000000) 'R992_BOUNDED_STORAGE_AVAILABLE'
 # Exclusive destination creation inherits the already-verified directory ACL.
 # Retire ONLY the download owned by this fixture, after verifying the copy.
 $input=$null;$output=$null
 try{
  $input=[IO.File]::Open($Old,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
  Need ($input.Length -eq $priorBytes -and (Get-R984HeldMediaSha $input) -ceq $OldSetupSha) 'R992_SOURCE_PIN_BEFORE_COPY'
  $output=[IO.File]::Open($media,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
  $input.CopyTo($output)
  $output.Flush($true)
 }finally{
  if($null -ne $output){$output.Dispose()}
  if($null -ne $input){$input.Dispose()}
 }
 $fileAcl=Get-R992MediaAcl $media
 Need ((Get-Item -LiteralPath $media).Length -eq $priorBytes -and
       (ShaFile $media) -ceq $OldSetupSha -and (ShaFile $Old) -ceq $OldSetupSha) 'R992_PROTECTED_PRIOR_MEDIA_PIN'
 Remove-Item -LiteralPath $Old -Force
 Need (!(Test-Path -LiteralPath $Old)) 'R992_PROTECTED_MEDIA_SOURCE_RETIRED'
 return [ordered]@{path=$media;directoryAcl=$directoryAcl;fileAcl=$fileAcl}
}
# Exact VM-only preimage inputs: no owner-host data and no bulk directory copy.
function Initialize-R1056Preimage([string]$Source,[string]$Store,[string]$ReceiptPin){
 $root=Join-Path $Store 'dim-universal-native-preimage'
 $srcPair=Join-Path $Source 'r1045-native-pair'
 $dstPair=Join-Path $root 'r1045-native-pair'
 $receipt=Join-Path $Source 'R1044_EXACT_157_VM_RESULT.json'
 Need (!(Test-Path -LiteralPath $root) -and (ShaFile $receipt) -ceq $ReceiptPin) 'R1056_FRESH_PREIMAGE_SLOT'
 $prior=Get-Content -LiteralPath $receipt -Raw|ConvertFrom-Json
 $p=$prior.firstUninstaller
 Need ($p.name -cmatch '^unins[0-9]{3}[.]exe$' -and
       $p.datName -ceq ($p.name.Substring(0,$p.name.Length-4)+'.dat') -and
       $p.exeSha -cmatch '^[A-F0-9]{64}$' -and $p.datSha -cmatch '^[A-F0-9]{64}$') 'R1056_EXACT_PAIR_NAMES_AND_PINS'
 Need (@(Get-ChildItem -LiteralPath $srcPair -Force).Count -eq 2) 'R1056_SOURCE_PAIR_SCOPE'
 $pairAcl=Get-Acl -LiteralPath $srcPair
 [void](Get-R992MediaAcl $srcPair)
 Need ($pairAcl.AreAccessRulesProtected -and @($pairAcl.Access).Count -eq 2) 'R1056_SOURCE_ESCROW_ACL'
 [void](New-Item -ItemType Directory -Path $root)
 [void](New-Item -ItemType Directory -Path $dstPair)
 Set-Acl -LiteralPath $dstPair -AclObject $pairAcl
 Need ((Get-Acl -LiteralPath $dstPair).Sddl -ceq $pairAcl.Sddl) 'R1056_DEST_ESCROW_ACL'
 $rows=@(
  @{src=$receipt;dst=(Join-Path $root 'R1044_EXACT_157_VM_RESULT.json');pin=$ReceiptPin;limit=65535},
  @{src=(Join-Path $srcPair $p.name);dst=(Join-Path $dstPair $p.name);pin=$p.exeSha;limit=8000000},
  @{src=(Join-Path $srcPair $p.datName);dst=(Join-Path $dstPair $p.datName);pin=$p.datSha;limit=2000000}
 )
 foreach($row in $rows){
  $node=Get-Item -LiteralPath $row.src -Force
  Need (!$node.PSIsContainer -and $node.Length -gt 0 -and $node.Length -le $row.limit -and
        ($node.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) 'R1056_BOUNDED_SOURCE_FILE'
  $input=[IO.File]::Open($row.src,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
  try{
   Need ((Get-R984HeldMediaSha $input) -ceq $row.pin) 'R1056_SOURCE_SHA'
   $output=[IO.File]::Open($row.dst,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
   try{$input.CopyTo($output);$output.Flush($true)}finally{$output.Dispose()}
  }finally{$input.Dispose()}
  Need ((ShaFile $row.dst) -ceq $row.pin -and (ShaFile $row.src) -ceq $row.pin) 'R1056_COPIED_SHA'
  $row['acl']=Get-R992MediaAcl $row.dst
 }
 $dll=Join-Path $QaDir 'R992AclProbe\bin\Release\net10.0-windows\AclProbe.dll'
 $nodes=& dotnet $dll '--check-tree' $root
 Need ($LASTEXITCODE -eq 0 -and ([string]$nodes).Trim() -ceq 'R1055_PROTECTED_TREE_NODES=5') 'R1056_PROTECTED_PREIMAGE_TREE'
 # Only retire the three known fixture-owned inputs after all checks.
 foreach($row in $rows){
  Need ((ShaFile $row.src) -ceq $row.pin -and (ShaFile $row.dst) -ceq $row.pin) 'R1056_PRE_RETIRE_SHA'
  Remove-Item -LiteralPath $row.src -Force
 }
 [IO.Directory]::Delete($srcPair)
 Need (!(Test-Path -LiteralPath $receipt) -and !(Test-Path -LiteralPath $srcPair)) 'R1056_SOURCE_PREIMAGE_RETIRED'
 return [ordered]@{root=$root;pair=$dstPair;rows=$rows;rootAcl=(Get-R992MediaAcl $root);pairAcl=(Get-R992MediaAcl $dstPair)}
}
function Network {
 return [ordered]@{
  dns=(@(Get-DnsClientServerAddress -AddressFamily IPv4 |
   Select-Object InterfaceIndex,ServerAddresses |
   Sort-Object InterfaceIndex |ConvertTo-Json -Compress -Depth 4) -join '')
  routes=(@(Get-NetRoute -DestinationPrefix '0.0.0.0/0' |
   Select-Object InterfaceIndex,NextHop,RouteMetric |
   Sort-Object InterfaceIndex,NextHop |ConvertTo-Json -Compress -Depth 4) -join '')
 }
}

# Reject ALL unreviewed hosts and requests BEFORE any native file modification.
if($env:CI -cne 'true' -or $env:GITHUB_ACTIONS -cne 'true' -or
 $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or
 $env:GITHUB_REPOSITORY -cne 'GOD13emad/DirectInternetMethod' -or
 $env:GITHUB_EVENT_NAME -cne 'workflow_dispatch' -or
 $env:GITHUB_REF -cne 'refs/heads/feature/universal-install-engine' -or
 $env:R980_EXPECTED_SHA -cne $Sha -or $Sha -cnotmatch '^[0-9a-f]{40}$' -or
 (git -C $Root rev-parse HEAD).Trim() -cne $Sha){
 throw 'R980_DISPOSABLE_REVIEWED_VM_ONLY'
}
$principal=[Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if(!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){
 throw 'R980_GITHUB_VM_ADMIN_REQUIRED'
}
if(!(Test-Path -LiteralPath $Build) -or (Test-Path -LiteralPath $QaDir) -or
   (Test-Path -LiteralPath $QaScript) -or (Test-Path -LiteralPath $App) -or
   (Test-Path -LiteralPath $Priv) -or (Test-Path -LiteralPath $Reg)){
 throw 'R980_NOT_FRESH_VM_OR_BUILD_MISSING'
}
$build=Get-Content -LiteralPath $Build -Raw | ConvertFrom-Json
$expectedBuild=if($exactForward){'PASS_PRIVATE_FORWARD_ENGINE_BUILD_ONLY'}else{'PASS_ISOLATED_HOSTED_V157_BUILD'}
if($build.status -cne $expectedBuild -or $build.version -cne $targetVersion -or $build.head -cne $Sha -or
   (ShaFile $ProductInstaller) -cne $build.installerSha){
 throw 'R980_BUILT_CANDIDATE_NOT_PINNED'
}
[void](New-Item -ItemType Directory -Path $QaDir)
$original=[IO.File]::ReadAllText($ScriptSource)
$originalHash=ShaFile $ScriptSource
$LF=[string][char]10
$normalized=$original.Replace(([string][char]13+$LF),$LF)
$script:modified=$normalized
$heldOldSetup=$null
$r992Record=$null
$r1056Record=$null
$heldPreimage=@()
function ReplaceOnce([string]$old,[string]$new) {
 $count=[regex]::Matches($script:modified,[regex]::Escape($old)).Count
 if($count -ne 1){throw ('R980_ISS_SOURCE_ANCHOR_'+$count)}
 $script:modified=$script:modified.Replace($old,$new)
}
try {
 $iscc=Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Inno Setup 6\ISCC.exe'
 if(!(Test-Path -LiteralPath $iscc)){$iscc=Join-Path $env:ProgramFiles 'Inno Setup 6\ISCC.exe'}
 Need (Test-Path -LiteralPath $iscc -PathType Leaf) 'INNO_COMPILER_PRESENT'
 ReplaceOnce 'OutputDir=..\..\delivery' ('OutputDir='+$QaDir)
 ReplaceOnce 'OutputBaseFilename=DirectInternetMethod_1.5.7_Windows_Setup' 'OutputBaseFilename=R980_FAILED_PRODUCT_SETUP'
 if($exactForward){
  ReplaceOnce 'OutputBaseFilename=DirectInternetMethod_{#MyAppVersion}_Windows_Setup' 'OutputBaseFilename=R980_FAILED_PRODUCT_SETUP'
 }
 $oldCall='    InstallOrUpdateCtrldService();'+$LF+'    InstallOrUpdateService();'
 $newCall='    InstallOrUpdateCtrldService();'+$LF+
     "    RaiseException('R980_VM_ONLY_FORCED_NATIVE_POSTINSTALL_FAILURE');"+$LF+
     '    InstallOrUpdateService();'
 ReplaceOnce $oldCall $newCall
 Need ($script:modified -cne $normalized) 'QA_ISS_COPY_CHANGED'
 [IO.File]::WriteAllText($QaScript,$script:modified,[Text.UTF8Encoding]::new($false))
 if($exactForward){
  Need ($build.manifestSha -cmatch '^[A-F0-9]{64}$' -and
   (ShaFile (Join-Path $Root 'windows/manifest.json')) -ceq $build.manifestSha) 'R1049_FORWARD_BUILD_MANIFEST_PIN'
  & $iscc /Qp "/DDIMForwardVersion=$targetVersion" "/DDIMForwardManifestSHA=$($build.manifestSha)" $QaScript
 }else{ & $iscc /Qp $QaScript }
 Need ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $QaInstaller -PathType Leaf) -and
       (Get-Item $QaInstaller).Length -gt 50000000) 'ACTUAL_PRODUCT_QA_SETUP_COMPILED'
 Need ((ShaFile $ScriptSource) -ceq $originalHash -and
       (ShaFile $ProductInstaller) -ceq $build.installerSha) 'PRODUCTION_INSTALLER_UNCHANGED'
 $observed['qaInstallerSha']=ShaFile $QaInstaller
 # Pinned official public stable installer; never an arbitrary downloaded EXE.
 $netBefore=Network
 $observed['networkBefore']=$netBefore
 if($exactForward){
  $env:R1044_EXPECTED_SHA=$Sha
  try{
   $env:GH_TOKEN=$artifactReadToken
   & pwsh -NoProfile -NonInteractive -File (Join-Path $Root 'tests/r1044_windows_exact_157_preimage_vm.ps1') -BaselineOnly -RetainOriginalNativePair
   Need ($LASTEXITCODE -eq 0) 'R1049_ORIGINAL_BASELINE_AND_NATIVE_PAIR_PREPARED'
  }finally{
   [Environment]::SetEnvironmentVariable('GH_TOKEN',$null,'Process')
   [Environment]::SetEnvironmentVariable('R1044_EXPECTED_SHA',$null,'Process')
   $artifactReadToken=$null
  }
  $baselineDir=Join-Path $env:RUNNER_TEMP 'DIM_R1044_EXACT_157'
  $baseReceipt=Join-Path $baselineDir 'R1044_EXACT_157_VM_RESULT.json'
  $baseline=Get-Content -LiteralPath $baseReceipt -Raw|ConvertFrom-Json
  Need ($baseline.source -ceq $Sha -and $baseline.status -ceq 'PASS_R1048_EXACT_157_BASELINE_READY_VM_ONLY' -and
    $baseline.originalNativePairRetained -eq $true -and $baseline.artifactId -eq 15677791339) 'R1049_EXACT_PRIOR_NATIVE_RECEIPT'
  $Old=Join-Path $baselineDir 'DirectInternetMethod_1.5.7_Windows_Setup.exe'
  $OldSetupSha=$baseline.baselineSetupSha
  $OldGuiSha=$baseline.baselineGuiSha
  $OldSvcSha=$baseline.baselineServiceSha
  Need ((ShaFile $Old) -ceq $OldSetupSha) 'R1049_ORIGINAL_PRIOR_MEDIA_PIN'
  $observed['baselineVersion']=$priorVersion
  $observed['targetVersion']=$targetVersion
  $observed['r1049PriorReceiptSha']=ShaFile $baseReceipt
  $provider=Join-Path $App 'app\router_gateway\providers.json'
  Need (Test-Path -LiteralPath $provider -PathType Leaf) 'R1049_BASELINE_PROVIDER_PRESENT'
  [IO.File]::AppendAllText($provider,[Environment]::NewLine+' ')
  $providerSha=ShaFile $provider
 }else{
  Invoke-WebRequest -UseBasicParsing -Uri 'https://github.com/GOD13emad/DirectInternetMethod/releases/download/v1.5.4/DirectInternetMethod_1.5.4_Windows_Setup.exe' -OutFile $Old -MaximumRedirection 5 -TimeoutSec 180
  Need ((Get-Item $Old).Length -eq 154270907 -and (ShaFile $Old) -ceq $OldSetupSha) 'EXACT_PUBLIC_STABLE_INSTALLER_PIN'
  Need ((Setup $Old) -eq 0) 'PUBLIC_STABLE_FRESH_INNO_INSTALL'
 }
 Need ((NativeVersion) -ceq $priorVersion) 'PUBLIC_STABLE_HKLM_APPID'
 Need ((ShaFile $Gui) -ceq $OldGuiSha -and (ShaFile $ServiceExe) -ceq $OldSvcSha) 'PUBLIC_STABLE_INSTALLED_BINARY_HASHES'
 [void](New-Item -ItemType Directory -Path (Split-Path $OwnerFile) -Force)
 [IO.File]::WriteAllText($OwnerFile,'R980_OWNER_SETTINGS_PRESERVE')
 [void](New-Item -ItemType Directory -Path (Split-Path $UserEvidence) -Force)
 [IO.File]::WriteAllText($UserEvidence,'R980_UNKNOWN_USER_EVIDENCE_KEEP')
 $ownerHash=ShaFile $OwnerFile
 $evidenceHash=ShaFile $UserEvidence
 if($r992Mode){
  $r992Record=Initialize-R992ProtectedMedia
  $Old=$r992Record.path
  $observed['r992Scope']='ACTUAL_PRODUCTION_STORE_POLICY_VM_ONLY'
  $observed['r992Before']=$r992Record
  if($exactForward -and $r993Mode){
   $r1056Record=Initialize-R1056Preimage $baselineDir (Split-Path -Parent $Old) $observed.r1049PriorReceiptSha
   foreach($row in $r1056Record.rows){
    $handle=[IO.File]::Open($row.dst,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    $heldPreimage+=@($handle)
    Need ((Get-R984HeldMediaSha $handle) -ceq $row.pin) 'R1056_HELD_PREIMAGE_SHA'
    $denied=$false
    try{
     $unexpected=[IO.File]::Open($row.dst,[IO.FileMode]::Open,[IO.FileAccess]::Write,([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
     $unexpected.Dispose()
    }catch [IO.IOException]{$denied=(($_.Exception.HResult -band 0xffff) -eq 32)}
    Need $denied 'R1056_HELD_PREIMAGE_WRITE_DENIED'
   }
  }
 }
 if($r984Mode){
  $observed['r984Scope']='R984_NATIVE_METADATA_OBSERVED_NOT_FULL_PREIMAGE'
  $observed['r984Before']=Get-R984NativePreimage
 }
 if($r984Mode -or $r992Mode){
  $priorBytes=if($exactForward){154317211}else{154270907}
  Need (((Get-Item -LiteralPath $Old).Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) 'R984_OLD_SETUP_NOT_REPARSE'
  # Hold the exact prior asset across the existing broker's native child exit
  # and rollback; no extra copy and no ordinary write/delete sharing.
  $heldOldSetup=[IO.File]::Open($Old,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
  Need ($heldOldSetup.Length -eq $priorBytes -and (Get-R984HeldMediaSha $heldOldSetup) -ceq $OldSetupSha) 'R984_HELD_OLD_SETUP_SHA_PIN'
  $writeDenied=$false
  try{
   $unexpected=[IO.File]::Open($Old,[IO.FileMode]::Open,[IO.FileAccess]::Write,([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
   $unexpected.Dispose()
  }catch [IO.IOException]{
   $writeDenied=(($_.Exception.HResult -band 0xffff) -eq 32)
  }
  Need $writeDenied 'R984_HELD_OLD_SETUP_WRITE_DENIED'
 }

 if(-not $CommonBrokerRecovery){
 $exitCode=Setup $QaInstaller
 $observed['failingInstallerExitCode']=$exitCode
 Need ($exitCode -ne 0) 'REAL_PRODUCT_POSTINSTALL_EXPLICIT_FAILURE'
 Need ((ShaFile $OwnerFile) -ceq $ownerHash -and
       (ShaFile $UserEvidence) -ceq $evidenceHash) 'NATIVE_FAILURE_PRESERVED_UNKNOWN_OWNER_DATA'
 $afterVersion=NativeVersion
 $afterGuiSha=if(Test-Path -LiteralPath $Gui){ShaFile $Gui}else{''}
 $afterSvcSha=if(Test-Path -LiteralPath $ServiceExe){ShaFile $ServiceExe}else{''}
 $observed['afterFailure']=[ordered]@{
   registeredVersion=$afterVersion;guiSha256=$afterGuiSha;serviceSha256=$afterSvcSha
   matchesOldGui=($afterGuiSha -ceq $OldGuiSha);matchesNewGui=($afterGuiSha -ceq $build.guiSha)
   matchesOldService=($afterSvcSha -ceq $OldSvcSha);matchesNewService=($afterSvcSha -ceq $build.serviceSha)
 }
 # Prove we reached failure AFTER actual Inno payload replacement.
 Need ($afterGuiSha -ceq $build.guiSha -and $afterSvcSha -ceq $build.serviceSha) 'REAL_CANDIDATE_FILES_APPLIED_BEFORE_FAILURE'
 $observed.realProductPostinstallFailureObserved=$true
 $observed.nativeAutomaticRollbackAccepted=$false

 # Explicit old-Setup reinstall is a recovery REFERENCE, not automatic
 # native rollback or an accepted general product broker.
 $restoreExit=Setup $Old
 $observed['explicitOldSetupExitCode']=$restoreExit
 Need ($restoreExit -eq 0) 'EXPLICIT_PINNED_OLD_SETUP_REINSTALL'
 Need ((NativeVersion) -ceq '1.5.4' -and
       (ShaFile $Gui) -ceq $OldGuiSha -and
       (ShaFile $ServiceExe) -ceq $OldSvcSha) 'EXPLICIT_REINSTALL_RESTORED_STABLE_NATIVE_BINARIES'
 $nativeSvc=Get-Service -Name DirectInternetMethodSvc -ErrorAction Stop
 Need ($nativeSvc.Status -eq 'Running') 'EXPLICIT_REINSTALL_RESTORED_NATIVE_SERVICE_RUNNING'
 $innoLogs=@(Get-ChildItem -LiteralPath $App -Force -File |
             Where-Object {$_.Name -match '^unins[0-9]{3}[.]exe$'})
 Need ($innoLogs.Count -eq 1) 'EXPLICIT_REINSTALL_ONE_INNO_UNINSTALLER'
 Need (!(Test-Path -LiteralPath ('HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\{B5388E8B-9AF3-41F4-87E2-01C9601A36CB}_is1'))) 'NO_DUPLICATE_HKCU_APPID'
 Need ((ShaFile $OwnerFile) -ceq $ownerHash -and
       (ShaFile $UserEvidence) -ceq $evidenceHash) 'EXPLICIT_REINSTALL_PRESERVED_OWNER_DATA'
 } else {
  # Exact restored source must be present and pinned BEFORE the first native mutation.
  $r982input=Join-Path $QaDir 'R982_RECOVERY_INPUTS.json'
  $r982out=Join-Path $QaDir 'R982_REAL_NATIVE_BROKER_VM_RESULT.json'
  $r982plan=@{source=$Sha;new_gui=[string]$build.guiSha;new_service=[string]$build.serviceSha;failed_setup_sha=(ShaFile $QaInstaller)}
  [IO.File]::WriteAllText($r982input,($r982plan|ConvertTo-Json -Compress),[Text.UTF8Encoding]::new($false))
  $script=Join-Path $Root 'tests/r982_windows_real_native_compensation_vm.py'
  & python $script
  if($LASTEXITCODE -ne 0){throw 'R982_COMMON_BROKER_NATIVE_COMPENSATION_UNRESOLVED'}
  $result=Get-Content -LiteralPath $r982out -Raw|ConvertFrom-Json
  Need ($result.status -ceq 'R982_REAL_INNO_FAILED_OLD_RESTORED_VIA_COMMON_BROKER' -and
        $result.real_inno_native_restore_invoked_by_common_fixture -eq $true -and
        $result.native_production_broker_accepted -eq $false -and
        $result.real_product_failed_setup_exit -eq 67) 'R982_REAL_COMMON_BROKER_VM_EVIDENCE'
  Need ((NativeVersion) -ceq $priorVersion -and (ShaFile $Gui) -ceq $OldGuiSha -and
        (ShaFile $ServiceExe) -ceq $OldSvcSha -and
        (Get-Service DirectInternetMethodSvc).Status -eq 'Running') 'R982_REAL_NATIVE_RETURNED_TO_OLD'
  Need ((ShaFile $OwnerFile) -ceq $ownerHash -and
        (ShaFile $UserEvidence) -ceq $evidenceHash) 'R982_UNTOUCHED_OWNER_DATA'
  if($exactForward){
   Need ($result.r1049_exact_private_forward -eq $true -and
    $result.r1049_selected_native_pair_restored -eq $true -and
    $result.r1049_restored_immutable_files -eq 680 -and
    $result.r1049_prior_receipt_sha256 -ceq $observed.r1049PriorReceiptSha -and
    (ShaFile $provider) -ceq $providerSha) 'R1049_COMMON_COMPENSATION_NATIVE_PREIMAGE_AND_PROVIDER'
  }
  if($env:R983_CRASH_RECOVERY -ceq 'true'){
   Need ($result.r983_child_exit -eq 79 -and
         $result.r983_reopened_common_broker_recovered -eq $true -and
         $result.r983_crash_scope -ceq 'AFTER_REAL_INNO_EXIT_BEFORE_COMPENSATION' -and
         $result.r983_os_service_supervisor_accepted -eq $false -and
         $result.r983_reboot_accepted -eq $false) 'R983_REAL_NATIVE_CHILD_EXIT_RECOVERED'
   $observed['r983AbruptChildRecoveryObserved']=$true
   Need ($result.r986_fresh_recovery_process -eq $true -and
         $result.r986_recovery_worker_pid -gt 0 -and
         $result.r986_observer_pid -gt 0 -and
         $result.r986_recovery_worker_pid -ne $result.r986_observer_pid -and
         $result.r986_dispatch_sha256 -cmatch '^[a-f0-9]{64}$' -and
         $result.r986_recovery_replay_denied -eq $true -and
         $result.r986_os_supervisor_accepted -eq $false) 'R986_FRESH_RECOVERY_PROCESS_CONFIRMED'
   $observed['r986FreshRecoveryProcessObserved']=$true
   if($exactForward){
    Need ($result.r1051_exact_forward_process_recovery -eq $true -and
          $result.r1051_restored_preimage_sha256 -cmatch '^[a-f0-9]{64}$') 'R1051_EXACT_FORWARD_PROCESS_RECOVERY'
   }
   if($r993Mode){
    $ownerSid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    Need ($result.r993_os_scheduled_recovery -eq $true -and
          $result.r993_task_sid -ceq $ownerSid -and
          $result.r993_task_sid -cne 'S-1-5-18' -and
          $result.r993_task_name -cmatch '^DIMR993VM-[a-f0-9]{12}$' -and
          $result.r993_task_launcher_pid -gt 0 -and
          $result.r993_task_worker_exit -eq 0 -and
          $result.r993_os_supervisor_accepted -eq $false -and
          $result.r993_reboot_accepted -eq $false) 'R993_REAL_NATIVE_OS_SCHEDULED_RECOVERY'
    $observed['r993OsScheduledS4uRecoveryObserved']=$true
    if($exactForward){
     Need ($result.r1054_exact_forward_os_scheduled_recovery -eq $true) 'R1054_EXACT_FORWARD_OS_SCHEDULED_RECOVERY'
     Need ($result.r1057_worker_manifest_sha256 -cmatch '^[a-f0-9]{64}$' -and
           $result.r1057_worker_files -ge 10 -and $result.r1057_worker_files -le 64 -and
           $result.r1057_worker_bundle_retired -eq $true) 'R1057_PROTECTED_WORKER_EVIDENCE'
     $tree=$result.r1055_protected_journal_tree
     Need ($null -ne $tree -and @($tree.PSObject.Properties).Count -eq 5) 'R1055_PROTECTED_JOURNAL_EVIDENCE'
     foreach($n in @('before','after','parent_before','parent_after_child','parent_after')){
      Need ($tree.$n -ge 1 -and $tree.$n -le 512) 'R1055_PROTECTED_JOURNAL_NODE_COUNT'
     }
    }
    if($r994Mode){
     Need ($result.r994_registrar_exit -eq 81 -and
           $result.r994_os_trigger_after_registrar_exit -eq $true -and
           $result.r994_registrar_pid -gt 0 -and
           $result.r994_registrar_pid -ne $result.r993_task_launcher_pid -and
           $result.r994_registrar_pid -ne $result.r986_recovery_worker_pid -and
           $result.r994_registrar_pid -ne $result.r986_observer_pid -and
           $result.r994_production_authority_accepted -eq $false -and
           $result.r994_reboot_accepted -eq $false) 'R994_REAL_NATIVE_REGISTRAR_EXIT_RECOVERY'
     $observed['r994OsTaskRecoveryAfterRegistrarExitObserved']=$true
    }
   }
  }
  $observed.realProductPostinstallFailureObserved=$true
  $observed['r982CommonBrokerVm']=$result
  $observed['vmFixtureAutomaticCompensationObserved']=$true
 }
 if($r984Mode){
  $observed['r984After']=Get-R984NativePreimage
  $observed['r984MetadataDifferences']=@(Compare-R984NativePreimage $observed.r984Before $observed.r984After)
  Need ($observed.r984MetadataDifferences.Count -eq 0) 'R984_SELECTED_NATIVE_PREIMAGE_EQUAL'
 }
 if($r984Mode -or $r992Mode){
  Need ((Get-R984HeldMediaSha $heldOldSetup) -ceq $OldSetupSha -and (ShaFile $Old) -ceq $OldSetupSha) 'R984_HELD_OLD_SETUP_SHA_UNCHANGED'
  $observed['r984HeldMediaThroughRecovery']=$true
  if($exactForward){$observed['r1053ExactPriorProtectedMediaHeld']=$true}
 }
 if($r992Mode){
  $afterDir=Get-R992MediaAcl (Split-Path -Parent $Old)
  $afterFile=Get-R992MediaAcl $Old
  Need ($afterDir.sddl -ceq $r992Record.directoryAcl.sddl -and
        $afterFile.sddl -ceq $r992Record.fileAcl.sddl -and
        (ShaFile $Old) -ceq $OldSetupSha -and
        $result.r992_protected_recovery_media -eq $true) 'R992_PROTECTED_PRIOR_MEDIA_UNCHANGED'
  if($exactForward -and $r993Mode){
   Need ($null -ne $r1056Record -and $heldPreimage.Count -eq 3) 'R1056_HELD_PREIMAGE_REQUIRED'
   $owned=@(Get-ChildItem -LiteralPath (Split-Path -Parent $Old) -Force)
   Need ($owned.Count -eq 2 -and @($owned.FullName|Where-Object{$_ -cnotin @($Old,$r1056Record.root)}).Count -eq 0) 'R1055_PROTECTED_FIXTURE_CLEANUP_COMPLETE'
   Need ((Get-R992MediaAcl $r1056Record.root).sddl -ceq $r1056Record.rootAcl.sddl -and
         (Get-R992MediaAcl $r1056Record.pair).sddl -ceq $r1056Record.pairAcl.sddl) 'R1056_PREIMAGE_DIRECTORY_ACL_UNCHANGED'
   for($i=0;$i -lt 3;$i++){
    $row=$r1056Record.rows[$i]
    Need ((Get-R984HeldMediaSha $heldPreimage[$i]) -ceq $row.pin -and
          (ShaFile $row.dst) -ceq $row.pin -and
          (Get-R992MediaAcl $row.dst).sddl -ceq $row.acl.sddl) 'R1056_PREIMAGE_SHA_ACL_UNCHANGED'
   }
   $observed['r1056ProtectedInputsVerified']=3
  }
  $observed['r992ProtectedMediaRecovered']=$true
  $observed['r992After']=[ordered]@{directoryAcl=$afterDir;fileAcl=$afterFile}
 }
 $afterNetwork=Network
 $observed['networkAfter']=$afterNetwork
 Need ($afterNetwork.dns -ceq $netBefore.dns -and
       $afterNetwork.routes -ceq $netBefore.routes) 'NO_NETWORK_DNS_ROUTE_DRIFT'
 if($CommonBrokerRecovery){
  $observed.revision='R982'
  $observed.status='PASS_R982_REAL_PRODUCT_NATIVE_COMPENSATION_VM_ONLY'
 } else {
  $observed.status='PASS_REAL_PRODUCT_INNO_POSTINSTALL_FAILURE_REQUIRES_EXTERNAL_RECOVERY'
 }
} catch {
 $observed.errors=@($observed.errors)+@($_.Exception.Message)
 $observed.status='FAIL_CLOSED_REAL_POSTINSTALL_EXPERIMENT'
} finally {
 if($null -ne $heldOldSetup){$heldOldSetup.Dispose()}
 foreach($handle in $heldPreimage){$handle.Dispose()}
 # Preserve failed evidence; retire only the exact known media in this
 # disposable VM after all scoped acceptance controls succeeded.
 if($r992Mode -and $observed.status -ceq 'PASS_R982_REAL_PRODUCT_NATIVE_COMPENSATION_VM_ONLY'){
  try{
   if($null -ne $r1056Record){
    foreach($row in $r1056Record.rows){
     Need ((ShaFile $row.dst) -ceq $row.pin -and (Get-R992MediaAcl $row.dst).sddl -ceq $row.acl.sddl) 'R1056_FINAL_RETIRE_PIN'
    }
    foreach($row in $r1056Record.rows){Remove-Item -LiteralPath $row.dst -Force}
    [IO.Directory]::Delete($r1056Record.pair)
    [IO.Directory]::Delete($r1056Record.root)
    Need (!(Test-Path -LiteralPath $r1056Record.root)) 'R1056_OWNED_PREIMAGE_RETIRED'
   }
   if((ShaFile $Old) -cne $OldSetupSha){throw 'R992_RETIRE_SHA_DRIFT'}
   Remove-Item -LiteralPath $Old -Force
   $dir=Split-Path -Parent $Old
   if(@(Get-ChildItem -LiteralPath $dir -Force).Count -eq 0){[IO.Directory]::Delete($dir)}
   Need (!(Test-Path -LiteralPath $Old)) 'R992_OWNED_PRIOR_MEDIA_RETIRED'
  }catch{
   $observed.errors=@($observed.errors)+@($_.Exception.Message)
   $observed.status='FAIL_CLOSED_REAL_POSTINSTALL_EXPERIMENT'
  }
 }
 $observed.checks=$steps.ToArray()
 $observed|ConvertTo-Json -Depth 9 |Set-Content -LiteralPath $Report -Encoding utf8
 if(Test-Path -LiteralPath $QaScript -PathType Leaf) {
  Remove-Item -LiteralPath $QaScript -Force
 }
}
Write-Output ('R980_REAL_NATIVE_FAILURE_STATUS='+$observed.status)
Write-Output ('R980_PROBE_REPORT='+$Report)
$expectedStatus=if($CommonBrokerRecovery){
 'PASS_R982_REAL_PRODUCT_NATIVE_COMPENSATION_VM_ONLY'
}else{
 'PASS_REAL_PRODUCT_INNO_POSTINSTALL_FAILURE_REQUIRES_EXTERNAL_RECOVERY'
}
if($observed.status -cne $expectedStatus){exit 31}