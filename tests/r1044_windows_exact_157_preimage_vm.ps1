# R1044 QA only: original private 1.5.7 Inno installed and reinstalled in
# a disposable GitHub-hosted Windows VM; full native rollback is NOT accepted.
[CmdletBinding()]
param([switch]$BaselineOnly,[switch]$RetainOriginalNativePair,
 [switch]$RestorePreparedBaseline,[string]$BaselineReceiptSha256="")
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$manifestSha='31891E3FD101D99EABB1D46330C47B85A792D903F12D968FB80DCF595235E6A4'
$guiSha='2CA03FB38BE65394405561EFC2164DC662158487D3327514FD447B937301E32A'
$serviceSha='73A91E10AB93CBD3D7E2AE4116337FD200DEE9D51311E78460A9C1B321BF352B'
$setupSha='D0E433FFAC6BFAFD1F049B8A1B3729291E1AC15FA7EE28850175200CAA90EEA5'
$zipDigest='sha256:c5cae30b5a4f7838a1350d8a1bdde1469608c4da3bb268067665b65fb651c606'
$artId=15677791339
$originalRun=47015217170
$originalSource='ca6ea0926e4580e60fbba1b8701d4d863ded272e'
$artifactName='r846-windows-v157-private-verified-47015217170'
if($env:CI -cne 'true' -or $env:GITHUB_ACTIONS -cne 'true' -or
   $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or
   $env:GITHUB_REPOSITORY -cne 'GOD13emad/DirectInternetMethod' -or
   $env:GITHUB_EVENT_NAME -cne 'workflow_dispatch' -or
   $env:GITHUB_REF -cne 'refs/heads/feature/universal-install-engine' -or
   $env:GITHUB_SHA -cnotmatch '^[0-9a-f]{40}$' -or
   $env:R1044_EXPECTED_SHA -cne $env:GITHUB_SHA -or
   [string]::IsNullOrWhiteSpace($env:GITHUB_WORKSPACE) -or
   [string]::IsNullOrWhiteSpace($env:RUNNER_TEMP) -or
   (!$RestorePreparedBaseline -and [string]::IsNullOrWhiteSpace($env:GH_TOKEN))){
 throw 'R1044_REVIEWED_GITHUB_VM_ONLY'
}
if((git -C $env:GITHUB_WORKSPACE rev-parse HEAD).Trim() -cne $env:GITHUB_SHA){
 throw 'R1044_EXACT_GIT_SHA_REQUIRED'
}
$principal=[Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if(!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){
 throw 'R1044_DISPOSABLE_VM_ADMIN_REQUIRED'
}
if($BaselineOnly -and $env:R951_EXPECTED_SHA -cne $env:GITHUB_SHA){
 throw 'R1048_BASELINE_ONLY_REQUIRES_EXACT_FORWARD_SOURCE'
}
if($RetainOriginalNativePair -or $RestorePreparedBaseline){
 if($env:R1049_EXACT_PRIVATE_FORWARD -cne 'true' -or
    $env:R951_EXPECTED_SHA -cne $env:GITHUB_SHA -or
    $env:R980_EXPECTED_SHA -cne $env:GITHUB_SHA -or
    $env:R982_EXPECTED_SHA -cne $env:GITHUB_SHA -or
    ($RetainOriginalNativePair -and (!$BaselineOnly -or $RestorePreparedBaseline)) -or
    ($RestorePreparedBaseline -and ($BaselineOnly -or
      $BaselineReceiptSha256 -cnotmatch '^[A-F0-9]{64}$' -or
      ![string]::IsNullOrWhiteSpace($env:GH_TOKEN)))){
  throw 'R1049_PREPARED_NATIVE_PAIR_MODE_DENIED'
 }
}
$qa=Join-Path $env:RUNNER_TEMP 'DIM_R1044_EXACT_157'
$preparedReceipt=Join-Path $qa 'R1044_EXACT_157_VM_RESULT.json'
$reportPath=if($RestorePreparedBaseline){Join-Path $qa 'R1049_RESTORED_157_VM_RESULT.json'}else{$preparedReceipt}
$preimageRoot=$qa
if($RestorePreparedBaseline -and $env:R993_OS_SCHEDULED_RECOVERY -ceq 'true'){
 if($env:R992_PROTECTED_RECOVERY_MEDIA -cne 'true' -or
    $env:R983_CRASH_RECOVERY -cne 'true'){throw 'R1056_PROTECTED_CHAIN_REQUIRED'}
 $preimageRoot=Join-Path $env:ProgramFiles 'DirectInternetMethod\Privileged\UpdateTransactions\dim-universal-native-preimage'
 $preparedReceipt=Join-Path $preimageRoot 'R1044_EXACT_157_VM_RESULT.json'
 if((Test-Path -LiteralPath (Join-Path $qa 'R1044_EXACT_157_VM_RESULT.json')) -or
    (Test-Path -LiteralPath (Join-Path $qa 'r1045-native-pair'))){
  throw 'R1056_UNPROTECTED_PREIMAGE_REAPPEARED'
 }
}
$setup=Join-Path $qa 'DirectInternetMethod_1.5.7_Windows_Setup.exe'
$app=Join-Path $env:LOCALAPPDATA 'Programs\DirectInternetMethod'
$priv=Join-Path $env:ProgramFiles 'DirectInternetMethod\Privileged'
$gui=Join-Path $app 'app\DirectInternetMethod.exe'
$svcExe=Join-Path $priv 'app\DirectInternetMethod.Service.exe'
$reg='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{B5388E8B-9AF3-41F4-87E2-01C9601A36CB}_is1'
$userEvidence=Join-Path $app 'evidence\R1044_KEEP.txt'
$ownerData=Join-Path $env:ProgramData 'DirectInternetMethod\UserConfig\r1044-keep.txt'
$checks=New-Object 'System.Collections.Generic.List[string]'
$report=[ordered]@{
 schema=1;source=$env:GITHUB_SHA;originalSource=$originalSource
 artifactId=$artId;status='NOT_TESTED';vmOnly=$true
 publisherAuthenticated=$false;productionBrokerAccepted=$false
 nativeFullPreimageAccepted=$false;powercutAccepted=$false;rebootAccepted=$false
 metadataDifferences=@();originalUninstallerByteRestored=$false
 selectedNativeSnapshotRestored=$false;restoredUninstallerExecuted=$false
 selectedAclSddlExact=$false;selectedAclEntriesPreserved=$false;aclControlFlagDifferences=@()
 checks=@();errors=@()
}
function Need([bool]$ok,[string]$name){
 if(!$ok){throw ('R1044_FAIL_CLOSED_'+$name)}
 [void]$checks.Add($name)
}
function Hash([string]$p){(Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash}
function RunSetup([string]$p){
 $proc=Start-Process -FilePath $p -ArgumentList @('/VERYSILENT',
  '/SUPPRESSMSGBOXES','/NORESTART','/NORESTARTAPPLICATIONS','/CLOSEAPPLICATIONS','/SP-') -PassThru -Wait -NoNewWindow
 return [int]$proc.ExitCode
}
function Snapshot {
 Need (Test-Path -LiteralPath $reg) 'HKLM_INSTALL_REGISTRATION'
 Need (!(Test-Path 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{B5388E8B-9AF3-41F4-87E2-01C9601A36CB}_is1')) 'NO_HKCU_DUPLICATE'
 $key=Get-Item -LiteralPath $reg
 Need ([string]$key.GetValue('DisplayVersion') -ceq '1.5.7') 'VERSION_157_REGISTERED'
 Need ((Hash (Join-Path $app 'manifest.json')) -ceq $manifestSha) 'OWNER_MATCHING_MANIFEST'
 Need ((Hash $gui) -ceq $guiSha -and (Hash $svcExe) -ceq $serviceSha) 'OWNER_MATCHING_EXECUTABLES'
 $svc=Get-CimInstance Win32_Service -Filter "Name='DirectInternetMethodSvc'"
 Need ($null -ne $svc -and $svc.State -ceq 'Running') 'SERVICE_RUNNING'
 $sd=@(& sc.exe sdshow DirectInternetMethodSvc)
 Need ($LASTEXITCODE -eq 0) 'SERVICE_SD_SHOW'
 $sddl=(@($sd|Where-Object {$_.Trim() -match '^[OGDS]:'}) -join '').Trim()
 Need (![string]::IsNullOrWhiteSpace($sddl)) 'SCM_SDDL_PRESENT'
 $inno=@(Get-ChildItem -LiteralPath $app -Force -File |
  Where-Object { $_.Name -match '^unins[0-9]{3}[.](exe|dat|msg)$' })
 $exes=@($inno|Where-Object {$_.Extension -ieq '.exe'})
 $datas=@($inno|Where-Object {$_.Extension -ieq '.dat'})
 Need ($exes.Count -eq 1 -and $datas.Count -eq 1 -and $inno.Count -le 3) 'ONE_INNO_UNINSTALLER_PAIR'
 $stem=[IO.Path]::GetFileNameWithoutExtension($exes[0].Name)
 Need ($stem -ieq [IO.Path]::GetFileNameWithoutExtension($datas[0].Name)) 'MATCHED_UNINSTALL_SERIAL'
 Need (([string]$key.GetValue('UninstallString')).Trim() -ieq ('"'+$exes[0].FullName+'"')) 'UNINSTALL_REGISTRATION_TARGET'
 $registry=[ordered]@{}
 foreach($k in @('DisplayName','DisplayVersion','InstallLocation','UninstallString',
  'QuietUninstallString','Publisher','DisplayIcon','NoModify','NoRepair')){
  if($key.GetValueNames() -ccontains $k){
   $registry[$k]=[ordered]@{
    kind=[string]$key.GetValueKind($k)
    value=$key.GetValue($k,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
   }
  }else{$registry[$k]=$null}
 }
 $acls=[ordered]@{}
 $paths=[ordered]@{
  app=$app;privileged=$priv;gui=$gui;service=$svcExe
  uninstaller=$exes[0].FullName;uninstallLog=$datas[0].FullName;uninstallKey=$reg
  serviceKey='HKLM:\SYSTEM\CurrentControlSet\Services\DirectInternetMethodSvc'
 }
 foreach($k in $paths.Keys){
  $item=Get-Item -LiteralPath $paths[$k] -Force -ErrorAction Stop
  if($item -is [IO.FileSystemInfo]){
   Need (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) 'NATIVE_MEMBER_NOT_REPARSE'
  }
  $acls[$k]=[string](Get-Acl -LiteralPath $paths[$k]).Sddl
  Need (![string]::IsNullOrWhiteSpace($acls[$k])) 'ACL_PRESENT'
 }
 return [ordered]@{
  scm=[ordered]@{
    pathName=[string]$svc.PathName;startMode=[string]$svc.StartMode
    startName=[string]$svc.StartName;serviceType=[string]$svc.ServiceType;sddl=$sddl
  }
  registry=$registry;acls=$acls
  uninstaller=[ordered]@{
   name=$exes[0].Name;datName=$datas[0].Name;exeSha=(Hash $exes[0].FullName)
   datSha=(Hash $datas[0].FullName)
   exeBytes=$exes[0].Length;datBytes=$datas[0].Length
  }
  uninstallExe=$exes[0].FullName
 }
}
if(!$RestorePreparedBaseline){
 if((Test-Path $qa) -or (Test-Path $app) -or
    (Test-Path $priv) -or (Test-Path $reg)){throw 'R1044_NOT_A_FRESH_VM'}
 New-Item -ItemType Directory -Path $qa | Out-Null
}else{
 if(!(Test-Path -LiteralPath $qa -PathType Container) -or (Test-Path -LiteralPath $reportPath) -or
    ((Get-Item -LiteralPath $qa).Attributes -band [IO.FileAttributes]::ReparsePoint)){
  throw 'R1049_RESTORE_SLOT_INVALID_OR_REPLAY'
 }
}
try{
 if(!$RestorePreparedBaseline){
 $meta=gh api "repos/GOD13emad/DirectInternetMethod/actions/artifacts/$artId" |
  ConvertFrom-Json
 Need ($LASTEXITCODE -eq 0) 'OFFICIAL_ARTIFACT_METADATA_READ'
 Need ([string]$meta.id -ceq [string]$artId -and
       [string]$meta.workflow_run.id -ceq [string]$originalRun -and
       $meta.name -ceq $artifactName -and $meta.workflow_run.head_sha -ceq $originalSource -and
       $meta.digest -ceq $zipDigest -and $meta.expired -eq $false -and
       [long]$meta.size_in_bytes -eq 153849549) 'EXACT_ORIGINAL_SOURCE_ARTIFACT_PIN'
 & gh run download $originalRun --repo GOD13emad/DirectInternetMethod --name $artifactName --dir $qa
 Need ($LASTEXITCODE -eq 0) 'PINNED_ARTIFACT_RETRIEVED'
 [Environment]::SetEnvironmentVariable('GH_TOKEN',$null,'Process')
 $found=@(Get-ChildItem -LiteralPath $qa -File -Force)
 Need ($found.Count -eq 1 -and $found[0].Name -ceq [IO.Path]::GetFileName($setup) -and
       $found[0].Length -eq 154317211 -and (Hash $setup) -ceq $setupSha) 'EXACT_PRIVATE_SETUP_HASH'
 Need ((RunSetup $setup) -eq 0) 'EXACT_ORIGINAL_157_NATIVE_INSTALL'
 $verify=Join-Path $env:GITHUB_WORKSPACE 'tests\r850_windows_privileged_manifest_attestation.ps1'
 $verifyArgs=@('-NoProfile','-NonInteractive','-File',$verify,
  '-UserRoot',$app,'-PrivilegedRoot',$priv,'-ExpectedVersion','1.5.7',
  '-ExpectedManifestSha256',$manifestSha,'-ExpectedManagedFiles','681',
  '-ExpectedPrivilegedFiles','674')
 & pwsh @verifyArgs
 Need ($LASTEXITCODE -eq 0) 'EXACT_681_MANAGED_AND_674_PRIVILEGED_SHA'
 $before=Snapshot
 $report.firstUninstaller=$before.uninstaller
 if($BaselineOnly -and !$RetainOriginalNativePair){
  # Leave the actual pinned old installation for the existing R846 lifecycle.
  # No native compensation, publisher or production privilege is accepted.
  $report['baselinePreparedOnly']=$true
  $report['baselineVersion']='1.5.7'
  $report['baselineSetupSha']=$setupSha
  $report['baselineManifestSha']=$manifestSha
  $report['baselineGuiSha']=$guiSha
  $report['baselineServiceSha']=$serviceSha
  $report.status='PASS_R1048_EXACT_157_BASELINE_READY_VM_ONLY'
  return
 }
 # Original VM-generated native log only. Never transfer physical owner data.
 $escrow=Join-Path $qa 'r1045-native-pair'
 New-Item -ItemType Directory -Path $escrow -ErrorAction Stop | Out-Null
 $escrowAcl=Get-Acl -LiteralPath $escrow
 $escrowAcl.SetAccessRuleProtection($true,$false)
 foreach($sidText in @('S-1-5-18','S-1-5-32-544')){
  $sid=[Security.Principal.SecurityIdentifier]::new($sidText)
  $rule=[Security.AccessControl.FileSystemAccessRule]::new(
   $sid,[Security.AccessControl.FileSystemRights]::FullControl,
   ([Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit),
   [Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow)
  $escrowAcl.AddAccessRule($rule)
 }
 Set-Acl -LiteralPath $escrow -AclObject $escrowAcl
 $readAcl=Get-Acl -LiteralPath $escrow
 Need ($readAcl.AreAccessRulesProtected -and @($readAcl.Access).Count -eq 2) 'R1045_VM_ESCROW_ACL'
 foreach($ace in $readAcl.Access){
  Need ($ace.AccessControlType -eq 'Allow' -and
   $ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -in @('S-1-5-18','S-1-5-32-544')) 'R1045_VM_ESCROW_ONLY_ADMIN_SYSTEM'
 }
 $originalHashes=[ordered]@{}
 $originalHashes[$before.uninstaller.name]=$before.uninstaller.exeSha
 $originalHashes[$before.uninstaller.datName]=$before.uninstaller.datSha
 foreach($name in $originalHashes.Keys){
  Need ($name -cmatch '^unins[0-9]{3}[.](exe|dat)$') 'R1045_INNO_BASENAME_PINNED'
  $src=Join-Path $app $name
  $dst=Join-Path $escrow $name
  Need (!(Test-Path -LiteralPath $dst) -and (Hash $src) -ceq $originalHashes[$name]) 'R1045_ORIGINAL_BYTE_PIN'
  $inputStream=[IO.File]::Open($src,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
  try{
   $outputStream=[IO.File]::Open($dst,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
   try{$inputStream.CopyTo($outputStream);$outputStream.Flush($true)}finally{$outputStream.Dispose()}
  }finally{$inputStream.Dispose()}
  Need ((Hash $dst) -ceq $originalHashes[$name] -and (Hash $src) -ceq $originalHashes[$name]) 'R1045_ORIGINAL_PAIR_CUSTODY'
 }
 if($RetainOriginalNativePair){
  $report['baselinePreparedOnly']=$true
  $report['baselineVersion']='1.5.7'
  $report['baselineSetupSha']=$setupSha
  $report['baselineManifestSha']=$manifestSha
  $report['baselineGuiSha']=$guiSha
  $report['baselineServiceSha']=$serviceSha
  $report['baselineNativeSnapshot']=$before
  $report['originalNativePairRetained']=$true
  $report.status='PASS_R1048_EXACT_157_BASELINE_READY_VM_ONLY'
  return
 }
 New-Item -ItemType Directory -Path (Split-Path -Parent $userEvidence) -Force | Out-Null
 New-Item -ItemType Directory -Path (Split-Path -Parent $ownerData) -Force | Out-Null
 [IO.File]::WriteAllText($userEvidence,'R1044_USER_UNKNOWN_KEEP')
 [IO.File]::WriteAllText($ownerData,'R1044_OWNER_UNKNOWN_KEEP')
 $userSha=Hash $userEvidence
 $ownerSha=Hash $ownerData
 $uninstall=Start-Process -FilePath $before.uninstallExe -ArgumentList @(
   '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART') -PassThru -Wait -NoNewWindow
 Need ($uninstall.ExitCode -eq 0) 'EXACT_157_NATIVE_UNINSTALL'
 Need (!(Test-Path -LiteralPath $reg)) 'UNINSTALL_REMOVED_NATIVE_REGISTRATION'
 Need ((Hash $userEvidence) -ceq $userSha -and (Hash $ownerData) -ceq $ownerSha) 'OWNER_DATA_SURVIVED_UNINSTALL'
 Need ((RunSetup $setup) -eq 0) 'REINSTALL_SAME_PINNED_ORIGINAL_SETUP'
 $after=Snapshot
 Need ((Hash $userEvidence) -ceq $userSha -and (Hash $ownerData) -ceq $ownerSha) 'OWNER_DATA_SURVIVED_REINSTALL'
 & pwsh @verifyArgs
 Need ($LASTEXITCODE -eq 0) 'RESTORED_681_MANAGED_AND_674_PRIVILEGED_SHA'
 }else{
  $receiptNode=Get-Item -LiteralPath $preparedReceipt -Force
  Need (!$receiptNode.PSIsContainer -and
    ($receiptNode.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0 -and
    $receiptNode.Length -lt 65536 -and
    (Hash $preparedReceipt) -ceq $BaselineReceiptSha256) 'R1049_JOURNAL_BOUND_BASELINE_RECEIPT'
  $prepared=Get-Content -LiteralPath $preparedReceipt -Raw|ConvertFrom-Json -AsHashtable
  Need ($prepared.source -ceq $env:GITHUB_SHA -and
    $prepared.status -ceq 'PASS_R1048_EXACT_157_BASELINE_READY_VM_ONLY' -and
    $prepared.originalNativePairRetained -eq $true -and
    $prepared.baselineSetupSha -ceq $setupSha -and
    $prepared.baselineManifestSha -ceq $manifestSha -and
    $prepared.originalSource -ceq $originalSource -and $prepared.artifactId -eq $artId -and
    !$prepared.productionBrokerAccepted -and !$prepared.nativeFullPreimageAccepted) 'R1049_PREPARED_NATIVE_PAIR_IDENTITY'
  $before=$prepared.baselineNativeSnapshot
  $report.firstUninstaller=$before.uninstaller
  $escrow=Join-Path $preimageRoot 'r1045-native-pair'
  $node=Get-Item -LiteralPath $escrow -Force
  $readAcl=Get-Acl -LiteralPath $escrow
  Need ($node.PSIsContainer -and ($node.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0 -and
    $readAcl.AreAccessRulesProtected -and @($readAcl.Access).Count -eq 2) 'R1049_RETAINED_ESCROW_ACL'
  foreach($ace in $readAcl.Access){
   Need ($ace.AccessControlType -eq 'Allow' -and
    $ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -in @('S-1-5-18','S-1-5-32-544')) 'R1049_RETAINED_ESCROW_ONLY_ADMIN_SYSTEM'
  }
  $originalHashes=[ordered]@{}
  $originalHashes[$before.uninstaller.name]=$before.uninstaller.exeSha
  $originalHashes[$before.uninstaller.datName]=$before.uninstaller.datSha
  foreach($name in $originalHashes.Keys){
   Need ($name -cmatch '^unins[0-9]{3}[.](exe|dat)$' -and
         $originalHashes[$name] -cmatch '^[A-F0-9]{64}$') 'R1049_RETAINED_PAIR_NAME_AND_PIN'
   $f=Get-Item -LiteralPath (Join-Path $escrow $name) -Force
   Need (!$f.PSIsContainer -and ($f.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0 -and
    (Hash $f.FullName) -ceq $originalHashes[$name]) 'R1049_RETAINED_PAIR_BYTES'
  }
  $verify=Join-Path $env:GITHUB_WORKSPACE 'tests\r850_windows_privileged_manifest_attestation.ps1'
  $verifyArgs=@('-NoProfile','-NonInteractive','-File',$verify,
   '-UserRoot',$app,'-PrivilegedRoot',$priv,'-ExpectedVersion','1.5.7',
   '-ExpectedManifestSha256',$manifestSha,'-ExpectedManagedFiles','681',
   '-ExpectedPrivilegedFiles','674')
  $after=Snapshot
 }
 $d=@()
 foreach($field in @('scm','registry','acls','uninstaller')){
  $a=($before[$field]|ConvertTo-Json -Compress -Depth 10)
  $b=($after[$field]|ConvertTo-Json -Compress -Depth 10)
  if($a -cne $b){$d+=$field}
 }
 $report.metadataDifferences=@($d)
 $report.secondUninstaller=$after.uninstaller
 Need ($before.uninstaller.name -ceq $after.uninstaller.name -and
       $before.uninstaller.datName -ceq $after.uninstaller.datName -and
       $before.uninstallExe -ceq $after.uninstallExe) 'R1045_SAME_REGISTERED_PAIR_REQUIRED'
 foreach($name in $originalHashes.Keys){
  $src=Join-Path $escrow $name
  $dst=Join-Path $app $name
  Need ((Hash $src) -ceq $originalHashes[$name]) 'R1045_ESCROW_RECHECK_BEFORE_RESTORE'
  $item=Get-Item -LiteralPath $dst -Force
  Need (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) 'R1045_RESTORE_DEST_NOT_REPARSE'
  if((Hash $dst) -cne $originalHashes[$name]){
   # QA discriminator only: keep the existing file object, with its exact
   # observed ACL. This is intentionally NOT an atomic/power-cut restore.
   Need ($name -ceq $before.uninstaller.datName) 'R1047_DAT_ONLY_NO_EXE_WRITE'
   $backup=Join-Path $escrow ($name+'.generated')
   Need (!(Test-Path -LiteralPath $backup)) 'R1047_BACKUP_SLOT_EMPTY'
   $aclKey='uninstallLog'
   Need ($before.acls[$aclKey] -ceq $after.acls[$aclKey] -and
         (Get-Acl -LiteralPath $dst).Sddl -ceq $before.acls[$aclKey]) 'R1047_PRE_WRITE_ACL_EXACT'
   $generatedSha=Hash $dst
   $inStream=[IO.File]::Open($src,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
   try{
    $outStream=[IO.File]::Open($dst,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    try{
     $saved=[IO.File]::Open($backup,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
     try{$outStream.CopyTo($saved);$saved.Flush($true)}finally{$saved.Dispose()}
     Need ((Hash $backup) -ceq $generatedSha) 'R1047_GENERATED_LOG_BACKUP_SHA'
     $outStream.Position=0
     $inStream.CopyTo($outStream)
     $outStream.SetLength($inStream.Length)
     $outStream.Flush($true)
    }finally{$outStream.Dispose()}
   }finally{$inStream.Dispose()}
   Need ((Hash $dst) -ceq $originalHashes[$name]) 'R1047_EXISTING_LOG_BYTES_RESTORED'
   Need ((Get-Acl -LiteralPath $dst).Sddl -ceq $before.acls[$aclKey]) 'R1047_POST_WRITE_ACL_EXACT'
   Remove-Item -LiteralPath $backup -Force
  }
  Need ((Hash $dst) -ceq $originalHashes[$name]) 'R1045_RESTORED_ORIGINAL_BYTE_PIN'
 }
 $report.originalUninstallerByteRestored=$true
 $recovered=Snapshot
 foreach($field in @('scm','registry','uninstaller')){
  Need (($before[$field]|ConvertTo-Json -Compress -Depth 10) -ceq
        ($recovered[$field]|ConvertTo-Json -Compress -Depth 10)) ('R1045_SELECTED_PREIMAGE_EQUAL_'+$field)
 }
 Need (($before.acls.Keys -join ',') -ceq ($recovered.acls.Keys -join ',')) 'R1046_ACL_SCOPE_KEYS_EQUAL'
 foreach($key in $before.acls.Keys){
  $classification=if($before.acls[$key] -ceq $recovered.acls[$key]){'EXACT'}else{'REJECT'}
  if($classification -cne 'EXACT'){
   $report.aclControlFlagDifferences+=@([ordered]@{
    member=$key;classification=$classification;priorSddl=$before.acls[$key];currentSddl=$recovered.acls[$key]
   })
  }
  Need ($classification -ceq 'EXACT') ('R1047_ACL_SDDL_EXACT_'+$key)
 }
 $report.selectedAclEntriesPreserved=$true
 $report.selectedAclSddlExact=(@($report.aclControlFlagDifferences).Count -eq 0)
 $report.selectedNativeSnapshotRestored=$report.selectedAclSddlExact
 & pwsh @verifyArgs
 Need ($LASTEXITCODE -eq 0) 'R1045_RESTORED_MANAGED_SHA_AFTER_LOG'
 if($RestorePreparedBaseline){
  # Do not uninstall the baseline again. Parent coordinator must resume it.
  $report.status='PASS_R1049_SELECTED_NATIVE_PAIR_RESTORED_VM_ONLY'
  return
 }
 Need ((Hash $userEvidence) -ceq $userSha -and (Hash $ownerData) -ceq $ownerSha) 'R1045_OWNER_DATA_PRESERVED'
 $restoredUninstall=Start-Process -FilePath $recovered.uninstallExe -ArgumentList @(
   '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART') -PassThru -Wait -NoNewWindow
 Need ($restoredUninstall.ExitCode -eq 0 -and !(Test-Path -LiteralPath $reg)) 'R1045_RESTORED_UNINSTALLER_EXIT_AND_REGISTRATION'
 Need ((Hash $userEvidence) -ceq $userSha -and (Hash $ownerData) -ceq $ownerSha) 'R1045_RESTORED_UNINSTALLER_PRESERVED_UNKNOWN_DATA'
 $report.restoredUninstallerExecuted=$true
 foreach($name in $originalHashes.Keys){Remove-Item -LiteralPath (Join-Path $escrow $name) -Force}
 Remove-Item -LiteralPath $escrow -Force
 Need (!(Test-Path -LiteralPath $escrow)) 'R1045_VM_ESCROW_REMOVED'
 $report.nativeFullPreimageAccepted=$false
 $report.status='PASS_EXACT_BUILD_REINSTALL_VM_ONLY_NOT_COMPLETE_NATIVE_RESTORE'
}catch{
 $report.status='FAIL_CLOSED_R1044'
 $report.errors=@($report.errors)+@($_.Exception.Message)
}finally{
 $report.checks=$checks.ToArray()
 $report|ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $reportPath -Encoding utf8
}
Write-Output ('R1044_STATUS='+$report.status)
Write-Output ('R1044_NATIVE_DIFFERENCES='+($report.metadataDifferences -join ','))
Write-Output ('R1044_REPORT='+$reportPath)
if($report.status -cne 'PASS_EXACT_BUILD_REINSTALL_VM_ONLY_NOT_COMPLETE_NATIVE_RESTORE'){exit 44}
