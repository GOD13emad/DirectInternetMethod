# R1044 QA only: original private 1.5.7 Inno installed and reinstalled in
# a disposable GitHub-hosted Windows VM; full native rollback is NOT accepted.
[CmdletBinding()]
param()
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
   [string]::IsNullOrWhiteSpace($env:GH_TOKEN)){
 throw 'R1044_REVIEWED_GITHUB_VM_ONLY'
}
if((git -C $env:GITHUB_WORKSPACE rev-parse HEAD).Trim() -cne $env:GITHUB_SHA){
 throw 'R1044_EXACT_GIT_SHA_REQUIRED'
}
$principal=[Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if(!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){
 throw 'R1044_DISPOSABLE_VM_ADMIN_REQUIRED'
}
$qa=Join-Path $env:RUNNER_TEMP 'DIM_R1044_EXACT_157'
$reportPath=Join-Path $qa 'R1044_EXACT_157_VM_RESULT.json'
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
 metadataDifferences=@();checks=@();errors=@()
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
  uninstaller=$exes[0].FullName;uninstallKey=$reg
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
   name=$exes[0].Name;exeSha=(Hash $exes[0].FullName)
   datSha=(Hash $datas[0].FullName)
   exeBytes=$exes[0].Length;datBytes=$datas[0].Length
  }
  uninstallExe=$exes[0].FullName
 }
}
if((Test-Path $qa) -or (Test-Path $app) -or
   (Test-Path $priv) -or (Test-Path $reg)){throw 'R1044_NOT_A_FRESH_VM'}
New-Item -ItemType Directory -Path $qa | Out-Null
try{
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
 $d=@()
 foreach($field in @('scm','registry','acls','uninstaller')){
  $a=($before[$field]|ConvertTo-Json -Compress -Depth 10)
  $b=($after[$field]|ConvertTo-Json -Compress -Depth 10)
  if($a -cne $b){$d+=$field}
 }
 $report.metadataDifferences=@($d)
 $report.secondUninstaller=$after.uninstaller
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
