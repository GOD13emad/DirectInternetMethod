[CmdletBinding()]
param([string]$ForwardVersion='', [switch]$ExactPrivateBaseline, [switch]$AttestedForwardArtifact)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if($env:CI -ne 'true' -or $env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:GITHUB_REPOSITORY -cne 'GOD13emad/DirectInternetMethod'){throw 'R846_HOSTED_VM_ONLY'}
$Root=$env:GITHUB_WORKSPACE
$forward=-not [string]::IsNullOrEmpty($ForwardVersion)
$targetVersion='1.5.7'
if($forward){
 if($ForwardVersion -cnotmatch '^(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})$' -or
    ([version]$ForwardVersion) -le [version]'1.5.7' -or
    @($ForwardVersion.Split('.')|Where-Object {[int]$_ -gt 65535}).Count -ne 0){throw 'FORWARD_NATIVE_VERSION_INVALID'}
 $targetVersion=$ForwardVersion
}
$Dir=Join-Path $env:RUNNER_TEMP $(if($forward){'DIM_FORWARD_ENGINE_NATIVE'}else{'DIM_R846_NATIVE'})
$Build=Join-Path $Dir $(if($forward){'BUILD_FORWARD.json'}else{'BUILD_R846.json'})
$Result=Join-Path $Dir $(if($forward){'NATIVE_FORWARD.json'}else{'NATIVE_R846.json'})
$Old=Join-Path $Dir 'DirectInternetMethod_1.5.4_Windows_Setup.exe'
$New=Join-Path $Root "delivery\DirectInternetMethod_${targetVersion}_Windows_Setup.exe"
$SourceManifest=Join-Path $Root 'windows/manifest.json'
$App=Join-Path $env:LOCALAPPDATA 'Programs\DirectInternetMethod'
$Priv=Join-Path $env:ProgramFiles 'DirectInternetMethod\Privileged'
$Config=Join-Path $env:ProgramData 'DirectInternetMethod\UserConfig\custom-hosts.txt'
$Provider=Join-Path $App 'app\router_gateway\providers.json'
$Evidence=Join-Path $App 'evidence\R846_KEEP.txt'
$Gui=Join-Path $App 'app\DirectInternetMethod.exe'
$Svc=Join-Path $Priv 'app\DirectInternetMethod.Service.exe'
$Key='HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\{B5388E8B-9AF3-41F4-87E2-01C9601A36CB}_is1'
$PublicSha='FFB9A2AE19C2E89338EE12EE8DA133F5A16DBF4DCF961678C33D77D0C3843133'
$PublicGui='BE9C78C0B5C007B4A46480D423079C219006B730D9589279AA466B0F14BCF00F'
$PublicSvc='2AE7EA11A94BFA3187BC7CDF63A37CB5CD5B55C313C3966330FD280ECC9ECE41'
$baselineVersion='1.5.4'
$baselineSha=$PublicSha
$baselineGui=$PublicGui
$baselineSvc=$PublicSvc
$baselineManifestSha=$null
# Preserve the original historical hosted route. The current universal
# engine branch may use this same pipeline ONLY via an explicit exact-SHA
# dispatch on a GitHub-hosted disposable runner, never from a PR or local host.
$historical=($env:GITHUB_REF -ceq 'refs/heads/prep/r846-forward-157-native-gates')
$reviewedCandidate=($env:GITHUB_REF -ceq 'refs/heads/feature/universal-install-engine' -and $env:GITHUB_EVENT_NAME -ceq 'workflow_dispatch' -and $env:R951_EXPECTED_SHA -cmatch '^[0-9a-f]{40}$' -and $env:R951_EXPECTED_SHA -ceq $env:GITHUB_SHA)
if((!$historical -and !$reviewedCandidate) -or (git -C $Root rev-parse HEAD).Trim() -cne $env:GITHUB_SHA){throw 'R846_BRANCH_HEAD_DRIFT'}
$admin=[Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if(!$admin.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'R846_ADMIN_TOKEN_REQUIRED'}
if($ExactPrivateBaseline -and (!$forward -or !$reviewedCandidate -or
   [string]::IsNullOrWhiteSpace($env:GH_TOKEN))){
 throw 'R1048_EXACT_BASELINE_REQUIRES_REVIEWED_FORWARD_VM'
}
if($AttestedForwardArtifact){
 # Attestation and archive identity are required BEFORE any native effect.
 # Read the downloaded tree directly: never rebuild or overwrite the checked-in manifest.
 if(!$forward -or !$ExactPrivateBaseline -or !$reviewedCandidate -or
    $env:R1059_ARCHIVE_ID -cnotmatch '^[0-9]+$' -or
    $env:R1059_ARCHIVE_DIGEST -cnotmatch '^[a-f0-9]{64}$' -or
    $env:R1059_ATTESTED_SUBJECT -cnotmatch '^sha256:[a-f0-9]{64}$' -or
    $env:R1059_ATTESTED_MANIFEST_SHA -cnotmatch '^[a-f0-9]{64}$' -or
    [string]::IsNullOrWhiteSpace($env:GH_TOKEN)){
  throw 'R1059_EXACT_REVIEWED_ATTESTED_VM_ONLY'
 }
 $metaRaw=& gh api ('repos/GOD13emad/DirectInternetMethod/actions/artifacts/'+$env:R1059_ARCHIVE_ID)
 if($LASTEXITCODE -ne 0){throw 'R1059_ARTIFACT_API'}
 $meta=($metaRaw|Out-String)|ConvertFrom-Json
 if([string]$meta.id -cne $env:R1059_ARCHIVE_ID -or $meta.expired -or
    $meta.name -cne ('windows-forward-engine-v158-build-only-'+$env:GITHUB_RUN_ID) -or
    [string]$meta.workflow_run.id -cne $env:GITHUB_RUN_ID -or
    $meta.workflow_run.head_sha -cne $env:GITHUB_SHA -or
    $meta.digest -cne ('sha256:'+$env:R1059_ARCHIVE_DIGEST)){
  throw 'R1059_ARTIFACT_IDENTITY_DRIFT'
 }
 $rootItem=Get-Item -LiteralPath $Dir -Force
 if(!$rootItem.PSIsContainer -or ($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'R1059_UNSAFE_ARTIFACT_ROOT'}
 $members=@{}
 $queue=[Collections.Generic.Queue[string]]::new()
 $queue.Enqueue($Dir)
 $nodes=0
 while($queue.Count -gt 0){
  foreach($node in (Get-ChildItem -LiteralPath $queue.Dequeue() -Force)){
   $nodes++
   if($nodes -gt 32 -or ($node.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or
      $node.Name -cnotmatch '^[a-zA-Z0-9_.-]+$'){throw 'R1059_UNSAFE_ARTIFACT_TREE'}
   if($node.PSIsContainer){$queue.Enqueue($node.FullName);continue}
   if($node.Name -cnotin @('DirectInternetMethod_1.5.8_Windows_Setup.exe','BUILD_FORWARD.json','manifest.json') -or
      $members.ContainsKey($node.Name)){throw 'R1059_ARTIFACT_MEMBER_SCOPE'}
   $members[$node.Name]=$node
  }
 }
 if($members.Count -ne 3){throw 'R1059_ARTIFACT_MEMBER_COUNT'}
 $New=$members['DirectInternetMethod_1.5.8_Windows_Setup.exe'].FullName
 $Build=$members['BUILD_FORWARD.json'].FullName
 $SourceManifest=$members['manifest.json'].FullName
 if($members['BUILD_FORWARD.json'].Length -le 0 -or $members['BUILD_FORWARD.json'].Length -gt 65536 -or
    $members['manifest.json'].Length -le 0 -or $members['manifest.json'].Length -gt 1048576 -or
    $members['DirectInternetMethod_1.5.8_Windows_Setup.exe'].Length -lt 50000000 -or
    $members['DirectInternetMethod_1.5.8_Windows_Setup.exe'].Length -gt 250000000){throw 'R1059_ARTIFACT_MEMBER_SIZE'}
}
if(!(Test-Path $Build) -or (Test-Path $Result) -or (Test-Path $Old)){throw 'R846_UNSAFE_REPLAY_OR_MISSING_BUILD'}
$build=Get-Content $Build -Raw |ConvertFrom-Json
$expectedStatus=if($forward){'PASS_PRIVATE_FORWARD_ENGINE_BUILD_ONLY'}else{'PASS_ISOLATED_HOSTED_V157_BUILD'}
if($build.status -cne $expectedStatus -or $build.head -cne $env:GITHUB_SHA -or $build.version -cne $targetVersion){throw 'R846_BUILD_AUTHORITY'}
$managedCount=681
$protectedCount=674
$acceptedStatus='PASS_HOSTED_NATIVE_154_TO_157_AND_BACK_154'
if($forward){
 if(!$reviewedCandidate -or $build.runtimeManifestSha -cnotmatch '^[A-Fa-f0-9]{64}$' -or
    $build.nativePreflight.version -cne $targetVersion -or
    $build.nativePreflight.source_manifest_sha256 -cne $build.manifestSha.ToLowerInvariant() -or
    $build.nativePreflight.native_installation_accepted -ne $false -or
    $build.nativePreflight.scope_files.user -ne 7){throw 'FORWARD_NATIVE_BUILD_AUTHORITY'}
 $managedCount=[int]$build.manifestCount
 $protectedCount=[int]$build.nativePreflight.scope_files.privileged
 if($protectedCount -le 674 -or $managedCount -ne ($protectedCount+7)){throw 'FORWARD_NATIVE_COUNTS'}
 $acceptedStatus='PASS_HOSTED_FORWARD_NATIVE_LIFECYCLE_ONLY'
}
if((Get-FileHash $New -Algorithm SHA256).Hash -cne $build.installerSha){throw 'R846_RC1_INSTALLER_SHA'}
if($AttestedForwardArtifact){
 $manifestHash=(Get-FileHash -LiteralPath $SourceManifest -Algorithm SHA256).Hash
 $manifest=Get-Content -LiteralPath $SourceManifest -Raw|ConvertFrom-Json
 if($build.installerBytes -ne (Get-Item -LiteralPath $New).Length -or
    ('sha256:'+$build.installerSha.ToLowerInvariant()) -cne $env:R1059_ATTESTED_SUBJECT -or
    $manifestHash -cne $build.manifestSha -or
    $manifestHash.ToLowerInvariant() -cne $env:R1059_ATTESTED_MANIFEST_SHA -or
    $manifest.version -cne $targetVersion -or @($manifest.files).Count -ne $managedCount){
  throw 'R1059_SIGNED_BUILD_OR_MANIFEST_DRIFT'
 }
 # Fetch the signed attestation via repository API, not the issuing job's receipt.
 & gh attestation verify $New --repo GOD13emad/DirectInternetMethod --signer-workflow GOD13emad/DirectInternetMethod/.github/workflows/ci.yml --source-ref refs/heads/feature/universal-install-engine --source-digest $env:GITHUB_SHA --signer-digest $env:GITHUB_SHA --deny-self-hosted-runners
 if($LASTEXITCODE -ne 0){throw 'R1059_INDEPENDENT_GITHUB_ATTESTATION_REQUIRED'}
 if((Get-FileHash -LiteralPath $New -Algorithm SHA256).Hash -cne $build.installerSha){throw 'R1059_VERIFIED_SETUP_DRIFT'}
}
$report=[ordered]@{schema=1;revision='R846';status='FAIL_UNPROVEN';source=$env:GITHUB_SHA;
 runner='github-hosted-windows-2025';privateInstallerSha=$build.installerSha;
 publishedStableSha=$PublicSha;noReboot=$true;noPhysicalMachines=$true;
 checks=@();errors=@();targetVersion=$targetVersion;baselineVersion=$baselineVersion;productionBrokerAccepted=$false}
function Require([bool]$ok,[string]$name) {
 if(!$ok){throw ('R846_FAIL_CLOSED_'+$name)}
 $report.checks+=($name+':PASS')
}
function FileSha([string]$p){ (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash }
function Network {
 [ordered]@{
  defaultRoutes=(@(Get-NetRoute -DestinationPrefix '0.0.0.0/0' |
    Select-Object InterfaceIndex,NextHop,RouteMetric|Sort-Object InterfaceIndex,NextHop)|ConvertTo-Json -Depth 5 -Compress)
  dns=(@(Get-DnsClientServerAddress -AddressFamily IPv4|
    Select-Object InterfaceIndex,ServerAddresses|Sort-Object InterfaceIndex)|ConvertTo-Json -Depth 5 -Compress)}
}
function Install([string]$exe,[string]$step) {
 $args=@('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/NORESTARTAPPLICATIONS','/CLOSEAPPLICATIONS','/SP-')
 $p=Start-Process -FilePath $exe -ArgumentList $args -Wait -PassThru -NoNewWindow
 Require ($p.ExitCode -eq 0) ($step+'_EXIT')
}
function ExactRegisteredUninstaller([object]$d) {
 # Inno Setup allocates uninsNNN per directory, not per version. Inspect
 # the real AppId registration and require just one corresponding file pair.
 $entries=@(Get-ChildItem -LiteralPath $App -Force -ErrorAction Stop | Where-Object { $_.Name -match '^unins[0-9]{3}[.](exe|dat|msg)$' })
 $exes=@($entries|Where-Object { $_.Extension -ieq '.exe' })
 $datas=@($entries|Where-Object { $_.Extension -ieq '.dat' })
 $msgs=@($entries|Where-Object { $_.Extension -ieq '.msg' })
 Require ($exes.Count -eq 1 -and $datas.Count -eq 1 -and $msgs.Count -le 1) 'ONE_UNINSTALLER'
 $stem=[IO.Path]::GetFileNameWithoutExtension($exes[0].Name)
 Require ($stem -ieq [IO.Path]::GetFileNameWithoutExtension($datas[0].Name)) 'MATCHED_UNINSTALL_LOG'
 Require ($msgs.Count -eq 0 -or $stem -ieq [IO.Path]::GetFileNameWithoutExtension($msgs[0].Name)) 'MATCHED_UNINSTALL_MSG'
 foreach($item in $entries) {
   Require (!$item.PSIsContainer -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) 'UNINSTALLER_NODE_UNSAFE'
 }
 $path=[IO.Path]::GetFullPath($exes[0].FullName)
 Require ([string]$d.UninstallString -ieq ('"'+$path+'"')) 'EXACT_UNINSTALL_PATH_OWNED'
 return $path
}
function Registered([string]$version) {
 Require (Test-Path $Key) 'SINGLE_HKLM_APPID'
 $d=Get-ItemProperty -LiteralPath $Key
 Require ($d.DisplayVersion -ceq $version) 'EXACT_REGISTERED_VERSION'
 Require ($d.InstallLocation.TrimEnd('\') -ieq $App.TrimEnd('\')) 'SINGLE_INSTALL_PATH'
 Require (!(Test-Path ('HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\{B5388E8B-9AF3-41F4-87E2-01C9601A36CB}_is1'))) 'NO_HKCU_DUPLICATE'
 [void](ExactRegisteredUninstaller $d)
 return $d
}
try {
 Require (!(Test-Path $Key) -and !(Test-Path $App) -and !(Test-Path $Priv)) 'CLEAN_DISPOSABLE_VM'
 $before=Network
 $report.networkBefore=$before
 if($AttestedForwardArtifact){
  $report['attestedCandidate']=[ordered]@{artifactId=$env:R1059_ARCHIVE_ID;archiveSha=$env:R1059_ARCHIVE_DIGEST;
    source=$env:GITHUB_SHA;setupSha=$build.installerSha;manifestSha=$build.manifestSha;
    githubBuildProvenanceVerified=$true;publisherOwnerPolicyAccepted=$false;productionBrokerAccepted=$false}
  Require $true 'R1059_VERIFIED_ATTESTED_BUILD_BEFORE_NATIVE_INSTALL'
 }
 if($ExactPrivateBaseline){
  # Reuse R1047's existing exact historic artifact resolver, host guards,
  # pinned installer and actual native attestation; do not rebuild old media.
  $env:R1044_EXPECTED_SHA=$env:GITHUB_SHA
  try{
   & pwsh -NoProfile -NonInteractive -File (Join-Path $Root 'tests/r1044_windows_exact_157_preimage_vm.ps1') -BaselineOnly
   Require ($LASTEXITCODE -eq 0) 'R1048_BASELINE_PREPARE_EXIT'
  }finally{
   [Environment]::SetEnvironmentVariable('GH_TOKEN',$null,'Process')
   [Environment]::SetEnvironmentVariable('R1044_EXPECTED_SHA',$null,'Process')
  }
  $baselineDir=Join-Path $env:RUNNER_TEMP 'DIM_R1044_EXACT_157'
  $receiptPath=Join-Path $baselineDir 'R1044_EXACT_157_VM_RESULT.json'
  $baseline=Get-Content -LiteralPath $receiptPath -Raw|ConvertFrom-Json
  Require ($baseline.source -ceq $env:GITHUB_SHA -and
    $baseline.status -ceq 'PASS_R1048_EXACT_157_BASELINE_READY_VM_ONLY' -and
    $baseline.baselinePreparedOnly -eq $true -and $baseline.baselineVersion -ceq '1.5.7' -and
    $baseline.artifactId -eq 15677791339 -and @($baseline.errors).Count -eq 0 -and
    !$baseline.nativeFullPreimageAccepted -and !$baseline.productionBrokerAccepted -and
    !$baseline.publisherAuthenticated) 'R1048_PINNED_BASELINE_RECEIPT'
  $baselineVersion=$baseline.baselineVersion
  $baselineSha=$baseline.baselineSetupSha
  $baselineGui=$baseline.baselineGuiSha
  $baselineSvc=$baseline.baselineServiceSha
  $baselineManifestSha=$baseline.baselineManifestSha
  $Old=Join-Path $baselineDir 'DirectInternetMethod_1.5.7_Windows_Setup.exe'
  Require ((Get-Item -LiteralPath $Old).Length -eq 154317211 -and
    (FileSha $Old) -ceq $baselineSha -and
    (FileSha (Join-Path $App 'manifest.json')) -ceq $baselineManifestSha) 'R1048_ORIGINAL_SETUP_AND_MANIFEST_RECHECK'
  $report['exactPrivateBaseline']=[ordered]@{source=$baseline.originalSource;artifactId=$baseline.artifactId;
    installerSha=$baselineSha;manifestSha=$baselineManifestSha;receiptSha=(FileSha $receiptPath);
    publisherAuthenticated=$false;productionBrokerAccepted=$false}
 }else{
  Invoke-WebRequest -UseBasicParsing -Uri 'https://github.com/GOD13emad/DirectInternetMethod/releases/download/v1.5.4/DirectInternetMethod_1.5.4_Windows_Setup.exe' -OutFile $Old -MaximumRedirection 5 -TimeoutSec 180
  Require ((Get-Item $Old).Length -eq 154270907 -and (FileSha $Old) -ceq $PublicSha) 'OFFICIAL_STABLE_SHA_PIN'
  Install $Old 'STABLE_FRESH'
 }
 $report.baselineVersion=$baselineVersion
 Require ([version]$baselineVersion -lt [version]$targetVersion) 'R1048_BASELINE_STRICTLY_OLDER'
 [void](Registered $baselineVersion)
 Require ((FileSha $Gui) -ceq $baselineGui -and (FileSha $Svc) -ceq $baselineSvc) 'OFFICIAL_STABLE_GUI_AND_SERVICE'
 New-Item -ItemType Directory -Path (Split-Path $Config -Parent) -Force|Out-Null
 Require (!(Test-Path $Config)) 'NO_PREEXISTING_PRIVATE_CONFIG'
 [IO.File]::WriteAllText($Config,'R846_PRIVATE_CUSTOM_SITE_SENTINEL')
 $configSha=FileSha $Config
 Require (Test-Path $Provider) 'PROVIDER_EXISTS'
 [IO.File]::AppendAllText($Provider,[Environment]::NewLine+' ')
 $providerSha=FileSha $Provider
 New-Item -ItemType Directory -Path (Split-Path $Evidence -Parent) -Force|Out-Null
 [IO.File]::WriteAllText($Evidence,'R846_USER_UNKNOWN_EVIDENCE_KEEP')
 $evidenceSha=FileSha $Evidence
 if($reviewedCandidate){
  # Exercise the real Inno InitializeSetup rejection in this disposable VM.
  # The executable is the pinned candidate; only the expected digest is wrong.
  $updateDir=Join-Path $Priv 'UpdateTransactions'
  $stage=Join-Path $updateDir 'DirectInternetMethod-update-stage.exe'
  $log=Join-Path $Dir 'R954_rejected_handoff.log'
  Require (!(Test-Path -LiteralPath $stage) -and !(Test-Path -LiteralPath $log)) 'R954_EMPTY_TEST_STAGE'
  $createdDir=!(Test-Path -LiteralPath $updateDir)
  if($createdDir){[void](New-Item -ItemType Directory -Path $updateDir)}
  Require (((Get-Item -LiteralPath $updateDir).Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) 'R954_STAGE_NOT_REPARSE'
  Copy-Item -LiteralPath $New -Destination $stage
  Require ((FileSha $stage) -ceq $build.installerSha) 'R954_EXACT_TEST_STAGE'
  $serviceBefore=(Get-Service -Name 'DirectInternetMethodSvc').Status
  $invalidPin=if($build.installerSha -ceq ('0'*64)){'1'*64}else{'0'*64}
  $attempt=[guid]::NewGuid().ToString('N')+[guid]::NewGuid().ToString('N')
  $args=@('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/NORESTARTAPPLICATIONS','/SP-',('/LOG="'+$log+'"'),('/DIMTXN='+$attempt),('/DIMSHA256='+$invalidPin))
  $p=Start-Process -FilePath $stage -ArgumentList $args -Wait -PassThru -NoNewWindow
  Require ($p.ExitCode -ne 0 -and (Test-Path -LiteralPath $log)) 'R954_INVALID_PIN_EXIT_NONZERO'
  Require ((Get-Content -LiteralPath $log -Raw).Contains('DIM_UPDATE_SOURCE_SHA_MISMATCH_BEFORE_INSTALL')) 'R954_EARLY_HASH_REJECTION_LOG'
  [void](Registered $baselineVersion)
  Require ((FileSha $Gui) -ceq $baselineGui -and (FileSha $Svc) -ceq $baselineSvc -and (Get-Service -Name 'DirectInternetMethodSvc').Status -eq $serviceBefore) 'R954_BASELINE_CODE_AND_SERVICE_UNCHANGED'
  Require ((FileSha $Config) -ceq $configSha -and (FileSha $Provider) -ceq $providerSha -and (FileSha $Evidence) -ceq $evidenceSha) 'R954_OWNER_DATA_UNCHANGED'
  Require (@(Get-ChildItem -LiteralPath $updateDir -Filter 'completion-*.receipt' -File).Count -eq 0) 'R954_NO_COMPLETION_RECEIPT'
  Require ((FileSha $stage) -ceq $build.installerSha -and ((Get-Item -LiteralPath $stage).Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) 'R954_TEST_STAGE_STILL_OWNED'
  Remove-Item -LiteralPath $stage
  if($createdDir -and @(Get-ChildItem -LiteralPath $updateDir -Force).Count -eq 0){Remove-Item -LiteralPath $updateDir}
  $report.rejectedNativeHandoff=[ordered]@{exitCode=$p.ExitCode;reason='DIM_UPDATE_SOURCE_SHA_MISMATCH_BEFORE_INSTALL';baselinePreserved=$true}
 }
 if($reviewedCandidate){
  # Positive native handoff: the disposable VM's elevated test operator
  # stages the exact verified package and the existing pending schema v2.
  # Only the real Inno ssDone and installed SYSTEM service may complete it.
  $updateDir=Join-Path $Priv 'UpdateTransactions'
  $stage=Join-Path $updateDir 'DirectInternetMethod-update-stage.exe'
  $pending=Join-Path $updateDir 'pending-update.json'
  $txn=([guid]::NewGuid().ToString('N')+[guid]::NewGuid().ToString('N')).ToUpperInvariant()
  $receipt=Join-Path $updateDir ('completion-'+$txn+'.receipt')
  if(!(Test-Path -LiteralPath $updateDir)){[void](New-Item -ItemType Directory -Path $updateDir)}
  Require (((Get-Item -LiteralPath $updateDir).Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) 'R955_PROTECTED_STAGE_NOT_REPARSE'
  Require (@(Get-ChildItem -LiteralPath $updateDir -Force).Count -eq 0) 'R955_EMPTY_TRANSACTION_DIRECTORY'
  Copy-Item -LiteralPath $New -Destination $stage
  Require ((FileSha $stage) -ceq $build.installerSha) 'R955_PINNED_STAGE'
  $record=[ordered]@{schema=2;transactionId=$txn;targetVersion=$targetVersion;tag=('v'+$targetVersion);installer=$stage;sha256=$build.installerSha;installDir=$App;preparedUtc=[DateTimeOffset]::UtcNow.ToString('O')}
  $tmp=$pending+'.tmp'
  [IO.File]::WriteAllText($tmp,($record|ConvertTo-Json -Compress),[Text.UTF8Encoding]::new($false))
  [IO.File]::Move($tmp,$pending)
  $log=Join-Path $Dir 'R955_native_handoff.log'
  $args=@('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/NORESTARTAPPLICATIONS','/CLOSEAPPLICATIONS','/SP-',('/DIR="'+$App+'"'),('/LOG="'+$log+'"'),('/DIMTXN='+$txn),('/DIMSHA256='+$build.installerSha))
  # R957: hold an OS read handle without delete sharing so genuine
  # ssDone evidence survives a real SCM service restart. No fake receipt.
  $held=[IO.File]::Open($stage,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
  try {
   $p=Start-Process -FilePath $stage -ArgumentList $args -Wait -PassThru -NoNewWindow
   Require ($p.ExitCode -eq 0) 'R955_REAL_HANDOFF_EXIT_ZERO'
   $serviceLog=Join-Path $env:ProgramData 'DirectInternetMethod\service.log'
   $deadline=[DateTime]::UtcNow.AddSeconds(60)
   do {
    if((Test-Path -LiteralPath $serviceLog) -and (Get-Content -LiteralPath $serviceLog -Raw).Contains('update-stage-file-locked-preserving-single-pending-slot')){break}
    Start-Sleep -Seconds 2
   } while([DateTime]::UtcNow -lt $deadline)
   Require ((Get-Content -LiteralPath $serviceLog -Raw).Contains('update-stage-file-locked-preserving-single-pending-slot')) 'R957_REAL_SERVICE_DEFERRED_LOCKED_STAGE'
   Require ((Test-Path -LiteralPath $pending) -and (Test-Path -LiteralPath $receipt) -and (Test-Path -LiteralPath $stage)) 'R957_REAL_NATIVE_EVIDENCE_RETAINED'
   # R972: compare the actual protected Inno ssDone receipt to the ONE
   # common engine's FULL 64-hex native request ID using a held Win32 handle.
   # This is read-only evidence, NOT a complete preimage or OS authorization.
   $correlationArgs=@('-B','-m','tools.native_fixtures.windows.RunCommonInnoReceiptCorrelation',
       '--manifest',$SourceManifest,
       '--manifest-sha',$build.manifestSha,'--receipt',$receipt,
       '--transaction-id',$txn,'--installer-sha',$build.installerSha,
       '--baseline-service-sha',$baselineSvc,'--target-version',$targetVersion,'--baseline-version',$baselineVersion)
   $correlation= & python @correlationArgs
   Require ($LASTEXITCODE -eq 0) 'R972_COMMON_INNO_RECEIPT_CORRELATION_EXIT'
   $bridge=$correlation | ConvertFrom-Json
   Require ($bridge.status -ceq 'R972_REAL_INNO_RECEIPT_CORRELATION_READONLY_PASS' -and
            $bridge.native_receipt_exact_handle_read -and
            $bridge.source_scopes -eq 2 -and
            $bridge.observed_baseline_version -ceq $baselineVersion -and
            !$bridge.native_preimage_complete -and
            !$bridge.native_installation_accepted -and
            !$bridge.os_authorized_common_broker) 'R972_NO_FALSE_BROKER_AUTHORIZATION'
   $report.commonBrokerInnoReadOnlyBridge=$bridge
   $beforePid=(Get-CimInstance Win32_Service -Filter "Name='DirectInternetMethodSvc'").ProcessId
   Require ($beforePid -gt 0) 'R957_PRE_RESTART_PID'
   Stop-Service -Name 'DirectInternetMethodSvc' -ErrorAction Stop
   (Get-Service -Name 'DirectInternetMethodSvc').WaitForStatus('Stopped',[TimeSpan]::FromSeconds(30))
   Require ((Test-Path -LiteralPath $pending) -and (Test-Path -LiteralPath $receipt) -and (Test-Path -LiteralPath $stage)) 'R957_EVIDENCE_SURVIVES_STOP'
   if($forward){
    # Disposable VM only. Negative test changes only the exact manifest bytes,
    # never executable code or ACLs. Restore in finally before resuming.
    $runtimeManifest=Join-Path $Priv 'engine/manifest.json'
    Require ((FileSha $runtimeManifest) -ceq $build.runtimeManifestSha) 'R1007_ORIGINAL_RUNTIME_PIN'
    $original=[IO.File]::ReadAllBytes($runtimeManifest)
    $logBefore=Get-Content -LiteralPath $serviceLog -Raw
    $failure='update-finalize-failed:InvalidDataException:Runtime manifest pin mismatch.'
    Require (!$logBefore.Contains($failure)) 'R1007_NO_STALE_FAILURE'
    try {
     [IO.File]::WriteAllBytes($runtimeManifest,[byte[]]($original+10))
     Start-Service -Name 'DirectInternetMethodSvc' -ErrorAction Stop
     (Get-Service -Name 'DirectInternetMethodSvc').WaitForStatus('Running',[TimeSpan]::FromSeconds(30))
     $deadline=[DateTime]::UtcNow.AddSeconds(40)
     do {
      if((Get-Content -LiteralPath $serviceLog -Raw).Contains($failure)){break}
      Start-Sleep -Seconds 2
     } while([DateTime]::UtcNow -lt $deadline)
     Require ((Get-Content -LiteralPath $serviceLog -Raw).Contains($failure)) 'R1007_REAL_SERVICE_REFUSED_RUNTIME_DRIFT'
     Require ((Test-Path -LiteralPath $pending) -and (Test-Path -LiteralPath $receipt) -and (Test-Path -LiteralPath $stage)) 'R1007_DRIFT_PRESERVES_NATIVE_EVIDENCE'
    } finally {
     try {
      if((Get-Service -Name 'DirectInternetMethodSvc').Status -ne 'Stopped'){
       Stop-Service -Name 'DirectInternetMethodSvc' -ErrorAction Stop
       (Get-Service -Name 'DirectInternetMethodSvc').WaitForStatus('Stopped',[TimeSpan]::FromSeconds(30))
      }
     } finally {
      [IO.File]::WriteAllBytes($runtimeManifest,$original)
     }
    }
    Require ((FileSha $runtimeManifest) -ceq $build.runtimeManifestSha) 'R1007_RESTORED_EXACT_RUNTIME_PIN'
    # Same disposable VM: verify the protected source-plan identity, then
    # demonstrate that actual service cleanup refuses corrupt plan bytes.
    $protectedPlan=Join-Path $Priv 'engine-plan/manifest.json'
    $protectedPin=Join-Path $Priv 'engine-plan/manifest.sha256'
    Require ((FileSha $protectedPlan) -ceq $build.manifestSha -and
             [IO.File]::ReadAllText($protectedPin,[Text.Encoding]::ASCII) -ceq $build.manifestSha) 'R1010_PROTECTED_PLAN_EXACT'
    $originalPlan=[IO.File]::ReadAllBytes($protectedPlan)
    $failure='update-finalize-failed:InvalidDataException:Installed source plan pin mismatch.'
    Require (!(Get-Content -LiteralPath $serviceLog -Raw).Contains($failure)) 'R1010_NO_STALE_FAILURE'
    try {
     [IO.File]::WriteAllBytes($protectedPlan,[byte[]]($originalPlan+10))
     Start-Service -Name 'DirectInternetMethodSvc' -ErrorAction Stop
     (Get-Service -Name 'DirectInternetMethodSvc').WaitForStatus('Running',[TimeSpan]::FromSeconds(30))
     $deadline=[DateTime]::UtcNow.AddSeconds(40)
     do {
      if((Get-Content -LiteralPath $serviceLog -Raw).Contains($failure)){break}
      Start-Sleep -Seconds 2
     } while([DateTime]::UtcNow -lt $deadline)
     Require ((Get-Content -LiteralPath $serviceLog -Raw).Contains($failure)) 'R1010_REAL_SERVICE_REFUSED_PROTECTED_PLAN_DRIFT'
     Require ((Test-Path -LiteralPath $pending) -and (Test-Path -LiteralPath $receipt) -and (Test-Path -LiteralPath $stage)) 'R1010_PLAN_DRIFT_PRESERVES_EVIDENCE'
    } finally {
     try {
      if((Get-Service -Name 'DirectInternetMethodSvc').Status -ne 'Stopped'){
       Stop-Service -Name 'DirectInternetMethodSvc' -ErrorAction Stop
       (Get-Service -Name 'DirectInternetMethodSvc').WaitForStatus('Stopped',[TimeSpan]::FromSeconds(30))
      }
     } finally {
      [IO.File]::WriteAllBytes($protectedPlan,$originalPlan)
     }
    }
    Require ((FileSha $protectedPlan) -ceq $build.manifestSha) 'R1010_RESTORED_PROTECTED_PLAN'
    $report.protectedSourcePlan=[ordered]@{pin=$build.manifestSha;driftRejected=$true;nativeEvidencePreserved=$true;exactPlanRestored=$true;publisherAuthenticated=$false}

    # Actual Service negative: the native registration + ssDone still match,
    # but the common portable validator must refuse altered pending metadata.
    # This is isolated to the same disposable hosted VM, with exact byte
    # restoration before normal cleanup and no product-host mutations.
    $originalPending=[IO.File]::ReadAllBytes($pending)
    $pendingText=[Text.Encoding]::UTF8.GetString($originalPending)
    $prepared=[Regex]::Matches($pendingText,'"preparedUtc":"[^"]+"')
    Require ($prepared.Count -eq 1) 'R1014_PENDING_PREPARED_UTC_UNIQUE'
    $invalidPending=$pendingText.Replace($prepared[0].Value,'"preparedUtc":""')
    Require ($invalidPending -cne $pendingText) 'R1014_PENDING_NEGATIVE_BYTES_DISTINCT'
    $failure='update-finalize-failed:InvalidDataException:Installed common engine refused read-only reconciliation.'
    Require (!(Get-Content -LiteralPath $serviceLog -Raw).Contains($failure)) 'R1014_NO_STALE_FAILURE'
    try {
     [IO.File]::WriteAllBytes($pending,[Text.Encoding]::UTF8.GetBytes($invalidPending))
     Start-Service -Name 'DirectInternetMethodSvc' -ErrorAction Stop
     (Get-Service -Name 'DirectInternetMethodSvc').WaitForStatus('Running',[TimeSpan]::FromSeconds(30))
     $deadline=[DateTime]::UtcNow.AddSeconds(40)
     do {
      if((Get-Content -LiteralPath $serviceLog -Raw).Contains($failure)){break}
      Start-Sleep -Seconds 2
     } while([DateTime]::UtcNow -lt $deadline)
     Require ((Get-Content -LiteralPath $serviceLog -Raw).Contains($failure)) 'R1014_REAL_SERVICE_REFUSED_PENDING_METADATA'
     Require ((Test-Path -LiteralPath $pending) -and (Test-Path -LiteralPath $receipt) -and (Test-Path -LiteralPath $stage)) 'R1014_REJECTED_PENDING_PRESERVED_NATIVE_EVIDENCE'
    } finally {
     try {
      if((Get-Service -Name 'DirectInternetMethodSvc').Status -ne 'Stopped'){
       Stop-Service -Name 'DirectInternetMethodSvc' -ErrorAction Stop
       (Get-Service -Name 'DirectInternetMethodSvc').WaitForStatus('Stopped',[TimeSpan]::FromSeconds(30))
      }
     } finally {
      [IO.File]::WriteAllBytes($pending,$originalPending)
     }
    }
    Require ([Convert]::ToHexString([IO.File]::ReadAllBytes($pending)) -ceq [Convert]::ToHexString($originalPending)) 'R1014_EXACT_PENDING_BYTES_RESTORED'
    $report.nativeTransactionNegative=[ordered]@{nativeRecordCorruptionRejected=$true;originalBytesRestored=$true;pendingReceiptStagePreserved=$true;nativeAuthorityGranted=$false}
   }
   Start-Service -Name 'DirectInternetMethodSvc' -ErrorAction Stop
   (Get-Service -Name 'DirectInternetMethodSvc').WaitForStatus('Running',[TimeSpan]::FromSeconds(30))
   $afterPid=(Get-CimInstance Win32_Service -Filter "Name='DirectInternetMethodSvc'").ProcessId
   Require ($afterPid -gt 0 -and $afterPid -ne $beforePid) 'R957_NEW_NATIVE_SERVICE_PROCESS'
   Require ((Test-Path -LiteralPath $pending) -and (Test-Path -LiteralPath $receipt) -and (Test-Path -LiteralPath $stage)) 'R957_EVIDENCE_SURVIVES_RESTART_WHILE_LOCKED'
   $report.nativeServiceRestart=[ordered]@{beforePid=$beforePid;afterPid=$afterPid;lockedStagePreserved=$true;osReboot=$false}
   # Forward VM only: retain exact native receipt across stage retirement.
   # The real Service must commit its native journal before attempting receipt
   # deletion; this read handle forces the documented retry boundary.
   $receiptHold=$null
   if($forward){
    $receiptHold=[IO.File]::Open($receipt,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
   }
  } finally {
   $held.Dispose()
  }
  if($forward){
   # R1015: commit to protected journal under a real Service, force receipt
   # deletion to defer, stop SCM, then simulate the post-delete process-exit
   # boundary in this owned disposable VM. No changes to product trust policy.
   $marker='completed-inno-receipt-locked-retry-on-service-restart'
   try {
    Require (!(Get-Content -LiteralPath $serviceLog -Raw).Contains($marker)) 'R1015_NO_STALE_RECEIPT_LOCK'
    $deadline=[DateTime]::UtcNow.AddSeconds(90)
    do {
     if((Get-Content -LiteralPath $serviceLog -Raw).Contains($marker)){break}
     Start-Sleep -Seconds 2
    } while([DateTime]::UtcNow -lt $deadline)
    Require ((Get-Content -LiteralPath $serviceLog -Raw).Contains($marker)) 'R1015_REAL_SERVICE_COMMITTED_BEFORE_RECEIPT_REMOVAL'
    $committed=Get-Content -LiteralPath $pending -Raw|ConvertFrom-Json
    Require ($committed.cleanupPhase -ceq 'receipt-consumed' -and
             $committed.transactionId -ceq $txn -and
             $committed.sha256 -ceq $build.installerSha) 'R1015_PROTECTED_COMMITTED_IDENTITY'
    Require ((Test-Path -LiteralPath $pending) -and
             (Test-Path -LiteralPath $receipt) -and
             !(Test-Path -LiteralPath $stage)) 'R1015_COMMITTED_STAGE_RETIRED_RECEIPT_HELD'
    Stop-Service -Name 'DirectInternetMethodSvc' -ErrorAction Stop
    (Get-Service -Name 'DirectInternetMethodSvc').WaitForStatus('Stopped',[TimeSpan]::FromSeconds(30))
   } finally {
    if($null -ne $receiptHold){$receiptHold.Dispose()}
   }
   # Simulate the already-tested R923 process interruption after removal of
   # ssDone. Only this exact hosted-VM-owned receipt is deleted after commit.
   Require ((Get-Content -LiteralPath $pending -Raw|ConvertFrom-Json).cleanupPhase -ceq 'receipt-consumed') 'R1015_RECHECK_COMMITTED_BEFORE_GUEST_RECEIPT_DELETE'
   Remove-Item -LiteralPath $receipt -ErrorAction Stop
   Require (!(Test-Path -LiteralPath $receipt) -and (Test-Path -LiteralPath $pending) -and
            !(Test-Path -LiteralPath $stage)) 'R1015_MISSING_RECEIPT_COMMITTED_ONLY'
   Start-Service -Name 'DirectInternetMethodSvc' -ErrorAction Stop
   (Get-Service -Name 'DirectInternetMethodSvc').WaitForStatus('Running',[TimeSpan]::FromSeconds(30))
   $deadline=[DateTime]::UtcNow.AddSeconds(90)
   do {
    if(!(Test-Path -LiteralPath $pending)){break}
    Start-Sleep -Seconds 2
   } while([DateTime]::UtcNow -lt $deadline)
   Require (!(Test-Path -LiteralPath $pending) -and
            !(Test-Path -LiteralPath $receipt) -and
            !(Test-Path -LiteralPath $stage)) 'R1015_REAL_SERVICE_COMMITTED_JOURNAL_RECOVERED'
   Require ((Get-Content -LiteralPath $serviceLog -Raw).Contains('installed-common-committed-recovery-readonly-correlated')) 'R1015_REAL_SERVICE_COMMON_COMMITTED_RECOVERY_MARKER'
   $report.committedRecovery=[ordered]@{nativeJournalCommitted=$true;receiptRemovalSimulatedAfterCommit=$true;scmProcessRestart=$true;sharedCommonObserver=$true;powerCutTested=$false;rollbackAuthority=$false}
  }
  $deadline=[DateTime]::UtcNow.AddSeconds(90)
  do {
   if(!(Test-Path -LiteralPath $pending)){break}
   Start-Sleep -Seconds 2
  } while([DateTime]::UtcNow -lt $deadline)
  Require (!(Test-Path -LiteralPath $pending) -and !(Test-Path -LiteralPath $stage) -and !(Test-Path -LiteralPath $receipt)) 'R955_NATIVE_SERVICE_CONSUMED_TRANSACTION'
  Require (@(Get-ChildItem -LiteralPath $updateDir -Force).Count -eq 0) 'R955_NO_DUPLICATE_CACHE_OR_RECEIPT'
  Require ((Get-Service -Name 'DirectInternetMethodSvc').Status -eq 'Running') 'R955_REAL_SERVICE_RUNNING'
  $serviceLog=Join-Path $env:ProgramData 'DirectInternetMethod\service.log'
  Require ((Get-Content -LiteralPath $serviceLog -Raw).Contains("update-complete:${targetVersion}:no-cache-duplicate")) 'R955_NATIVE_SERVICE_COMPLETION_LOG'
  if($forward){
   $runtimeCount=$protectedCount-675
   Require ((Get-Content -LiteralPath $serviceLog -Raw).Contains("installed-runtime-integrity-verified:$runtimeCount")) 'R1007_REAL_SERVICE_RUNTIME_INTEGRITY_LOG'
   Require ((Get-Content -LiteralPath $serviceLog -Raw).Contains('installed-common-preflight-readonly-verified')) 'R1011_REAL_SERVICE_COMMON_PREFLIGHT_COMPLETED'
   Require ((Get-Content -LiteralPath $serviceLog -Raw).Contains('installed-common-native-transaction-readonly-correlated')) 'R1013_REAL_SERVICE_COMMON_NATIVE_TRANSACTION_CORRELATED'
   $report.runtimeCleanupGate=[ordered]@{compilePin=$build.runtimeManifestSha;files=$runtimeCount;driftRejected=$true;nativeEvidencePreserved=$true;exactManifestRestored=$true;engineExecuted=$true;engineAction='native-preflight';transactionIdentityObserved=$true;nativeInstallAuthority=$false;commonTransactionAuthority=$false}
  }
  $report.completedNativeHandoff=[ordered]@{exitCode=$p.ExitCode;nativeServiceCleanup=$true;stageRetained=$false;pendingRetained=$false;receiptRetained=$false;installerSha=$build.installerSha}
 }else{
  Install $New 'RC1_IN_PLACE'
 }
 [void](Registered $targetVersion)
 Require ((FileSha $Gui) -ceq $build.guiSha -and (FileSha $Svc) -ceq $build.serviceSha) 'RC1_GUI_SERVICE_PIN'
 Require ((FileSha (Join-Path $App 'manifest.json')) -ceq $build.manifestSha) 'RC1_MANIFEST_PIN'
 if($forward){
  & pwsh -NoProfile -NonInteractive -File (Join-Path $Root 'tests/r850_windows_privileged_manifest_attestation.ps1') -UserRoot $App -PrivilegedRoot $Priv -ExpectedVersion $targetVersion -ExpectedManifestSha256 $build.manifestSha -ExpectedManagedFiles $managedCount -ExpectedPrivilegedFiles $protectedCount -ForwardCandidate
  Require ($LASTEXITCODE -eq 0) 'FORWARD_INSTALLED_PROTECTED_INVENTORY'
  # Read-only verification of the full installed runtime, not execution under SYSTEM.
  $runtime=Join-Path $Priv 'engine'
  $runtimeCheck=& python -B -c 'import json,sys; from pathlib import Path; from installer_engine.engine import read_package; d=read_package(Path(sys.argv[1]),sys.argv[2],"windows-x86_64"); print(json.dumps({"version":d["version"],"files":len(d["files"])}))' $runtime $build.runtimeManifestSha
  Require ($LASTEXITCODE -eq 0) 'FORWARD_RUNTIME_PINNED_READBACK'
  $installedRuntime=$runtimeCheck|ConvertFrom-Json
  Require ($installedRuntime.version -ceq $targetVersion -and ($installedRuntime.files+675) -eq $protectedCount) 'FORWARD_RUNTIME_EXACT_FILES'
  $report.installedRuntime=$installedRuntime
 }else{
 & pwsh -NoProfile -NonInteractive -File (Join-Path $Root 'tests/r850_windows_privileged_manifest_attestation.ps1') -UserRoot $App -PrivilegedRoot $Priv -ExpectedVersion '1.5.7' -ExpectedManifestSha256 $build.manifestSha -ExpectedManagedFiles 681 -ExpectedPrivilegedFiles 674
 Require ($LASTEXITCODE -eq 0) 'R850_INSTALLED_PRIVILEGED_674_SHA_MATCH'
 }
 if($reviewedCandidate){
  # Reuse the shared engine's native read-only observer against the actual
  # Inno-installed flat roots, not synthetic current/previous directories.
  $observed= & python -B -c 'import json,sys; from installer_engine.native_readiness import windows_flat_native_postflight; print(json.dumps(windows_flat_native_postflight(*sys.argv[1:])))' $SourceManifest $build.manifestSha $App $Priv
  Require ($LASTEXITCODE -eq 0) 'R952_SHARED_NATIVE_POSTFLIGHT_EXIT'
  $native=$observed|ConvertFrom-Json
  Require ($native.status -ceq 'R952_WINDOWS_FLAT_NATIVE_READONLY' -and $native.verified_immutable_files.privileged -eq $protectedCount -and $native.verified_immutable_files.user -eq 6 -and @($native.mutable_owner_members_not_hashed_to_source).Count -eq 1 -and !$native.native_installation_accepted) 'R952_SHARED_NATIVE_IMMUTABLE_680_AND_SCM'
  # The actual SCM must preserve literal quotes around the complete exe path.
  Require ($native.native.scm_config.binary_command -ceq ('"'+$Svc+'"')) 'R956_SCM_EXACT_QUOTED_BINARY_PATH'
  $report.sharedEngineNativeObservation=$native
  # R1031_REAL_SCM_PREUPDATE_DRIFT_BEGIN
  # The private forward candidate is now actually installed and running on
  # this disposable Windows-2025 VM. Send the actual custom SCM update 131;
  # a deliberately tampered installed runtime must fail before ANY network
  # or native installer handoff. This tests the real R1030 product branch.
  if($forward){
   $preflightManifest=Join-Path $Priv 'engine/manifest.json'
   Require ((FileSha $preflightManifest) -ceq $build.runtimeManifestSha) 'R1031_ORIGINAL_ENGINE_MANIFEST_PIN'
   $updateDir=Join-Path $Priv 'UpdateTransactions'
   Require (!(Test-Path -LiteralPath $updateDir) -or
            @(Get-ChildItem -LiteralPath $updateDir -Force).Count -eq 0) 'R1031_EMPTY_NATIVE_STAGE'
   $networkGuard=Join-Path $env:ProgramData 'DirectDnsDpiHarness/state.json'
   Require (!(Test-Path -LiteralPath $networkGuard)) 'R1031_NETWORK_GUARD_NOT_ACTIVE'
   $serviceLog=Join-Path $env:ProgramData 'DirectInternetMethod/service.log'
   Require ((Get-Service -Name 'DirectInternetMethodSvc').Status -eq 'Running' -and
            (Test-Path -LiteralPath $serviceLog)) 'R1031_REAL_SERVICE_AND_LOG'
   $logSize=[IO.File]::ReadAllText($serviceLog).Length
   $originalRuntime=[IO.File]::ReadAllBytes($preflightManifest)
   $errorText='action-exception:update:InvalidDataException:Runtime manifest pin mismatch.'
   $observedDelta=''
   try {
    [IO.File]::WriteAllBytes($preflightManifest,[byte[]]($originalRuntime+10))
    Require ((FileSha $preflightManifest) -cne $build.runtimeManifestSha) 'R1031_TAMPER_APPLIED'
    $controlResult=& sc.exe control DirectInternetMethodSvc 131
    Require ($LASTEXITCODE -eq 0) 'R1031_REAL_SCM_CTRL_UPDATE_SENT'
    $deadline=[DateTime]::UtcNow.AddSeconds(50)
    do {
     $rawLog=[IO.File]::ReadAllText($serviceLog)
     Require ($rawLog.Length -ge $logSize) 'R1031_NO_SERVICE_LOG_TRUNCATION'
     $observedDelta=$rawLog.Substring($logSize)
     if($observedDelta.Contains($errorText)){break}
     Start-Sleep -Seconds 1
    } while([DateTime]::UtcNow -lt $deadline)
    Require ($observedDelta.Contains($errorText)) 'R1031_REAL_SCM_REFUSED_TAMPER'
    Require (!$observedDelta.Contains('action-begin:update') -and
             !$observedDelta.Contains('update-handoff:')) 'R1031_NO_UPDATE_NETWORK_HANDOFF'
    $statusPath=Join-Path $env:ProgramData 'DirectInternetMethod/action-status.json'
    $deadline=[DateTime]::UtcNow.AddSeconds(20)
    $state=$null
    do {
     if(Test-Path -LiteralPath $statusPath){
      $state=Get-Content -LiteralPath $statusPath -Raw|ConvertFrom-Json
      if($state.action -ceq 'update' -and $state.phase -ceq 'error'){break}
     }
     Start-Sleep -Seconds 1
    } while([DateTime]::UtcNow -lt $deadline)
    Require ($null -ne $state -and $state.action -ceq 'update' -and
             $state.phase -ceq 'error' -and $state.message.Contains('InvalidDataException')) 'R1031_NATIVE_UPDATE_ACTION_ERROR'
    Require (!(Test-Path -LiteralPath $updateDir) -or
             @(Get-ChildItem -LiteralPath $updateDir -Force).Count -eq 0) 'R1031_NO_STAGE_OR_PENDING'
    Require ((FileSha $Config) -ceq $configSha -and
             (FileSha $Provider) -ceq $providerSha -and
             (FileSha $Evidence) -ceq $evidenceSha) 'R1031_OWNER_DATA_UNCHANGED'
   } finally {
    # Never leave this protected installed source drifted, even if a gate fails.
    [IO.File]::WriteAllBytes($preflightManifest,$originalRuntime)
   }
   Require ((FileSha $preflightManifest) -ceq $build.runtimeManifestSha) 'R1031_EXACT_RUNTIME_RESTORED'
   [void](Registered $targetVersion)
   Require ((Get-Service -Name 'DirectInternetMethodSvc').Status -eq 'Running') 'R1031_SERVICE_STILL_RUNNING'
   $report.preUpdateAdmission=[ordered]@{
     realScmCustomControl=131;checkedInstalledService=$true;runtimeCorruptionRejected=$true;
     networkOrInnoHandoffBeforeRejection=$false;managedOwnerDataPreserved=$true;
     originalRuntimeRestored=$true;productionBrokerAccepted=$false}
  }
  # R1031_REAL_SCM_PREUPDATE_DRIFT_END
  # R1032_REAL_SCM_HEALTHY_NO_UPDATE_BEGIN
  # The same installed, restarted Windows Service must also admit a HEALTHY
  # protected runtime and safely finish its normal "already current" path.
  # Check the OFFICIAL public latest-release version BEFORE sending SCM 131
  # to avoid accidentally upgrading a disposable host if releases change.
  if($forward){
   $latest=Invoke-RestMethod -Uri 'https://api.github.com/repos/GOD13emad/DirectInternetMethod/releases/latest' -Method Get -TimeoutSec 30 -Headers @{'User-Agent'='DirectInternetMethod-R1032-Hosted-VM-QA'}
   $latestTag=[string]$latest.tag_name
   Require ($latestTag -cmatch '^v[0-9]+\.[0-9]+\.[0-9]+$' -and
            ([version]$latestTag.Substring(1)) -le ([version]$targetVersion) -and
            $latest.draft -eq $false -and $latest.prerelease -eq $false) 'R1032_LATEST_NOT_NEWER_BEFORE_CONTROL'
   $updateDir=Join-Path $Priv 'UpdateTransactions'
   Require (!(Test-Path -LiteralPath $updateDir) -or
            @(Get-ChildItem -LiteralPath $updateDir -Force).Count -eq 0) 'R1032_START_CLEAN_STAGE'
   $serviceLog=Join-Path $env:ProgramData 'DirectInternetMethod/service.log'
   Require (Test-Path -LiteralPath $serviceLog) 'R1032_SERVICE_LOG_PRESENT'
   $logSize=[IO.File]::ReadAllText($serviceLog).Length
   $controlResult=& sc.exe control DirectInternetMethodSvc 131
   Require ($LASTEXITCODE -eq 0) 'R1032_REAL_SCM_CTRL_UPDATE_SENT'
   $deadline=[DateTime]::UtcNow.AddSeconds(85)
   $delta=''
   do {
    $rawLog=[IO.File]::ReadAllText($serviceLog)
    Require ($rawLog.Length -ge $logSize) 'R1032_LOG_NOT_TRUNCATED'
    $delta=$rawLog.Substring($logSize)
    if($delta.Contains('action-end:update:already-current')){break}
    Start-Sleep -Seconds 1
   } while([DateTime]::UtcNow -lt $deadline)
   Require ($delta.Contains('installed-common-preupdate-readonly-verified:') -and
            $delta.Contains('action-begin:update') -and
            $delta.Contains('action-end:update:already-current')) 'R1032_ACTUAL_HEALTHY_SERVICE_PREFLIGHT_AND_NO_UPDATE'
   Require (!$delta.Contains('update-handoff:') -and
            !$delta.Contains('action-exception:update:')) 'R1032_NO_STAGE_OR_INNO'
   $statusPath=Join-Path $env:ProgramData 'DirectInternetMethod/action-status.json'
   $deadline=[DateTime]::UtcNow.AddSeconds(15)
   $state=$null
   do {
    if(Test-Path -LiteralPath $statusPath){
     $state=Get-Content -LiteralPath $statusPath -Raw|ConvertFrom-Json
     if($state.action -ceq 'update' -and $state.phase -ceq 'done'){break}
    }
    Start-Sleep -Seconds 1
   } while([DateTime]::UtcNow -lt $deadline)
   Require ($null -ne $state -and $state.action -ceq 'update' -and
            $state.phase -ceq 'done' -and $state.exitCode -eq 0) 'R1032_STATUS_DONE_ALREADY_CURRENT'
   Require (!(Test-Path -LiteralPath $updateDir) -or
            @(Get-ChildItem -LiteralPath $updateDir -Force).Count -eq 0) 'R1032_EMPTY_PENDING_AND_STAGE'
   Require ((FileSha (Join-Path $Priv 'engine/manifest.json')) -ceq $build.runtimeManifestSha) 'R1032_RUNTIME_STILL_PINNED'
   [void](Registered $targetVersion)
   Require ((Get-Service -Name 'DirectInternetMethodSvc').Status -eq 'Running') 'R1032_SERVICE_RUNNING'
   Require ((FileSha $Config) -ceq $configSha -and
            (FileSha $Provider) -ceq $providerSha -and
            (FileSha $Evidence) -ceq $evidenceSha) 'R1032_OWNER_DATA_UNCHANGED'
   $report.healthyPreUpdate=[ordered]@{
     realScmCustomControl=131;healthyInstalledRuntimeVerified=$true;
     officialLatestTag=$latestTag;noNewerRelease=$true;
     noInstallerOrStage=$true;ownerStateUnchanged=$true;productionBrokerAccepted=$false}
  }
  # R1032_REAL_SCM_HEALTHY_NO_UPDATE_END
 }
 Require ((Get-Content (Join-Path $App 'RELEASE.json') -Raw|ConvertFrom-Json).version -ceq $targetVersion) 'RC1_INSTALLED_VERSION'
 Require ((FileSha $Config) -ceq $configSha -and (FileSha $Provider) -ceq $providerSha -and (FileSha $Evidence) -ceq $evidenceSha) 'IN_PLACE_USER_DATA_PRESERVED'
 $d=Registered $targetVersion
 $uninstaller=ExactRegisteredUninstaller $d
 $u=Start-Process $uninstaller -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART') -Wait -PassThru -NoNewWindow
 Require ($u.ExitCode -eq 0) 'RC1_UNINSTALL_ZERO'
 Require (!(Test-Path $Key)) 'ONE_UNINSTALLER_REMOVED_REGISTRY'
 if($forward){
  $runtime=Join-Path $Priv 'engine'
  Require (!(Test-Path -LiteralPath $runtime) -or @(Get-ChildItem -LiteralPath $runtime -Force -Recurse -File).Count -eq 0) 'FORWARD_RUNTIME_UNINSTALLED_NO_DUPLICATE'
  $planDir=Join-Path $Priv 'engine-plan'
  Require (!(Test-Path -LiteralPath $planDir) -or @(Get-ChildItem -LiteralPath $planDir -Force -Recurse -File).Count -eq 0) 'R1010_PLAN_UNINSTALLED_NO_DUPLICATE'
 }
 Require ((FileSha $Config) -ceq $configSha -and (FileSha $Evidence) -ceq $evidenceSha) 'UNKNOWN_USER_DATA_SURVIVED_UNINSTALL'
 Require ((FileSha $Old) -ceq $baselineSha) 'R1048_PRIOR_SETUP_RECHECK_BEFORE_REINSTALL'
 Install $Old 'STABLE_ROLLBACK_REINSTALL'
 [void](Registered $baselineVersion)
 Require ((FileSha $Gui) -ceq $baselineGui -and (FileSha $Svc) -ceq $baselineSvc) 'ORIGINAL_STABLE_BINARY_HASHES_RESTORED'
 if($ExactPrivateBaseline){
  # Reuse the common engine's immutable observation and separately check
  # the owner-mutable provider. This is not exact Inno log restoration.
  $priorNative=& python -B -c 'import json,sys; from installer_engine.native_readiness import windows_flat_native_postflight; print(json.dumps(windows_flat_native_postflight(*sys.argv[1:])))' (Join-Path $App 'manifest.json') $baselineManifestSha $App $Priv
  Require ($LASTEXITCODE -eq 0) 'R1048_RESTORED_BASELINE_COMMON_READONLY_EXIT'
  $prior=$priorNative|ConvertFrom-Json
  Require ($prior.version -ceq $baselineVersion -and
    $prior.manifest_sha256 -ceq $baselineManifestSha.ToLowerInvariant() -and
    $prior.verified_immutable_files.privileged -eq 674 -and
    $prior.verified_immutable_files.user -eq 6 -and
    @($prior.mutable_owner_members_not_hashed_to_source).Count -eq 1 -and
    !$prior.native_installation_accepted -and !$prior.publisher_authenticated) 'R1048_RESTORED_680_IMMUTABLE_NATIVE_BYTES'
  Require ((FileSha $Provider) -ceq $providerSha) 'R1048_PROVIDER_PRESERVED_ON_REINSTALL'
  $report['exactPrivateBaselineRestoredReadOnly']=$prior
 }
 Require ((FileSha $Config) -ceq $configSha -and (FileSha $Evidence) -ceq $evidenceSha) 'PRIVATE_CONFIG_PRESERVED_ROLLBACK'
 $after=Network;$report.networkAfter=$after
 Require ($before.defaultRoutes -ceq $after.defaultRoutes -and $before.dns -ceq $after.dns) 'NETWORK_BASELINE_EXACT'
 $report.status=$acceptedStatus
 $report.singleUninstaller=$true;$report.customProviderUpgradePreserved=$true;$report.dataPreserved=$true
} catch {
 $report.status='DEGRADED_UNRESOLVED'
 $report.errors+=([string]$_.Exception.Message)
} finally {
 [IO.File]::WriteAllText($Result,(ConvertTo-Json $report -Depth 9)+[Environment]::NewLine,[Text.UTF8Encoding]::new($false))
 Write-Output ('R846_NATIVE_STATUS='+$report.status)
 Write-Output ('R846_RECEIPT_SHA256='+((Get-FileHash $Result -Algorithm SHA256).Hash))
}
if($report.status -ne $acceptedStatus){throw ('R846_NATIVE_NOT_ACCEPTED_'+($report.errors -join ';'))}
