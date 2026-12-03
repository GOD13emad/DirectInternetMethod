[CmdletBinding()]
param([string]$ForwardVersion='')
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$Root=$env:GITHUB_WORKSPACE
if($env:CI -ne 'true' -or $env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:GITHUB_REPOSITORY -cne 'GOD13emad/DirectInternetMethod'){throw 'R846_GITHUB_HOST_ONLY'}
# Preserve the original historical hosted route. The current universal
# engine branch may use this same pipeline ONLY via an explicit exact-SHA
# dispatch on a GitHub-hosted disposable runner, never from a PR or local host.
$historical=($env:GITHUB_REF -ceq 'refs/heads/prep/r846-forward-157-native-gates')
$reviewedCandidate=($env:GITHUB_REF -ceq 'refs/heads/feature/universal-install-engine' -and $env:GITHUB_EVENT_NAME -ceq 'workflow_dispatch' -and $env:R951_EXPECTED_SHA -cmatch '^[0-9a-f]{40}$' -and $env:R951_EXPECTED_SHA -ceq $env:GITHUB_SHA)
if((!$historical -and !$reviewedCandidate) -or (git -C $Root rev-parse HEAD).Trim() -cne $env:GITHUB_SHA){throw 'R846_BRANCH_HEAD_AUTHORITY'}
$r=Get-Content (Join-Path $Root 'windows\RELEASE.json') -Raw|ConvertFrom-Json
if($r.version -cne '1.5.7' -or $r.status -cne 'PRIVATE_WINDOWS_V157_SOURCE_CANDIDATE_UNPUBLISHED_UNPROVEN'){throw 'R846_RC1_DECLARATION'}
$forward = -not [string]::IsNullOrEmpty($ForwardVersion)
$buildVersion = [string]$r.version
$versionArgs = @()
if($forward){
    if(!$reviewedCandidate -or $ForwardVersion -cnotmatch '^(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})$' -or
       ([version]$ForwardVersion) -le ([version]$r.version) -or
       @($ForwardVersion.Split('.') | Where-Object {[int]$_ -gt 65535}).Count -ne 0){throw 'FORWARD_VERSION_INVALID_OR_NOT_AUTHORIZED'}
    if(@(git -C $Root status --porcelain).Count -ne 0){throw 'FORWARD_BUILD_REQUIRES_CLEAN_DISPOSABLE_CHECKOUT'}
    $buildVersion=$ForwardVersion
    $versionArgs=@("-p:Version=$buildVersion","-p:FileVersion=$buildVersion.0","-p:AssemblyVersion=$buildVersion.0")
}
$qa=Join-Path $env:RUNNER_TEMP $(if($forward){'DIM_FORWARD_ENGINE_NATIVE'}else{'DIM_R846_NATIVE'})
$gstage=Join-Path $qa 'gui'
$sstage=Join-Path $qa 'service'
$gt=Join-Path $Root 'windows\app\DirectInternetMethod.exe'
$st=Join-Path $Root 'windows\app\DirectInternetMethod.Service.exe'
$installer=Join-Path $Root "delivery\DirectInternetMethod_${buildVersion}_Windows_Setup.exe"
$runtime=Join-Path $Root 'windows\engine-runtime'
foreach($p in @($qa,$gt,$st,$installer,$runtime)){if(Test-Path $p){throw ('R846_UNSAFE_RERUN_'+$p)}}
New-Item -ItemType Directory -Path $qa|Out-Null
$iscc=Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Inno Setup 6\ISCC.exe'
if(!(Test-Path $iscc)){$iscc=Join-Path $env:ProgramFiles 'Inno Setup 6\ISCC.exe'}
if(!(Test-Path $iscc)){throw 'R846_GITHUB_IMAGE_INNO_COMPILER_ABSENT'}
Set-Location $Root
& python -B tests/dotnet10_target_contract.py
if($LASTEXITCODE -ne 0){throw 'NET10_CONTRACT_FAILED'}
& pwsh -NoProfile -NonInteractive -File tests/prepare_powershell_runtime.ps1
if($LASTEXITCODE -ne 0){throw 'PWSH_BUNDLE_PREP_FAILED'}
if((Get-FileHash (Join-Path $Root 'windows\vendor\pwsh\pwsh.exe') -Algorithm SHA256).Hash -cne 'BFB46AF89433268872DDB43D1CA7A3F433452EE91ED356A9786940F90118E285'){throw 'PWSH_BUNDLE_SHA'}
& dotnet publish windows/gui/DirectInternetMethod.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:DebugType=None -p:ContinuousIntegrationBuild=true -o $gstage @versionArgs
if($LASTEXITCODE -ne 0){throw 'GUI_PUBLISH_FAILED'}
$runtimePin=$null
$serviceArgs=@($versionArgs)
if($forward){
    & python -B tools/build_native_engine_bundle.py --output $runtime --version $buildVersion
    if($LASTEXITCODE -ne 0){throw 'FORWARD_RUNTIME_BUILD_FAILED'}
    $runtimePin=(Get-FileHash (Join-Path $runtime 'manifest.json') -Algorithm SHA256).Hash
    $serviceArgs+=("-p:DimRuntimeManifestSha256=$runtimePin")
}
& dotnet publish windows/service/DirectInternetMethod.Service.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:DebugType=None -p:ContinuousIntegrationBuild=true -o $sstage @serviceArgs
if($LASTEXITCODE -ne 0){throw 'SERVICE_PUBLISH_FAILED'}
$gb=Join-Path $gstage 'DirectInternetMethod.exe';$sb=Join-Path $sstage 'DirectInternetMethod.Service.exe'
if(!(Test-Path $gb) -or !(Test-Path $sb)){throw 'RC1_BINARIES_MISSING'}
foreach($name in @('Start-Direct.ps1','Stop-Direct.ps1','Recovery.ps1')){Copy-Item -LiteralPath (Join-Path $Root ('windows\app\'+$name)) -Destination (Join-Path $sstage $name)}
$test=Start-Process $sb -ArgumentList '--console-selftest' -Wait -PassThru -NoNewWindow
if($test.ExitCode -ne 0){throw ('SERVICE_SELFTEST_'+$test.ExitCode)}
Copy-Item $gb $gt
Copy-Item $sb $st
$nativePreflight=$null
if($forward){
    foreach($exe in @($gt,$st)){
        if((Get-Item -LiteralPath $exe).VersionInfo.FileVersion -cne "$buildVersion.0"){throw 'FORWARD_BINARY_VERSION_DRIFT'}
    }
    # This release metadata exists only in the exact-SHA disposable hosted build.
    $r.version=$buildVersion
    $r.status='PRIVATE_FORWARD_ENGINE_BUILD_UNPUBLISHED_UNPROVEN'
    $r.exactNextAction='Validate actual native install, runtime custody, rollback and recovery before release.'
    [IO.File]::WriteAllText((Join-Path $Root 'windows\RELEASE.json'),(($r|ConvertTo-Json -Depth 30)+"`n"),[Text.UTF8Encoding]::new($false))
    if((Get-FileHash (Join-Path $runtime 'manifest.json') -Algorithm SHA256).Hash -cne $runtimePin){throw 'FORWARD_RUNTIME_PIN_CHANGED'}
    & python -B tests/build_windows_manifest.py --forward-runtime-sha256 $runtimePin
}else{
    & python -B tests/build_windows_manifest.py
}
if($LASTEXITCODE -ne 0){throw 'MANIFEST_FAILED'}
if($forward){
    & python -B tests/windows_contract_audit.py --forward-version $buildVersion | Out-Null
}else{
    & python -B tests/windows_contract_audit.py | Out-Null
}
if($LASTEXITCODE -ne 0){throw 'WINDOWS_AUDIT_FAILED'}
$m=Get-Content (Join-Path $Root 'windows\manifest.json') -Raw|ConvertFrom-Json
if($m.version -cne $buildVersion){throw 'RC1_MANIFEST_IDENTITY'}
$manifestPin=(Get-FileHash (Join-Path $Root 'windows\manifest.json') -Algorithm SHA256).Hash
if($forward){
    $runtimeRows=@((Get-Content (Join-Path $runtime 'manifest.json') -Raw|ConvertFrom-Json).files)
    if(@($m.files).Count -ne (681+1+$runtimeRows.Count)){throw 'FORWARD_MANIFEST_COUNT'}
    $nativePreflight=& (Join-Path $runtime 'payload\dim-universal-engine.exe') native-preflight --platform windows-x86_64 --source-manifest (Join-Path $Root 'windows\manifest.json') --expected-manifest-sha256 $manifestPin
    if($LASTEXITCODE -ne 0){throw 'FORWARD_SHARED_PREFLIGHT_FAILED'}
    $nativePreflight=($nativePreflight|Out-String)|ConvertFrom-Json
    if($nativePreflight.status -cne 'READONLY_NATIVE_SOURCE_PLAN_NOT_AUTHORIZED' -or
       $nativePreflight.version -cne $buildVersion -or $nativePreflight.source_manifest_sha256 -cne $manifestPin.ToLowerInvariant() -or
       $nativePreflight.native_installation_accepted -ne $false -or $nativePreflight.scope_files.user -ne 7 -or
       $nativePreflight.scope_files.privileged -ne (674+1+$runtimeRows.Count)){throw 'FORWARD_SHARED_PREFLIGHT_RECEIPT_DRIFT'}
    # Non-self-referential installation metadata; Setup also embeds this pin.
    $planPinPath=Join-Path $Root 'windows\engine-plan.sha256'
    $pinBytes=[Text.Encoding]::ASCII.GetBytes($manifestPin)
    $pinStream=[IO.File]::Open($planPinPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try {$pinStream.Write($pinBytes,0,$pinBytes.Length);$pinStream.Flush($true)} finally {$pinStream.Dispose()}
    if([IO.File]::ReadAllText($planPinPath,[Text.Encoding]::ASCII) -cne $manifestPin){throw 'FORWARD_PLAN_PIN_WRITE_DRIFT'}
    & $iscc /Qp "/DDIMForwardVersion=$buildVersion" "/DDIMForwardManifestSHA=$manifestPin" (Join-Path $Root 'windows\installer\DirectInternetMethod.iss')
}else{
    if(@($m.files).Count -ne 681){throw 'RC1_MANIFEST_IDENTITY'}
    & $iscc /Qp (Join-Path $Root 'windows\installer\DirectInternetMethod.iss')
}
if($LASTEXITCODE -ne 0){throw 'INNO_COMPILATION_FAILED'}
if(!(Test-Path $installer) -or (Get-Item $installer).Length -lt 50000000){throw 'R846_INSTALLER_MISSING'}
if([string](Get-AuthenticodeSignature $installer).Status -ne 'NotSigned'){throw 'R846_SIGNATURE_POLICY_CHANGED'}
$report=[ordered]@{
 revision='R846';stage='BUILD';status='PASS_ISOLATED_HOSTED_V157_BUILD'
 head=$env:GITHUB_SHA;version='1.5.7';stable='v1.5.4'
 manifestCount=@($m.files).Count;manifestSha=(Get-FileHash (Join-Path $Root 'windows\manifest.json') -Algorithm SHA256).Hash
 guiSha=(Get-FileHash $gt -Algorithm SHA256).Hash
 serviceSha=(Get-FileHash $st -Algorithm SHA256).Hash
 installerSha=(Get-FileHash $installer -Algorithm SHA256).Hash
 installerBytes=(Get-Item $installer).Length;unsigned=$true
 installation='NOT_TESTED_YET';publicReleaseUnchanged=$true
}
if($forward){
    $report.revision='FORWARD_ENGINE_BUILD'
    $report.status='PASS_PRIVATE_FORWARD_ENGINE_BUILD_ONLY'
    $report.version=$buildVersion
    $report.runtimeManifestSha=$runtimePin
    $report.nativePreflight=$nativePreflight
    [IO.File]::WriteAllText((Join-Path $qa 'BUILD_FORWARD.json'),(($report|ConvertTo-Json -Depth 10)+[Environment]::NewLine),[Text.UTF8Encoding]::new($false))
}else{
    [IO.File]::WriteAllText((Join-Path $qa 'BUILD_R846.json'),(($report|ConvertTo-Json -Depth 5)+[Environment]::NewLine),[Text.UTF8Encoding]::new($false))
}
Write-Output ('R846_GUI_SHA256='+$report.guiSha)
Write-Output ('R846_SERVICE_SHA256='+$report.serviceSha)
Write-Output ('R846_MANIFEST_SHA256='+$report.manifestSha)
Write-Output ('PASS_R846_HOSTED_BUILD_SHA256='+$report.installerSha)
