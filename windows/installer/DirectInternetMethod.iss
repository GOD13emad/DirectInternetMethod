#define MyAppName "Direct Internet Method"
#ifdef DIMForwardVersion
  #ifndef DIMForwardManifestSHA
    #error Forward build requires the exact shared-preflight manifest SHA256
  #endif
  #define MyAppVersion DIMForwardVersion
#else
  #define MyAppVersion "1.5.7"
#endif
#define MyAppPublisher "Direct Internet Method"
#define MyAppExeName "DirectInternetMethod.exe"

[Setup]
AppId={{B5388E8B-9AF3-41F4-87E2-01C9601A36CB}
; Serialize concurrent native Inno Setups across sessions before PrepareToInstall
SetupMutex=DirectInternetMethodNativeSetup_B5388E8B_9AF3_41F4_87E2_01C9601A36CB,Global\DirectInternetMethodNativeSetup_B5388E8B_9AF3_41F4_87E2_01C9601A36CB
AppName={#MyAppName}
AppVersion={#MyAppVersion}
; Match the native_readiness exact registered DisplayName contract.
; Inno otherwise appends "version 1.5.7" by default, causing false native
; readiness rejection after an otherwise successful installer transaction.
UninstallDisplayName={#MyAppName}
#ifdef DIMForwardVersion
VersionInfoVersion={#MyAppVersion}.0
#else
VersionInfoVersion=1.5.7.0
#endif
AppPublisher={#MyAppPublisher}
DefaultDirName={localappdata}\Programs\DirectInternetMethod
UsePreviousAppDir=yes
; Historical 1.5.1 appended uninstall logs contain broad cleanup entries.
; Overwriting the old uninstaller log on an accepted same-AppId in-place update
; prevents previously recorded recursive deletion of user-generated evidence.
; New [Files] records remain authoritative, and unknown old files stay preserved.
UninstallLogMode=overwrite
DefaultGroupName=Direct Internet Method
DisableProgramGroupPage=yes
OutputDir=..\..\delivery
#ifdef DIMForwardVersion
OutputBaseFilename=DirectInternetMethod_{#MyAppVersion}_Windows_Setup
#else
OutputBaseFilename=DirectInternetMethod_1.5.7_Windows_Setup
#endif
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
SetupIconFile=..\app\DirectInternetMethod.ico
UninstallDisplayIcon={app}\app\DirectInternetMethod.exe
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
Uninstallable=yes
SetupLogging=yes
CloseApplications=yes
RestartApplications=no

[Dirs]
Name: "{commonappdata}\DirectInternetMethod\UserConfig"; Permissions: users-modify

[Files]
#ifdef DIMForwardVersion
#include "ForwardEngineFiles.inc"
#endif
Source: "..\app\DirectInternetMethod.exe"; DestDir: "{app}\app"; Flags: ignoreversion notimestamp
Source: "..\app\DirectInternetMethod.ico"; DestDir: "{app}\app"; Flags: ignoreversion notimestamp
Source: "..\app\Status.ps1"; DestDir: "{app}\app"; Flags: ignoreversion notimestamp
Source: "..\..\router_gateway\providers.json"; DestDir: "{app}\app\router_gateway"; Flags: ignoreversion onlyifdoesntexist notimestamp
Source: "..\docs\*"; DestDir: "{app}\docs"; Flags: ignoreversion recursesubdirs createallsubdirs notimestamp
Source: "..\manifest.json"; DestDir: "{app}"; Flags: ignoreversion notimestamp
Source: "..\RELEASE.json"; DestDir: "{app}"; Flags: ignoreversion notimestamp

Source: "..\app\DirectInternetMethod.Service.exe"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\app"; Flags: ignoreversion notimestamp
Source: "..\vendor\pwsh\*"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\runtime\pwsh"; Flags: ignoreversion recursesubdirs createallsubdirs notimestamp
Source: "..\app\Start-Direct.ps1"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\app"; Flags: ignoreversion notimestamp
Source: "..\app\Stop-Direct.ps1"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\app"; Flags: ignoreversion notimestamp
Source: "..\app\Recovery.ps1"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\app"; Flags: ignoreversion notimestamp
Source: "..\app\SafeLegacyProviderRollback.ps1"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\app"; Flags: ignoreversion notimestamp
Source: "..\bin\ctrld\ctrld.exe"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\bin\ctrld"; Flags: ignoreversion notimestamp
Source: "..\bin\ctrld\ctrld.toml"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\bin\ctrld"; Flags: ignoreversion notimestamp
Source: "..\bin\ctrld\LICENSE.txt"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\bin\ctrld"; Flags: ignoreversion notimestamp
Source: "..\bin\zapret\winws.exe"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\bin\zapret"; Flags: ignoreversion notimestamp
Source: "..\bin\zapret\WinDivert.dll"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\bin\zapret"; Flags: ignoreversion notimestamp
Source: "..\bin\zapret\WinDivert64.sys"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\bin\zapret"; Flags: ignoreversion notimestamp
Source: "..\bin\zapret\cygwin1.dll"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\bin\zapret"; Flags: ignoreversion notimestamp
Source: "..\bin\zapret\LICENSE.Cygwin.txt"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\bin\zapret"; Flags: ignoreversion notimestamp
Source: "..\bin\zapret\LGPL3.Cygwin.txt"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\bin\zapret"; Flags: ignoreversion notimestamp
Source: "..\bin\zapret\GPL3.Cygwin.txt"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\bin\zapret"; Flags: ignoreversion notimestamp
Source: "..\bin\zapret\hosts.txt"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\bin\zapret"; Flags: ignoreversion notimestamp
Source: "..\bin\zapret\adult-fallback-hosts.txt"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\bin\zapret"; Flags: ignoreversion notimestamp
Source: "..\bin\zapret\strong-override-hosts.txt"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\bin\zapret"; Flags: ignoreversion notimestamp
Source: "..\bin\zapret\LICENSE.txt"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\bin\zapret"; Flags: ignoreversion notimestamp
Source: "..\bin\zapret\LICENSE.WinDivert.txt"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\bin\zapret"; Flags: ignoreversion notimestamp

[InstallDelete]
Type: files; Name: "{app}\app\ControlPanel.cmd"
Type: files; Name: "{app}\app\ControlPanel.ps1"
Type: files; Name: "{app}\app\Start.cmd"
Type: files; Name: "{app}\app\Stop.cmd"
Type: files; Name: "{app}\app\Status.cmd"
Type: files; Name: "{app}\app\Recovery.cmd"
Type: files; Name: "{app}\app\Toggle.ps1"
Type: files; Name: "{app}\app\Start-Direct.ps1"
Type: files; Name: "{app}\app\Stop-Direct.ps1"
Type: files; Name: "{app}\app\Recovery.ps1"
Type: files; Name: "{app}\app\DirectInternetMethod.Helper.exe"
; Legacy {app}\bin could contain user files and is not recursively deleted.
Type: files; Name: "{app}\is-*.tmp"
Type: files; Name: "{app}\app\is-*.tmp"

[UninstallDelete]
; Keep user-generated evidence on uninstall (no broad recursive deletion).
Type: files; Name: "{app}\is-*.tmp"
Type: files; Name: "{app}\app\is-*.tmp"
Type: dirifempty; Name: "{app}\app"
Type: dirifempty; Name: "{app}"
; Only retire the protected updater transaction directory if it is empty;
; never destroy pending provenance, downloaded setups or foreign data.
Type: dirifempty; Name: "{commonpf}\DirectInternetMethod\Privileged\UpdateTransactions"
; Uninstaller tracks each managed file under Privileged; never delete a mixed directory recursively.
Type: dirifempty; Name: "{commonpf}\DirectInternetMethod\Privileged"
Type: dirifempty; Name: "{commonpf}\DirectInternetMethod"

[Icons]
Name: "{group}\Direct Internet Method"; Filename: "{app}\app\DirectInternetMethod.exe"; WorkingDir: "{app}\app"; IconFilename: "{app}\app\DirectInternetMethod.exe"
Name: "{autodesktop}\Direct Internet Method"; Filename: "{app}\app\DirectInternetMethod.exe"; WorkingDir: "{app}\app"; IconFilename: "{app}\app\DirectInternetMethod.exe"

[Run]
Filename: "{app}\app\DirectInternetMethod.exe"; Description: "Open Direct Internet Method"; Flags: nowait postinstall skipifsilent

[Code]
const
  ServiceName = 'DirectInternetMethodSvc';
  CtrldServiceName = 'ctrld';
  DIM_SC_MANAGER_CONNECT = $0001;
  DIM_SERVICE_QUERY_STATUS = $0004;
  DIM_SERVICE_STOPPED = 1;
  DIM_SERVICE_STOP_PENDING = 3;
  DIMInstallRegKey = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{B5388E8B-9AF3-41F4-87E2-01C9601A36CB}_is1';

type
  TDIMServiceStatus = record
    dwServiceType: DWORD;
    dwCurrentState: DWORD;
    dwControlsAccepted: DWORD;
    dwWin32ExitCode: DWORD;
    dwServiceSpecificExitCode: DWORD;
    dwCheckPoint: DWORD;
    dwWaitHint: DWORD;
  end;

function DIMOpenSCManager(MachineName: String; DatabaseName: String; DesiredAccess: DWORD): THandle;
  external 'OpenSCManagerW@advapi32.dll stdcall';
function DIMOpenService(Manager: THandle; ServiceName: String; DesiredAccess: DWORD): THandle;
  external 'OpenServiceW@advapi32.dll stdcall';
function DIMQueryServiceStatus(Service: THandle; var Status: TDIMServiceStatus): Boolean;
  external 'QueryServiceStatus@advapi32.dll stdcall';
function DIMCloseServiceHandle(Handle: THandle): Boolean;
  external 'CloseServiceHandle@advapi32.dll stdcall';

// Fail closed: an exception in ssPostInstall may be suppressed in /VERYSILENT
// mode, otherwise producing exit 0 even if service registration failed.
// A transaction-bound receipt is emitted only at successful Inno ssDone.
var
  DIMPostInstallCompleted: Boolean;
  DIMUpdateReceiptExpected: Boolean;
  DIMUpdateReceiptCompleted: Boolean;
  DIMTransactionId: String;
  DIMExpectedInstallerSHA: String;

#include "VersionGuard.inc"

function DIMIsHex64(const Value: String): Boolean;
var
  I: Integer;
  Ch: String;
begin
  Result := False;
  if Length(Value) <> 64 then
    exit;
  for I := 1 to Length(Value) do
  begin
    Ch := UpperCase(Copy(Value, I, 1));
    if Pos(Ch, '0123456789ABCDEF') = 0 then
      exit;
  end;
  Result := True;
end;

function InitializeSetup(): Boolean;
var
  I: Integer;
  Arg: String;
  HaveTxn: Boolean;
  HaveSHA: Boolean;
  ExpectedStage: String;
begin
  Result := False;
  HaveTxn := False;
  HaveSHA := False;
  DIMUpdateReceiptExpected := False;
  DIMUpdateReceiptCompleted := False;
  for I := 1 to ParamCount do
  begin
    Arg := ParamStr(I);
    if Pos('/DIMTXN=', UpperCase(Arg)) = 1 then
    begin
      if HaveTxn then
        exit;
      HaveTxn := True;
      DIMTransactionId := UpperCase(Copy(Arg, 9, Length(Arg)));
    end
    else if Pos('/DIMSHA256=', UpperCase(Arg)) = 1 then
    begin
      if HaveSHA then
        exit;
      HaveSHA := True;
      DIMExpectedInstallerSHA := UpperCase(Copy(Arg, 12, Length(Arg)));
    end;
  end;
  if HaveTxn <> HaveSHA then
    exit;
  if HaveTxn then
  begin
    if (not DIMIsHex64(DIMTransactionId)) or
       (not DIMIsHex64(DIMExpectedInstallerSHA)) then
      exit;
    ExpectedStage := ExpandConstant('{commonpf}\DirectInternetMethod\Privileged\UpdateTransactions\DirectInternetMethod-update-stage.exe');
    if not PathSame(ExpandConstant('{srcexe}'), ExpectedStage) then
      exit;
    // Verify the updater handoff before PrepareToInstall can stop services.
    // Recheck the source again at ssDone.
    if UpperCase(GetSHA256OfFile(ExpandConstant('{srcexe}'))) <> DIMExpectedInstallerSHA then
    begin
      Log('DIM_UPDATE_SOURCE_SHA_MISMATCH_BEFORE_INSTALL');
      exit;
    end;
    DIMUpdateReceiptExpected := True;
  end;
  Result := True;
end;

procedure DIMWriteSuccessfulNativeCompletion();
var
  ObservedSHA: String;
  ReceiptPath: String;
  TempPath: String;
  Payload: String;
begin
  if (not DIMUpdateReceiptExpected) or (not DIMPostInstallCompleted) then
    RaiseException('No verified successful update transaction to finalize.');
  ObservedSHA := UpperCase(GetSHA256OfFile(ExpandConstant('{srcexe}')));
  if ObservedSHA <> DIMExpectedInstallerSHA then
    RaiseException('Inno update source SHA-256 disagrees with privileged updater.');
  ReceiptPath := ExpandConstant('{commonpf}\DirectInternetMethod\Privileged\UpdateTransactions\completion-') +
    DIMTransactionId + '.receipt';
  TempPath := ReceiptPath + '.tmp';
  if FileExists(ReceiptPath) or FileExists(TempPath) then
    RaiseException('Native completion receipt slot already occupied.');
  Payload := 'DIM-INNO-V1|' + DIMTransactionId + '|' + DIMExpectedInstallerSHA;
  if not SaveStringToFile(TempPath, Utf8Encode(Payload), False) then
    RaiseException('Unable to write protected native completion temp receipt.');
  if not RenameFile(TempPath, ReceiptPath) then
    RaiseException('Unable to atomically publish native completion receipt.');
  DIMUpdateReceiptCompleted := True;
end;

function RunSc(Params: String; var ResultCode: Integer): Boolean;
begin
  Result := Exec(ExpandConstant('{sys}\sc.exe'), Params, '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

// Native SCM checks avoid locale-dependent text parsing of sc.exe query.
// Any inability to query SCM aborts Setup/Uninstall rather than guessing.
function DIMReadServiceState(const Target: String): DWORD;
var
  Manager: THandle;
  Service: THandle;
  Status: TDIMServiceStatus;
begin
  Manager := DIMOpenSCManager('', '', DIM_SC_MANAGER_CONNECT);
  if Manager = 0 then
    RaiseException('Unable to open Windows Service Control Manager: ' +
      SysErrorMessage(DLLGetLastError));
  try
    Service := DIMOpenService(Manager, Target, DIM_SERVICE_QUERY_STATUS);
    if Service = 0 then
      RaiseException('Unable to query service ' + Target + ': ' +
        SysErrorMessage(DLLGetLastError));
    try
      if not DIMQueryServiceStatus(Service, Status) then
        RaiseException('QueryServiceStatus failed for ' + Target + ': ' +
          SysErrorMessage(DLLGetLastError));
      Result := Status.dwCurrentState;
    finally
      DIMCloseServiceHandle(Service);
    end;
  finally
    DIMCloseServiceHandle(Manager);
  end;
end;

// A successful sc stop request does not mean STOPPED. Wait at most 30s.
procedure DIMStopServiceAndWait(const Target: String);
var
  ResultCode: Integer;
  State: DWORD;
  Attempt: Integer;
begin
  State := DIMReadServiceState(Target);
  if State = DIM_SERVICE_STOPPED then
    exit;
  if State <> DIM_SERVICE_STOP_PENDING then
  begin
    if (not RunSc('stop "' + Target + '"', ResultCode)) or
       ((ResultCode <> 0) and (ResultCode <> 1062)) then
      RaiseException('Unable to stop ' + Target + '. sc.exe exit=' +
        IntToStr(ResultCode));
  end;
  for Attempt := 1 to 120 do
  begin
    if DIMReadServiceState(Target) = DIM_SERVICE_STOPPED then
      exit;
    Sleep(250);
  end;
  RaiseException('Service ' + Target +
    ' did not reach STOPPED in 30 seconds; installation/uninstall aborted.');
end;

function ServiceExists(): Boolean;
var
  ResultCode: Integer;
begin
  Result := RunSc('query "' + ServiceName + '"', ResultCode) and (ResultCode = 0);
end;

function CtrldServiceExists(): Boolean;
var
  ResultCode: Integer;
begin
  Result := RunSc('query "' + CtrldServiceName + '"', ResultCode) and (ResultCode = 0);
end;

function CtrldServiceOwned(): Boolean;
var
  ImagePath: String;
  OwnedExe: String;
begin
  Result := False;
  if not RegQueryStringValue(HKLM, 'SYSTEM\CurrentControlSet\Services\' + CtrldServiceName, 'ImagePath', ImagePath) then
    exit;
  OwnedExe := ExpandConstant('{commonpf}\DirectInternetMethod\Privileged\bin\ctrld\ctrld.exe');
  Result := Pos(LowerCase(OwnedExe), LowerCase(ImagePath)) > 0;
end;

// Refuse a second installation path. Existing AppId updates in the same directory.
function DIMExistingAppPathConflicts(): Boolean;
var
  OldDir: String;
  OtherDir: String;
  Key: String;
begin
  Result := False;
  Key := DIMInstallRegKey;
  if RegQueryStringValue(HKCU, Key, 'InstallLocation', OtherDir) then
  begin
    Result := True;
    exit;
  end;
  if RegQueryStringValue(HKLM, Key, 'InstallLocation', OldDir) then
  begin
    Result := LowerCase(AddBackslash(OldDir)) <>
      LowerCase(AddBackslash(ExpandConstant('{app}')));
    exit;
  end;
  if FileExists(ExpandConstant('{app}\app\DirectInternetMethod.exe')) then
    Result := True;  // Unknown orphan program copy preserved; not overwritten.
end;

procedure StopCtrldServiceIfOwned();
begin
  if CtrldServiceExists() and CtrldServiceOwned() then
    DIMStopServiceAndWait(CtrldServiceName);
end;

procedure InstallOrUpdateCtrldService();
var
  ResultCode: Integer;
  CtrldExe: String;
  CtrldConfig: String;
  BinPath: String;
  Params: String;
begin
  CtrldExe := ExpandConstant('{commonpf}\DirectInternetMethod\Privileged\bin\ctrld\ctrld.exe');
  CtrldConfig := ExpandConstant('{commonappdata}\DirectDnsDpiHarness\ctrld\ctrld.toml');
  BinPath := '\"' + CtrldExe + '\" run -s -c \"' + CtrldConfig + '\"';

  if CtrldServiceExists() and (not CtrldServiceOwned()) then
    RaiseException('A different Windows service named ctrld already exists. Direct Internet Method will not overwrite it.');

  if not CtrldServiceExists() then
  begin
    Params := 'create "' + CtrldServiceName + '" binPath= "' + BinPath + '" start= demand DisplayName= "Direct Internet Method DNS Helper"';
    if (not RunSc(Params, ResultCode)) or (ResultCode <> 0) then
      RaiseException('Unable to create owned ctrld service. sc.exe exit=' + IntToStr(ResultCode));
  end
  else
  begin
    Params := 'config "' + CtrldServiceName + '" binPath= "' + BinPath + '" start= demand DisplayName= "Direct Internet Method DNS Helper"';
    if (not RunSc(Params, ResultCode)) or (ResultCode <> 0) then
      RaiseException('Unable to update owned ctrld service. sc.exe exit=' + IntToStr(ResultCode));
  end;

  RunSc('description "' + CtrldServiceName + '" "Owned DNS helper for Direct Internet Method; do not start manually"', ResultCode);
  RunSc('failure "' + CtrldServiceName + '" reset= 0 actions= ""', ResultCode);
end;

procedure StopServiceIfPresent();
begin
  if ServiceExists() then
    DIMStopServiceAndWait(ServiceName);
end;

procedure InstallOrUpdateService();
var
  ResultCode: Integer;
  ServiceExe: String;
  Params: String;
  Sddl: String;
begin
  ServiceExe := ExpandConstant('{commonpf}\DirectInternetMethod\Privileged\app\DirectInternetMethod.Service.exe');

  if not ServiceExists() then
  begin
    Params := 'create "' + ServiceName + '" binPath= "\"' + ServiceExe + '\"" start= auto DisplayName= "Direct Internet Method Service"';
    if (not RunSc(Params, ResultCode)) or (ResultCode <> 0) then
      RaiseException('Unable to create Direct Internet Method service. sc.exe exit=' + IntToStr(ResultCode));
  end
  else
  begin
    Params := 'config "' + ServiceName + '" binPath= "\"' + ServiceExe + '\"" start= auto DisplayName= "Direct Internet Method Service"';
    if (not RunSc(Params, ResultCode)) or (ResultCode <> 0) then
      RaiseException('Unable to update Direct Internet Method service. sc.exe exit=' + IntToStr(ResultCode));
  end;

  RunSc('description "' + ServiceName + '" "Privilege-separated backend for Direct Internet Method"', ResultCode);

  Sddl := 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;LCCR;;;IU)';
  if (not RunSc('sdset "' + ServiceName + '" "' + Sddl + '"', ResultCode)) or (ResultCode <> 0) then
    RaiseException('Unable to set Direct Internet Method service permissions. sc.exe exit=' + IntToStr(ResultCode));

  RunSc('failure "' + ServiceName + '" reset= 86400 actions= restart/5000/restart/10000', ResultCode);
  RunSc('failureflag "' + ServiceName + '" 1', ResultCode);

  if (not RunSc('start "' + ServiceName + '"', ResultCode)) or ((ResultCode <> 0) and (ResultCode <> 1056)) then
    RaiseException('Unable to start Direct Internet Method service. sc.exe exit=' + IntToStr(ResultCode));
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  StatePath: String;
begin
  StatePath := ExpandConstant('{commonappdata}\DirectDnsDpiHarness\state.json');
  if DIMExistingAppPathConflicts() then
  begin
    Result := 'Existing Direct Internet Method installation is registered in a different location, or a previous unregistered program copy exists. Side-by-side installation refused.';
    exit;
  end;
  Result := DIMMonotonicVersionGuard(DIMInstallRegKey, '{#MyAppVersion}');
  if Result <> '' then
    exit;
  if FileExists(StatePath) then
  begin
    Result := 'Direct Internet Method is active. Use Stop or Recovery before installing/upgrading.';
    exit;
  end;
  if CtrldServiceExists() and (not CtrldServiceOwned()) then
  begin
    Result := 'A different Windows service named ctrld already exists. Direct Internet Method will not overwrite it.';
    exit;
  end;
#ifdef DIMForwardVersion
  // Only check metadata here; never execute Python/onefile from elevated temp.
  try
    ExtractTemporaryFile('dim-forward-manifest.json');
    ExtractTemporaryFile('dim-forward-plan.sha256');
    if UpperCase(GetSHA256OfFile(ExpandConstant('{tmp}\dim-forward-plan.sha256'))) <> UpperCase(GetSHA256OfString('{#DIMForwardManifestSHA}')) then
    begin
      Result := 'Shared native manifest pin metadata mismatch.';
      exit;
    end;
    if UpperCase(GetSHA256OfFile(ExpandConstant('{tmp}\dim-forward-manifest.json'))) <> UpperCase('{#DIMForwardManifestSHA}') then
    begin
      Result := 'Shared native manifest preflight digest mismatch.';
      exit;
    end;
  except
    Result := 'Shared native manifest preflight unavailable.';
    exit;
  end;
#endif
  StopCtrldServiceIfOwned();
  StopServiceIfPresent();
  Result := '';
end;

procedure CompletePendingDirectUpdate();
var
  PendingPath: String;
begin
  PendingPath := ExpandConstant('{commonpf}\DirectInternetMethod\Privileged\UpdateTransactions\pending-update.json');
  // Do not report an update as completed or delete SHA/provenance while Setup
  // is still running. Only the installed service, after restart, may verify
  // the exact staged installer hash and then close its one pending slot.
  if FileExists(PendingPath) then
    Log('Direct Internet Method updater pending verification retained until new service completes SHA-checked cleanup.');
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
  begin
    InstallOrUpdateCtrldService();
    InstallOrUpdateService();
    CompletePendingDirectUpdate();
    DIMPostInstallCompleted := True;
  end
  else if (CurStep = ssDone) and DIMUpdateReceiptExpected then
    DIMWriteSuccessfulNativeCompletion();
end;

// Inno may still emit ssDone after a suppressed Pascal Script exception;
// return a deterministic, nonzero exit code instead of a false positive.
function GetCustomSetupExitCode: Integer;
begin
  if DIMPostInstallCompleted and
     ((not DIMUpdateReceiptExpected) or DIMUpdateReceiptCompleted) then
    Result := 0
  else
    Result := 67;
end;

function InitializeUninstall(): Boolean;
var
  ResultCode: Integer;
  ScriptPath: String;
  PwshPath: String;
  StatePath: String;
  Args: String;
begin
  StatePath := ExpandConstant('{commonappdata}\DirectDnsDpiHarness\state.json');
  if FileExists(StatePath) then
  begin
    ScriptPath := ExpandConstant('{commonpf}\DirectInternetMethod\Privileged\app\Recovery.ps1');
    if not FileExists(ScriptPath) then
    begin
      MsgBox('Direct Method is active but the protected Recovery backend is missing. Uninstall was cancelled to avoid leaving network state behind.', mbError, MB_OK);
      Result := False;
      exit;
    end;

    PwshPath := ExpandConstant('{commonpf}\DirectInternetMethod\Privileged\runtime\pwsh\pwsh.exe');
    if not FileExists(PwshPath) then
    begin
      MsgBox('Direct Method is active but the protected bundled PowerShell runtime is missing. Uninstall was cancelled to avoid leaving network state behind.', mbError, MB_OK);
      Result := False;
      exit;
    end;
    Args := '-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "' + ScriptPath + '"';
    if (not Exec(PwshPath, Args, ExtractFileDir(ScriptPath), SW_HIDE, ewWaitUntilTerminated, ResultCode)) or (ResultCode <> 0) then
    begin
      MsgBox('Recovery did not complete. Uninstall was stopped to avoid leaving network state behind.', mbError, MB_OK);
      Result := False;
      exit;
    end;
  end;

  StopCtrldServiceIfOwned();
  StopServiceIfPresent();
  Result := True;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  ResultCode: Integer;
begin
  if CurUninstallStep = usUninstall then
  begin
    StopCtrldServiceIfOwned();
    if CtrldServiceExists() and CtrldServiceOwned() then
      RunSc('delete "' + CtrldServiceName + '"', ResultCode);
    StopServiceIfPresent();
    RunSc('delete "' + ServiceName + '"', ResultCode);
    Sleep(500);
  end;
end;
