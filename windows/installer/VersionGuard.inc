// Shared Windows Inno native adapter version gate; NOT publisher/native broker authority.
// A registered install must have an independently higher incoming version.
// Reject malformed, equal, lower or ambiguous prior registry metadata before service stop.
function DIMVersionSyntaxSafe(const Value: String): Boolean;
var
  I, DotCount: Integer;
  PrevDot: Boolean;
  Ch: String;
begin
  Result := False;
  if (Length(Value) < 1) or (Length(Value) > 31) then
    exit;
  DotCount := 0;
  PrevDot := True;
  for I := 1 to Length(Value) do
  begin
    Ch := Copy(Value, I, 1);
    if Ch = '.' then
    begin
      if PrevDot then
        exit;
      DotCount := DotCount + 1;
      if DotCount > 3 then
        exit;
      PrevDot := True;
    end
    else
    begin
      if Pos(Ch, '0123456789') = 0 then
        exit;
      PrevDot := False;
    end;
  end;
  if PrevDot then
    exit;
  Result := True;
end;

// One reusable pure decision for synthetic/native regression fixtures.
// Never convert this comparison into publisher trust or a write grant.
function DIMVersionStrictlyNewer(const Previous, Target: String): Boolean;
var
  OldPacked, NewPacked: Int64;
begin
  Result := False;
  if (not DIMVersionSyntaxSafe(Previous)) or
     (not DIMVersionSyntaxSafe(Target)) then
    exit;
  if (not StrToVersion(Previous, OldPacked)) or
     (not StrToVersion(Target, NewPacked)) then
    exit;
  Result := ComparePackedVersion(OldPacked, NewPacked) < 0;
end;

function DIMMonotonicVersionGuard(const Key, Target: String): String;
var
  Previous: String;
  NewPacked: Int64;
begin
  Result := '';
  if (not DIMVersionSyntaxSafe(Target)) or
     (not StrToVersion(Target, NewPacked)) then
  begin
    Result := 'Invalid version in the proposed DIM installer. Refusing installation.';
    exit;
  end;
  // A second registration root is ambiguous; never silently co-install.
  if RegKeyExists(HKCU, Key) then
  begin
    Result := 'An existing per-user DIM registration requires manual reconciliation.';
    exit;
  end;
  // A legacy 32-bit HKLM view cannot be silently merged into the 64-bit slot.
  if RegKeyExists(HKEY_LOCAL_MACHINE_32, Key) then
  begin
    Result := 'Legacy 32-bit DIM registration requires manual reconciliation.';
    exit;
  end;
  if not RegKeyExists(HKLM, Key) then
    exit;
  if not RegQueryStringValue(HKLM, Key, 'DisplayVersion', Previous) then
  begin
    Result := 'Existing DIM installation has no trustworthy version metadata.';
    exit;
  end;
  if not DIMVersionSyntaxSafe(Previous) then
  begin
    Result := 'Existing DIM installation has invalid version metadata.';
    exit;
  end;
  if not DIMVersionStrictlyNewer(Previous, Target) then
  begin
    Result := 'Installed DIM version ' + Previous +
      ' is not older than the proposed version ' + Target +
      '. Same-version replacement and downgrade are refused.';
    exit;
  end;
end;
