using System.Diagnostics;
using System.Net.Http;
using System.Reflection;
using Microsoft.Win32;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace DirectInternetMethod.Service;

internal static class Program
{
    const string ServiceName = "DirectInternetMethodSvc";
    const uint SERVICE_WIN32_OWN_PROCESS = 0x10;
    const uint SERVICE_START_PENDING = 0x2;
    const uint SERVICE_STOP_PENDING = 0x3;
    const uint SERVICE_RUNNING = 0x4;
    const uint SERVICE_STOPPED = 0x1;
    const uint SERVICE_ACCEPT_STOP = 0x1;
    const uint SERVICE_ACCEPT_SHUTDOWN = 0x4;
    const uint SERVICE_CONTROL_STOP = 0x1;
    const uint SERVICE_CONTROL_SHUTDOWN = 0x5;
    const uint CTRL_START = 128;
    const uint CTRL_STOP = 129;
    const uint CTRL_RECOVERY = 130;
    const uint CTRL_UPDATE = 131;
    const string LatestReleaseApi = "https://api.github.com/repos/GOD13emad/DirectInternetMethod/releases/latest";

    static IntPtr _statusHandle;
    static readonly ManualResetEventSlim StopEvent = new(false);
    static readonly SemaphoreSlim ActionGate = new(1, 1);
    static ServiceMainDelegate? _serviceMain;
    static HandlerExDelegate? _handler;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct SERVICE_TABLE_ENTRY
    {
        [MarshalAs(UnmanagedType.LPWStr)] public string? lpServiceName;
        public ServiceMainDelegate? lpServiceProc;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct SERVICE_STATUS
    {
        public uint dwServiceType;
        public uint dwCurrentState;
        public uint dwControlsAccepted;
        public uint dwWin32ExitCode;
        public uint dwServiceSpecificExitCode;
        public uint dwCheckPoint;
        public uint dwWaitHint;
    }

    delegate void ServiceMainDelegate(int argc, IntPtr argv);
    delegate uint HandlerExDelegate(uint control, uint eventType, IntPtr eventData, IntPtr context);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool StartServiceCtrlDispatcher([In] SERVICE_TABLE_ENTRY[] table);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern IntPtr RegisterServiceCtrlHandlerEx(string serviceName, HandlerExDelegate handler, IntPtr context);

    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool SetServiceStatus(IntPtr serviceStatusHandle, ref SERVICE_STATUS status);

    static int Main(string[] args)
    {
        if (args.Length == 1 && args[0].Equals("--console-selftest", StringComparison.OrdinalIgnoreCase))
        {
            return SelfTest() == "PASS" ? 0 : 20;
        }

        _serviceMain = ServiceMain;
        _handler = Handler;
        var table = new[]
        {
            new SERVICE_TABLE_ENTRY { lpServiceName = ServiceName, lpServiceProc = _serviceMain },
            new SERVICE_TABLE_ENTRY { lpServiceName = null, lpServiceProc = null }
        };
        return StartServiceCtrlDispatcher(table) ? 0 : Marshal.GetLastWin32Error();
    }

    static void ServiceMain(int argc, IntPtr argv)
    {
        _statusHandle = RegisterServiceCtrlHandlerEx(ServiceName, _handler!, IntPtr.Zero);
        if (_statusHandle == IntPtr.Zero) return;

        SetState(SERVICE_START_PENDING, 0, 3000);
        Directory.CreateDirectory(RuntimeDir);
        Log("service-start");
        SetState(SERVICE_RUNNING, SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN, 0);
        // Post-upgrade cleanup must happen AFTER the new service has started.
        // Inno Setup is not authorized to erase its own pending evidence.
        _ = Task.Run(FinalizePendingAfterServiceRestartAsync);
        StopEvent.Wait();
        SetState(SERVICE_STOP_PENDING, 0, 3000);
        Log("service-stop");
        SetState(SERVICE_STOPPED, 0, 0);
    }

    static uint Handler(uint control, uint eventType, IntPtr eventData, IntPtr context)
    {
        switch (control)
        {
            case SERVICE_CONTROL_STOP:
            case SERVICE_CONTROL_SHUTDOWN:
                StopEvent.Set();
                return 0;
            case CTRL_START:
                _ = Task.Run(() => RunActionAsync("Start-Direct.ps1", "start"));
                return 0;
            case CTRL_STOP:
                _ = Task.Run(() => RunActionAsync("Stop-Direct.ps1", "stop"));
                return 0;
            case CTRL_RECOVERY:
                _ = Task.Run(() => RunActionAsync("Recovery.ps1", "recovery"));
                return 0;
            case CTRL_UPDATE:
                _ = Task.Run(RunUpdateAsync);
                return 0;
            default:
                return 0;
        }
    }

    static string RuntimeDir => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "DirectInternetMethod");

    static string LogPath => Path.Combine(RuntimeDir, "service.log");
    static string ActionStatusPath => Path.Combine(RuntimeDir, "action-status.json");

    static string PwshPath =>
        Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "runtime", "pwsh", "pwsh.exe"));


    // Pending installer and its provenance must not live in a user-creatable
    // ProgramData directory. This path is under verified privileged service.
    static string UpdatesDir => Path.Combine(
        Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..")),
        "UpdateTransactions");
    static string PendingUpdatePath => Path.Combine(UpdatesDir, "pending-update.json");
    static string CompletionReceiptPath(string transactionId) =>
        Path.Combine(UpdatesDir, NativeInnoCompletionReceipt.FileName(transactionId));
    static string LegacyPendingUpdatePath => Path.Combine(RuntimeDir, "pending-update.json");
    // Only one owned staging installer may exist for an active update.
    static string OwnedUpdateInstallerPath => Path.Combine(UpdatesDir, "DirectInternetMethod-update-stage.exe");
    static string NetworkStatePath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "DirectDnsDpiHarness", "state.json");

    static readonly HttpClient UpdateHttp = CreateUpdateHttp();

    sealed record UpdatePackage(
        Version Version,
        string Tag,
        string InstallerName,
        string InstallerUrl,
        string ChecksumsUrl,
        string ApiSha256);

    static HttpClient CreateUpdateHttp()
    {
        var client = new HttpClient { Timeout = TimeSpan.FromSeconds(45) };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("DirectInternetMethod.Service/1.2");
        client.DefaultRequestHeaders.Accept.ParseAdd("application/vnd.github+json");
        return client;
    }

    static Version CurrentVersion =>
        Assembly.GetExecutingAssembly().GetName().Version ?? new Version(0, 0, 0, 0);

    static async Task<UpdatePackage?> GetLatestUpdateAsync(CancellationToken ct)
    {
        using var response = await UpdateHttp.GetAsync(LatestReleaseApi, ct);
        response.EnsureSuccessStatusCode();
        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
        var root = doc.RootElement;
        if (root.TryGetProperty("draft", out var draft) && draft.GetBoolean())
            throw new InvalidOperationException("Latest GitHub release is a draft.");
        if (root.TryGetProperty("prerelease", out var pre) && pre.GetBoolean())
            throw new InvalidOperationException("Latest GitHub release is a prerelease.");

        var tag = root.GetProperty("tag_name").GetString() ?? "";
        var clean = tag.Trim().TrimStart('v', 'V');
        if (!Version.TryParse(clean, out var latest))
            throw new InvalidOperationException("Latest GitHub release has an invalid version tag.");
        if (latest <= CurrentVersion) return null;

        var installers = new List<(string Name, string Url, string Digest)>();
        var sums = new List<string>();
        foreach (var asset in root.GetProperty("assets").EnumerateArray())
        {
            var name = asset.GetProperty("name").GetString() ?? "";
            var url = asset.GetProperty("browser_download_url").GetString() ?? "";
            if (name.EndsWith("_Windows_Setup.exe", StringComparison.OrdinalIgnoreCase))
            {
                var digest = asset.TryGetProperty("digest", out var de) ? de.GetString() ?? "" : "";
                installers.Add((name, url, digest));
            }
            else if (name.Equals("SHA256SUMS.txt", StringComparison.OrdinalIgnoreCase))
                sums.Add(url);
        }

        if (installers.Count != 1 || sums.Count != 1)
            throw new InvalidOperationException("Release must contain exactly one Windows installer and one SHA256SUMS.txt.");

        var apiDigest = installers[0].Digest;
        if (!apiDigest.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase) || apiDigest.Length != 71)
            throw new InvalidOperationException("GitHub release asset is missing a valid SHA-256 digest.");

        return new UpdatePackage(latest, tag, installers[0].Name, installers[0].Url, sums[0], apiDigest[7..]);
    }

    static string ParseExpectedSha256(string sumsText, string installerName)
    {
        var matches = new List<string>();
        foreach (var raw in sumsText.Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length < 64) continue;
            var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length >= 2 &&
                parts[^1].TrimStart('*').Equals(installerName, StringComparison.OrdinalIgnoreCase))
                matches.Add(parts[0].Trim());
        }
        if (matches.Count != 1 || matches[0].Length != 64 || matches[0].Any(c => !Uri.IsHexDigit(c)))
            throw new InvalidOperationException("SHA256SUMS.txt must contain exactly one valid checksum for the Windows installer.");
        return matches[0].ToUpperInvariant();
    }

    static async Task<string> Sha256FileAsync(string path, CancellationToken ct)
    {
        await using var stream = File.OpenRead(path);
        return Convert.ToHexString(await SHA256.HashDataAsync(stream, ct));
    }

    static void WriteJsonAtomic(string path, object payload)
    {
        NativeProtectedUpdateJournal.WriteJsonAtomic(path, payload);
    }


    static string GetRegisteredInstallDirectory()
    {
        const string keyPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{B5388E8B-9AF3-41F4-87E2-01C9601A36CB}_is1";
        using var key = Registry.LocalMachine.OpenSubKey(keyPath, writable: false)
            ?? throw new InvalidOperationException("Registered all-users installation was not found.");
        var raw = key.GetValue("InstallLocation") as string;
        if (string.IsNullOrWhiteSpace(raw))
            throw new InvalidOperationException("Registered installation directory is missing.");

        var full = Path.GetFullPath(raw.Trim());
        if (!Path.IsPathFullyQualified(full))
            throw new InvalidOperationException("Registered installation directory is not absolute.");
        var appExe = Path.Combine(full, "app", "DirectInternetMethod.exe");
        var manifest = Path.Combine(full, "manifest.json");
        if (!File.Exists(appExe) || !File.Exists(manifest))
            throw new InvalidOperationException("Registered installation directory does not contain the expected application payload.");
        return full.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
    }

    static async Task DownloadWithSystemCurlAsync(string url, string destination, CancellationToken ct)
    {
        // Resolve the updater helper exclusively from the Windows-owned system directory.
        // Never let caller PATH or a resolved folder string choose the executable.
        var systemFolder = Environment.SystemDirectory;
        if (string.IsNullOrWhiteSpace(systemFolder) || !Path.IsPathFullyQualified(systemFolder))
            throw new InvalidOperationException("Trusted Windows system directory unavailable.");
        var curl = Path.GetFullPath(Path.Combine(systemFolder, "curl.exe"));
        if (!File.Exists(curl))
            throw new FileNotFoundException("Windows curl.exe is unavailable.", curl);

        var psi = new ProcessStartInfo(curl)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            WindowStyle = ProcessWindowStyle.Hidden
        };
        foreach (var arg in new[]
        {
            "-L", "--fail", "--silent", "--show-error",
            "--connect-timeout", "15", "--max-time", "210",
            "--retry", "2", "--retry-delay", "1",
            "-o", destination, url
        })
            psi.ArgumentList.Add(arg);

        using var p = Process.Start(psi) ?? throw new InvalidOperationException("Unable to start Windows curl.exe.");
        using var reg = ct.Register(() =>
        {
            try { if (!p.HasExited) p.Kill(entireProcessTree: true); } catch { }
        });
        await p.WaitForExitAsync(ct);
        if (p.ExitCode != 0)
            throw new HttpRequestException($"curl.exe failed downloading release asset with exit code {p.ExitCode}.");
        if (!File.Exists(destination) || new FileInfo(destination).Length == 0)
            throw new IOException("Downloaded release asset is empty.");
    }

    static async Task RunUpdateAsync()
    {
        const string action = "update";
        if (!await ActionGate.WaitAsync(0))
        {
            Log("action-busy:update");
            WriteActionStatus(action, "busy", -1, "Another action is already running.");
            return;
        }

        try
        {
            if (File.Exists(LegacyPendingUpdatePath))
                throw new IOException(
                    "Legacy user-writable pending update requires protected native reconciliation; evidence preserved.");
            if (Directory.Exists(UpdatesDir) &&
                !NativeProtectedUpdateAcl.IsProtectedExistingDirectory(UpdatesDir))
                throw new UnauthorizedAccessException(
                    "Protected updater transaction directory ACL is untrusted.");
            if (File.Exists(NetworkStatePath))
            {
                WriteActionStatus(action, "error", -10, "Direct Method must be OFF before update.");
                return;
            }
            if (File.Exists(PendingUpdatePath))
            {
                FinalizePendingUpdate();
                if (File.Exists(PendingUpdatePath))
                    throw new IOException("Prior update still needs verification or cleanup; refusing a second installer.");
            }
            if (Directory.Exists(UpdatesDir) &&
                Directory.EnumerateFiles(UpdatesDir, "completion-*.receipt").Any())
                throw new IOException("Orphan native completion evidence requires reconciliation; refusing another update.");

            if (File.Exists(PendingUpdatePath + ".tmp"))
                throw new IOException("Interrupted native pending journal requires reconciliation; refusing another download.");

            // Before a future forward updater makes any network or Inno handoff,
            // verify its own installed protected common runtime and source plan.
            // This is a read-only integrity prerequisite, never publisher trust
            // or permission for an installed native broker. <=1.5.7 is legacy.
            var protectedRuntimeFiles = NativeInstalledEngine.VerifyForCleanup(
                CurrentVersion, AppContext.BaseDirectory);
            if (CurrentVersion >= new Version(1, 5, 8, 0) && protectedRuntimeFiles < 1)
                throw new InvalidDataException("Forward installed common runtime required.");
            if (protectedRuntimeFiles > 0)
                Log($"installed-common-preupdate-readonly-verified:{protectedRuntimeFiles}");

            Log("action-begin:update");
            WriteActionStatus(action, "running", null, "Checking official GitHub release.");
            using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(4));
            var package = await GetLatestUpdateAsync(timeout.Token);
            if (package is null)
            {
                Log("action-end:update:already-current");
                WriteActionStatus(action, "done", 0, "Already up to date.");
                return;
            }

            // Native-preflight only authenticates installed source bytes and
            // plan shape. It does NOT prove independent publisher provenance,
            // a complete recoverable old Inno baseline, or an OS-authorized
            // common-engine apply/abort/recover principal. Until those R995
            // prerequisites are actually provisioned, refuse BOTH a forward
            // installed Service and a forward target offered to a legacy
            // Service, before any protected stage/download/Inno handoff.
            // Historic <=1.5.7 targets retain their previous scope only.
            NativeInstalledEngine.RefuseUnprovisionedForwardNativeApply(CurrentVersion, package.Version);
            var approvedRoot = NativeProtectedUpdateAcl.PrepareProtectedTransactionDirectory(
                AppContext.BaseDirectory);
            if (!string.Equals(approvedRoot, UpdatesDir,
                               StringComparison.OrdinalIgnoreCase))
                throw new UnauthorizedAccessException("Protected update root changed.");
            var sumsText = await UpdateHttp.GetStringAsync(package.ChecksumsUrl, timeout.Token);
            var expected = ParseExpectedSha256(sumsText, package.InstallerName);
            if (!expected.Equals(package.ApiSha256, StringComparison.OrdinalIgnoreCase))
                throw new CryptographicException("GitHub asset digest does not match SHA256SUMS.txt.");

            var finalPath = OwnedUpdateInstallerPath;
            var partPath = finalPath + ".part";
            if (File.Exists(finalPath) || File.Exists(partPath))
                throw new IOException("Single owned updater staging slot is occupied; no replacement permitted.");

            await DownloadWithSystemCurlAsync(package.InstallerUrl, partPath, timeout.Token);

            var actual = await Sha256FileAsync(partPath, timeout.Token);
            if (!actual.Equals(expected, StringComparison.OrdinalIgnoreCase))
            {
                File.Delete(partPath);
                throw new CryptographicException("Downloaded installer failed SHA-256 verification.");
            }
            File.Move(partPath, finalPath); // Never overwrite a pending/foreign installer.
            // Reverify the exact final inode and hold it through journal publication
            // and native launch; preserve the stage on any identity mismatch.
            if (!NativeProtectedUpdateAcl.IsProtectedExistingDirectory(UpdatesDir))
                throw new UnauthorizedAccessException("Protected update root changed before handoff.");
            using var verifiedInstaller = NativeInnoCompletionReceipt.HoldVerifiedStage(finalPath, expected);

            var installDir = GetRegisteredInstallDirectory();
            var transactionId = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
            if (File.Exists(CompletionReceiptPath(transactionId)))
                throw new IOException("Native completion receipt collision; refusing update.");

            WriteJsonAtomic(PendingUpdatePath, new
            {
                schema = 2,
                transactionId,
                targetVersion = package.Version.ToString(3),
                tag = package.Tag,
                installer = finalPath,
                sha256 = actual,
                installDir,
                preparedUtc = DateTimeOffset.UtcNow.ToString("O")
            });

            var logPath = Path.Combine(UpdatesDir, "install-" + package.Version.ToString(3) + ".log");
            var psi = new ProcessStartInfo(finalPath)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                WorkingDirectory = UpdatesDir
            };
            psi.ArgumentList.Add("/VERYSILENT");
            psi.ArgumentList.Add("/SUPPRESSMSGBOXES");
            psi.ArgumentList.Add("/NORESTART");
            psi.ArgumentList.Add("/NORESTARTAPPLICATIONS");
            psi.ArgumentList.Add("/CLOSEAPPLICATIONS");
            psi.ArgumentList.Add("/SP-");
            psi.ArgumentList.Add("/DIR=" + installDir);
            psi.ArgumentList.Add("/LOG=" + logPath);
            psi.ArgumentList.Add("/DIMTXN=" + transactionId);
            psi.ArgumentList.Add("/DIMSHA256=" + actual);

            var installer = Process.Start(psi);
            if (installer is null)
                throw new InvalidOperationException("Unable to launch the verified installer.");

            Log($"update-handoff:{package.Tag}:pid={installer.Id}:sha256={actual}");
            WriteActionStatus(action, "handoff", 0, $"Verified {package.Tag}; installing directly without UAC.");
        }
        catch (Exception ex)
        {
            Log($"action-exception:update:{ex.GetType().Name}:{Compact(ex.Message)}");
            WriteActionStatus(action, "error", -1, ex.GetType().Name + ": " + ex.Message);
        }
        finally
        {
            ActionGate.Release();
        }
    }

    // Registration consistency is a prerequisite to cleanup, not publisher
    // authentication or full native service/rollback acceptance.
    static bool PendingNativeRegistrationMatches(JsonElement pending,
                                                 Version serviceVersion,
                                                 Version targetVersion)
    {
        const string keyPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{B5388E8B-9AF3-41F4-87E2-01C9601A36CB}_is1";
        if (!pending.TryGetProperty("installDir", out var installRoot) ||
            installRoot.ValueKind != JsonValueKind.String)
            return false;
        using var key = Registry.LocalMachine.OpenSubKey(keyPath, writable: false);
        if (key is null ||
            !NativePendingUpdateReceipt.IsConsistent(
                key.GetValue("DisplayName") as string,
                key.GetValue("DisplayVersion") as string,
                key.GetValue("InstallLocation") as string,
                installRoot.GetString(), serviceVersion, targetVersion))
            return false;
        // A matching registry string alone is insufficient even for cleanup:
        // the registered application and manifest must exist in that root.
        _ = GetRegisteredInstallDirectory();
        return true;
    }

    static async Task FinalizePendingAfterServiceRestartAsync()
    {
        if (File.Exists(LegacyPendingUpdatePath))
        {
            Log("legacy-user-writable-pending-update-preserved-no-auto-finalize");
            WriteActionStatus("update", "error", -5,
                "Legacy updater transaction requires protected native reconciliation.");
            return;
        }
        // The Setup executable may be locked until Inno closes. Recheck only
        // the one SHA-pinned owned installer, never delete a foreign path.
        for (var attempt = 0; attempt < 48 && !StopEvent.IsSet; attempt++)
        {
            if (!File.Exists(PendingUpdatePath)) return;
            if (await ActionGate.WaitAsync(0))
            {
                try
                {
                    FinalizePendingUpdate();
                    if (!File.Exists(PendingUpdatePath)) return;
                }
                finally { ActionGate.Release(); }
            }
            await Task.Delay(TimeSpan.FromSeconds(5));
        }
        if (File.Exists(PendingUpdatePath))
        {
            Log("pending-update-finalization-deferred-no-overwrite");
            WriteActionStatus("update", "error", -4,
                "Post-install native verification incomplete; pending evidence preserved.");
        }
    }

    static void FinalizePendingUpdate()
    {
        try
        {
            if (File.Exists(LegacyPendingUpdatePath))
                throw new IOException(
                    "Legacy user-writable updater evidence cannot be auto-finalized.");
            if (!File.Exists(PendingUpdatePath)) return;
            if (!NativeProtectedUpdateAcl.IsProtectedExistingDirectory(UpdatesDir))
                throw new UnauthorizedAccessException(
                    "Protected native transaction ACL failed before finalization.");
            using var doc = NativeInnoCompletionReceipt.ReadHeldPendingJson(PendingUpdatePath);
            var targetText = doc.RootElement.GetProperty("targetVersion").GetString() ?? "";
            if (doc.RootElement.GetProperty("schema").GetInt32() != 2 ||
                !Version.TryParse(targetText, out var target))
                throw new InvalidDataException("Pending update schema or version invalid; preserve record.");
            var installed = CurrentVersion;
            if (installed >= target)
            {
                if (!PendingNativeRegistrationMatches(doc.RootElement, installed, target))
                {
                    // Inno can finalize its registry/uninstall record before
                    // a later ssPostInstall failure. Never erase update evidence
                    // from Service version alone.
                    Log("pending-update-native-registration-unverified-preserving-evidence");
                    WriteActionStatus("update", "running", null,
                        "Waiting for matching native Inno registration and service version.");
                    return;
                }
                // The registered version and SCM state can predate ssPostInstall failure.
                // Require a per-attempt receipt emitted only at native Inno ssDone.
                var transactionId = doc.RootElement.GetProperty("transactionId").GetString() ?? "";
                if (!NativeInnoCompletionReceipt.Hex64(transactionId))
                    throw new InvalidDataException("Protected pending transaction identifier invalid.");
                var receiptPath = CompletionReceiptPath(transactionId);
                var cleanupCommitted = NativeUpdateCleanupJournal.IsReceiptConsumed(doc.RootElement);
                // A committed, OS-protected cleanup journal proves that the
                // receipt was already validated in the prior service process.
                // Ordinary/prepared transactions ALWAYS require live ssDone.
                if (!File.Exists(receiptPath) && !cleanupCommitted)
                {
                    Log("pending-update-awaiting-inno-ssdone-completion-receipt");
                    WriteActionStatus("update", "running", null,
                        "Waiting for native installer completion; pending evidence preserved.");
                    return;
                }
                if (File.Exists(receiptPath) &&
                    !NativeInnoCompletionReceipt.Matches(
                        NativeInnoCompletionReceipt.ReadHeldExact(
                            receiptPath, transactionId),
                        transactionId,
                        doc.RootElement.GetProperty("sha256").GetString()))
                    throw new CryptographicException("Native completion receipt does not match protected pending identity.");
                // Setup can still be running from this EXE while the service restarts.
                // Keep one pending record until the verified file can be removed.
                var stage = doc.RootElement.GetProperty("installer").GetString() ?? "";
                var expectedSha = doc.RootElement.GetProperty("sha256").GetString() ?? "";
                // v1.5.1's official privileged updater used a versioned EXE name,
                // while v1.5.2 uses one fixed owned update-stage.exe slot.  Accept
                // ONLY these two exact, non-symlink paths.  A legacy name must
                // match the pending target version AND the original release tag.
                // Never accept an arbitrary path in the pending JSON, even when
                // that file happens to have the same checksum.
                var versionText = target.ToString(3);
                var oldOfficialName = "DirectInternetMethod_" + versionText + "_Windows_Setup.exe";
                var oldOfficialPath = Path.Combine(UpdatesDir, oldOfficialName);
                var tag = doc.RootElement.GetProperty("tag").GetString() ?? "";
                var canonicalStage = Path.GetFullPath(stage);
                var fixedOwnedStage = canonicalStage.Equals(Path.GetFullPath(OwnedUpdateInstallerPath),
                    StringComparison.OrdinalIgnoreCase);
                var pinnedLegacyStage = target >= new Version(1, 5, 2)
                    && tag.Equals("v" + versionText, StringComparison.OrdinalIgnoreCase)
                    && canonicalStage.Equals(Path.GetFullPath(oldOfficialPath),
                        StringComparison.OrdinalIgnoreCase);
                if (!Path.IsPathFullyQualified(stage) ||
                    (!fixedOwnedStage && !pinnedLegacyStage) ||
                    expectedSha.Length != 64 || !expectedSha.All(Uri.IsHexDigit))
                    throw new CryptographicException("Foreign staging path or invalid pending checksum.");

                // Forward builds must verify the installed runtime against
                // the independent compile-time pin before retiring evidence.
                var nativeReceiptPresent = File.Exists(receiptPath);
                var runtimeCount = NativeInstalledEngine.VerifyForCleanup(
                    CurrentVersion, AppContext.BaseDirectory,
                    nativeReceiptPresent || cleanupCommitted ? PendingUpdatePath : null,
                    nativeReceiptPresent ? receiptPath : null,
                    nativeReceiptPresent || cleanupCommitted ? transactionId : null,
                    nativeReceiptPresent || cleanupCommitted ? expectedSha : null,
                    cleanupCommitted: cleanupCommitted);
                if (runtimeCount > 0)
                {
                    Log($"installed-runtime-integrity-verified:{runtimeCount}");
                    Log("installed-common-preflight-readonly-verified");
                    if (nativeReceiptPresent)
                        Log("installed-common-native-transaction-readonly-correlated");
                    else if (cleanupCommitted)
                        Log("installed-common-committed-recovery-readonly-correlated");
                }
                NativeUpdateCleanupJournal.RequireSafeStageAfterCommit(cleanupCommitted, File.Exists(stage));
                if (File.Exists(stage))
                {
                    if ((File.GetAttributes(stage) & FileAttributes.ReparsePoint) != 0 ||
                        (File.GetAttributes(UpdatesDir) & FileAttributes.ReparsePoint) != 0)
                        throw new CryptographicException("Owned updater staging path is a reparse point.");
                    if (!NativeProtectedUpdateAcl.IsProtectedExistingFile(stage))
                        throw new UnauthorizedAccessException("Owned updater stage ACL untrusted.");
                    try { NativeInnoCompletionReceipt.RetireVerifiedStage(stage, expectedSha, target, tag); }
                    catch (NativeInnoCompletionReceipt.StageBusyException)
                    {
                        WriteActionStatus("update", "running", null, "Installed; waiting for owned installer file to unlock.");
                        Log("update-stage-file-locked-preserving-single-pending-slot");
                        return;
                    }
                }
                // The last irreversible boundary is the protected pending
                // record, not the transient Inno receipt. Commit only AFTER
                // verifying native ssDone and retiring the SHA-pinned stage.
                // A process crash after receipt deletion can now recover from
                // the committed protected journal (not from a forged receipt).
                if (!cleanupCommitted)
                    NativeProtectedUpdateJournal.CommitReceiptConsumed(PendingUpdatePath,
                        NativeUpdateCleanupJournal.MarkReceiptConsumed(doc.RootElement));
                try
                {
                    if (File.Exists(receiptPath))
                        File.Delete(receiptPath);
                }
                catch (IOException)
                {
                    Log("completed-inno-receipt-locked-retry-on-service-restart");
                    WriteActionStatus("update", "running", null,
                        "Installed; protected completion cleanup pending retry.");
                    return;
                }
                File.Delete(PendingUpdatePath);
                WriteActionStatus("update", "done", 0, $"Updated to v{installed.ToString(3)}.");
                Log($"update-complete:{installed.ToString(3)}:no-cache-duplicate");
            }
            else
            {
                WriteActionStatus("update", "error", -3, $"Update target v{target.ToString(3)} was not installed; evidence preserved.");
                Log($"update-incomplete-preserved:target={target.ToString(3)}:current={installed.ToString(3)}");
            }
        }
        catch (Exception ex)
        {
            Log($"update-finalize-failed:{ex.GetType().Name}:{Compact(ex.Message)}");
            WriteActionStatus("update", "error", -4,
                "Post-install verification failed; pending installer and identity preserved.");
        }
    }

    static async Task RunActionAsync(string scriptName, string actionName)
    {
        if (!await ActionGate.WaitAsync(0))
        {
            Log($"action-busy:{actionName}");
            WriteActionStatus(actionName, "busy", -1, "Another action is already running.");
            return;
        }

        try
        {
            var script = Path.Combine(AppContext.BaseDirectory, scriptName);
            if (!File.Exists(script))
            {
                Log($"action-missing:{actionName}:{script}");
                WriteActionStatus(actionName, "error", -1, "Privileged lifecycle script is missing.");
                return;
            }
            if (!File.Exists(PwshPath))
            {
                Log($"runtime-missing:{actionName}:{PwshPath}");
                WriteActionStatus(actionName, "error", -1, "Bundled PowerShell runtime is missing.");
                return;
            }

            var psi = new ProcessStartInfo(
                PwshPath,
                $"-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File \"{script}\"")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                WindowStyle = ProcessWindowStyle.Hidden,
                WorkingDirectory = AppContext.BaseDirectory,
                // Fail-closed service errors are read, but raw output is never exposed.
                RedirectStandardError = true
            };

            Log($"action-begin:{actionName}");
            WriteActionStatus(actionName, "running", null, "");
            using var p = Process.Start(psi);
            if (p is null)
            {
                Log($"action-start-failed:{actionName}");
                WriteActionStatus(actionName, "error", -1, "Unable to start PowerShell backend.");
                return;
            }

            // Drain stderr concurrently; retain at most 8 KiB and never persist it.
            var stderrTask = ReadActionErrorTailAsync(p.StandardError);
            if (!p.WaitForExit(120000))
            {
                try { p.Kill(entireProcessTree: true); } catch { }
                try { p.WaitForExit(5000); } catch { }
                Log($"action-timeout:{actionName}");
                WriteActionStatus(actionName, "error", -2, "Privileged action exceeded the 120 second safety timeout and was terminated.");
                return;
            }
            var stderr = await stderrTask.WaitAsync(TimeSpan.FromSeconds(3));
            Log($"action-end:{actionName}:exit={p.ExitCode}");
            var message = p.ExitCode == 0
                ? "Action completed."
                : DescribeActionFailure(p.ExitCode, stderr);
            WriteActionStatus(actionName, p.ExitCode == 0 ? "done" : "error", p.ExitCode, message);
        }
        catch (Exception ex)
        {
            Log($"action-exception:{actionName}:{ex.GetType().Name}:{Compact(ex.Message)}");
            WriteActionStatus(actionName, "error", -1, ex.GetType().Name + ": " + ex.Message);
        }
        finally
        {
            ActionGate.Release();
        }
    }

    static async Task<string> ReadActionErrorTailAsync(StreamReader reader)
    {
        var tail = new StringBuilder();
        var buffer = new char[2048];
        int count;
        while ((count = await reader.ReadAsync(buffer.AsMemory())) != 0)
        {
            tail.Append(buffer, 0, count);
            if (tail.Length > 8192)
                tail.Remove(0, tail.Length - 8192);
        }
        return tail.ToString();
    }

    static string DescribeActionFailure(int exitCode, string standardError)
    {
        // Never disclose arbitrary stderr: it can include paths, hosts or secrets.
        if (standardError.Contains("DEFAULT_ROUTE_NOT_PHYSICAL", StringComparison.Ordinal))
            return "A VPN or virtual adapter is the preferred default route. Direct Internet Method kept the routes unchanged. Select a physical default route before starting.";
        if (standardError.Contains("REFUSE_BROAD_TUNNEL_ROUTE", StringComparison.Ordinal))
            return "A broad VPN route is active. Direct Internet Method refused to change the current network configuration.";
        if (standardError.Contains("HASH_MISMATCH_", StringComparison.Ordinal))
            return "Privileged runtime integrity check failed. Repair the verified installation before starting.";
        return $"Privileged action failed with exit code {exitCode}. See lifecycle evidence/service log.";
    }

    static void WriteActionStatus(string action, string phase, int? exitCode, string message)
    {
        try
        {
            Directory.CreateDirectory(RuntimeDir);
            var payload = System.Text.Json.JsonSerializer.Serialize(new
            {
                schema = 1,
                action,
                phase,
                exitCode,
                message = Compact(message),
                updatedUtc = DateTimeOffset.UtcNow.ToString("O")
            });
            var temp = ActionStatusPath + ".tmp";
            File.WriteAllText(temp, payload, new UTF8Encoding(false));
            File.Move(temp, ActionStatusPath, true);
        }
        catch (Exception ex)
        {
            Log($"action-status-write-failed:{action}:{ex.GetType().Name}:{Compact(ex.Message)}");
        }
    }

    static string Compact(string value)
    {
        if (string.IsNullOrWhiteSpace(value)) return "-";
        var s = value.Replace("\r", " ").Replace("\n", " ");
        return s.Length <= 600 ? s : s[..600];
    }

    static void Log(string message)
    {
        try
        {
            Directory.CreateDirectory(RuntimeDir);
            File.AppendAllText(LogPath, $"{DateTimeOffset.Now:O} {message}{Environment.NewLine}", Encoding.UTF8);
        }
        catch { }
    }

    static void SetState(uint state, uint accepted, uint waitHint)
    {
        var s = new SERVICE_STATUS
        {
            dwServiceType = SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState = state,
            dwControlsAccepted = accepted,
            dwWin32ExitCode = 0,
            dwServiceSpecificExitCode = 0,
            dwCheckPoint = 0,
            dwWaitHint = waitHint
        };
        SetServiceStatus(_statusHandle, ref s);
    }

    static string SelfTest()
    {
        var required = new[] { "Start-Direct.ps1", "Stop-Direct.ps1", "Recovery.ps1" };
        var missing = required.Where(x => !File.Exists(Path.Combine(AppContext.BaseDirectory, x))).ToArray();
        if (missing.Length != 0) return "MISSING:" + string.Join(",", missing);
        var running = new Version(1, 5, 7, 0);
        var pending = new Version(1, 5, 7);
        const string root = @"C:\Users\qa\App";
        if (!NativePendingUpdateReceipt.IsConsistent(
                "Direct Internet Method", "1.5.7", root + @"\",
                root, running, pending))
            return "PENDING_NATIVE_VALID_RECEIPT_REJECTED";
        var negatives = new (string? Name, string? Version, string? Root, string? Expected, Version Running, Version Target)[]
        {
            ("Direct Internet Method version 1.5.7", "1.5.7", root, root, running, pending),
            ("Foreign", "1.5.7", root, root, running, pending),
            ("Direct Internet Method", "1.5.6", root, root, running, pending),
            ("Direct Internet Method", "1.5.8", root, root, running, pending),
            ("Direct Internet Method", "1.5.7", @"C:\Users\foreign\App", root, running, pending),
            ("Direct Internet Method", "1.5.7", root, @"..\relative", running, pending),
            ("Direct Internet Method", "1.5.7", @"\\server\share\App", root, running, pending),
            ("Direct Internet Method", "1.5.7", root, root, running, new Version(1, 5, 8)),
            ("Direct Internet Method", "1.5.7", root, root, new Version(1, 5, 6), pending)
        };
        if (negatives.Any(n => NativePendingUpdateReceipt.IsConsistent(
                n.Name, n.Version, n.Root, n.Expected, n.Running, n.Target)))
            return "PENDING_NATIVE_NEGATIVE_RECEIPT_ACCEPTED";
        if (!DescribeActionFailure(1, "START_FAIL_DEFAULT_ROUTE_NOT_PHYSICAL").Contains("VPN or virtual adapter", StringComparison.Ordinal))
            return "MISSING_ROUTE_GUARD_MESSAGE";
        if (!DescribeActionFailure(1, "REFUSE_BROAD_TUNNEL_ROUTE").Contains("broad VPN route", StringComparison.Ordinal))
            return "MISSING_BROAD_ROUTE_GUARD_MESSAGE";
        if (!DescribeActionFailure(1, "HASH_MISMATCH_ctrld.exe").Contains("integrity check failed", StringComparison.Ordinal))
            return "MISSING_RUNTIME_INTEGRITY_MESSAGE";
        if (DescribeActionFailure(1, "SECRET_SAMPLE private path").Contains("SECRET_SAMPLE", StringComparison.Ordinal))
            return "RAW_STDERR_LEAK";
        if (!NativeProtectedUpdateAcl.SyntheticPolicySelfTest())
            return "PROTECTED_UPDATE_ACL_SELFTEST_FAILED";
        if (!NativeInnoCompletionReceipt.SelfTest())
            return "NATIVE_INNO_COMPLETION_RECEIPT_SELFTEST_FAILED";
        if (!NativeUpdateCleanupJournal.SelfTest())
            return "NATIVE_UPDATE_CLEANUP_JOURNAL_SELFTEST_FAILED";
        return "PASS";
    }
}
