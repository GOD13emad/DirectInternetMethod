using System.Diagnostics;
using System.Reflection;
using System.Security.Principal;
using System.Text;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace DirectInternetMethod.Service;

/// <summary>Read-only installed runtime integrity prerequisite, never broker authorization.</summary>
internal static class NativeInstalledEngine
{
    internal const string PinKey = "DimRuntimeManifestSha256";
    internal record Member(string Path, int Bytes, string Sha256);

    internal static string? RequiredPin(Version installed, Assembly assembly)
    {
        var pins = assembly.GetCustomAttributes<AssemblyMetadataAttribute>()
            .Where(a => a.Key == PinKey).ToArray();
        if (installed <= new Version(1, 5, 7, 0) && pins.Length == 0) return null;
        if (pins.Length != 1 || !NativeInnoCompletionReceipt.Hex64(pins[0].Value))
            throw new InvalidDataException("Forward runtime compile-time pin missing or invalid.");
        return pins[0].Value!;
    }

    // Forward native apply has no independent publisher+preimage+OS broker
    // authority yet. Gate BOTH the installed service and the proposed
    // target: legacy <= 1.5.7 must never bootstrap unprovisioned 1.5.8+.
    // The historic <= 1.5.7 update route keeps its original scope;
    // neither source nor target passing this check grants R995 authority.
    internal static void RefuseUnprovisionedForwardNativeApply(Version installed, Version target)
    {
        if (installed >= new Version(1, 5, 8, 0) || target >= new Version(1, 5, 8, 0))
            throw new UnauthorizedAccessException(
                "R1033_FORWARD_APPLY_BROKER_AND_PREIMAGE_NOT_PROVISIONED: " +
                "Read-only common preflight cannot authorize a native upgrade.");
    }
    private static void Keys(JsonElement value, params string[] expected)
    {
        var names = value.EnumerateObject().Select(x => x.Name).ToArray();
        if (names.Length != expected.Length ||
            !names.ToHashSet(StringComparer.Ordinal).SetEquals(expected))
            throw new InvalidDataException("Runtime manifest keys invalid.");
    }

    // The pinned manifest is emitted by the existing shared Python compiler.
    // This small read-only consumer checks only the runtime inventory contract.
    internal static IReadOnlyDictionary<string, Member> ReadManifest(
        byte[] raw, string pin, Version version)
    {
        if (raw.Length is < 1 or > (1 << 21) ||
            !NativeInnoCompletionReceipt.Hex64(pin) ||
            !Convert.ToHexString(SHA256.HashData(raw)).Equals(pin, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Runtime manifest pin mismatch.");
        using var doc = JsonDocument.Parse(raw);
        var root = doc.RootElement;
        Keys(root, "schema", "product", "version", "platform", "files");
        if (root.GetProperty("schema").GetInt32() != 1 ||
            root.GetProperty("product").GetString() != "Direct Internet Method" ||
            root.GetProperty("platform").GetString() != "windows-x86_64" ||
            root.GetProperty("version").GetString() != version.ToString(3))
            throw new InvalidDataException("Runtime manifest identity mismatch.");
        var rows = root.GetProperty("files");
        if (rows.GetArrayLength() is < 1 or > 5000)
            throw new InvalidDataException("Runtime manifest count invalid.");
        var result = new Dictionary<string, Member>(StringComparer.OrdinalIgnoreCase);
        foreach (var row in rows.EnumerateArray())
        {
            Keys(row, "path", "bytes", "sha256", "mode");
            var name = row.GetProperty("path").GetString() ?? "";
            var bytes = row.GetProperty("bytes").GetInt32();
            var sha = row.GetProperty("sha256").GetString() ?? "";
            var parts = name.Split('/');
            if (name.Length is < 1 or > 320 ||
                parts.Any(p => !Regex.IsMatch(p, @"\A[A-Za-z0-9_.-]+\z") ||
                    p is "." or ".." || p.EndsWith('.') ||
                    p.Equals(".git", StringComparison.OrdinalIgnoreCase) ||
                    p.Equals(".dim-engine", StringComparison.OrdinalIgnoreCase) ||
                    Regex.IsMatch(p.Split('.')[0], @"\A(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])\z",
                        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)) ||
                new[] { "data", "state", "current" }.Contains(parts[0], StringComparer.OrdinalIgnoreCase) ||
                bytes < 0 || bytes > (1 << 30) ||
                !NativeInnoCompletionReceipt.Hex64(sha) ||
                row.GetProperty("mode").GetInt32() is not (420 or 493) ||
                !result.TryAdd(name, new Member(name, bytes, sha)))
                throw new InvalidDataException("Runtime member invalid or duplicate.");
        }
        if (!result.TryGetValue("dim-universal-engine.exe", out var launcher) ||
            launcher.Bytes == 0 ||
            !result.Values.Any(n => n.Bytes > 0 &&
                n.Path.StartsWith("_internal/", StringComparison.Ordinal) &&
                n.Path.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)))
            throw new InvalidDataException("Runtime onedir inventory required.");
        return result;
    }

    // Check installer-owned plan identity and bind it to the independent
    // compile-time runtime pin. The common planner validates the complete
    // source schema at build time. This does not authenticate a publisher.
    internal static void VerifySourcePlan(byte[] raw, string pin, Version version,
                                          string runtimePin, int runtimeManifestBytes,
                                          IReadOnlyDictionary<string, Member> members)
    {
        if (raw.Length is < 1 or > (1 << 21) ||
            !NativeInnoCompletionReceipt.Hex64(pin) ||
            !Convert.ToHexString(SHA256.HashData(raw)).Equals(pin, StringComparison.Ordinal))
            throw new InvalidDataException("Installed source plan pin mismatch.");
        using var doc = JsonDocument.Parse(raw);
        var root = doc.RootElement;
        Keys(root, "schema", "product", "version", "architecture", "offlineRuntime",
            "normalRunRequiresAdmin", "installOrPrivilegedUpgradeRequiresAdmin",
            "directUpdate", "bundledPowerShellVersion", "bundledPowerShellArchiveSha256", "files");
        if (root.GetProperty("schema").GetInt32() != 2 ||
            root.GetProperty("product").GetString() != "Direct Internet Method" ||
            root.GetProperty("version").GetString() != version.ToString(3))
            throw new InvalidDataException("Installed source plan identity mismatch.");
        var rows = root.GetProperty("files");
        if (rows.GetArrayLength() is < 2 or > 5000)
            throw new InvalidDataException("Installed source plan inventory invalid.");
        var runtimeRows = rows.EnumerateArray().Where(row =>
        {
            Keys(row, "scope", "file", "source", "bytes", "sha256");
            return string.Equals(row.GetProperty("file").GetString(), "engine/manifest.json",
                                 StringComparison.OrdinalIgnoreCase);
        }).ToArray();
        if (runtimeRows.Length != 1 ||
            runtimeRows[0].GetProperty("file").GetString() != "engine/manifest.json" ||
            runtimeRows[0].GetProperty("scope").GetString() != "privileged" ||
            runtimeRows[0].GetProperty("source").GetString() != "engine-runtime/manifest.json" ||
            runtimeRows[0].GetProperty("bytes").GetInt32() != runtimeManifestBytes ||
            !string.Equals(runtimeRows[0].GetProperty("sha256").GetString(), runtimePin,
                           StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Installed source plan runtime binding mismatch.");
        var expected = new HashSet<string>(members.Keys, StringComparer.OrdinalIgnoreCase);
        foreach (var row in rows.EnumerateArray())
        {
            var name = row.GetProperty("file").GetString() ?? "";
            if (!name.StartsWith("engine/", StringComparison.OrdinalIgnoreCase)) continue;
            if (name == "engine/manifest.json") continue;
            const string prefix = "engine/payload/";
            if (!name.StartsWith(prefix, StringComparison.Ordinal) ||
                !expected.Remove(name[prefix.Length..]) ||
                !members.TryGetValue(name[prefix.Length..], out var member) ||
                name != prefix + member.Path ||
                row.GetProperty("scope").GetString() != "privileged" ||
                row.GetProperty("source").GetString() != "engine-runtime/payload/" + member.Path ||
                row.GetProperty("bytes").GetInt32() != member.Bytes ||
                !string.Equals(row.GetProperty("sha256").GetString(), member.Sha256,
                               StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Installed source plan runtime member drift.");
        }
        if (expected.Count != 0)
            throw new InvalidDataException("Installed source plan runtime members missing.");
    }

    private static (string Path, string Pin, int Privileged, int User) VerifyProtectedSourcePlan(string root, Version version,
                                                   string runtimePin, int runtimeManifestBytes,
                                                   IReadOnlyDictionary<string, Member> members,
                                                   RuntimeReadLease lease)
    {
        var directory = Path.Combine(root, "engine-plan");
        RequireDirectory(directory);
        var manifest = Path.Combine(directory, "manifest.json");
        var pinPath = Path.Combine(directory, "manifest.sha256");
        var entries = Directory.EnumerateFileSystemEntries(directory).Take(3).ToArray();
        if (entries.Length != 2 || !entries.Contains(manifest, StringComparer.Ordinal) ||
            !entries.Contains(pinPath, StringComparer.Ordinal))
            throw new InvalidDataException("Installed source plan inventory mismatch.");
        RequireFile(manifest);
        RequireFile(pinPath);
        var heldPin = lease.Open(pinPath, 64);
        var heldPlan = lease.Open(manifest, 1 << 21, bounded: true);
        var pinBytes = new byte[64];
        heldPin.ReadExactly(pinBytes);
        var pin = System.Text.Encoding.ASCII.GetString(pinBytes);
        var raw = new byte[(int)heldPlan.Length];
        heldPlan.ReadExactly(raw);
        VerifySourcePlan(raw, pin, version, runtimePin, runtimeManifestBytes, members);
        using var parsed = JsonDocument.Parse(raw);
        var privileged = 0;
        var user = 0;
        foreach (var row in parsed.RootElement.GetProperty("files").EnumerateArray())
        {
            switch (row.GetProperty("scope").GetString())
            {
                case "privileged": privileged++; break;
                case "user": user++; break;
                default: throw new InvalidDataException("Installed source plan scope invalid.");
            }
        }
        if (privileged == 0 || user == 0)
            throw new InvalidDataException("Installed source plan requires both scopes.");
        return (manifest, pin, privileged, user);
    }

    internal static int VerifyForCleanup(
        Version installed, string serviceDirectory,
        string? pendingPath = null, string? receiptPath = null,
        string? transactionId = null, string? installerSha = null,
        bool cleanupCommitted = false)
    {
        var pin = RequiredPin(installed, typeof(NativeInstalledEngine).Assembly);
        if (pin is null) return 0; // historical <=1.5.7 route only
        if (!NativeProtectedUpdateAcl.TryGetTrustedProtectedParent(serviceDirectory, out var root))
            throw new UnauthorizedAccessException("Runtime protected parent invalid.");
        var runtime = Path.Combine(root, "engine");
        var payload = Path.Combine(runtime, "payload");
        RequireDirectory(runtime);
        RequireDirectory(payload);
        var manifest = Path.Combine(runtime, "manifest.json");
        var roots = Directory.EnumerateFileSystemEntries(runtime).Take(3).ToArray();
        if (roots.Length != 2 || !roots.Contains(manifest, StringComparer.Ordinal) ||
            !roots.Contains(payload, StringComparer.Ordinal))
            throw new InvalidDataException("Runtime root inventory mismatch.");
        RequireFile(manifest);
        using var lease = new RuntimeReadLease();
        var heldManifest = lease.Open(manifest, 1 << 21, bounded: true);
        var raw = new byte[(int)heldManifest.Length];
        heldManifest.ReadExactly(raw);
        var rows = ReadManifest(raw, pin, installed);
        var plan = VerifyProtectedSourcePlan(root, installed, pin, raw.Length, rows, lease);
        var remaining = new HashSet<string>(rows.Keys, StringComparer.OrdinalIgnoreCase);
        var directories = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var name in rows.Keys)
        {
            var pos = name.LastIndexOf('/');
            while (pos >= 0)
            {
                var parent = name[..pos];
                directories.Add(parent);
                pos = parent.LastIndexOf('/');
            }
        }
        Walk(payload);
        if (remaining.Count != 0 || directories.Count != 0)
            throw new InvalidDataException("Runtime members missing.");
        // The fixed read-only command is the only engine operation reachable
        // here. All validated files stay read-shared, denying write/delete,
        // until the child exits. No caller-supplied executable or action.
        string? pendingSha = null;
        if (pendingPath is not null)
        {
            if ((receiptPath is null && !cleanupCommitted) ||
                transactionId is null || installerSha is null ||
                !NativeInnoCompletionReceipt.Hex64(transactionId) ||
                !NativeInnoCompletionReceipt.Hex64(installerSha))
                throw new InvalidDataException("Common native correlation identity missing.");
            RequireFile(pendingPath);
            if (receiptPath is not null) RequireFile(receiptPath);
            // The protected OS-native journal/ssDone bytes cannot change or
            // disappear while the common engine reads the exact same paths.
            var pendingHeld = lease.Open(pendingPath, 65536, bounded: true);
            var pendingBytes = new byte[(int)pendingHeld.Length];
            pendingHeld.ReadExactly(pendingBytes);
            pendingSha = Convert.ToHexString(SHA256.HashData(pendingBytes));
            if (receiptPath is not null)
            {
                var receiptHeld = lease.Open(receiptPath, 141);
                var receiptBytes = new byte[141];
                receiptHeld.ReadExactly(receiptBytes);
                if (!receiptBytes.AsSpan().SequenceEqual(Encoding.ASCII.GetBytes(
                    "DIM-INNO-V1|" + transactionId.ToUpperInvariant() +
                    "|" + installerSha.ToUpperInvariant())))
                    throw new InvalidDataException("Common native correlation ssDone changed.");
            }
        }
        else if (receiptPath is not null || transactionId is not null ||
                 installerSha is not null || cleanupCommitted)
            throw new InvalidDataException("Incomplete native correlation input.");
        RunReadOnlyPreflight(payload, plan.Path, plan.Pin, installed,
                             plan.Privileged, plan.User, pendingPath, receiptPath,
                             pendingSha, transactionId, installerSha,
                             cleanupCommitted);
        return rows.Count;

        void Walk(string dir)
        {
            foreach (var path in Directory.EnumerateFileSystemEntries(dir))
            {
                var name = Path.GetRelativePath(payload, path).Replace('\\', '/');
                var attr = File.GetAttributes(path);
                if ((attr & FileAttributes.ReparsePoint) != 0)
                    throw new InvalidDataException("Runtime reparse member.");
                if ((attr & FileAttributes.Directory) != 0)
                {
                    if (!directories.Remove(name))
                        throw new InvalidDataException("Runtime foreign directory.");
                    RequireDirectory(path);
                    Walk(path);
                    continue;
                }
                if (!remaining.Remove(name) || !rows.TryGetValue(name, out var row) ||
                    !name.Equals(row.Path, StringComparison.Ordinal))
                    throw new InvalidDataException("Runtime foreign member.");
                RequireFile(path);
                var held = lease.Open(path, row.Bytes);
                if (held.Length != row.Bytes ||
                    !Convert.ToHexString(SHA256.HashData(held)).Equals(row.Sha256, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException("Runtime member digest mismatch.");
            }
        }
    }

    // Ordinary-user exclusion also depends on the checked protected
    // ancestry. This is not a defense against an already privileged writer.
    internal sealed class RuntimeReadLease : IDisposable
    {
        private readonly List<FileStream> held = new();
        internal FileStream Open(string path, int bytes, bool bounded = false)
        {
            var stream = NativeInnoCompletionReceipt.OpenHeldRuntimeMember(path, bytes, bounded);
            held.Add(stream);
            return stream;
        }
        public void Dispose()
        {
            for (var i = held.Count - 1; i >= 0; i--) held[i].Dispose();
            held.Clear();
        }
    }

    internal static void VerifyPreflightResult(string output, Version version,
                                               string pin, int privileged, int user)
    {
        if (output.Length is < 1 or > 8192)
            throw new InvalidDataException("Installed common preflight output bound.");
        using var doc = JsonDocument.Parse(output);
        var root = doc.RootElement;
        Keys(root, "status", "platform", "version", "source_kind",
            "source_manifest_sha256", "layout_sha256", "scope_files", "scope_pins",
            "native_installation_accepted", "publisher_authenticated",
            "source_payload_verified", "privileged_broker_implemented");
        if (root.GetProperty("status").GetString() != "READONLY_NATIVE_SOURCE_PLAN_NOT_AUTHORIZED" ||
            root.GetProperty("platform").GetString() != "windows-x86_64" ||
            root.GetProperty("version").GetString() != version.ToString(3) ||
            root.GetProperty("source_kind").GetString() != "INSTALLED_SCOPES_NEED_INNO_SCM" ||
            root.GetProperty("source_manifest_sha256").GetString() != pin.ToLowerInvariant() ||
            root.GetProperty("layout_sha256").ValueKind != JsonValueKind.Null ||
            new[] { "native_installation_accepted", "publisher_authenticated",
                    "source_payload_verified", "privileged_broker_implemented" }
                .Any(name => root.GetProperty(name).ValueKind != JsonValueKind.False))
            throw new InvalidDataException("Installed common preflight identity invalid.");
        var counts = root.GetProperty("scope_files");
        Keys(counts, "privileged", "user");
        if (privileged < 1 || user < 1 ||
            counts.GetProperty("privileged").GetInt32() != privileged ||
            counts.GetProperty("user").GetInt32() != user)
            throw new InvalidDataException("Installed common preflight count drift.");
        var pins = root.GetProperty("scope_pins");
        if (pins.GetArrayLength() != 2)
            throw new InvalidDataException("Installed common preflight scope pins invalid.");
        var names = new[] { "privileged", "user" };
        for (var i = 0; i < names.Length; i++)
        {
            var row = pins[i];
            Keys(row, "name", "manifest_sha256");
            var digest = row.GetProperty("manifest_sha256").GetString();
            if (row.GetProperty("name").GetString() != names[i] ||
                !NativeInnoCompletionReceipt.Hex64(digest) ||
                digest != digest!.ToLowerInvariant())
                throw new InvalidDataException("Installed common preflight scope pin invalid.");
        }
    }

    // No shell, PATH search, arbitrary caller arguments, or user profile.
    // Called only after protected-root, identity and byte checks above.
    private static void RunReadOnlyPreflight(string payload, string manifest,
                                             string pin, Version version,
                                             int privileged, int user,
                                             string? pending, string? receipt,
                                             string? pendingSha, string? transactionId,
                                             string? installerSha, bool cleanupCommitted)
    {
        using var identity = WindowsIdentity.GetCurrent();
        if (!identity.IsSystem)
            throw new UnauthorizedAccessException("Installed common preflight requires native service identity.");
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var system = Environment.SystemDirectory;
        RequireDirectory(windows);
        RequireDirectory(system);
        var executable = Path.Combine(payload, "dim-universal-engine.exe");
        var psi = new ProcessStartInfo(executable)
        {
            UseShellExecute = false, CreateNoWindow = true,
            WorkingDirectory = payload,
            RedirectStandardInput = true, RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8, StandardErrorEncoding = Encoding.UTF8
        };
        psi.Environment.Clear();
        psi.Environment["SystemRoot"] = windows;
        psi.Environment["WINDIR"] = windows;
        psi.Environment["PATH"] = system;
        psi.Environment["TEMP"] = payload;
        psi.Environment["TMP"] = payload;
        psi.Environment["PYTHONDONTWRITEBYTECODE"] = "1";
        foreach (var arg in new[] { "native-preflight", "--platform", "windows-x86_64",
                                    "--source-manifest", manifest,
                                    "--expected-manifest-sha256", pin })
            psi.ArgumentList.Add(arg);
        var output = RunFixedReadOnlyNative(psi);
        VerifyPreflightResult(output, version, pin, privileged, user);
        if (pending is null) return;
        psi.ArgumentList.Clear();
        foreach (var arg in new[] { "native-reconcile", "--platform", "windows-x86_64",
                                    "--source-manifest", manifest,
                                    "--expected-manifest-sha256", pin,
                                    "--native-pending", pending })
            psi.ArgumentList.Add(arg);
        if (receipt is not null)
        {
            psi.ArgumentList.Add("--native-receipt");
            psi.ArgumentList.Add(receipt);
        }
        var reconciliation = RunFixedReadOnlyNative(psi);
        VerifyReconcileResult(reconciliation, version, pin, pendingSha!,
                              transactionId!, installerSha!, privileged, user,
                              cleanupCommitted, receipt is not null);
    }

    private static string RunFixedReadOnlyNative(ProcessStartInfo psi)
    {
        if (psi.ArgumentList.Count < 1 ||
            (psi.ArgumentList[0] != "native-preflight" &&
             psi.ArgumentList[0] != "native-reconcile"))
            throw new InvalidDataException("Unknown common engine read-only action.");
        using var child = Process.Start(psi)
            ?? throw new IOException("Installed common engine could not start.");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        try
        {
            child.StandardInput.Close();
            var stdout = ReadBoundedAsync(child.StandardOutput, timeout.Token);
            var stderr = ReadBoundedAsync(child.StandardError, timeout.Token);
            Task.WhenAll(child.WaitForExitAsync(timeout.Token), stdout, stderr)
                .GetAwaiter().GetResult();
            if (child.ExitCode != 0 || stderr.Result.Length != 0)
                throw new InvalidDataException("Installed common engine refused read-only reconciliation.");
            return stdout.Result;
        }
        finally
        {
            if (!child.HasExited)
            {
                child.Kill(entireProcessTree: true);
                if (!child.WaitForExit(5000))
                    throw new IOException("Installed common engine did not terminate.");
            }
        }
    }

    internal static void VerifyReconcileResult(string output, Version version,
                                                string pin, string pendingSha,
                                                string transactionId, string installerSha,
                                                int privileged, int user,
                                                bool cleanupCommitted, bool receiptPresent)
    {
        if (output.Length is < 1 or > 8192)
            throw new InvalidDataException("Native reconciliation output bound.");
        using var doc = JsonDocument.Parse(output);
        var root = doc.RootElement;
        Keys(root, "status", "platform", "version", "source_manifest_sha256",
            "pending_sha256", "transaction_id", "installer_sha256",
            "cleanup_committed", "receipt_present",
            "scope_files", "native_installation_accepted",
            "publisher_authenticated", "native_rollback_accepted",
            "privileged_broker_implemented");
        if (root.GetProperty("status").GetString() !=
                "READONLY_NATIVE_FINALIZATION_CORRELATED_NOT_AUTHORIZED" ||
            root.GetProperty("platform").GetString() != "windows-x86_64" ||
            root.GetProperty("version").GetString() != version.ToString(3) ||
            root.GetProperty("source_manifest_sha256").GetString() != pin.ToLowerInvariant() ||
            root.GetProperty("pending_sha256").GetString() != pendingSha.ToLowerInvariant() ||
            root.GetProperty("transaction_id").GetString() != transactionId.ToLowerInvariant() ||
            root.GetProperty("installer_sha256").GetString() != installerSha.ToLowerInvariant() ||
            root.GetProperty("cleanup_committed").ValueKind !=
                (cleanupCommitted ? JsonValueKind.True : JsonValueKind.False) ||
            root.GetProperty("receipt_present").ValueKind !=
                (receiptPresent ? JsonValueKind.True : JsonValueKind.False) ||
            (!receiptPresent && !cleanupCommitted) ||
            new[] { "native_installation_accepted", "publisher_authenticated",
                    "native_rollback_accepted", "privileged_broker_implemented" }
                .Any(name => root.GetProperty(name).ValueKind != JsonValueKind.False))
            throw new InvalidDataException("Common native reconciliation identity drift.");
        var counts = root.GetProperty("scope_files");
        Keys(counts, "privileged", "user");
        if (privileged < 1 || user < 1 ||
            counts.GetProperty("privileged").GetInt32() != privileged ||
            counts.GetProperty("user").GetInt32() != user)
            throw new InvalidDataException("Common native reconciliation scope count drift.");
    }

    private static async Task<string> ReadBoundedAsync(StreamReader reader, CancellationToken ct)
    {
        var result = new StringBuilder();
        var buffer = new char[1024];
        int count;
        while ((count = await reader.ReadAsync(buffer.AsMemory(), ct)) != 0)
        {
            if (result.Length + count > 8192)
                throw new InvalidDataException("Installed common preflight stream bound.");
            result.Append(buffer, 0, count);
        }
        return result.ToString();
    }

    private static void RequireDirectory(string path)
    {
        if (!NativeProtectedUpdateAcl.IsProtectedExistingDirectory(path))
            throw new UnauthorizedAccessException("Runtime directory ACL untrusted.");
    }

    private static void RequireFile(string path)
    {
        if (!NativeProtectedUpdateAcl.IsProtectedExistingFile(path))
            throw new UnauthorizedAccessException("Runtime file ACL untrusted.");
    }
}
