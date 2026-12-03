using System.Reflection;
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

    private static void VerifyProtectedSourcePlan(string root, Version version,
                                                   string runtimePin, int runtimeManifestBytes,
                                                   IReadOnlyDictionary<string, Member> members)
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
        using var heldPin = NativeInnoCompletionReceipt.OpenHeldRuntimeMember(pinPath, 64);
        using var heldPlan = NativeInnoCompletionReceipt.OpenHeldRuntimeMember(manifest, 1 << 21, bounded: true);
        var pinBytes = new byte[64];
        heldPin.ReadExactly(pinBytes);
        var pin = System.Text.Encoding.ASCII.GetString(pinBytes);
        var raw = new byte[(int)heldPlan.Length];
        heldPlan.ReadExactly(raw);
        VerifySourcePlan(raw, pin, version, runtimePin, runtimeManifestBytes, members);
    }

    internal static int VerifyForCleanup(Version installed, string serviceDirectory)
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
        using var heldManifest = NativeInnoCompletionReceipt.OpenHeldRuntimeMember(manifest, 1 << 21, bounded: true);
        var raw = new byte[(int)heldManifest.Length];
        heldManifest.ReadExactly(raw);
        var rows = ReadManifest(raw, pin, installed);
        VerifyProtectedSourcePlan(root, installed, pin, raw.Length, rows);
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
                using var held = NativeInnoCompletionReceipt.OpenHeldRuntimeMember(path, row.Bytes);
                if (held.Length != row.Bytes ||
                    !Convert.ToHexString(SHA256.HashData(held)).Equals(row.Sha256, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException("Runtime member digest mismatch.");
            }
        }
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
