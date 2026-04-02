using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Frozen;
using System.Diagnostics;
using System.Linq;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading.Channels;
using Microsoft.Win32;

return await AxiosIocCheckApp.RunAsync(args);

static class AxiosIocCheckApp
{
    public static async Task<int> RunAsync(string[] args)
    {
        if (!CommandLineParser.TryParse(args, out var request, out var error, out var showHelp))
        {
            if (!string.IsNullOrWhiteSpace(error))
            {
                Console.Error.WriteLine(error);
                Console.Error.WriteLine();
            }

            if (showHelp)
            {
                OutputWriter.WriteHelp();
                return string.IsNullOrWhiteSpace(error) ? 0 : 2;
            }

            return 2;
        }

        if (!Directory.Exists(request.RootPath))
        {
            Console.Error.WriteLine($"Root path does not exist: {request.RootPath}");
            return 2;
        }

        var startedAtUtc = DateTimeOffset.UtcNow;
        var stopwatch = Stopwatch.StartNew();
        var accumulator = new ScanAccumulator();

        using var progress = ScanProgress.Create(request.Format);
        var coordinator = new ScanCoordinator(request, accumulator, progress);

        try
        {
            await coordinator.ExecuteAsync();
        }
        catch (Exception ex)
        {
            accumulator.AddSkip("scan-failure", ex.Message, critical: true);
        }
        finally
        {
            progress.Clear();
        }

        var payload = accumulator.Build(request, startedAtUtc, stopwatch.ElapsedMilliseconds);
        var json = OutputWriter.SerializeJson(payload);

        if (!string.IsNullOrWhiteSpace(request.ReportPath))
        {
            var reportError = await OutputWriter.TryWriteReportAsync(request.ReportPath!, json);
            if (reportError is not null)
            {
                accumulator.AddSkip($"report:{request.ReportPath}", reportError, critical: true);
                payload = accumulator.Build(request, startedAtUtc, stopwatch.ElapsedMilliseconds);
                json = OutputWriter.SerializeJson(payload);
            }
        }

        OutputWriter.Write(payload, json, request.Format);
        return payload.Verdict switch
        {
            "no_known_iocs" => 0,
            "suspicious" => 1,
            "compromised" => 1,
            _ => 2,
        };
    }
}

static class CommandLineParser
{
    public static bool TryParse(
        string[] args,
        out ScanRequest request,
        out string? error,
        out bool showHelp)
    {
        request = default;
        error = null;
        showHelp = false;

        var index = 0;
        if (args.Length > 0 && IsHelp(args[0]))
        {
            showHelp = true;
            return false;
        }

        if (args.Length > 0 && string.Equals(args[0], "scan", StringComparison.OrdinalIgnoreCase))
        {
            index = 1;
        }

        var root = Path.GetFullPath(Directory.GetCurrentDirectory());
        var scope = ScanScope.Repo | ScanScope.Cache | ScanScope.Host;
        var format = OutputFormat.Text;
        string? reportPath = null;

        while (index < args.Length)
        {
            switch (args[index])
            {
                case "-h":
                case "--help":
                case "help":
                    showHelp = true;
                    return false;

                case "--root":
                    if (!TryReadValue(args, ref index, out var rootValue, out error))
                    {
                        return false;
                    }

                    root = Path.GetFullPath(rootValue);
                    break;

                case "--scope":
                    if (!TryReadValue(args, ref index, out var scopeValue, out error))
                    {
                        return false;
                    }

                    if (!TryParseScope(scopeValue, out scope, out error))
                    {
                        return false;
                    }

                    break;

                case "--format":
                    if (!TryReadValue(args, ref index, out var formatValue, out error))
                    {
                        return false;
                    }

                    if (!TryParseFormat(formatValue, out format, out error))
                    {
                        return false;
                    }

                    break;

                case "--report":
                    if (!TryReadValue(args, ref index, out var reportValue, out error))
                    {
                        return false;
                    }

                    reportPath = Path.GetFullPath(reportValue);
                    break;

                default:
                    error = $"Unknown argument: {args[index]}";
                    return false;
            }

            index++;
        }

        request = new ScanRequest(root, scope, format, reportPath);
        return true;
    }

    private static bool TryParseScope(string value, out ScanScope scope, out string? error)
    {
        scope = ScanScope.None;
        error = null;

        foreach (var token in value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var parsed = token.ToLowerInvariant() switch
            {
                "repo" => ScanScope.Repo,
                "cache" => ScanScope.Cache,
                "host" => ScanScope.Host,
                _ => ScanScope.None,
            };

            if (parsed == ScanScope.None)
            {
                error = $"Invalid scope value: {token}";
                return false;
            }

            scope |= parsed;
        }

        if (scope == ScanScope.None)
        {
            error = "Scope must contain at least one of repo,cache,host.";
            return false;
        }

        return true;
    }

    private static bool TryParseFormat(string value, out OutputFormat format, out string? error)
    {
        format = value.ToLowerInvariant() switch
        {
            "text" => OutputFormat.Text,
            "json" => OutputFormat.Json,
            _ => OutputFormat.Unknown,
        };

        error = format == OutputFormat.Unknown
            ? $"Invalid format value: {value}"
            : null;

        return error is null;
    }

    private static bool TryReadValue(string[] args, ref int index, out string value, out string? error)
    {
        if (index + 1 >= args.Length)
        {
            value = string.Empty;
            error = $"Missing value for {args[index]}.";
            return false;
        }

        value = args[index + 1];
        error = null;
        index++;
        return true;
    }

    private static bool IsHelp(string value) =>
        string.Equals(value, "-h", StringComparison.OrdinalIgnoreCase)
        || string.Equals(value, "--help", StringComparison.OrdinalIgnoreCase)
        || string.Equals(value, "help", StringComparison.OrdinalIgnoreCase);
}

sealed class ScanCoordinator(ScanRequest request, ScanAccumulator accumulator, ScanProgress progress)
{
    public async Task ExecuteAsync()
    {
        if (request.Scope.HasFlag(ScanScope.Repo))
        {
            await RunPhaseAsync("phase:repo", "Repository scan failed", () =>
                RepositoryScanner.ScanAsync(request.RootPath, accumulator, progress));
        }

        if (request.Scope.HasFlag(ScanScope.Cache))
        {
            await RunPhaseAsync("phase:cache", "Cache scan failed", () =>
                CacheScanner.ScanAsync(accumulator, progress));
        }

        if (request.Scope.HasFlag(ScanScope.Host))
        {
            await RunPhaseAsync("phase:host", "Host scan failed", () =>
                HostScanner.ScanAsync(accumulator, progress));
        }
    }

    private async Task RunPhaseAsync(string surface, string description, Func<Task> action)
    {
        try
        {
            await action();
        }
        catch (Exception ex)
        {
            accumulator.AddSkip(surface, $"{description}: {ex.Message}", critical: true);
        }
    }
}

static class RepositoryScanner
{
    public static async Task ScanAsync(string root, ScanAccumulator accumulator, ScanProgress progress)
    {
        progress.ReportPhase($"Scanning repositories under {root}", force: true);

        var inspectedFiles = 0;
        await FileTraversal.WalkAsync(
            root,
            shouldQueueFile: IsCandidateFile,
            getDirectorySkipReason: path => GetDirectorySkipReason(root, path),
            inspectFile: path =>
            {
                PackageFileInspector.InspectCandidateFile(path, "repo_exposure", accumulator);
                accumulator.IncrementFilesInspected();
                Interlocked.Increment(ref inspectedFiles);
            },
            onDirectoryError: (path, ex) => accumulator.AddSkip($"repo-directory:{path}", ex.Message),
            onFileError: (path, ex) => accumulator.AddSkip($"repo-file:{path}", ex.Message),
            onSkippedEntry: (path, reason) => accumulator.AddSkip($"repo-skip:{path}", reason),
            onProgress: state => progress.ReportWalk("Scanning repositories", state.CurrentPath, state.DirectoriesVisited, state.FilesConsidered),
            onDirectoryVisited: accumulator.IncrementDirectoriesVisited,
            onFileQueued: accumulator.IncrementFilesConsidered);

        if (Volatile.Read(ref inspectedFiles) == 0)
        {
            accumulator.AddSkip(
                $"repo-root:{root}",
                "No supported package manifests, lockfiles, or tracked package metadata were found under the selected root.");
        }
    }

    private static bool IsCandidateFile(string path) =>
        IoCatalog.RepoCandidateFileNames.Contains(Path.GetFileName(path));

    private static string? GetDirectorySkipReason(string scanRoot, string directoryPath)
    {
        if (!OperatingSystem.IsLinux())
        {
            return null;
        }

        var normalizedRoot = Path.GetFullPath(scanRoot);
        if (!string.Equals(normalizedRoot, Path.GetPathRoot(normalizedRoot), StringComparison.Ordinal))
        {
            return null;
        }

        var normalizedDirectory = Path.GetFullPath(directoryPath);
        var parent = Path.GetDirectoryName(normalizedDirectory);
        if (!string.Equals(parent, Path.GetPathRoot(normalizedRoot), StringComparison.Ordinal))
        {
            return null;
        }

        return IoCatalog.LinuxWholeFilesystemRepoSkipDirectories.Contains(Path.GetFileName(normalizedDirectory))
            ? "Whole-filesystem repository scanning skips major system directories and relies on host/cache probes for those surfaces."
            : null;
    }
}

static class CacheScanner
{
    public static async Task ScanAsync(ScanAccumulator accumulator, ScanProgress progress)
    {
        var roots = ResolveCacheRoots();
        var existingRoots = roots.Where(Directory.Exists).ToArray();

        if (existingRoots.Length == 0)
        {
            accumulator.AddSkip("cache-roots", "No existing package cache roots were found.");
            return;
        }

        foreach (var root in existingRoots)
        {
            progress.ReportPhase($"Scanning package cache {root}", force: true);
            await FileTraversal.WalkAsync(
                root,
                shouldQueueFile: ShouldInspectCacheFile,
                getDirectorySkipReason: null,
                inspectFile: path =>
                {
                    InspectCacheFile(path, accumulator);
                    accumulator.IncrementFilesInspected();
                    accumulator.IncrementCacheFilesScanned();
                },
                onDirectoryError: (path, ex) => accumulator.AddSkip($"cache-directory:{path}", ex.Message),
                onFileError: (path, ex) => accumulator.AddSkip($"cache-file:{path}", ex.Message),
                onSkippedEntry: null,
                onProgress: state => progress.ReportWalk("Scanning package cache", state.CurrentPath, state.DirectoriesVisited, state.FilesConsidered),
                onDirectoryVisited: accumulator.IncrementDirectoriesVisited,
                onFileQueued: accumulator.IncrementFilesConsidered);
        }
    }

    private static void InspectCacheFile(string path, ScanAccumulator accumulator)
    {
        var fileName = Path.GetFileName(path);
        if (IoCatalog.RepoCandidateFileNames.Contains(fileName))
        {
            PackageFileInspector.InspectCandidateFile(path, "cache_exposure", accumulator);
            return;
        }

        if (!FileContentReader.TryReadTextFile(path, IoCatalog.CacheReadLimitBytes, out var text, out var error))
        {
            if (string.Equals(error, FileContentReader.FileTooLargeError, StringComparison.Ordinal))
            {
                if (TryScanLargeCacheFile(path, accumulator, out error))
                {
                    return;
                }
            }

            if (!string.IsNullOrWhiteSpace(error))
            {
                accumulator.AddSkip($"cache-file:{path}", error);
            }

            return;
        }

        foreach (var indicator in IoCatalog.PackageIndicators)
        {
            if (PackageFileInspector.ContainsCachePackageVersion(text!, indicator))
            {
                PackageFileInspector.AddPackageFinding(accumulator, "cache_exposure", path, indicator.PackageName, indicator.Version);
            }
        }
    }

    private static bool TryScanLargeCacheFile(string path, ScanAccumulator accumulator, out string? error)
    {
        error = null;

        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 4096, FileOptions.SequentialScan);
            if (FileContentReader.LooksBinary(FileContentReader.ReadProbe(stream)))
            {
                error = "File appears to be binary.";
                return false;
            }

            stream.Position = 0;
            using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
            var buffer = ArrayPool<char>.Shared.Rent(IoCatalog.CacheStreamReadBufferChars);
            var carry = string.Empty;
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            try
            {
                while (true)
                {
                    var charsRead = reader.Read(buffer, 0, buffer.Length);
                    if (charsRead == 0)
                    {
                        break;
                    }

                    var window = carry + new string(buffer, 0, charsRead);
                    foreach (var indicator in IoCatalog.PackageIndicators)
                    {
                        if (!seen.Add(indicator.PackageId))
                        {
                            continue;
                        }

                        if (!PackageFileInspector.ContainsCachePackageVersion(window, indicator))
                        {
                            seen.Remove(indicator.PackageId);
                            continue;
                        }

                        PackageFileInspector.AddPackageFinding(accumulator, "cache_exposure", path, indicator.PackageName, indicator.Version);
                    }

                    carry = window.Length <= IoCatalog.CacheStreamOverlapChars
                        ? window
                        : window[^IoCatalog.CacheStreamOverlapChars..];
                }
            }
            finally
            {
                ArrayPool<char>.Shared.Return(buffer);
            }

            return true;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }

    private static bool ShouldInspectCacheFile(string path)
    {
        var fileName = Path.GetFileName(path);
        if (IoCatalog.RepoCandidateFileNames.Contains(fileName))
        {
            return true;
        }

        if (!HasInspectableTextExtension(fileName))
        {
            return false;
        }

        foreach (var marker in IoCatalog.CachePathMarkers)
        {
            if (path.Contains(marker, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool HasInspectableTextExtension(string fileName)
    {
        var extension = Path.GetExtension(fileName);
        return string.IsNullOrWhiteSpace(extension)
            || extension.Equals(".json", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".txt", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".yaml", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".yml", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".lock", StringComparison.OrdinalIgnoreCase);
    }

    private static IReadOnlyList<string> ResolveCacheRoots()
    {
        var roots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

        AddIfSet(roots, Environment.GetEnvironmentVariable("NPM_CONFIG_CACHE"));
        AddIfSet(roots, Environment.GetEnvironmentVariable("YARN_CACHE_FOLDER"));
        AddIfSet(roots, Environment.GetEnvironmentVariable("PNPM_HOME"));

        if (!string.IsNullOrWhiteSpace(home))
        {
            AddIfSet(roots, Path.Combine(home, ".npm"));
            AddIfSet(roots, Path.Combine(home, ".cache", "yarn"));
            AddIfSet(roots, Path.Combine(home, ".cache", "pnpm"));
            AddIfSet(roots, Path.Combine(home, "Library", "Caches", "Yarn"));
            AddIfSet(roots, Path.Combine(home, "Library", "Caches", "pnpm"));
        }

        if (!string.IsNullOrWhiteSpace(localAppData))
        {
            AddIfSet(roots, Path.Combine(localAppData, "npm-cache"));
            AddIfSet(roots, Path.Combine(localAppData, "Yarn", "Cache"));
            AddIfSet(roots, Path.Combine(localAppData, "pnpm-cache"));
        }

        return roots.ToArray();
    }

    private static void AddIfSet(ISet<string> roots, string? value)
    {
        if (!string.IsNullOrWhiteSpace(value))
        {
            roots.Add(value);
        }
    }
}

static class HostScanner
{
    public static async Task ScanAsync(ScanAccumulator accumulator, ScanProgress progress)
    {
        var platform = DetectPlatform();
        if (platform == HostPlatform.Unknown)
        {
            accumulator.AddSkip("host-scan", "Host inspection is not supported on the current platform.", critical: true);
            return;
        }

        var artifacts = GetHostArtifacts(platform);
        var totalSurfaces = artifacts.Count
            + 1
            + (platform == HostPlatform.Windows ? 1 : 0)
            + (platform == HostPlatform.Linux ? 1 : 0);
        var scannedSurfaces = 0;

        foreach (var artifact in artifacts)
        {
            scannedSurfaces++;
            accumulator.IncrementHostSurfacesScanned();
            progress.ReportHostSurface("Scanning host artifacts", scannedSurfaces, totalSurfaces, artifact.Path);
            await InspectArtifactAsync(artifact, accumulator);
        }

        if (platform == HostPlatform.Linux)
        {
            scannedSurfaces++;
            accumulator.IncrementHostSurfacesScanned();
            progress.ReportHostSurface("Scanning host heuristics", scannedSurfaces, totalSurfaces, "/tmp/.{6}");
            ScanLinuxHiddenTmpArtifacts(accumulator);
        }

        scannedSurfaces++;
        accumulator.IncrementHostSurfacesScanned();
        progress.ReportHostSurface("Scanning host processes", scannedSurfaces, totalSurfaces, "process-list");
        foreach (var match in await GetProcessMatchesAsync(platform, accumulator))
        {
            accumulator.AddFinding(
                category: "process_ioc",
                severity: Severity.High,
                source: match.Source,
                matchedIndicator: match.MatchedIndicator,
                details: match.CommandLine,
                hash: null);
        }

        if (OperatingSystem.IsWindows() && platform == HostPlatform.Windows)
        {
            scannedSurfaces++;
            accumulator.IncrementHostSurfacesScanned();
            progress.ReportHostSurface(
                "Scanning persistence",
                scannedSurfaces,
                totalSurfaces,
                @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\MicrosoftUpdate");

            ScanWindowsRunKey(accumulator);
        }
    }

    private static void ScanLinuxHiddenTmpArtifacts(ScanAccumulator accumulator)
    {
        const string tmpRoot = "/tmp";
        if (!Directory.Exists(tmpRoot))
        {
            return;
        }

        foreach (var path in SafeEnumerateEntries(
                     tmpRoot,
                     Directory.EnumerateFiles,
                     (entry, ex) => accumulator.AddSkip($"host-heuristic:{entry}", ex.Message)))
        {
            try
            {
                var name = Path.GetFileName(path);
                if (!LooksLikeLinuxHiddenTmpPayload(name))
                {
                    continue;
                }

                var attributes = File.GetAttributes(path);
                if ((attributes & FileAttributes.ReparsePoint) != 0)
                {
                    continue;
                }

                accumulator.AddFinding(
                    category: "filesystem_heuristic",
                    severity: Severity.Medium,
                    source: path,
                    matchedIndicator: "/tmp/.{6}",
                    details: "Suspicious hidden /tmp artifact matching Axios campaign dropper pattern.",
                    hash: null);
            }
            catch (Exception ex)
            {
                accumulator.AddSkip($"host-heuristic:{path}", ex.Message);
            }
        }
    }

    private static bool LooksLikeLinuxHiddenTmpPayload(string fileName)
    {
        if (fileName.Length != 7 || fileName[0] != '.')
        {
            return false;
        }

        for (var i = 1; i < fileName.Length; i++)
        {
            if (!char.IsLetterOrDigit(fileName[i]))
            {
                return false;
            }
        }

        return true;
    }

    private static HostPlatform DetectPlatform()
    {
        if (OperatingSystem.IsWindows())
        {
            return HostPlatform.Windows;
        }

        if (OperatingSystem.IsMacOS())
        {
            return HostPlatform.MacOS;
        }

        if (OperatingSystem.IsLinux())
        {
            return HostPlatform.Linux;
        }

        return HostPlatform.Unknown;
    }

    private static IReadOnlyList<HostArtifactIndicator> GetHostArtifacts(HostPlatform platform)
    {
        var temp = Path.GetTempPath();
        var artifacts = new List<HostArtifactIndicator>
        {
            new("filesystem_ioc", Path.Combine(temp, "6202033"), "Temporary staging artifact.", "6202033", null),
            new("filesystem_ioc", Path.Combine(temp, "6202033.ps1"), "PowerShell second-stage staging artifact.", "6202033.ps1", IoCatalog.PayloadHashes["6202033.ps1"]),
            new("filesystem_ioc", Path.Combine(temp, "6202033.vbs"), "VBS launcher staging artifact.", "6202033.vbs", null),
        };

        switch (platform)
        {
            case HostPlatform.Linux:
                artifacts.Add(new HostArtifactIndicator("filesystem_ioc", "/tmp/ld.py", "Linux second-stage payload.", "/tmp/ld.py", IoCatalog.PayloadHashes["ld.py"]));
                artifacts.Add(new HostArtifactIndicator("filesystem_ioc", "/tmp/6202033", "Linux temporary staging artifact.", "/tmp/6202033", null));
                break;

            case HostPlatform.MacOS:
                artifacts.Add(new HostArtifactIndicator("filesystem_ioc", "/Library/Caches/com.apple.act.mond", "macOS second-stage Mach-O payload.", "com.apple.act.mond", IoCatalog.PayloadHashes["com.apple.act.mond"]));
                artifacts.Add(new HostArtifactIndicator("filesystem_ioc", "/tmp/6202033", "macOS temporary staging artifact.", "/tmp/6202033", null));
                break;

            case HostPlatform.Windows:
                var programData = Environment.GetEnvironmentVariable("PROGRAMDATA");
                if (!string.IsNullOrWhiteSpace(programData))
                {
                    artifacts.Add(new HostArtifactIndicator("filesystem_ioc", Path.Combine(programData, "wt.exe"), "Renamed Windows binary proxy.", "wt.exe", null));
                    artifacts.Add(new HostArtifactIndicator("persistence_ioc", Path.Combine(programData, "system.bat"), "Windows persistence launcher.", "system.bat", IoCatalog.PayloadHashes["system.bat"]));
                }

                break;
        }

        return artifacts;
    }

    private static async Task InspectArtifactAsync(HostArtifactIndicator artifact, ScanAccumulator accumulator)
    {
        try
        {
            var exists = File.Exists(artifact.Path) || Directory.Exists(artifact.Path);
            if (!exists)
            {
                return;
            }

            string? hash = null;
            var details = artifact.Description;

            if (artifact.ExpectedSha256 is not null && File.Exists(artifact.Path))
            {
                hash = await Task.Run(() => TryComputeSha256(artifact.Path, accumulator));
                details = hash is null
                    ? $"{artifact.Description} Hash could not be computed."
                    : string.Equals(hash, artifact.ExpectedSha256, StringComparison.OrdinalIgnoreCase)
                        ? $"{artifact.Description} SHA-256 matches the published payload."
                        : $"{artifact.Description} SHA-256 differs from the published payload.";
            }

            accumulator.AddFinding(
                category: artifact.Category,
                severity: Severity.High,
                source: artifact.Path,
                matchedIndicator: artifact.MatchedIndicator,
                details: details,
                hash: hash);
        }
        catch (Exception ex)
        {
            accumulator.AddSkip($"host-artifact:{artifact.Path}", ex.Message);
        }
    }

    [SupportedOSPlatform("windows")]
    private static void ScanWindowsRunKey(ScanAccumulator accumulator)
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", writable: false);
            var value = key?.GetValue("MicrosoftUpdate") as string;
            if (string.IsNullOrWhiteSpace(value))
            {
                return;
            }

            accumulator.AddFinding(
                category: "persistence_ioc",
                severity: Severity.High,
                source: @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\MicrosoftUpdate",
                matchedIndicator: "MicrosoftUpdate",
                details: value,
                hash: null);
        }
        catch (Exception ex)
        {
            accumulator.AddSkip("windows-run-key", ex.Message);
        }
    }

    private static string? TryComputeSha256(string path, ScanAccumulator accumulator)
    {
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 4096, FileOptions.SequentialScan);
            return Convert.ToHexStringLower(SHA256.HashData(stream));
        }
        catch (Exception ex)
        {
            accumulator.AddSkip($"hash:{path}", ex.Message);
            return null;
        }
    }

    private static Task<IReadOnlyList<ProcessMatch>> GetProcessMatchesAsync(HostPlatform platform, ScanAccumulator accumulator) =>
        Task.Run(() => GetProcessMatches(platform, accumulator));

    private static IReadOnlyList<ProcessMatch> GetProcessMatches(HostPlatform platform, ScanAccumulator accumulator)
    {
        try
        {
            return platform switch
            {
                HostPlatform.Linux => ReadLinuxProcessMatches(accumulator),
                HostPlatform.MacOS => ReadMacOsProcessMatches(accumulator),
                HostPlatform.Windows => ReadWindowsProcessMatches(accumulator),
                _ => [],
            };
        }
        catch (Exception ex)
        {
            accumulator.AddSkip("process-list", ex.Message);
            return [];
        }
    }

    private static IReadOnlyList<ProcessMatch> ReadLinuxProcessMatches(ScanAccumulator accumulator)
    {
        var matches = new List<ProcessMatch>();
        foreach (var directory in SafeEnumerateEntries("/proc", Directory.EnumerateDirectories, (path, ex) => accumulator.AddSkip($"process:{path}", ex.Message)))
        {
            var name = Path.GetFileName(directory);
            if (!name.All(char.IsDigit))
            {
                continue;
            }

            var commandLinePath = Path.Combine(directory, "cmdline");
            if (!File.Exists(commandLinePath))
            {
                continue;
            }

            try
            {
                var bytes = File.ReadAllBytes(commandLinePath);
                if (bytes.Length == 0)
                {
                    continue;
                }

                var commandLine = Encoding.UTF8.GetString(bytes).Replace('\0', ' ').Trim();
                if (TryMatchProcessLine(commandLine, platform: HostPlatform.Linux, out var indicator))
                {
                    matches.Add(new ProcessMatch(commandLinePath, indicator, commandLine));
                }
            }
            catch (Exception ex)
            {
                accumulator.AddSkip($"process:{commandLinePath}", ex.Message);
            }
        }

        return matches;
    }

    private static IReadOnlyList<ProcessMatch> ReadMacOsProcessMatches(ScanAccumulator accumulator)
    {
        var matches = new List<ProcessMatch>();
        Process[] processes;

        try
        {
            processes = Process.GetProcesses();
        }
        catch (Exception ex)
        {
            accumulator.AddSkip("process-list", ex.Message);
            return matches;
        }

        foreach (var process in processes)
        {
            try
            {
                using (process)
                {
                    if (process.Id <= 0)
                    {
                        continue;
                    }

                    if (!TryReadMacOsProcessCommandLine(process.Id, out var commandLine, out var error))
                    {
                        if (!string.IsNullOrWhiteSpace(error))
                        {
                            accumulator.AddSkip($"process:{process.Id}", error);
                        }

                        continue;
                    }

                    if (commandLine is not null && TryMatchProcessLine(commandLine, HostPlatform.MacOS, out var indicator))
                    {
                        matches.Add(new ProcessMatch($"process:{process.Id}", indicator, commandLine));
                    }
                }
            }
            catch (Exception ex)
            {
                accumulator.AddSkip($"process:{GetProcessSurface(process)}", ex.Message);
            }
        }

        return matches;
    }

    private static IReadOnlyList<ProcessMatch> ReadWindowsProcessMatches(ScanAccumulator accumulator)
    {
        var matches = new List<ProcessMatch>();
        Process[] processes;

        try
        {
            processes = Process.GetProcesses();
        }
        catch (Exception ex)
        {
            accumulator.AddSkip("process-list", ex.Message);
            return matches;
        }

        foreach (var process in processes)
        {
            try
            {
                using (process)
                {
                    if (process.Id <= 0)
                    {
                        continue;
                    }

                    if (!TryReadWindowsProcessCommandLine(process.Id, out var commandLine, out var error))
                    {
                        if (!string.IsNullOrWhiteSpace(error))
                        {
                            accumulator.AddSkip($"process:{process.Id}", error);
                        }

                        continue;
                    }

                    if (commandLine is not null && TryMatchProcessLine(commandLine, HostPlatform.Windows, out var indicator))
                    {
                        matches.Add(new ProcessMatch($"process:{process.Id}", indicator, commandLine));
                    }
                }
            }
            catch (Exception ex)
            {
                accumulator.AddSkip($"process:{GetProcessSurface(process)}", ex.Message);
            }
        }

        return matches;
    }

    private static bool TryMatchProcessLine(string commandLine, HostPlatform platform, out string indicator)
    {
        var normalized = commandLine.Trim();
        if (normalized.Length == 0)
        {
            indicator = string.Empty;
            return false;
        }

        indicator = IoCatalog.GenericIndicators.FirstOrDefault(ioc => normalized.Contains(ioc, StringComparison.OrdinalIgnoreCase))
            ?? GetProcessNeedles(platform).FirstOrDefault(needle => normalized.Contains(needle, StringComparison.OrdinalIgnoreCase))
            ?? string.Empty;

        return indicator.Length > 0;
    }

    private static IReadOnlyList<string> GetProcessNeedles(HostPlatform platform) =>
        platform switch
        {
            HostPlatform.Linux => ["/tmp/ld.py", "product2", "6202033"],
            HostPlatform.MacOS => ["com.apple.act.mond", "product0", "6202033"],
            HostPlatform.Windows => ["wt.exe", "system.bat", "product1", "6202033"],
            _ => [],
        };

    private static IEnumerable<string> SafeEnumerateEntries(
        string path,
        Func<string, IEnumerable<string>> enumerate,
        Action<string, Exception> onError)
    {
        IEnumerator<string>? iterator = null;

        try
        {
            iterator = enumerate(path).GetEnumerator();
        }
        catch (Exception ex)
        {
            onError(path, ex);
            yield break;
        }

        using (iterator)
        {
            while (true)
            {
                try
                {
                    if (!iterator.MoveNext())
                    {
                        yield break;
                    }
                }
                catch (Exception ex)
                {
                    onError(path, ex);
                    yield break;
                }

                yield return iterator.Current;
            }
        }
    }

    private static string GetProcessSurface(Process process)
    {
        try
        {
            return process.Id > 0 ? process.Id.ToString() : "unknown";
        }
        catch
        {
            return "unknown";
        }
    }

    private static bool TryReadMacOsProcessCommandLine(int pid, out string? commandLine, out string? error)
    {
        commandLine = null;
        error = null;

        var mib = new[] { MacOsNative.CtlKern, MacOsNative.KernProcArgs2, pid };
        nuint size = IoCatalog.MacOsProcessArgsBufferSize;
        var bufferPointer = Marshal.AllocHGlobal(IoCatalog.MacOsProcessArgsBufferSize);

        try
        {
            if (MacOsNative.sysctl(mib, (uint)mib.Length, bufferPointer, ref size, IntPtr.Zero, 0) != 0)
            {
                error = new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error()).Message;
                return false;
            }

            if (size == 0)
            {
                return false;
            }

            var buffer = ArrayPool<byte>.Shared.Rent((int)size);
            try
            {
                Marshal.Copy(bufferPointer, buffer, 0, (int)size);
                commandLine = ParseMacOsCommandLine(buffer.AsSpan(0, (int)size));
                return !string.IsNullOrWhiteSpace(commandLine);
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer);
            }
        }
        finally
        {
            Marshal.FreeHGlobal(bufferPointer);
        }
    }

    private static string? ParseMacOsCommandLine(ReadOnlySpan<byte> buffer)
    {
        if (buffer.Length < sizeof(int))
        {
            return null;
        }

        var argc = BinaryPrimitives.ReadInt32LittleEndian(buffer[..sizeof(int)]);
        if (argc <= 0)
        {
            return null;
        }

        var offset = sizeof(int);
        ReadNullTerminatedString(buffer, ref offset);
        SkipNullBytes(buffer, ref offset);

        var args = new List<string>(argc);
        while (offset < buffer.Length && args.Count < argc)
        {
            var argument = ReadNullTerminatedString(buffer, ref offset);
            if (argument.Length == 0)
            {
                SkipNullBytes(buffer, ref offset);
                continue;
            }

            args.Add(argument);
        }

        return args.Count > 0 ? string.Join(' ', args) : null;
    }

    private static void SkipNullBytes(ReadOnlySpan<byte> buffer, ref int offset)
    {
        while (offset < buffer.Length && buffer[offset] == 0)
        {
            offset++;
        }
    }

    private static string ReadNullTerminatedString(ReadOnlySpan<byte> buffer, ref int offset)
    {
        var start = offset;
        while (offset < buffer.Length && buffer[offset] != 0)
        {
            offset++;
        }

        var value = Encoding.UTF8.GetString(buffer[start..offset]);
        if (offset < buffer.Length)
        {
            offset++;
        }

        return value;
    }

    private static bool TryReadWindowsProcessCommandLine(int pid, out string? commandLine, out string? error)
    {
        commandLine = null;
        error = null;

        var handle = WindowsNative.OpenProcess(
            WindowsNative.ProcessQueryLimitedInformation | WindowsNative.ProcessVmRead,
            inheritHandle: false,
            pid);

        if (handle == IntPtr.Zero)
        {
            error = new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error()).Message;
            return false;
        }

        try
        {
            if (TryReadWindowsNativeCommandLine(handle, out commandLine))
            {
                return !string.IsNullOrWhiteSpace(commandLine);
            }

            error = "Unable to read process command line.";
            return false;
        }
        finally
        {
            WindowsNative.CloseHandle(handle);
        }
    }

    private static bool TryReadWindowsNativeCommandLine(IntPtr processHandle, out string? commandLine)
    {
        commandLine = null;
        var targetIsWow64 = false;
        if (Environment.Is64BitProcess && WindowsNative.TryIsWow64Process(processHandle, out var wow64))
        {
            targetIsWow64 = wow64;
        }

        return targetIsWow64
            ? TryReadWindowsWow64CommandLine(processHandle, out commandLine)
            : TryReadWindowsCommandLineForPointerSize(processHandle, IntPtr.Size, out commandLine);
    }

    private static bool TryReadWindowsWow64CommandLine(IntPtr processHandle, out string? commandLine)
    {
        commandLine = null;
        var status = WindowsNative.NtQueryInformationProcess(
            processHandle,
            WindowsNative.ProcessWow64Information,
            out IntPtr wow64PebAddress,
            IntPtr.Size,
            out _);

        if (status != 0 || wow64PebAddress == IntPtr.Zero)
        {
            return false;
        }

        return TryReadWindowsCommandLineForPointerSize(processHandle, sizeof(uint), out commandLine, wow64PebAddress);
    }

    private static bool TryReadWindowsCommandLineForPointerSize(
        IntPtr processHandle,
        int pointerSize,
        out string? commandLine,
        IntPtr? pebAddressOverride = null)
    {
        commandLine = null;
        var pebAddress = pebAddressOverride ?? TryGetPebAddress(processHandle);
        if (pebAddress is null || pebAddress == IntPtr.Zero)
        {
            return false;
        }

        var pebBuffer = ReadProcessMemoryExact(processHandle, pebAddress.Value, pointerSize == sizeof(uint) ? 0x20 : 0x30);
        if (pebBuffer is null)
        {
            return false;
        }

        var processParametersOffset = pointerSize == sizeof(uint) ? 0x10 : 0x20;
        var processParameters = ReadRemotePointer(pebBuffer, processParametersOffset, pointerSize);
        if (processParameters == IntPtr.Zero)
        {
            return false;
        }

        var parametersOffset = pointerSize == sizeof(uint) ? 0x40 : 0x70;
        var unicodeStringSize = pointerSize == sizeof(uint) ? 8 : 16;
        var parametersBuffer = ReadProcessMemoryExact(processHandle, processParameters, parametersOffset + unicodeStringSize);
        if (parametersBuffer is null)
        {
            return false;
        }

        var length = BinaryPrimitives.ReadUInt16LittleEndian(parametersBuffer.AsSpan(parametersOffset, sizeof(ushort)));
        if (length == 0)
        {
            return false;
        }

        var bufferPointerOffset = pointerSize == sizeof(uint) ? parametersOffset + 4 : parametersOffset + 8;
        var bufferPointer = ReadRemotePointer(parametersBuffer, bufferPointerOffset, pointerSize);
        if (bufferPointer == IntPtr.Zero)
        {
            return false;
        }

        var commandLineBuffer = ReadProcessMemoryExact(processHandle, bufferPointer, length);
        if (commandLineBuffer is null)
        {
            return false;
        }

        commandLine = Encoding.Unicode.GetString(commandLineBuffer).TrimEnd('\0').Trim();
        return !string.IsNullOrWhiteSpace(commandLine);
    }

    private static IntPtr? TryGetPebAddress(IntPtr processHandle)
    {
        var status = WindowsNative.NtQueryInformationProcess(
            processHandle,
            WindowsNative.ProcessBasicInformation,
            out WindowsProcessBasicInformation information,
            Marshal.SizeOf<WindowsProcessBasicInformation>(),
            out _);

        return status == 0 ? information.PebBaseAddress : null;
    }

    private static byte[]? ReadProcessMemoryExact(IntPtr processHandle, IntPtr address, int size)
    {
        var buffer = new byte[size];
        return WindowsNative.ReadProcessMemory(processHandle, address, buffer, size, out var bytesRead)
            && bytesRead.ToInt64() == size
            ? buffer
            : null;
    }

    private static IntPtr ReadRemotePointer(byte[] buffer, int offset, int pointerSize) =>
        pointerSize == sizeof(uint)
            ? new IntPtr(BinaryPrimitives.ReadUInt32LittleEndian(buffer.AsSpan(offset, sizeof(uint))))
            : new IntPtr((long)BinaryPrimitives.ReadUInt64LittleEndian(buffer.AsSpan(offset, sizeof(ulong))));
}

static class PackageFileInspector
{
    public static void InspectCandidateFile(string path, string category, ScanAccumulator accumulator)
    {
        var fileName = Path.GetFileName(path);
        if (string.Equals(fileName, "setup.js", StringComparison.OrdinalIgnoreCase))
        {
            if (ContainsPathSegment(path, "plain-crypto-js"))
            {
                InspectSetupScript(path, accumulator);
            }

            return;
        }

        if (!FileContentReader.TryReadTextFile(path, IoCatalog.RepoReadLimitBytes, out var text, out var error))
        {
            accumulator.AddSkip($"{category}:{path}", error ?? "Unable to read file.");
            return;
        }

        switch (fileName)
        {
            case "package.json":
                InspectPackageJson(path, text!, category, accumulator);
                break;

            case "package-lock.json":
            case "npm-shrinkwrap.json":
                InspectPackageLockJson(path, text!, category, accumulator);
                break;

            case "pnpm-lock.yaml":
                InspectPnpmLock(path, text!, category, accumulator);
                break;

            case "yarn.lock":
                InspectYarnLock(path, text!, category, accumulator);
                break;
        }
    }

    public static void AddPackageFinding(ScanAccumulator accumulator, string category, string path, string packageName, string version)
    {
        var packageId = $"{packageName}@{version}";
        accumulator.AddFinding(
            category: category,
            severity: Severity.Medium,
            source: path,
            matchedIndicator: packageId,
            details: "Published malicious Axios campaign package version detected.",
            hash: IoCatalog.PublishedPackageShas.TryGetValue(packageId, out var shasum) ? $"sha1:{shasum}" : null);
    }

    public static bool ContainsCachePackageVersion(string text, PackageIndicator indicator)
    {
        var tarballUrl = $"registry.npmjs.org/{indicator.PackageName}/-/{indicator.PackageName}-{indicator.Version}.tgz";
        var encodedPackageName = indicator.PackageName.Replace("/", "%2f", StringComparison.OrdinalIgnoreCase);
        var encodedTarballUrl = $"registry.npmjs.org/{encodedPackageName}/-/{encodedPackageName}-{indicator.Version}.tgz";
        var npmPackageId = $"{indicator.PackageName}@{indicator.Version}";
        var npmAlias = $"{indicator.PackageName}@npm:{indicator.Version}";
        var pnpmPackageId = $"/{indicator.PackageName}@{indicator.Version}";
        var pnpmAlias = $"/{indicator.PackageName}@npm:{indicator.Version}";

        return text.Contains(tarballUrl, StringComparison.OrdinalIgnoreCase)
            || text.Contains(encodedTarballUrl, StringComparison.OrdinalIgnoreCase)
            || text.Contains(npmPackageId, StringComparison.OrdinalIgnoreCase)
            || text.Contains(npmAlias, StringComparison.OrdinalIgnoreCase)
            || text.Contains(pnpmPackageId, StringComparison.OrdinalIgnoreCase)
            || text.Contains(pnpmAlias, StringComparison.OrdinalIgnoreCase);
    }

    private static void InspectSetupScript(string path, ScanAccumulator accumulator)
    {
        if (!FileContentReader.TryReadTextFile(path, IoCatalog.SetupScriptReadLimitBytes, out var text, out var error))
        {
            accumulator.AddSkip($"setup.js:{path}", error ?? "Unable to read setup.js.");
            return;
        }

        var hash = HostScannerHashShim.TryComputeSha256(path, accumulator);
        var hashMatch = hash is not null
            && string.Equals(hash, IoCatalog.PayloadHashes["setup.js"], StringComparison.OrdinalIgnoreCase);
        var containsIndicator = IoCatalog.GenericIndicators.Any(ioc => text!.Contains(ioc, StringComparison.OrdinalIgnoreCase));

        if (!hashMatch && !containsIndicator)
        {
            return;
        }

        accumulator.AddFinding(
            category: "filesystem_ioc",
            severity: Severity.High,
            source: path,
            matchedIndicator: hashMatch ? "plain-crypto-js/setup.js" : "setup.js IOC content",
            details: hashMatch
                ? "Known first-stage dropper found in node_modules."
                : "setup.js contains published IOC strings.",
            hash: hash);
    }

    private static void InspectPackageJson(string path, string text, string category, ScanAccumulator accumulator)
    {
        try
        {
            using var document = JsonDocument.Parse(text, IoCatalog.LenientJsonOptions);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return;
            }

            if (ContainsPathSegment(path, "node_modules")
                && root.TryGetProperty("name", out var nameProperty)
                && nameProperty.ValueKind == JsonValueKind.String
                && root.TryGetProperty("version", out var versionProperty)
                && versionProperty.ValueKind == JsonValueKind.String)
            {
                var packageName = nameProperty.GetString();
                var version = NormalizeExactVersion(versionProperty.GetString());
                if (packageName is not null && version is not null && IsTrackedPackageVersion(packageName, version))
                {
                    AddPackageFinding(accumulator, category, path, packageName, version);
                }
            }

            foreach (var property in root.EnumerateObject())
            {
                if (!IoCatalog.DependencySectionNames.Contains(property.Name) || property.Value.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                InspectDependencyObject(property.Value, path, category, accumulator);
            }
        }
        catch (JsonException ex)
        {
            InspectMalformedPackageJson(path, text, category, accumulator);
            if (!string.Equals(category, "cache_exposure", StringComparison.OrdinalIgnoreCase))
            {
                accumulator.AddSkip($"{category}:{path}", $"Invalid JSON: {ex.Message}");
            }
        }
    }

    private static void InspectPackageLockJson(string path, string text, string category, ScanAccumulator accumulator)
    {
        try
        {
            using var document = JsonDocument.Parse(text, IoCatalog.LenientJsonOptions);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return;
            }

            if (root.TryGetProperty("packages", out var packages) && packages.ValueKind == JsonValueKind.Object)
            {
                foreach (var entry in packages.EnumerateObject())
                {
                    if (!TryGetTrackedPackageNameFromPath(entry.Name, out var packageName) || entry.Value.ValueKind != JsonValueKind.Object)
                    {
                        continue;
                    }

                    if (entry.Value.TryGetProperty("version", out var versionProperty) && versionProperty.ValueKind == JsonValueKind.String)
                    {
                        var version = NormalizeExactVersion(versionProperty.GetString());
                        if (version is not null && IsTrackedPackageVersion(packageName, version))
                        {
                            AddPackageFinding(accumulator, category, path, packageName, version);
                        }
                    }
                }
            }

            if (root.TryGetProperty("dependencies", out var dependencies) && dependencies.ValueKind == JsonValueKind.Object)
            {
                InspectLegacyNpmDependencies(dependencies, path, category, accumulator);
            }
        }
        catch (JsonException ex)
        {
            InspectMalformedPackageLock(path, text, category, accumulator);
            if (!string.Equals(category, "cache_exposure", StringComparison.OrdinalIgnoreCase))
            {
                accumulator.AddSkip($"{category}:{path}", $"Invalid JSON: {ex.Message}");
            }
        }
    }

    private static void InspectDependencyObject(JsonElement dependencies, string path, string category, ScanAccumulator accumulator)
    {
        foreach (var dependency in dependencies.EnumerateObject())
        {
            if (TryGetTrackedPackageNameFromSelector(dependency.Name, out var packageName))
            {
                InspectDependencyValue(dependency.Value, packageName, path, category, accumulator);
            }

            if (dependency.Value.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            foreach (var nestedProperty in dependency.Value.EnumerateObject())
            {
                if (IoCatalog.DependencySectionNames.Contains(nestedProperty.Name) && nestedProperty.Value.ValueKind == JsonValueKind.Object)
                {
                    InspectDependencyObject(nestedProperty.Value, path, category, accumulator);
                }
            }
        }
    }

    private static void InspectDependencyValue(JsonElement value, string packageName, string path, string category, ScanAccumulator accumulator)
    {
        switch (value.ValueKind)
        {
            case JsonValueKind.String:
                var stringVersion = NormalizeExactVersion(value.GetString());
                if (stringVersion is not null && IsTrackedPackageVersion(packageName, stringVersion))
                {
                    AddPackageFinding(accumulator, category, path, packageName, stringVersion);
                }

                break;

            case JsonValueKind.Object:
                if (value.TryGetProperty("version", out var versionProperty) && versionProperty.ValueKind == JsonValueKind.String)
                {
                    var objectVersion = NormalizeExactVersion(versionProperty.GetString());
                    if (objectVersion is not null && IsTrackedPackageVersion(packageName, objectVersion))
                    {
                        AddPackageFinding(accumulator, category, path, packageName, objectVersion);
                    }
                }

                break;
        }
    }

    private static void InspectLegacyNpmDependencies(JsonElement dependencies, string path, string category, ScanAccumulator accumulator)
    {
        foreach (var dependency in dependencies.EnumerateObject())
        {
            if (dependency.Value.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            if (TryGetTrackedPackageNameFromSelector(dependency.Name, out var packageName)
                && dependency.Value.TryGetProperty("version", out var versionProperty)
                && versionProperty.ValueKind == JsonValueKind.String)
            {
                var version = NormalizeExactVersion(versionProperty.GetString());
                if (version is not null && IsTrackedPackageVersion(packageName, version))
                {
                    AddPackageFinding(accumulator, category, path, packageName, version);
                }
            }

            if (dependency.Value.TryGetProperty("dependencies", out var nestedDependencies)
                && nestedDependencies.ValueKind == JsonValueKind.Object)
            {
                InspectLegacyNpmDependencies(nestedDependencies, path, category, accumulator);
            }
        }
    }

    private static void InspectPnpmLock(string path, string text, string category, ScanAccumulator accumulator)
    {
        using var reader = new StringReader(text);
        while (reader.ReadLine() is { } line)
        {
            var header = line.Trim();
            if (!header.EndsWith(':'))
            {
                continue;
            }

            header = header.TrimEnd(':').Trim().Trim('"', '\'');
            foreach (var indicator in IoCatalog.PackageIndicators)
            {
                if (IsPnpmPackageHeader(header, indicator))
                {
                    AddPackageFinding(accumulator, category, path, indicator.PackageName, indicator.Version);
                }
            }
        }
    }

    private static void InspectYarnLock(string path, string text, string category, ScanAccumulator accumulator)
    {
        using var reader = new StringReader(text);
        string? currentPackage = null;

        while (reader.ReadLine() is { } line)
        {
            if (line.Length == 0)
            {
                continue;
            }

            if (!char.IsWhiteSpace(line[0]))
            {
                currentPackage = TryGetTrackedPackageNameFromYarnHeader(line);
                continue;
            }

            if (currentPackage is null)
            {
                continue;
            }

            var trimmed = line.Trim();
            if (!trimmed.StartsWith("version ", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var version = NormalizeExactVersion(trimmed["version ".Length..].Trim().Trim('"', '\''));
            if (version is not null && IsTrackedPackageVersion(currentPackage, version))
            {
                AddPackageFinding(accumulator, category, path, currentPackage, version);
            }
        }
    }

    private static void InspectMalformedPackageJson(string path, string text, string category, ScanAccumulator accumulator)
    {
        foreach (var indicator in IoCatalog.PackageIndicators)
        {
            if (!ContainsQuotedToken(text, indicator.PackageName))
            {
                continue;
            }

            if (ContainsPackageVersionHeuristic(text, indicator.PackageName, indicator.Version))
            {
                AddPackageFinding(accumulator, category, path, indicator.PackageName, indicator.Version);
            }
        }
    }

    private static void InspectMalformedPackageLock(string path, string text, string category, ScanAccumulator accumulator)
    {
        foreach (var indicator in IoCatalog.PackageIndicators)
        {
            if (ContainsCachePackageVersion(text, indicator)
                || ContainsNodeModulesEntryHeuristic(text, indicator.PackageName, indicator.Version)
                || ContainsPackageVersionHeuristic(text, indicator.PackageName, indicator.Version))
            {
                AddPackageFinding(accumulator, category, path, indicator.PackageName, indicator.Version);
            }
        }
    }

    private static bool ContainsQuotedToken(string text, string value) =>
        text.Contains($"\"{value}\"", StringComparison.OrdinalIgnoreCase);

    private static bool ContainsPackageVersionHeuristic(string text, string packageName, string version)
    {
        var packageToken = $"\"{packageName}\"";
        var versionToken = $"\"{version}\"";
        var index = text.IndexOf(packageToken, StringComparison.OrdinalIgnoreCase);

        while (index >= 0)
        {
            var searchStart = index + packageToken.Length;
            var searchLength = Math.Min(256, text.Length - searchStart);
            if (searchLength > 0)
            {
                var window = text.AsSpan(searchStart, searchLength);
                if (window.IndexOf(versionToken.AsSpan(), StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    return true;
                }
            }

            index = text.IndexOf(packageToken, searchStart, StringComparison.OrdinalIgnoreCase);
        }

        return false;
    }

    private static bool ContainsNodeModulesEntryHeuristic(string text, string packageName, string version)
    {
        var entryToken = $"\"node_modules/{packageName}\"";
        var versionToken = $"\"{version}\"";
        var index = text.IndexOf(entryToken, StringComparison.OrdinalIgnoreCase);

        while (index >= 0)
        {
            var searchStart = index + entryToken.Length;
            var searchLength = Math.Min(256, text.Length - searchStart);
            if (searchLength > 0)
            {
                var window = text.AsSpan(searchStart, searchLength);
                if (window.IndexOf(versionToken.AsSpan(), StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    return true;
                }
            }

            index = text.IndexOf(entryToken, searchStart, StringComparison.OrdinalIgnoreCase);
        }

        return false;
    }

    private static bool ContainsPathSegment(string path, string segment) =>
        path.Contains($"{Path.DirectorySeparatorChar}{segment}{Path.DirectorySeparatorChar}", StringComparison.OrdinalIgnoreCase)
        || path.Contains($"{Path.AltDirectorySeparatorChar}{segment}{Path.AltDirectorySeparatorChar}", StringComparison.OrdinalIgnoreCase);

    private static string? TryGetTrackedPackageNameFromYarnHeader(string header)
    {
        foreach (var selector in header.Trim().TrimEnd(':').Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (TryGetTrackedPackageNameFromSelector(selector, out var packageName))
            {
                return packageName;
            }
        }

        return null;
    }

    private static bool TryGetTrackedPackageNameFromSelector(string selector, out string packageName)
    {
        packageName = string.Empty;
        var candidate = selector.Trim().Trim('"', '\'');

        foreach (var package in IoCatalog.TrackedPackageNames)
        {
            if (candidate.Equals(package, StringComparison.OrdinalIgnoreCase)
                || candidate.StartsWith($"{package}@", StringComparison.OrdinalIgnoreCase)
                || candidate.EndsWith($"/{package}", StringComparison.OrdinalIgnoreCase)
                || candidate.EndsWith($@"\{package}", StringComparison.OrdinalIgnoreCase))
            {
                packageName = package;
                return true;
            }
        }

        return false;
    }

    private static bool TryGetTrackedPackageNameFromPath(string pathKey, out string packageName)
    {
        packageName = string.Empty;

        foreach (var package in IoCatalog.TrackedPackageNames)
        {
            if (pathKey.EndsWith($"/{package}", StringComparison.OrdinalIgnoreCase)
                || pathKey.EndsWith($@"\{package}", StringComparison.OrdinalIgnoreCase))
            {
                packageName = package;
                return true;
            }
        }

        return false;
    }

    private static bool IsTrackedPackageVersion(string packageName, string version) =>
        IoCatalog.PackageVersions.TryGetValue(packageName, out var versions) && versions.Contains(version);

    private static bool IsPnpmPackageHeader(string header, PackageIndicator indicator)
    {
        return header.Equals($"{indicator.PackageName}@{indicator.Version}", StringComparison.OrdinalIgnoreCase)
            || header.Equals($"{indicator.PackageName}@npm:{indicator.Version}", StringComparison.OrdinalIgnoreCase)
            || HasPackagePrefixWithAllowedSuffix(header, $"/{indicator.PackageName}@{indicator.Version}")
            || HasPackagePrefixWithAllowedSuffix(header, $"/{indicator.PackageName}@npm:{indicator.Version}");
    }

    private static bool HasPackagePrefixWithAllowedSuffix(string value, string prefix)
    {
        if (!value.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return value.Length == prefix.Length || value[prefix.Length] is ':' or '(';
    }

    private static string? NormalizeExactVersion(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        var candidate = value.Trim().Trim('"', '\'');
        if (candidate.StartsWith("npm:", StringComparison.OrdinalIgnoreCase))
        {
            candidate = candidate[4..];
        }

        if (candidate.Contains('/'))
        {
            var lastAt = candidate.LastIndexOf('@');
            if (lastAt > 0 && lastAt < candidate.Length - 1)
            {
                candidate = candidate[(lastAt + 1)..];
            }
        }

        if (candidate.Length > 1 && candidate[0] == 'v' && char.IsDigit(candidate[1]))
        {
            candidate = candidate[1..];
        }

        return IsExactVersion(candidate) || IsPinnedVersionToken(candidate)
            ? candidate
            : null;
    }

    private static bool IsExactVersion(string candidate)
    {
        var partLength = 0;
        var dotCount = 0;

        foreach (var ch in candidate)
        {
            if (char.IsDigit(ch))
            {
                partLength++;
                continue;
            }

            if (ch == '.')
            {
                if (partLength == 0)
                {
                    return false;
                }

                dotCount++;
                partLength = 0;
                continue;
            }

            return false;
        }

        return dotCount == 2 && partLength > 0;
    }

    private static bool IsPinnedVersionToken(string candidate)
    {
        if (candidate.Length == 0)
        {
            return false;
        }

        if (candidate.StartsWith("^", StringComparison.Ordinal)
            || candidate.StartsWith("~", StringComparison.Ordinal)
            || candidate.StartsWith(">", StringComparison.Ordinal)
            || candidate.StartsWith("<", StringComparison.Ordinal)
            || candidate.StartsWith("*", StringComparison.Ordinal)
            || candidate.Contains("||", StringComparison.Ordinal)
            || candidate.Contains(' '))
        {
            return false;
        }

        if (candidate.StartsWith("workspace:", StringComparison.OrdinalIgnoreCase)
            || candidate.StartsWith("file:", StringComparison.OrdinalIgnoreCase)
            || candidate.StartsWith("link:", StringComparison.OrdinalIgnoreCase)
            || candidate.StartsWith("git+", StringComparison.OrdinalIgnoreCase)
            || candidate.StartsWith("http:", StringComparison.OrdinalIgnoreCase)
            || candidate.StartsWith("https:", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        foreach (var ch in candidate)
        {
            if (!char.IsLetterOrDigit(ch) && ch is not '.' and not '-' and not '_')
            {
                return false;
            }
        }

        return true;
    }

    private static class HostScannerHashShim
    {
        public static string? TryComputeSha256(string path, ScanAccumulator accumulator)
        {
            try
            {
                using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 4096, FileOptions.SequentialScan);
                return Convert.ToHexStringLower(SHA256.HashData(stream));
            }
            catch (Exception ex)
            {
                accumulator.AddSkip($"hash:{path}", ex.Message);
                return null;
            }
        }
    }
}

static class FileTraversal
{
    public static async Task WalkAsync(
        string root,
        Func<string, bool> shouldQueueFile,
        Func<string, string?>? getDirectorySkipReason,
        Action<string> inspectFile,
        Action<string, Exception> onDirectoryError,
        Action<string, Exception> onFileError,
        Action<string, string>? onSkippedEntry,
        Action<WalkProgressState>? onProgress,
        Action onDirectoryVisited,
        Action onFileQueued)
    {
        var workerCount = Math.Clamp(Environment.ProcessorCount, 2, IoCatalog.MaxFileWorkers);
        var channel = Channel.CreateBounded<string>(new BoundedChannelOptions(workerCount * IoCatalog.FileQueueCapacityMultiplier)
        {
            SingleWriter = true,
            SingleReader = false,
            FullMode = BoundedChannelFullMode.Wait,
        });

        var workers = Enumerable.Range(0, workerCount)
            .Select(_ => Task.Run(async () =>
            {
                await foreach (var path in channel.Reader.ReadAllAsync())
                {
                    try
                    {
                        inspectFile(path);
                    }
                    catch (Exception ex)
                    {
                        onFileError(path, ex);
                    }
                }
            }))
            .ToArray();

        try
        {
            Walk(
                root,
                shouldQueueFile,
                getDirectorySkipReason,
                onPathQueued: path =>
                {
                    onFileQueued();
                    channel.Writer.WriteAsync(path).AsTask().GetAwaiter().GetResult();
                },
                onDirectoryError,
                onFileError,
                onSkippedEntry,
                onProgress,
                onDirectoryVisited);
        }
        finally
        {
            channel.Writer.TryComplete();
        }

        await Task.WhenAll(workers);
    }

    private static void Walk(
        string root,
        Func<string, bool> shouldQueueFile,
        Func<string, string?>? getDirectorySkipReason,
        Action<string> onPathQueued,
        Action<string, Exception> onDirectoryError,
        Action<string, Exception> onFileError,
        Action<string, string>? onSkippedEntry,
        Action<WalkProgressState>? onProgress,
        Action onDirectoryVisited)
    {
        var pending = new Stack<string>();
        var visited = new HashSet<string>(PathComparer);
        var directoriesVisited = 0;
        var filesConsidered = 0;

        pending.Push(Path.GetFullPath(root));

        while (pending.Count > 0)
        {
            var current = pending.Pop();
            if (!visited.Add(current))
            {
                continue;
            }

            if (ShouldSkipVirtualFileSystemRoot(current))
            {
                onSkippedEntry?.Invoke(current, "Virtual filesystem roots are not traversed.");
                continue;
            }

            try
            {
                if (IsSkippedLink(File.GetAttributes(current)))
                {
                    onSkippedEntry?.Invoke(current, "Symbolic links and reparse points are not traversed.");
                    continue;
                }
            }
            catch (Exception ex)
            {
                onDirectoryError(current, ex);
                continue;
            }

            directoriesVisited++;
            onDirectoryVisited();
            onProgress?.Invoke(new WalkProgressState(current, directoriesVisited, filesConsidered));

            foreach (var directory in SafeEnumerate(current, Directory.EnumerateDirectories, onDirectoryError))
            {
                var name = Path.GetFileName(directory);
                if (IoCatalog.SkippedDirectoryNames.Contains(name))
                {
                    continue;
                }

                var skipReason = getDirectorySkipReason?.Invoke(directory);
                if (!string.IsNullOrWhiteSpace(skipReason))
                {
                    onSkippedEntry?.Invoke(directory, skipReason);
                    continue;
                }

                try
                {
                    if (IsSkippedLink(File.GetAttributes(directory)))
                    {
                        onSkippedEntry?.Invoke(directory, "Symbolic links and reparse points are not traversed.");
                        continue;
                    }
                }
                catch (Exception ex)
                {
                    onDirectoryError(directory, ex);
                    continue;
                }

                pending.Push(Path.GetFullPath(directory));
            }

            foreach (var file in SafeEnumerate(current, Directory.EnumerateFiles, onFileError))
            {
                if (!shouldQueueFile(file))
                {
                    continue;
                }

                try
                {
                    if (IsSkippedLink(File.GetAttributes(file)))
                    {
                        onSkippedEntry?.Invoke(file, "Symbolic links and reparse points are not inspected.");
                        continue;
                    }
                }
                catch (Exception ex)
                {
                    onFileError(file, ex);
                    continue;
                }

                filesConsidered++;
                onProgress?.Invoke(new WalkProgressState(file, directoriesVisited, filesConsidered));
                onPathQueued(file);
            }
        }
    }

    private static IEnumerable<string> SafeEnumerate(
        string path,
        Func<string, IEnumerable<string>> enumerate,
        Action<string, Exception> onError)
    {
        IEnumerator<string>? iterator = null;

        try
        {
            iterator = enumerate(path).GetEnumerator();
        }
        catch (Exception ex)
        {
            onError(path, ex);
            yield break;
        }

        using (iterator)
        {
            while (true)
            {
                try
                {
                    if (!iterator.MoveNext())
                    {
                        yield break;
                    }
                }
                catch (Exception ex)
                {
                    onError(path, ex);
                    yield break;
                }

                yield return iterator.Current;
            }
        }
    }

    private static bool ShouldSkipVirtualFileSystemRoot(string path) =>
        OperatingSystem.IsLinux() && IoCatalog.LinuxVirtualFilesystemRoots.Contains(path);

    private static bool IsSkippedLink(FileAttributes attributes) =>
        (attributes & FileAttributes.ReparsePoint) != 0;

    private static StringComparer PathComparer =>
        OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
}

static class FileContentReader
{
    public const string FileTooLargeError = "File exceeds read limit.";

    public static bool TryReadTextFile(string path, long maxBytes, out string? text, out string? error)
    {
        text = null;
        error = null;

        try
        {
            var fileInfo = new FileInfo(path);
            if (fileInfo.Exists && fileInfo.Length > maxBytes)
            {
                error = FileTooLargeError;
                return false;
            }

            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 4096, FileOptions.SequentialScan);
            var length = checked((int)stream.Length);
            var buffer = ArrayPool<byte>.Shared.Rent(Math.Max(length, 1));

            try
            {
                var bytesRead = 0;
                while (bytesRead < length)
                {
                    var read = stream.Read(buffer, bytesRead, length - bytesRead);
                    if (read == 0)
                    {
                        break;
                    }

                    bytesRead += read;
                }

                if (LooksBinary(buffer.AsSpan(0, bytesRead)))
                {
                    error = "File appears to be binary.";
                    return false;
                }

                using var reader = new StreamReader(new MemoryStream(buffer, 0, bytesRead, writable: false), Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
                text = reader.ReadToEnd();
                return true;
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer);
            }
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }

    public static bool LooksBinary(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length == 0)
        {
            return false;
        }

        var hasUtf16Bom = bytes.Length >= 2
            && ((bytes[0] == 0xFF && bytes[1] == 0xFE) || (bytes[0] == 0xFE && bytes[1] == 0xFF));

        if (!hasUtf16Bom && bytes.IndexOf((byte)0) >= 0)
        {
            return true;
        }

        var suspiciousControls = 0;
        foreach (var value in bytes)
        {
            if (value is 0x09 or 0x0A or 0x0D)
            {
                continue;
            }

            if (value < 0x20)
            {
                suspiciousControls++;
            }
        }

        return suspiciousControls > Math.Max(8, bytes.Length / 20);
    }

    public static ReadOnlySpan<byte> ReadProbe(FileStream stream)
    {
        var buffer = ArrayPool<byte>.Shared.Rent(IoCatalog.BinaryProbeBytes);

        try
        {
            var bytesRead = stream.Read(buffer, 0, buffer.Length);
            return new ReadOnlySpan<byte>(buffer, 0, bytesRead).ToArray();
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }
}

sealed class ScanProgress : IDisposable
{
    private const int SingleLineIntervalMilliseconds = 150;
    private const int BufferedIntervalMilliseconds = 5000;

    private readonly object gate = new();
    private readonly Stopwatch stopwatch = Stopwatch.StartNew();
    private readonly TextWriter writer;
    private readonly ProgressMode mode;
    private long lastUpdateMilliseconds;
    private int lastWidth;
    private bool hasRendered;

    private ScanProgress(TextWriter writer, ProgressMode mode)
    {
        this.writer = writer;
        this.mode = mode;
    }

    public static ScanProgress Create(OutputFormat format)
    {
        var writer = format == OutputFormat.Json ? Console.Error : Console.Out;
        var isRedirected = format == OutputFormat.Json ? Console.IsErrorRedirected : Console.IsOutputRedirected;

        var mode = format switch
        {
            OutputFormat.Json when !isRedirected && HasConsoleWidth() => ProgressMode.SingleLine,
            OutputFormat.Json => ProgressMode.BufferedLines,
            OutputFormat.Text when !isRedirected && HasConsoleWidth() => ProgressMode.SingleLine,
            _ => ProgressMode.Disabled,
        };

        return new ScanProgress(writer, mode);
    }

    public void ReportPhase(string message, bool force = false) =>
        Render($"{FormatElapsed()} {message}", force);

    public void ReportWalk(string phase, string currentPath, int directoriesVisited, int filesConsidered) =>
        Render($"{FormatElapsed()} {phase} | dirs {directoriesVisited:N0} | files {filesConsidered:N0} | {currentPath}");

    public void ReportHostSurface(string phase, int current, int total, string surface) =>
        Render($"{FormatElapsed()} {phase} | {current}/{total} | {surface}", force: true);

    public void Clear()
    {
        lock (gate)
        {
            if (mode != ProgressMode.SingleLine || !hasRendered)
            {
                return;
            }

            writer.Write('\r');
            writer.Write(new string(' ', lastWidth));
            writer.Write('\r');
            writer.Flush();
            lastWidth = 0;
            hasRendered = false;
        }
    }

    public void Dispose() => Clear();

    private void Render(string message, bool force = false)
    {
        lock (gate)
        {
            if (mode == ProgressMode.Disabled)
            {
                return;
            }

            var now = stopwatch.ElapsedMilliseconds;
            var interval = mode == ProgressMode.SingleLine
                ? SingleLineIntervalMilliseconds
                : BufferedIntervalMilliseconds;

            if (!force && now - lastUpdateMilliseconds < interval)
            {
                return;
            }

            var line = FitToConsoleWidth(message);
            if (mode == ProgressMode.SingleLine)
            {
                writer.Write('\r');
                writer.Write(line);
                if (lastWidth > line.Length)
                {
                    writer.Write(new string(' ', lastWidth - line.Length));
                }
            }
            else
            {
                writer.WriteLine(line);
            }

            writer.Flush();
            lastUpdateMilliseconds = now;
            lastWidth = line.Length;
            hasRendered = true;
        }
    }

    private string FormatElapsed()
    {
        var elapsed = stopwatch.Elapsed;
        return $"{elapsed.Hours:00}:{elapsed.Minutes:00}:{elapsed.Seconds:00}";
    }

    private static bool HasConsoleWidth()
    {
        try
        {
            return Console.WindowWidth > 1;
        }
        catch
        {
            return false;
        }
    }

    private static string FitToConsoleWidth(string message)
    {
        const int hardLimit = 160;
        var width = hardLimit;

        try
        {
            if (Console.WindowWidth > 1)
            {
                width = Math.Min(hardLimit, Console.WindowWidth - 1);
            }
        }
        catch
        {
            width = hardLimit;
        }

        if (message.Length <= width)
        {
            return message;
        }

        if (width <= 3)
        {
            return message[..width];
        }

        return $"{message[..(width - 3)]}...";
    }
}

sealed class ScanAccumulator
{
    private readonly object gate = new();
    private readonly HashSet<string> keys = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<FindingRecord> findings = [];
    private readonly List<SkippedRecord> skipped = [];
    private readonly Dictionary<string, int> summary = new(StringComparer.OrdinalIgnoreCase);

    private bool criticalSkip;
    private long directoriesVisited;
    private long filesConsidered;
    private long filesInspected;
    private long cacheFilesScanned;
    private long hostSurfacesScanned;

    public void AddFinding(string category, Severity severity, string source, string matchedIndicator, string details, string? hash)
    {
        lock (gate)
        {
            var key = $"{category}|{severity}|{source}|{matchedIndicator}|{hash}";
            if (!keys.Add(key))
            {
                return;
            }

            findings.Add(new FindingRecord(category, severity, source, matchedIndicator, details, hash));
            summary[category] = summary.TryGetValue(category, out var count) ? count + 1 : 1;
        }
    }

    public void AddSkip(string surface, string reason, bool critical = false)
    {
        lock (gate)
        {
            var key = $"skip|{surface}|{reason}|{critical}";
            if (!keys.Add(key))
            {
                return;
            }

            criticalSkip |= critical;
            skipped.Add(new SkippedRecord(surface, reason, critical));
        }
    }

    public void IncrementDirectoriesVisited() => Interlocked.Increment(ref directoriesVisited);
    public void IncrementFilesConsidered() => Interlocked.Increment(ref filesConsidered);
    public void IncrementFilesInspected() => Interlocked.Increment(ref filesInspected);
    public void IncrementCacheFilesScanned() => Interlocked.Increment(ref cacheFilesScanned);
    public void IncrementHostSurfacesScanned() => Interlocked.Increment(ref hostSurfacesScanned);

    public ScanReportPayload Build(ScanRequest request, DateTimeOffset startedAtUtc, long durationMs)
    {
        lock (gate)
        {
            var orderedFindings = findings
                .OrderByDescending(finding => finding.Severity)
                .ThenBy(finding => finding.Category, StringComparer.OrdinalIgnoreCase)
                .ThenBy(finding => finding.Source, StringComparer.OrdinalIgnoreCase)
                .ThenBy(finding => finding.MatchedIndicator, StringComparer.OrdinalIgnoreCase)
                .Select(finding => new FindingPayload(
                    finding.Category,
                    finding.Severity.ToText(),
                    finding.Source,
                    finding.MatchedIndicator,
                    finding.Details,
                    finding.Hash))
                .ToList();

            var orderedSkipped = skipped
                .OrderBy(item => item.Surface, StringComparer.OrdinalIgnoreCase)
                .ThenBy(item => item.Reason, StringComparer.OrdinalIgnoreCase)
                .Select(item => new SkippedPayload(item.Surface, item.Reason, item.Critical))
                .ToList();

            var orderedSummary = summary
                .OrderBy(pair => pair.Key, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(pair => pair.Key, pair => pair.Value, StringComparer.OrdinalIgnoreCase);

            var verdict = orderedFindings.Any(item => string.Equals(item.Severity, "high", StringComparison.OrdinalIgnoreCase))
                ? "compromised"
                : criticalSkip
                    ? "inconclusive"
                    : orderedFindings.Count > 0
                        ? "suspicious"
                        : "no_known_iocs";

            return new ScanReportPayload(
                IoCatalog.ToolName,
                IoCatalog.SchemaVersion,
                request.RootPath,
                request.Scope.ToNames(),
                verdict,
                startedAtUtc,
                durationMs,
                orderedSummary,
                new StatsPayload(
                    directoriesVisited,
                    filesConsidered,
                    filesInspected,
                    cacheFilesScanned,
                    hostSurfacesScanned),
                orderedFindings,
                orderedSkipped);
        }
    }
}

static class OutputWriter
{
    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    public static void Write(ScanReportPayload payload, string json, OutputFormat format)
    {
        if (format == OutputFormat.Json)
        {
            Console.WriteLine(json);
            return;
        }

        Console.WriteLine($"Verdict: {payload.Verdict}");
        Console.WriteLine($"Root: {payload.Root}");
        Console.WriteLine($"Scope: {string.Join(",", payload.Scope)}");
        Console.WriteLine($"Duration: {payload.DurationMs:N0} ms");
        Console.WriteLine($"Findings: {payload.Findings.Count}");
        Console.WriteLine($"Skipped: {payload.Skipped.Count}");
        Console.WriteLine(
            $"Stats: dirs {payload.Stats.DirectoriesVisited:N0}, files {payload.Stats.FilesConsidered:N0}, inspected {payload.Stats.FilesInspected:N0}, cache {payload.Stats.CacheFilesScanned:N0}, host {payload.Stats.HostSurfacesScanned:N0}");

        if (payload.Summary.Count > 0)
        {
            Console.WriteLine("Summary:");
            foreach (var pair in payload.Summary)
            {
                Console.WriteLine($"  {pair.Key}: {pair.Value}");
            }
        }

        if (payload.Findings.Count > 0)
        {
            Console.WriteLine("Findings:");
            foreach (var finding in payload.Findings)
            {
                Console.WriteLine($"  [{finding.Severity}] {finding.Category} :: {finding.MatchedIndicator}");
                Console.WriteLine($"    Source: {finding.Source}");
                if (!string.IsNullOrWhiteSpace(finding.Hash))
                {
                    Console.WriteLine($"    Hash: {finding.Hash}");
                }

                Console.WriteLine($"    Details: {finding.Details}");
            }
        }

        if (payload.Skipped.Count > 0)
        {
            Console.WriteLine("Skipped:");
            foreach (var item in payload.Skipped)
            {
                Console.WriteLine($"  {item.Surface} :: {item.Reason}");
            }
        }

        Console.WriteLine("Next action:");
        foreach (var line in NextActionLines(payload.Verdict))
        {
            Console.WriteLine($"  - {line}");
        }
    }

    public static void WriteHelp()
    {
        Console.WriteLine("Axios IOC checker for the March 31, 2026 npm supply-chain compromise.");
        Console.WriteLine();
        Console.WriteLine("Usage:");
        Console.WriteLine("  dotnet run --file tools/axios-ioc-check/axios-ioc-check.cs -- [scan] [--root <path>] [--scope <repo,cache,host>] [--format <text|json>] [--report <path>]");
        Console.WriteLine();
        Console.WriteLine("Options:");
        Console.WriteLine("  --root <path>           Root directory to inspect. Defaults to the current working directory.");
        Console.WriteLine("  --scope <csv>           Comma-separated scan scopes: repo,cache,host. Defaults to repo,cache,host.");
        Console.WriteLine("  --format <text|json>    Output format. Defaults to text.");
        Console.WriteLine("  --report <path>         Write the JSON payload atomically to disk.");
        Console.WriteLine("  --help                  Show this help.");
        Console.WriteLine();
        Console.WriteLine("Notes:");
        Console.WriteLine("  - JSON output writes the report payload to stdout and progress to stderr.");
        Console.WriteLine("  - Text output writes progress only on interactive terminals.");
        Console.WriteLine("  - Results are IOC-based and do not prove a machine is clean.");
    }

    public static string SerializeJson(ScanReportPayload payload) =>
        JsonSerializer.Serialize(payload, ScanJsonContext.Default.ScanReportPayload);

    public static async Task<string?> TryWriteReportAsync(string reportPath, string json)
    {
        try
        {
            var directory = Path.GetDirectoryName(reportPath);
            if (!string.IsNullOrWhiteSpace(directory))
            {
                Directory.CreateDirectory(directory);
            }

            var tempPath = Path.Combine(directory ?? Directory.GetCurrentDirectory(), $".{Path.GetFileName(reportPath)}.{Guid.NewGuid():N}.tmp");
            await File.WriteAllTextAsync(tempPath, json, Utf8NoBom);
            File.Move(tempPath, reportPath, overwrite: true);
            return null;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Failed to write report file: {ex.Message}");
            return ex.Message;
        }
    }

    private static IEnumerable<string> NextActionLines(string verdict) =>
        verdict switch
        {
            "compromised" =>
            [
                "Isolate the affected host or build agent.",
                "Rotate secrets present during the affected install window.",
                "Remove malicious package versions, clear caches, and rebuild from known-good dependencies.",
            ],
            "suspicious" =>
            [
                "Inspect the matching repo, lockfile, node_modules, or cache entry.",
                "Clear caches and reinstall from safe dependency versions.",
                "If the package was installed on this host, treat the host as potentially compromised and expand host inspection.",
            ],
            "inconclusive" =>
            [
                "Rerun the scan with broader filesystem and process visibility.",
                "Review skipped surfaces to determine whether critical areas were missed.",
            ],
            _ =>
            [
                "No published IOC matched during this run.",
                "This is not proof of a clean machine; it only means the known IOC set was not found.",
            ],
        };
}

static class IoCatalog
{
    public const string ToolName = "axios-ioc-check";
    public const int SchemaVersion = 1;
    public const int MaxFileWorkers = 8;
    public const int FileQueueCapacityMultiplier = 32;
    public const int BinaryProbeBytes = 4096;
    public const int CacheStreamReadBufferChars = 16 * 1024;
    public const int CacheStreamOverlapChars = 512;
    public const int MacOsProcessArgsBufferSize = 128 * 1024;
    public const long RepoReadLimitBytes = 5 * 1024 * 1024;
    public const long SetupScriptReadLimitBytes = 512 * 1024;
    public const long CacheReadLimitBytes = 1024 * 1024;

    public static readonly PackageIndicator[] PackageIndicators =
    [
        new("axios", "1.14.1", "2553649f232204966871cea80a5d0d6adc700ca"),
        new("axios", "0.30.4", "d6f3f62fd3b9f5432f5782b62d8cfd5247d5ee71"),
        new("plain-crypto-js", "4.2.1", "07d889e2dadce6f3910dcbc253317d28ca61c766"),
        new("@shadanai/openclaw", "2026.3.31-2", null),
        new("@shadanai/openclaw", "2026.3.31-1", null),
        new("@shadanai/openclaw", "2026.3.28-3", null),
        new("@shadanai/openclaw", "2026.3.28-2", null),
        new("@qqbrowser/openclaw-qbot", "0.0.130", null),
    ];

    public static readonly FrozenDictionary<string, FrozenSet<string>> PackageVersions =
        PackageIndicators
            .GroupBy(item => item.PackageName, StringComparer.OrdinalIgnoreCase)
            .ToFrozenDictionary(
                group => group.Key,
                group => group.Select(item => item.Version).ToFrozenSet(StringComparer.OrdinalIgnoreCase),
                StringComparer.OrdinalIgnoreCase);

    public static readonly FrozenDictionary<string, string> PublishedPackageShas =
        PackageIndicators
            .Where(item => !string.IsNullOrWhiteSpace(item.PublishedSha1))
            .ToFrozenDictionary(item => item.PackageId, item => item.PublishedSha1!, StringComparer.OrdinalIgnoreCase);

    public static readonly FrozenDictionary<string, string> PayloadHashes =
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["setup.js"] = "e10b1fa84f1d6481625f741b69892780140d4e0e7769e7491e5f4d894c2e0e09",
            ["ld.py"] = "fcb81618bb15edfdedfb638b4c08a2af9cac9ecfa551af135a8402bf980375cf",
            ["6202033.ps1"] = "617b67a8e1210e4fc87c92d1d1da45a2f311c08d26e89b12307cf583c900d101",
            ["system.bat"] = "f7d335205b8d7b20208fb3ef93ee6dc817905dc3ae0c10a0b164f4e7d07121cd",
            ["com.apple.act.mond"] = "92ff08773995ebc8d55ec4b8e1a225d0d1e51efa4ef88b8849d0071230c9645a",
        }.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase);

    public static readonly string[] GenericIndicators =
    [
        "sfrclak.com",
        "142.11.206.73",
        "http://sfrclak.com:8000/6202033",
        "packages.npm.org/product0",
        "packages.npm.org/product1",
        "packages.npm.org/product2",
        "MicrosoftUpdate",
        "mozilla/4.0 (compatible; msie 8.0; windows nt 5.1; trident/4.0)",
    ];

    public static readonly FrozenSet<string> TrackedPackageNames =
        PackageIndicators.Select(item => item.PackageName).ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    public static readonly FrozenSet<string> RepoCandidateFileNames =
        new[]
        {
            "package.json",
            "package-lock.json",
            "npm-shrinkwrap.json",
            "pnpm-lock.yaml",
            "yarn.lock",
            "setup.js",
        }.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    public static readonly FrozenSet<string> DependencySectionNames =
        new[]
        {
            "dependencies",
            "devDependencies",
            "optionalDependencies",
            "peerDependencies",
            "overrides",
            "resolutions",
        }.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    public static readonly FrozenSet<string> SkippedDirectoryNames =
        new[]
        {
            ".git",
            ".hg",
            ".svn",
            ".idea",
            ".vscode",
            ".turbo",
            ".next",
            "bin",
            "obj",
            "dist",
            "build",
            "coverage",
            "target",
            "vendor",
            ".pnpm-store",
            "squashfs-root",
            "db-backups",
            "obsidian",
        }.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    public static readonly FrozenSet<string> LinuxVirtualFilesystemRoots =
        new[] { "/proc", "/sys", "/dev", "/run" }.ToFrozenSet(StringComparer.Ordinal);

    public static readonly FrozenSet<string> LinuxWholeFilesystemRepoSkipDirectories =
        new[]
        {
            "boot",
            "cdrom",
            "dev",
            "etc",
            "lib",
            "lib32",
            "lib64",
            "lost+found",
            "proc",
            "run",
            "snap",
            "sys",
            "usr",
            "var",
        }.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    public static readonly string[] CachePathMarkers =
    [
        "axios",
        "plain-crypto-js",
        "registry.npmjs.org",
        "npmjs.org",
        "metadata",
        "index",
    ];

    public static readonly JsonDocumentOptions LenientJsonOptions = new()
    {
        AllowTrailingCommas = true,
        CommentHandling = JsonCommentHandling.Skip,
    };
}

[Flags]
enum ScanScope
{
    None = 0,
    Repo = 1,
    Cache = 2,
    Host = 4,
}

enum OutputFormat
{
    Unknown,
    Text,
    Json,
}

enum HostPlatform
{
    Unknown,
    Linux,
    MacOS,
    Windows,
}

enum Severity
{
    Medium = 1,
    High = 2,
}

enum ProgressMode
{
    Disabled,
    SingleLine,
    BufferedLines,
}

static class EnumExtensions
{
    public static string[] ToNames(this ScanScope scope)
    {
        var values = new List<string>(3);
        if (scope.HasFlag(ScanScope.Repo))
        {
            values.Add("repo");
        }

        if (scope.HasFlag(ScanScope.Cache))
        {
            values.Add("cache");
        }

        if (scope.HasFlag(ScanScope.Host))
        {
            values.Add("host");
        }

        return values.ToArray();
    }

    public static string ToText(this Severity severity) =>
        severity switch
        {
            Severity.High => "high",
            _ => "medium",
        };
}

readonly record struct ScanRequest(
    string RootPath,
    ScanScope Scope,
    OutputFormat Format,
    string? ReportPath);

readonly record struct WalkProgressState(string CurrentPath, int DirectoriesVisited, int FilesConsidered);

readonly record struct PackageIndicator(string PackageName, string Version, string? PublishedSha1)
{
    public string PackageId => $"{PackageName}@{Version}";
}

readonly record struct HostArtifactIndicator(
    string Category,
    string Path,
    string Description,
    string MatchedIndicator,
    string? ExpectedSha256);

readonly record struct ProcessMatch(string Source, string MatchedIndicator, string CommandLine);

readonly record struct FindingRecord(
    string Category,
    Severity Severity,
    string Source,
    string MatchedIndicator,
    string Details,
    string? Hash);

readonly record struct SkippedRecord(string Surface, string Reason, bool Critical);

sealed record ScanReportPayload(
    string Tool,
    int SchemaVersion,
    string Root,
    string[] Scope,
    string Verdict,
    DateTimeOffset StartedAtUtc,
    long DurationMs,
    Dictionary<string, int> Summary,
    StatsPayload Stats,
    List<FindingPayload> Findings,
    List<SkippedPayload> Skipped);

sealed record StatsPayload(
    long DirectoriesVisited,
    long FilesConsidered,
    long FilesInspected,
    long CacheFilesScanned,
    long HostSurfacesScanned);

sealed record FindingPayload(
    string Category,
    string Severity,
    string Source,
    string MatchedIndicator,
    string Details,
    string? Hash);

sealed record SkippedPayload(string Surface, string Reason, bool Critical);

[JsonSourceGenerationOptions(
    WriteIndented = true,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(ScanReportPayload))]
internal partial class ScanJsonContext : JsonSerializerContext
{
}

[StructLayout(LayoutKind.Sequential)]
readonly struct WindowsProcessBasicInformation
{
    public IntPtr Reserved1 { get; init; }
    public IntPtr PebBaseAddress { get; init; }
    public IntPtr Reserved2_0 { get; init; }
    public IntPtr Reserved2_1 { get; init; }
    public IntPtr UniqueProcessId { get; init; }
    public IntPtr Reserved3 { get; init; }
}

static class MacOsNative
{
    internal const int CtlKern = 1;
    internal const int KernProcArgs2 = 49;

    [DllImport("libc", SetLastError = true)]
    internal static extern int sysctl(
        [In] int[] name,
        uint nameLength,
        IntPtr oldValue,
        ref nuint oldValueLength,
        IntPtr newValue,
        nuint newValueLength);
}

static class WindowsNative
{
    internal const int ProcessBasicInformation = 0;
    internal const int ProcessWow64Information = 26;
    internal const int ProcessVmRead = 0x0010;
    internal const int ProcessQueryLimitedInformation = 0x1000;

    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern IntPtr OpenProcess(int desiredAccess, [MarshalAs(UnmanagedType.Bool)] bool inheritHandle, int processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool ReadProcessMemory(
        IntPtr processHandle,
        IntPtr baseAddress,
        [Out] byte[] buffer,
        int size,
        out IntPtr numberOfBytesRead);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool IsWow64Process(IntPtr processHandle, [MarshalAs(UnmanagedType.Bool)] out bool wow64Process);

    [DllImport("ntdll.dll")]
    internal static extern int NtQueryInformationProcess(
        IntPtr processHandle,
        int processInformationClass,
        out WindowsProcessBasicInformation processInformation,
        int processInformationLength,
        out int returnLength);

    [DllImport("ntdll.dll")]
    internal static extern int NtQueryInformationProcess(
        IntPtr processHandle,
        int processInformationClass,
        out IntPtr processInformation,
        int processInformationLength,
        out int returnLength);

    internal static bool TryIsWow64Process(IntPtr processHandle, out bool isWow64)
    {
        isWow64 = false;
        if (!Environment.Is64BitOperatingSystem || !Environment.Is64BitProcess)
        {
            return true;
        }

        return IsWow64Process(processHandle, out isWow64);
    }
}
