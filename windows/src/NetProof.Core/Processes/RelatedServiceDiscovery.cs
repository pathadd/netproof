using System.Runtime.InteropServices;

namespace NetProof.Core.Processes;

public sealed record RunningServiceInfo(int ProcessId, string ServiceName, string DisplayName);

public sealed record RelatedProcessRoot(
    int ProcessId,
    string ProcessName,
    string? ExecutablePath,
    string ServiceName,
    string DisplayName);

/// <summary>
/// Finds running Windows services installed inside the selected application's product
/// directory. This covers apps whose visible GUI delegates networking to a separate service
/// and child worker without tracking unrelated processes on the machine.
/// </summary>
public static class RelatedServiceDiscovery
{
    private const uint ScManagerEnumerateService = 0x0004;
    private const uint ServiceWin32 = 0x00000030;
    private const uint ServiceStateAll = 0x00000003;
    private const int ScEnumProcessInfo = 0;
    private const int ErrorMoreData = 234;
    private const uint ServiceRunning = 0x00000004;

    public static IReadOnlyList<RelatedProcessRoot> FindRelatedServiceRoots(
        int targetProcessId,
        IReadOnlyDictionary<int, RawProcessEntry> snapshot,
        Func<int, string?>? processPathResolver = null,
        IReadOnlyList<RunningServiceInfo>? runningServices = null)
    {
        if (targetProcessId <= 0 || snapshot is null || !snapshot.ContainsKey(targetProcessId))
            return Array.Empty<RelatedProcessRoot>();

        var resolvePath = processPathResolver ?? Win32ProcessTable.TryGetExecutablePath;
        var targetPath = resolvePath(targetProcessId);
        if (string.IsNullOrWhiteSpace(targetPath)) return Array.Empty<RelatedProcessRoot>();
        var productDirectory = TryGetProductDirectory(targetPath!);
        if (productDirectory is null) return Array.Empty<RelatedProcessRoot>();

        var targetTree = ProcessTreeResolver.Resolve(targetProcessId, snapshot);
        var services = runningServices ?? EnumerateRunningServices();
        var candidates = new Dictionary<int, RelatedProcessRoot>();
        foreach (var service in services)
        {
            var pid = service.ProcessId;
            if (pid <= 0 || pid == targetProcessId || targetTree.Contains(pid) || candidates.ContainsKey(pid)) continue;
            if (!snapshot.TryGetValue(pid, out var process)) continue;
            var servicePath = resolvePath(pid);
            if (string.IsNullOrWhiteSpace(servicePath) || !IsInsideDirectory(servicePath!, productDirectory)) continue;
            candidates[pid] = new RelatedProcessRoot(
                pid,
                process.Name,
                servicePath,
                service.ServiceName ?? "",
                service.DisplayName ?? "");
        }
        if (candidates.Count == 0) return Array.Empty<RelatedProcessRoot>();

        // If one matching service is an ancestor of another matching service, monitoring
        // the ancestor tree already covers the descendant; keep only the highest root.
        var roots = candidates.Values
            .Where(candidate => !HasCandidateAncestor(candidate.ProcessId, snapshot, candidates))
            .OrderBy(item => item.ProcessName, StringComparer.OrdinalIgnoreCase)
            .ThenBy(item => item.ProcessId)
            .ToArray();
        return roots;
    }

    public static IReadOnlyList<RunningServiceInfo> EnumerateRunningServices()
    {
        var manager = OpenSCManagerW(null, null, ScManagerEnumerateService);
        if (manager == IntPtr.Zero) return Array.Empty<RunningServiceInfo>();
        try
        {
            var bufferSize = 64u * 1024u;
            for (var attempt = 0; attempt < 2; attempt++)
            {
                var buffer = Marshal.AllocHGlobal((int)bufferSize);
                try
                {
                    var resume = 0u;
                    var ok = EnumServicesStatusExW(
                        manager,
                        ScEnumProcessInfo,
                        ServiceWin32,
                        ServiceStateAll,
                        buffer,
                        bufferSize,
                        out var bytesNeeded,
                        out var returned,
                        ref resume,
                        null);
                    if (!ok)
                    {
                        var error = Marshal.GetLastWin32Error();
                        if (error == ErrorMoreData && bytesNeeded > bufferSize)
                        {
                            bufferSize = bytesNeeded;
                            continue;
                        }
                        return Array.Empty<RunningServiceInfo>();
                    }

                    var result = new List<RunningServiceInfo>((int)returned);
                    var stride = Marshal.SizeOf<EnumServiceStatusProcess>();
                    for (var i = 0; i < returned; i++)
                    {
                        var item = Marshal.PtrToStructure<EnumServiceStatusProcess>(IntPtr.Add(buffer, i * stride));
                        if (item.Status.CurrentState != ServiceRunning || item.Status.ProcessId == 0) continue;
                        var name = Marshal.PtrToStringUni(item.ServiceName) ?? "";
                        var displayName = Marshal.PtrToStringUni(item.DisplayName) ?? "";
                        result.Add(new RunningServiceInfo(unchecked((int)item.Status.ProcessId), name, displayName));
                    }
                    return result;
                }
                finally
                {
                    Marshal.FreeHGlobal(buffer);
                }
            }
            return Array.Empty<RunningServiceInfo>();
        }
        finally
        {
            CloseServiceHandle(manager);
        }
    }

    internal static string? TryGetProductDirectory(string executablePath)
    {
        var fullPath = Path.GetFullPath(executablePath);
        var directory = Path.GetDirectoryName(fullPath);
        if (string.IsNullOrWhiteSpace(directory)) return null;
        directory = Path.GetFullPath(directory!).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var root = Path.GetPathRoot(directory);
        if (string.IsNullOrWhiteSpace(root)) return null;
        var trimmedRoot = root!.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        if (directory.Equals(trimmedRoot, StringComparison.OrdinalIgnoreCase)) return null;

        var genericDirectories = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            Environment.GetFolderPath(Environment.SpecialFolder.System),
            Environment.GetFolderPath(Environment.SpecialFolder.SystemX86),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonProgramFilesX86),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            Path.GetTempPath().TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
        };
        genericDirectories.RemoveWhere(string.IsNullOrWhiteSpace);
        if (genericDirectories.Contains(directory)) return null;

        var parent = Path.GetDirectoryName(directory);
        if (!string.IsNullOrWhiteSpace(parent) &&
            (parent!.Equals(Path.GetDirectoryName(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData)), StringComparison.OrdinalIgnoreCase) ||
             parent.Equals(Path.GetDirectoryName(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)), StringComparison.OrdinalIgnoreCase)))
            return null;
        return directory;
    }

    internal static bool IsInsideDirectory(string executablePath, string directory)
    {
        try
        {
            var fullPath = Path.GetFullPath(executablePath);
            var fullDirectory = Path.GetFullPath(directory).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            return fullPath.StartsWith(fullDirectory + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }
    }

    private static bool HasCandidateAncestor(
        int processId,
        IReadOnlyDictionary<int, RawProcessEntry> snapshot,
        Dictionary<int, RelatedProcessRoot> candidates)
    {
        var visited = new HashSet<int>();
        var current = processId;
        while (snapshot.TryGetValue(current, out var entry) && visited.Add(current))
        {
            if (entry.ParentProcessId <= 0 || entry.ParentProcessId == current) return false;
            if (candidates.ContainsKey(entry.ParentProcessId)) return true;
            current = entry.ParentProcessId;
        }
        return false;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatusProcess
    {
        public uint ServiceType;
        public uint CurrentState;
        public uint ControlsAccepted;
        public uint Win32ExitCode;
        public uint ServiceSpecificExitCode;
        public uint CheckPoint;
        public uint WaitHint;
        public uint ProcessId;
        public uint ServiceFlags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct EnumServiceStatusProcess
    {
        public IntPtr ServiceName;
        public IntPtr DisplayName;
        public ServiceStatusProcess Status;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenSCManagerW(string? machineName, string? databaseName, uint desiredAccess);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EnumServicesStatusExW(
        IntPtr serviceManager,
        int infoLevel,
        uint serviceType,
        uint serviceState,
        IntPtr services,
        uint bufferSize,
        out uint bytesNeeded,
        out uint servicesReturned,
        ref uint resumeHandle,
        string? groupName);

    [DllImport("advapi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr handle);
}
