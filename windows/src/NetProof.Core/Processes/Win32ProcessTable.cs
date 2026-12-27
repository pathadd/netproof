using System.Runtime.InteropServices;
using System.Text;

namespace NetProof.Core.Processes;

public sealed record VisibleApplication(
    int ProcessId,
    string ProcessName,
    string WindowTitle,
    string? ExecutablePath,
    bool IsForegroundWindow);

public static class Win32ProcessTable
{
    private const uint Th32csSnapProcess = 0x00000002;
    private const uint ProcessQueryLimitedInformation = 0x1000;
    private const int GwlOwner = 4;

    private delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ProcessEntry32W
    {
        public uint Size;
        public uint UsageCount;
        public uint ProcessId;
        public IntPtr DefaultHeapId;
        public uint ModuleId;
        public uint ThreadCount;
        public uint ParentProcessId;
        public int PriClassBase;
        public uint Flags;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string ExeFile;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateToolhelp32Snapshot(uint flags, uint processId);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Process32FirstW(IntPtr snapshot, ref ProcessEntry32W entry);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Process32NextW(IntPtr snapshot, ref ProcessEntry32W entry);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inheritHandle, int processId);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryFullProcessImageNameW(
        IntPtr process, uint flags, [Out] StringBuilder exeName, ref uint size);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EnumWindows(EnumWindowsProc callback, IntPtr lParam);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool IsWindowVisible(IntPtr hWnd);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetWindowTextLengthW(IntPtr hWnd);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetWindowTextW(IntPtr hWnd, [Out] StringBuilder text, int maxCount);

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint processId);

    [DllImport("user32.dll")]
    private static extern IntPtr GetForegroundWindow();

    [DllImport("user32.dll")]
    private static extern IntPtr GetWindow(IntPtr hWnd, uint command);

    public static IReadOnlyDictionary<int, RawProcessEntry> CaptureSnapshot()
    {
        var result = new Dictionary<int, RawProcessEntry>();
        var snapshot = CreateToolhelp32Snapshot(Th32csSnapProcess, 0);
        if (snapshot == IntPtr.Zero || snapshot == new IntPtr(-1)) return result;
        try
        {
            var entry = new ProcessEntry32W
            {
                Size = (uint)Marshal.SizeOf<ProcessEntry32W>(),
                ExeFile = string.Empty
            };
            if (!Process32FirstW(snapshot, ref entry)) return result;
            do
            {
                var pid = unchecked((int)entry.ProcessId);
                if (pid > 0)
                    result[pid] = new RawProcessEntry(pid, unchecked((int)entry.ParentProcessId), entry.ExeFile ?? "");
                entry.Size = (uint)Marshal.SizeOf<ProcessEntry32W>();
            }
            while (Process32NextW(snapshot, ref entry));
        }
        finally
        {
            CloseHandle(snapshot);
        }
        return result;
    }

    public static IReadOnlyDictionary<int, RawProcessEntry> ResolveTree(
        int rootProcessId, IReadOnlyDictionary<int, RawProcessEntry> snapshot)
    {
        var ids = ProcessTreeResolver.Resolve(rootProcessId, snapshot);
        var result = new Dictionary<int, RawProcessEntry>(ids.Count);
        foreach (var pid in ids)
        {
            var entry = snapshot[pid];
            result[pid] = entry with { ExecutablePath = TryGetExecutablePath(pid) };
        }
        return result;
    }

    public static IReadOnlyList<VisibleApplication> GetVisibleApplications()
    {
        var snapshot = CaptureSnapshot();
        var foreground = GetForegroundWindow();
        var byPid = new Dictionary<int, VisibleApplication>();

        EnumWindows((hWnd, _) =>
        {
            if (!IsWindowVisible(hWnd)) return true;
            if (GetWindow(hWnd, GwlOwner) != IntPtr.Zero) return true;
            var length = GetWindowTextLengthW(hWnd);
            if (length <= 0) return true;

            var title = new StringBuilder(length + 2);
            if (GetWindowTextW(hWnd, title, title.Capacity) <= 0) return true;
            var windowTitle = title.ToString().Trim();
            if (windowTitle.Length == 0) return true;

            GetWindowThreadProcessId(hWnd, out var rawPid);
            var pid = unchecked((int)rawPid);
            if (pid <= 0) return true;

            var processName = snapshot.TryGetValue(pid, out var process) ? process.Name : "";
            var isForeground = hWnd == foreground;
            if (byPid.TryGetValue(pid, out var existing))
            {
                if (isForeground || existing.WindowTitle.Length == 0)
                {
                    byPid[pid] = existing with
                    {
                        WindowTitle = windowTitle,
                        IsForegroundWindow = existing.IsForegroundWindow || isForeground
                    };
                }
                return true;
            }

            byPid[pid] = new VisibleApplication(
                pid,
                processName,
                windowTitle,
                TryGetExecutablePath(pid),
                isForeground);
            return true;
        }, IntPtr.Zero);

        return byPid.Values
            .OrderByDescending(item => item.IsForegroundWindow)
            .ThenBy(item => item.ProcessName, StringComparer.OrdinalIgnoreCase)
            .ThenBy(item => item.WindowTitle, StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    public static IReadOnlyList<VisibleApplication> GetAllApplications()
    {
        var visible = GetVisibleApplications();
        var visibleByPid = visible.ToDictionary(item => item.ProcessId);
        var snapshot = CaptureSnapshot();
        var ordered = new List<(VisibleApplication App, int Rank)>();
        foreach (var process in snapshot.Values)
        {
            if (process.ProcessId <= 0 || string.IsNullOrWhiteSpace(process.Name)) continue;
            if (visibleByPid.ContainsKey(process.ProcessId))
            {
                ordered.Add((visibleByPid[process.ProcessId], 0));
            }
            else
            {
                ordered.Add((new VisibleApplication(
                    process.ProcessId,
                    process.Name,
                    "(background / service)",
                    null,
                    false), 1));
            }
        }
        return ordered
            .OrderBy(item => item.Rank)
            .ThenBy(item => item.App.ProcessName, StringComparer.OrdinalIgnoreCase)
            .ThenBy(item => item.App.ProcessId)
            .Select(item => item.App)
            .ToArray();
    }

    public static string? TryGetExecutablePath(int processId)
    {
        var handle = OpenProcess(ProcessQueryLimitedInformation, false, processId);
        if (handle == IntPtr.Zero) return null;
        try
        {
            var capacity = 32768u;
            var builder = new StringBuilder((int)capacity);
            return QueryFullProcessImageNameW(handle, 0, builder, ref capacity)
                ? builder.ToString()
                : null;
        }
        finally
        {
            CloseHandle(handle);
        }
    }
}
