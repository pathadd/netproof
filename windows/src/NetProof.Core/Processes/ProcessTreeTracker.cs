using NetProof.Core.Models;

namespace NetProof.Core.Processes;

/// <summary>
/// Thread-safe process-tree model. It begins with a snapshot and extends the tree only when
/// a new process is created as a child of an already tracked process.
/// </summary>
public sealed class ProcessTreeTracker
{
    private static readonly TimeSpan LateAttributionGrace = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan TimestampTolerance = TimeSpan.FromSeconds(1);

    private readonly object _gate = new();
    private readonly int _rootProcessId;
    private readonly Dictionary<int, TrackedProcessInfo> _active = new();
    private readonly Dictionary<int, List<TrackedProcessInfo>> _exitedByPid = new();
    private TrackedProcessInfo _rootInfo;
    private int _exitedCount;

    public ProcessTreeTracker(
        int rootProcessId,
        IReadOnlyDictionary<int, RawProcessEntry> initialTree,
        DateTimeOffset observedAtUtc)
    {
        if (!initialTree.ContainsKey(rootProcessId)) throw new ProcessNotFoundException(rootProcessId);
        _rootProcessId = rootProcessId;
        TrackedProcessInfo? rootInfo = null;
        foreach (var entry in initialTree.Values)
        {
            var info = new TrackedProcessInfo
            {
                ProcessId = entry.ProcessId,
                ParentProcessId = entry.ParentProcessId,
                Name = entry.Name,
                ExecutablePath = entry.ExecutablePath,
                FirstSeenUtc = observedAtUtc,
                IsRoot = entry.ProcessId == rootProcessId
            };
            _active[entry.ProcessId] = info;
            if (entry.ProcessId == rootProcessId) rootInfo = info;
        }
        _rootInfo = rootInfo ?? throw new ProcessNotFoundException(rootProcessId);
    }

    public int RootProcessId => _rootProcessId;

    public bool RootExited
    {
        get { lock (_gate) return _rootInfo.ExitedUtc is not null; }
    }

    public int TrackedCount
    {
        get { lock (_gate) return _active.Count + _exitedCount; }
    }

    public int ActiveCount
    {
        get { lock (_gate) return _active.Count; }
    }

    public bool IsTracked(int processId)
    {
        lock (_gate) return _active.ContainsKey(processId);
    }

    public int[] ActiveProcessIds()
    {
        lock (_gate) return _active.Keys.ToArray();
    }

    public string GetName(int processId)
    {
        lock (_gate)
        {
            if (_active.TryGetValue(processId, out var active)) return active.Name;
            return _exitedByPid.TryGetValue(processId, out var exited) && exited.Count > 0 ? exited[exited.Count - 1].Name : "";
        }
    }

    /// <summary>
    /// Resolves an event timestamp to a tracked process generation. Active processes are
    /// accepted directly; recently exited processes remain eligible for a short grace
    /// period so ETW events delivered after ProcessStop are not lost.
    /// </summary>
    public bool TryGetAttribution(int processId, DateTimeOffset eventTimestampUtc, out string processName)
    {
        processName = "";
        lock (_gate)
        {
            if (_active.TryGetValue(processId, out var active))
            {
                if (eventTimestampUtc >= active.FirstSeenUtc - TimestampTolerance ||
                    !_exitedByPid.ContainsKey(processId))
                {
                    processName = active.Name;
                    return true;
                }
            }

            if (_exitedByPid.TryGetValue(processId, out var exited))
            {
                for (var i = exited.Count - 1; i >= 0; i--)
                {
                    var info = exited[i];
                    if (info.ExitedUtc is not { } exitedAt) continue;
                    if (eventTimestampUtc >= info.FirstSeenUtc - TimestampTolerance &&
                        eventTimestampUtc <= exitedAt + LateAttributionGrace)
                    {
                        processName = info.Name;
                        return true;
                    }
                }
            }

            if (active is not null)
            {
                processName = active.Name;
                return true;
            }
            return false;
        }
    }

    public bool TryAddChild(int processId, int parentProcessId, string? name, DateTimeOffset observedAtUtc)
    {
        if (processId <= 0) return false;
        lock (_gate)
        {
            if (!_active.ContainsKey(parentProcessId)) return false;
            if (_active.ContainsKey(processId)) return false;
            if (processId == _rootProcessId && _rootInfo.ExitedUtc is null) return false;

            var cleanName = string.IsNullOrWhiteSpace(name) ? $"PID {processId}" : name!.Trim();
            var path = Win32ProcessTable.TryGetExecutablePath(processId);
            if (!string.IsNullOrWhiteSpace(path))
            {
                var file = Path.GetFileName(path);
                if (!string.IsNullOrWhiteSpace(file)) cleanName = file;
            }

            var info = new TrackedProcessInfo
            {
                ProcessId = processId,
                ParentProcessId = parentProcessId,
                Name = cleanName,
                ExecutablePath = path,
                FirstSeenUtc = observedAtUtc
            };
            _active[processId] = info;
            return true;
        }
    }

    /// <summary>
    /// Adds a process discovered at runtime as an independently rooted audited scope, such as
    /// the owner of a local loopback forwarder contacted by the selected process tree.
    /// </summary>
    public bool TryAddExternalRoot(int processId, string? name, string? executablePath, DateTimeOffset observedAtUtc)
    {
        if (processId <= 0) return false;
        lock (_gate)
        {
            if (_active.ContainsKey(processId)) return false;
            var cleanName = string.IsNullOrWhiteSpace(name)
                ? (string.IsNullOrWhiteSpace(executablePath) ? $"PID {processId}" : Path.GetFileName(executablePath!))
                : name!.Trim();
            if (string.IsNullOrWhiteSpace(cleanName)) cleanName = $"PID {processId}";
            _active[processId] = new TrackedProcessInfo
            {
                ProcessId = processId,
                ParentProcessId = null,
                Name = cleanName,
                ExecutablePath = executablePath,
                FirstSeenUtc = observedAtUtc
            };
            return true;
        }
    }

    /// <summary>
    /// Adds currently alive descendants that appeared while the initial snapshot and provider
    /// startup were overlapping. Existing generations are never overwritten.
    /// </summary>
    public int MergeInitialTree(IReadOnlyDictionary<int, RawProcessEntry> currentTree, DateTimeOffset observedAtUtc)
    {
        lock (_gate)
        {
            var added = 0;
            var pending = currentTree.Values
                .Where(entry => entry.ProcessId != _rootProcessId || _rootInfo.ExitedUtc is not null)
                .Where(entry => !_active.ContainsKey(entry.ProcessId))
                .ToList();
            var progress = true;
            while (progress && pending.Count > 0)
            {
                progress = false;
                for (var i = pending.Count - 1; i >= 0; i--)
                {
                    var entry = pending[i];
                    if (!_active.ContainsKey(entry.ParentProcessId)) continue;
                    _active[entry.ProcessId] = new TrackedProcessInfo
                    {
                        ProcessId = entry.ProcessId,
                        ParentProcessId = entry.ParentProcessId,
                        Name = string.IsNullOrWhiteSpace(entry.Name) ? $"PID {entry.ProcessId}" : entry.Name,
                        ExecutablePath = entry.ExecutablePath ?? Win32ProcessTable.TryGetExecutablePath(entry.ProcessId),
                        FirstSeenUtc = observedAtUtc
                    };
                    pending.RemoveAt(i);
                    added++;
                    progress = true;
                }
            }
            return added;
        }
    }

    public int MarkMissingExited(IReadOnlyDictionary<int, RawProcessEntry> currentSnapshot, DateTimeOffset observedAtUtc)
    {
        lock (_gate)
        {
            var exited = 0;
            foreach (var processId in _active.Keys.ToArray())
            {
                if (currentSnapshot.ContainsKey(processId)) continue;
                if (MarkExitedLocked(processId, observedAtUtc)) exited++;
            }
            return exited;
        }
    }

    public bool MarkExited(int processId, DateTimeOffset observedAtUtc)
    {
        lock (_gate) return MarkExitedLocked(processId, observedAtUtc);
    }

    private bool MarkExitedLocked(int processId, DateTimeOffset observedAtUtc)
    {
        if (!_active.TryGetValue(processId, out var info)) return false;
        _active.Remove(processId);
        var exited = info with { ExitedUtc = observedAtUtc };
        if (info.IsRoot) _rootInfo = exited;
        if (!_exitedByPid.TryGetValue(processId, out var list))
        {
            list = [];
            _exitedByPid.Add(processId, list);
        }
        list.Add(exited);
        _exitedCount++;
        return true;
    }

    public IReadOnlyList<TrackedProcessInfo> Snapshot()
    {
        lock (_gate)
        {
            var exited = _exitedByPid.Values.SelectMany(list => list);
            return _active.Values.Concat(exited)
                .OrderBy(item => item.FirstSeenUtc)
                .ThenBy(item => item.ProcessId)
                .ToArray();
        }
    }

    public TrackedProcessInfo GetRootInfo()
    {
        lock (_gate) return _rootInfo;
    }
}
