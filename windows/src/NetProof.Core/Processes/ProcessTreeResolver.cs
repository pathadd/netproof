namespace NetProof.Core.Processes;

public sealed record RawProcessEntry(
    int ProcessId,
    int ParentProcessId,
    string Name,
    string? ExecutablePath = null);

public sealed class ProcessNotFoundException : Exception
{
    public ProcessNotFoundException(int processId)
        : base($"Process {processId} is not running or is not accessible.") => ProcessId = processId;

    public int ProcessId { get; }
}

public static class ProcessTreeResolver
{
    /// <summary>
    /// Returns the root process and every descendant that existed in the supplied snapshot.
    /// Parent links are treated as directed edges; cycles and orphaned parent ids are ignored safely.
    /// </summary>
    public static HashSet<int> Resolve(int rootProcessId, IReadOnlyDictionary<int, RawProcessEntry> snapshot)
    {
        if (snapshot is null) throw new ArgumentNullException(nameof(snapshot));
        if (!snapshot.ContainsKey(rootProcessId)) throw new ProcessNotFoundException(rootProcessId);

        var children = new Dictionary<int, List<int>>();
        foreach (var process in snapshot.Values)
        {
            if (!children.TryGetValue(process.ParentProcessId, out var list))
            {
                list = [];
                children.Add(process.ParentProcessId, list);
            }
            list.Add(process.ProcessId);
        }

        var result = new HashSet<int> { rootProcessId };
        var queue = new Queue<int>();
        queue.Enqueue(rootProcessId);
        while (queue.Count > 0)
        {
            var current = queue.Dequeue();
            if (!children.TryGetValue(current, out var directChildren)) continue;
            foreach (var child in directChildren)
            {
                if (!snapshot.ContainsKey(child) || !result.Add(child)) continue;
                queue.Enqueue(child);
            }
        }
        return result;
    }
}
