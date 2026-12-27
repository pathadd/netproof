using System.Diagnostics;
using System.Security.Cryptography;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Parsers.Kernel;
using Microsoft.Diagnostics.Tracing.Session;
using NetProof.Core.Models;
using NetProof.Core.Processes;
using NetProof.Core.Reporting;

namespace NetProof.Core.Monitoring;

public sealed class MonitoringPrivilegeException : Exception
{
    public MonitoringPrivilegeException()
        : base("Windows ETW event tracing requires an elevated (administrator) process.") { }
}

public sealed class MonitoringSession : IDisposable
{
    public static readonly Guid KernelNetworkProviderGuid = new("7dd42a49-5329-4832-8dfd-43d979153a88");
    public static readonly Guid DnsClientProviderGuid = new("1c95126e-7eea-49a9-a3fe-a378b03ddb4d");
    private const uint DnsQueryRequestEventId = 3006;
    private const int MaxDetailedEvents = 10_000;
    private const int MaxPendingObservations = 4096;
    private const int MaxDynamicLoopbackRoots = 8;
    private static readonly TimeSpan PendingObservationLifetime = TimeSpan.FromSeconds(5);

    private readonly TraceEventSession _session;
    private readonly ProcessTreeTracker _processes;
    private readonly EvidenceRecorder _evidence;
    private readonly bool _followLoopbackForwarders;
    private readonly object _gate = new();
    private readonly object _pendingGate = new();
    private readonly object _rootsGate = new();
    private readonly HashSet<int> _outsideProcessIds;
    private readonly List<IncludedRootInfo> _includedRoots = new();
    private readonly List<ExistingConnectionInfo> _existingConnections = new();
    private int _dynamicRootCount;
    private readonly Queue<(ObservedEvent Event, long BufferedAtTimestamp)> _pending = new();
    private DateTimeOffset _startedAtUtc;
    private string? _rootExecutablePath;
    private string? _rootExecutableSha256;
    private Thread? _processingThread;
    private DateTimeOffset? _stoppedAtUtc;
    private string? _monitorError;
    private int _eventsLost;
    private int _stopRequested;
    private int _stopped;
    private int _disposed;

    private MonitoringSession(
        TraceEventSession session,
        ProcessTreeTracker processes,
        HashSet<int> outsideProcessIds,
        bool followLoopbackForwarders)
    {
        _session = session;
        _processes = processes;
        _evidence = new EvidenceRecorder(MaxDetailedEvents);
        _outsideProcessIds = outsideProcessIds;
        _followLoopbackForwarders = followLoopbackForwarders;
    }

    public event Action<ObservedEvent>? EventObserved;
    public event Action? ProcessesChanged;
    public event Action<string>? Faulted;

    public static bool IsProcessElevated => TraceEventSession.IsElevated() == true;

    public DateTimeOffset StartedAtUtc => _startedAtUtc;

    public int RootProcessId => _processes.RootProcessId;

    public IReadOnlyList<IncludedRootInfo> IncludedRoots
    {
        get { lock (_rootsGate) return _includedRoots.ToArray(); }
    }

    public IReadOnlyList<ExistingConnectionInfo> ExistingConnections => _existingConnections.ToArray();

    public static MonitoringSession Start(
        int rootProcessId,
        Action<ObservedEvent>? eventObserved = null,
        Action<string>? faulted = null,
        IReadOnlyList<AdditionalRootRequest>? additionalRoots = null,
        bool followLoopbackForwarders = true)
    {
        if (rootProcessId <= 0) throw new ArgumentOutOfRangeException(nameof(rootProcessId));
        if (!IsProcessElevated) throw new MonitoringPrivilegeException();

        // Seed the tree before ETW starts; children created during provider startup are
        // reconciled from a post-start snapshot and from kernel ProcessStart events.
        var seedObservedAtUtc = DateTimeOffset.UtcNow;
        var seedSnapshot = Win32ProcessTable.CaptureSnapshot();
        if (!seedSnapshot.ContainsKey(rootProcessId)) throw new ProcessNotFoundException(rootProcessId);
        var initialTree = Win32ProcessTable.ResolveTree(rootProcessId, seedSnapshot)
            .ToDictionary(entry => entry.Key, entry => entry.Value);
        var includedRoots = new List<IncludedRootInfo>();
        if (additionalRoots is not null)
        {
            foreach (var request in additionalRoots)
            {
                if (request.ProcessId <= 0 || request.ProcessId == rootProcessId) continue;
                if (initialTree.ContainsKey(request.ProcessId) || !seedSnapshot.ContainsKey(request.ProcessId)) continue;
                var extraTree = Win32ProcessTable.ResolveTree(request.ProcessId, seedSnapshot);
                foreach (var entry in extraTree)
                {
                    if (!initialTree.ContainsKey(entry.Key)) initialTree.Add(entry.Key, entry.Value);
                }
                var rootEntry = extraTree[request.ProcessId];
                includedRoots.Add(new IncludedRootInfo
                {
                    ProcessId = request.ProcessId,
                    ProcessName = rootEntry.Name,
                    ExecutablePath = rootEntry.ExecutablePath,
                    Reason = request.Reason
                });
            }
        }
        var baselineDynamicRoots = 0;
        // Snapshot only the initially selected scope (selected tree + linked services).
        // A proxy followed from one of these connections may serve other applications, so its
        // own pre-existing sockets are not folded into this application's baseline count.
        var existingConnections = TcpConnectionSnapshot.Capture(initialTree.Keys.ToArray(), seedSnapshot, seedObservedAtUtc, out var baselineError);
        if (followLoopbackForwarders)
        {
            foreach (var connection in existingConnections)
            {
                if (baselineDynamicRoots >= MaxDynamicLoopbackRoots) break;
                if (!connection.IsLoopback || connection.RemotePort <= 0 || string.IsNullOrWhiteSpace(connection.RemoteAddress)) continue;
                var owners = LoopbackTcpOwnerResolver.GetListeningProcessIds(connection.RemoteAddress, connection.RemotePort);
                foreach (var ownerPid in owners)
                {
                    if (ownerPid <= 0 || initialTree.ContainsKey(ownerPid) || baselineDynamicRoots >= MaxDynamicLoopbackRoots ||
                        !seedSnapshot.ContainsKey(ownerPid)) continue;
                    var extraTree = Win32ProcessTable.ResolveTree(ownerPid, seedSnapshot);
                    foreach (var entry in extraTree)
                    {
                        if (!initialTree.ContainsKey(entry.Key)) initialTree.Add(entry.Key, entry.Value);
                    }
                    var rootEntry = extraTree[ownerPid];
                    var endpoint = connection.RemoteAddress.IndexOf(':') >= 0
                        ? $"[{connection.RemoteAddress}]:{connection.RemotePort}"
                        : $"{connection.RemoteAddress}:{connection.RemotePort}";
                    includedRoots.Add(new IncludedRootInfo
                    {
                        ProcessId = ownerPid,
                        ProcessName = rootEntry.Name,
                        ExecutablePath = rootEntry.ExecutablePath,
                        Reason = $"Local TCP forwarder (pre-existing connection): the audited scope already held a loopback TCP connection to {endpoint}; this process owns the listening socket."
                    });
                    baselineDynamicRoots++;
                    break;
                }
            }
        }

        var processes = new ProcessTreeTracker(rootProcessId, initialTree, seedObservedAtUtc);
        var outsideIds = seedSnapshot.Keys.Where(pid => !initialTree.ContainsKey(pid)).ToHashSet();
        var rootPath = initialTree[rootProcessId].ExecutablePath ?? Win32ProcessTable.TryGetExecutablePath(rootProcessId);

        var sessionName = "NetProof-" + Guid.NewGuid().ToString("N").Substring(0, 20);
        var session = new TraceEventSession(sessionName)
        {
            StopOnDispose = true,
            BufferSizeMB = 64
        };
        var instance = new MonitoringSession(session, processes, outsideIds, followLoopbackForwarders);
        lock (instance._rootsGate) instance._includedRoots.AddRange(includedRoots);
        instance._existingConnections.AddRange(existingConnections);
        instance._dynamicRootCount = baselineDynamicRoots;
        if (!string.IsNullOrWhiteSpace(baselineError))
            instance.RecordMonitorError("Could not capture the pre-existing TCP connection baseline completely: " + baselineError);
        if (eventObserved is not null) instance.EventObserved += eventObserved;
        if (faulted is not null) instance.Faulted += faulted;
        try
        {
            session.EnableKernelProvider(KernelTraceEventParser.Keywords.Process);
            session.EnableProvider(KernelNetworkProviderGuid, TraceEventLevel.Verbose, ulong.MaxValue);
            session.EnableProvider(DnsClientProviderGuid, TraceEventLevel.Verbose, ulong.MaxValue);
            session.Source.Kernel.ProcessStart += instance.OnProcessStart;
            session.Source.Kernel.ProcessStop += instance.OnProcessStop;
            session.Source.Dynamic.All += instance.OnDynamicEvent;
            instance._startedAtUtc = DateTimeOffset.UtcNow;
            instance._rootExecutablePath = rootPath;
            instance._processingThread = new Thread(instance.ProcessEvents)
            {
                IsBackground = true,
                Name = "NetProof ETW processing"
            };
            instance._processingThread.Start();

            // Close the snapshot-to-provider gap without pausing event consumption.
            var postSnapshot = Win32ProcessTable.CaptureSnapshot();
            var postTree = new Dictionary<int, RawProcessEntry>();
            if (postSnapshot.ContainsKey(rootProcessId))
            {
                foreach (var entry in Win32ProcessTable.ResolveTree(rootProcessId, postSnapshot))
                    postTree[entry.Key] = entry.Value;
            }
            foreach (var included in includedRoots)
            {
                if (!postSnapshot.ContainsKey(included.ProcessId)) continue;
                foreach (var entry in Win32ProcessTable.ResolveTree(included.ProcessId, postSnapshot))
                {
                    if (!postTree.ContainsKey(entry.Key)) postTree.Add(entry.Key, entry.Value);
                }
            }
            if (processes.MergeInitialTree(postTree, instance._startedAtUtc) > 0)
            {
                foreach (var entry in postTree.Values)
                {
                    if (entry.ProcessId == rootProcessId || includedRoots.Any(root => root.ProcessId == entry.ProcessId)) continue;
                    instance.PromotePendingObservations(
                        entry.ProcessId, processes.GetName(entry.ProcessId), instance._startedAtUtc);
                }
            }
            processes.MarkMissingExited(postSnapshot, instance._startedAtUtc);

            // Hashing the executable happens after ETW is already recording, so a large file
            // cannot widen an unmonitored window.
            instance._rootExecutableSha256 = TryComputeSha256(rootPath);
            return instance;
        }
        catch
        {
            session.Dispose();
            throw;
        }
    }

    public MonitoringSnapshot GetSnapshot()
    {
        EvidenceSummary summary;
        DateTimeOffset? stopped;
        lock (_gate)
        {
            stopped = _stoppedAtUtc;
            summary = _evidence.SnapshotSummary(_eventsLost);
        }
        return new MonitoringSnapshot
        {
            StartedAtUtc = _startedAtUtc,
            StoppedAtUtc = stopped,
            IsRunning = stopped is null && Volatile.Read(ref _stopRequested) == 0,
            TrackedProcessCount = _processes.TrackedCount,
            ActiveProcessCount = _processes.ActiveCount,
            RootExited = _processes.RootExited,
            Summary = summary with { PreExistingTcpConnections = _existingConnections.Count }
        };
    }

    public void Stop()
    {
        if (Interlocked.Exchange(ref _stopped, 1) != 0) return;
        Interlocked.Exchange(ref _stopRequested, 1);

        // Query while the session is still alive: a stopped session no longer exposes its
        // loss counters through ControlTrace, and silently treating that as zero would allow
        // a false clean verdict.
        if (EtwSessionCounters.TryQuery(_session.SessionName, out var eventsLost, out var realTimeBuffersLost,
                out var logBuffersLost, out var counterError))
        {
            var total = (long)eventsLost + realTimeBuffersLost + logBuffersLost;
            lock (_gate) _eventsLost = total > int.MaxValue ? int.MaxValue : (int)total;
        }
        else
        {
            RecordMonitorError("Could not read ETW loss counters: " + counterError);
        }

        try { _session.Stop(); }
        catch (Exception ex) { RecordMonitorError("Failed to stop the ETW session cleanly: " + ex.Message); }

        // Disposing the real-time source interrupts Source.Process(); waiting before disposal
        // can leave the processing thread alive for several seconds (or past the join timeout).
        try { _session.Dispose(); }
        catch (Exception ex) { RecordMonitorError("Failed to dispose the ETW session: " + ex.Message); }

        var thread = _processingThread;
        var stoppedCleanly = thread is null || !thread.IsAlive || thread == Thread.CurrentThread || thread.Join(TimeSpan.FromSeconds(5));
        if (!stoppedCleanly) RecordMonitorError("The ETW processing thread did not stop within five seconds.");

        lock (_gate) _stoppedAtUtc = DateTimeOffset.UtcNow;
    }

    public MonitoringReport StopAndBuildReport()
    {
        Stop();
        return BuildReport();
    }

    public MonitoringReport BuildReport()
    {
        DateTimeOffset stopped;
        string? error;
        int eventsLost;
        lock (_gate)
        {
            if (_stoppedAtUtc is not { } stoppedAt)
                throw new InvalidOperationException("Stop monitoring before building the report.");
            stopped = stoppedAt;
            error = _monitorError;
            eventsLost = _eventsLost;
        }

        var root = _processes.GetRootInfo();
        var target = new TargetProcessInfo
        {
            RootProcessId = _processes.RootProcessId,
            RootProcessName = root?.Name ?? "",
            RootExecutablePath = _rootExecutablePath,
            RootExecutableSha256 = _rootExecutableSha256,
            Processes = _processes.Snapshot(),
            IncludedRoots = IncludedRoots
        };
        var summary = _evidence.SnapshotSummary(eventsLost) with { PreExistingTcpConnections = _existingConnections.Count };
        var events = _evidence.SnapshotEvents();
        return MonitoringReportFactory.Create(
            _startedAtUtc, stopped, target, summary, events, error, null, _existingConnections);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        Stop();
    }

    private void ProcessEvents()
    {
        try
        {
            _session.Source.Process();
        }
        catch (Exception ex)
        {
            if (Volatile.Read(ref _stopRequested) != 0) return;
            RecordMonitorError("ETW processing failed: " + ex.Message);
            try { Faulted?.Invoke(ex.Message); }
            catch { /* Subscriber failures must not crash the tracing thread. */ }
        }
    }

    private void OnProcessStart(ProcessTraceData data)
    {
        try
        {
            var timestamp = ToUtc(data.TimeStamp);
            if (_processes.TryAddChild(data.ProcessID, data.ParentID, data.ImageFileName, timestamp))
            {
                PromotePendingObservations(data.ProcessID, _processes.GetName(data.ProcessID), timestamp);
                NotifyProcessesChanged();
            }
            else if (!_processes.IsTracked(data.ProcessID))
            {
                // This is a new process outside the selected tree. Mark it so its events are
                // ignored instead of filling the pending-attribution buffer.
                MarkOutsideProcess(data.ProcessID);
            }
        }
        catch (Exception ex)
        {
            RecordMonitorError("A process-start event could not be processed: " + ex.Message);
        }
    }

    private void OnProcessStop(ProcessTraceData data)
    {
        try
        {
            if (_processes.MarkExited(data.ProcessID, ToUtc(data.TimeStamp)))
                NotifyProcessesChanged();
        }
        catch (Exception ex)
        {
            RecordMonitorError("A process-stop event could not be processed: " + ex.Message);
        }
    }

    private void OnDynamicEvent(TraceEvent data)
    {
        try
        {
            if (data.ProviderGuid == KernelNetworkProviderGuid) HandleKernelNetworkEvent(data);
            else if (data.ProviderGuid == DnsClientProviderGuid) HandleDnsEvent(data);
        }
        catch (Exception ex)
        {
            _evidence.AddParseFailure();
            RecordMonitorError("An ETW event could not be decoded: " + ex.Message);
        }
    }

    private void HandleKernelNetworkEvent(TraceEvent data)
    {
        var eventId = unchecked((int)data.ID);
        if (!KernelNetworkEventDecoder.IsRelevantEventId(eventId)) return;

        if (!KernelNetworkEventDecoder.TryToUInt32(data.PayloadByName("PID"), out var rawPid) || rawPid == 0)
        {
            _evidence.AddParseFailure();
            return;
        }
        var pid = unchecked((int)rawPid);
        var timestamp = ToUtc(data.TimeStamp);
        var attributed = _processes.TryGetAttribution(pid, timestamp, out var processName);

        if (!KernelNetworkEventDecoder.TryDecode(
                eventId,
                rawPid,
                data.PayloadByName("daddr"),
                data.PayloadByName("dport"),
                data.PayloadByName("sport"),
                data.PayloadByName("size"),
                attributed ? processName : "",
                timestamp,
                out var decoded) || decoded is null)
        {
            _evidence.AddParseFailure();
            return;
        }
        if (_followLoopbackForwarders && attributed && decoded.IsLoopback &&
            decoded.Kind is ObservedEventKind.TcpConnect or ObservedEventKind.TcpDataSent &&
            decoded.DestinationPort is int destinationPort && !string.IsNullOrWhiteSpace(decoded.DestinationAddress))
        {
            TryIncludeLoopbackForwarder(timestamp, decoded.DestinationAddress!, destinationPort);
        }
        RecordOrBuffer(decoded, attributed);
    }

    private void TryIncludeLoopbackForwarder(DateTimeOffset timestamp, string destinationAddress, int destinationPort)
    {
        lock (_rootsGate)
        {
            if (_dynamicRootCount >= MaxDynamicLoopbackRoots) return;
        }
        var owners = LoopbackTcpOwnerResolver.GetListeningProcessIds(destinationAddress, destinationPort);
        if (owners.Count == 0) return;
        var displayEndpoint = destinationAddress.IndexOf(':') >= 0
            ? $"[{destinationAddress}]:{destinationPort}"
            : $"{destinationAddress}:{destinationPort}";
        foreach (var ownerPid in owners)
        {
            if (_processes.IsTracked(ownerPid)) continue;
            lock (_rootsGate)
            {
                if (_dynamicRootCount >= MaxDynamicLoopbackRoots) return;
                if (_includedRoots.Any(item => item.ProcessId == ownerPid && item.Reason.StartsWith("Local TCP forwarder:", StringComparison.Ordinal)))
                    continue;
            }
            var snapshot = Win32ProcessTable.CaptureSnapshot();
            if (!snapshot.ContainsKey(ownerPid)) continue;
            var tree = Win32ProcessTable.ResolveTree(ownerPid, snapshot);
            var rootEntry = tree[ownerPid];
            if (!_processes.TryAddExternalRoot(ownerPid, rootEntry.Name, rootEntry.ExecutablePath, timestamp)) continue;
            _processes.MergeInitialTree(tree, timestamp);
            lock (_pendingGate)
            {
                foreach (var id in tree.Keys) _outsideProcessIds.Remove(id);
            }
            foreach (var entry in tree.Values)
                PromotePendingObservations(entry.ProcessId, entry.Name, timestamp);
            lock (_rootsGate)
            {
                _includedRoots.Add(new IncludedRootInfo
                {
                    ProcessId = ownerPid,
                    ProcessName = rootEntry.Name,
                    ExecutablePath = rootEntry.ExecutablePath,
                    Reason = $"Local TCP forwarder: the audited tree contacted {displayEndpoint}; this process owns the listening socket."
                });
                _dynamicRootCount++;
            }
            NotifyProcessesChanged();
            return;
        }
    }

    private void HandleDnsEvent(TraceEvent data)
    {
        if (unchecked((uint)data.ID) != DnsQueryRequestEventId) return;
        var pid = data.ProcessID;
        if (pid <= 0)
        {
            _evidence.AddParseFailure();
            return;
        }

        var queryName = data.PayloadByName("QueryName") as string;
        if (string.IsNullOrWhiteSpace(queryName) ||
            !KernelNetworkEventDecoder.TryToUInt32(data.PayloadByName("QueryType"), out var queryType))
        {
            _evidence.AddParseFailure();
            return;
        }

        var timestamp = ToUtc(data.TimeStamp);
        var attributed = _processes.TryGetAttribution(pid, timestamp, out var processName);
        var decoded = new ObservedEvent
        {
            TimestampUtc = timestamp,
            Kind = ObservedEventKind.DnsQuery,
            ProcessId = pid,
            ProcessName = attributed ? processName : "",
            DomainName = queryName!.Trim(),
            DnsQueryType = queryType > int.MaxValue ? null : unchecked((int)queryType)
        };
        RecordOrBuffer(decoded, attributed);
    }

    private void RecordOrBuffer(ObservedEvent item, bool attributed)
    {
        if (attributed)
        {
            if (_evidence.Add(item)) NotifyEventObserved(item);
            return;
        }

        // ETW buffers from different providers can arrive slightly out of order. Buffer
        // events only for processes that appeared after monitoring began; events from
        // pre-existing or already-classified outside processes cannot belong to the tree.
        var dropped = 0;
        lock (_pendingGate)
        {
            if (_outsideProcessIds.Contains(item.ProcessId)) return;
            var now = Stopwatch.GetTimestamp();
            dropped += PurgePendingLocked(now);
            if (_pending.Count >= MaxPendingObservations)
            {
                _pending.Dequeue();
                dropped++;
            }
            _pending.Enqueue((item, now));
        }
        if (dropped > 0) _evidence.AddUnattributedDrop(dropped);
    }

    private void PromotePendingObservations(int processId, string processName, DateTimeOffset processFirstSeenUtc)
    {
        List<ObservedEvent>? promoted = null;
        var dropped = 0;
        lock (_pendingGate)
        {
            var now = Stopwatch.GetTimestamp();
            dropped += PurgePendingLocked(now);
            var count = _pending.Count;
            for (var i = 0; i < count; i++)
            {
                var entry = _pending.Dequeue();
                if (entry.Event.ProcessId != processId)
                {
                    _pending.Enqueue(entry);
                    continue;
                }
                if (entry.Event.TimestampUtc < processFirstSeenUtc.AddSeconds(-1))
                {
                    dropped++;
                    continue;
                }
                promoted ??= [];
                promoted.Add(entry.Event with { ProcessName = processName });
            }
        }
        if (dropped > 0) _evidence.AddUnattributedDrop(dropped);
        if (promoted is null) return;
        foreach (var item in promoted)
        {
            if (_evidence.Add(item)) NotifyEventObserved(item);
        }
    }

    private void MarkOutsideProcess(int processId)
    {
        lock (_pendingGate)
        {
            _outsideProcessIds.Add(processId);
            var count = _pending.Count;
            for (var i = 0; i < count; i++)
            {
                var entry = _pending.Dequeue();
                if (entry.Event.ProcessId != processId) _pending.Enqueue(entry);
            }
        }
    }

    private int PurgePendingLocked(long now)
    {
        var dropped = 0;
        while (_pending.Count > 0 && ElapsedSince(_pending.Peek().BufferedAtTimestamp, now) > PendingObservationLifetime)
        {
            _pending.Dequeue();
            dropped++;
        }
        return dropped;
    }

    private void NotifyEventObserved(ObservedEvent item)
    {
        try { EventObserved?.Invoke(item); }
        catch { /* UI subscriber failures must not interrupt evidence collection. */ }
    }

    private void NotifyProcessesChanged()
    {
        try { ProcessesChanged?.Invoke(); }
        catch { /* UI subscriber failures must not interrupt evidence collection. */ }
    }

    private void RecordMonitorError(string message)
    {
        if (string.IsNullOrWhiteSpace(message)) return;
        lock (_gate)
        {
            if (string.IsNullOrEmpty(_monitorError)) _monitorError = message;
        }
    }

    private static DateTimeOffset ToUtc(DateTime value)
    {
        var utc = value.Kind == DateTimeKind.Utc ? value : value.ToUniversalTime();
        return new DateTimeOffset(utc, TimeSpan.Zero);
    }

    private static TimeSpan ElapsedSince(long startTimestamp, long endTimestamp)
    {
        var elapsedTicks = endTimestamp - startTimestamp;
        return elapsedTicks <= 0 ? TimeSpan.Zero : TimeSpan.FromSeconds(elapsedTicks / (double)Stopwatch.Frequency);
    }

    private static string? TryComputeSha256(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;
        try
        {
            using var stream = new FileStream(
                path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var sha = SHA256.Create();
            var hash = sha.ComputeHash(stream);
            var text = new System.Text.StringBuilder(hash.Length * 2);
            foreach (var value in hash) text.Append(value.ToString("x2", System.Globalization.CultureInfo.InvariantCulture));
            return text.ToString();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return null;
        }
    }
}
