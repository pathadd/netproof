using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using NetProof.Core.Models;
using NetProof.Core.Monitoring;
using NetProof.Core.Processes;
using NetProof.Core.Reporting;

namespace NetProof.Tests;

internal static class Program
{
    private static int _passed;
    private static int _failed;

    private static int Main(string[] args)
    {
        Run("process tree resolver", TestProcessTreeResolver);
        Run("process tree tracker", TestProcessTreeTracker);
        Run("kernel network decoder", TestKernelNetworkDecoder);
        Run("evidence recorder", TestEvidenceRecorder);
        Run("verdict evaluator", TestVerdicts);
        Run("report factory and writer", TestReportFactoryAndWriter);
        Run("win32 process table", TestWin32ProcessTable);
        Run("related service discovery", TestRelatedServiceDiscovery);
        Run("loopback listener owner resolver", TestLoopbackListenerOwnerResolver);
        Run("tcp connection baseline snapshot", TestTcpConnectionBaselineSnapshot);
        Run("ETW session counter query", TestEtwCounterQuery);
        if (args.Contains("--etw-integration", StringComparer.OrdinalIgnoreCase))
            Run("elevated ETW integration", TestEtwIntegration);

        Console.WriteLine();
        Console.WriteLine($"Tests passed: {_passed}; failed: {_failed}");
        return _failed == 0 ? 0 : 1;
    }

    private static void Run(string name, Action test)
    {
        try
        {
            test();
            _passed++;
            Console.WriteLine("PASS  " + name);
        }
        catch (Exception ex)
        {
            _failed++;
            Console.Error.WriteLine("FAIL  " + name + ": " + ex.Message);
        }
    }

    private static void Assert(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private static void TestProcessTreeResolver()
    {
        var snapshot = new Dictionary<int, RawProcessEntry>
        {
            [100] = new(100, 1, "root.exe"),
            [101] = new(101, 100, "child.exe"),
            [102] = new(102, 101, "grandchild.exe"),
            [103] = new(103, 100, "sibling.exe"),
            [200] = new(200, 1, "other.exe"),
            [300] = new(300, 200, "other-child.exe"),
            [400] = new(400, 401, "cycle-a.exe"),
            [401] = new(401, 400, "cycle-b.exe")
        };

        var tree = ProcessTreeResolver.Resolve(100, snapshot);
        Assert(tree.SetEquals([100, 101, 102, 103]), "descendants should include only the root subtree");
        var cycle = ProcessTreeResolver.Resolve(400, snapshot);
        Assert(cycle.SetEquals([400, 401]), "parent cycles must terminate without duplication");
        var missing = false;
        try { ProcessTreeResolver.Resolve(999, snapshot); }
        catch (ProcessNotFoundException) { missing = true; }
        Assert(missing, "a missing root must be rejected");
    }

    private static void TestProcessTreeTracker()
    {
        var now = new DateTimeOffset(2026, 12, 27, 0, 0, 0, TimeSpan.Zero);
        var initial = new Dictionary<int, RawProcessEntry>
        {
            [100] = new(100, 1, "root.exe"),
            [101] = new(101, 100, "child.exe")
        };
        var tracker = new ProcessTreeTracker(100, initial, now);
        Assert(tracker.TrackedCount == 2 && tracker.ActiveCount == 2, "initial snapshot must populate the tree");
        Assert(tracker.TryAddChild(102, 101, "grandchild.exe", now.AddSeconds(1)), "a child of a tracked process must join the tree");
        Assert(!tracker.TryAddChild(200, 999, "unrelated.exe", now.AddSeconds(2)), "a child of an untracked process must be ignored");
        Assert(!tracker.TryAddChild(100, 101, "loop.exe", now.AddSeconds(3)), "the root must not be overwritten");
        Assert(tracker.TrackedCount == 3 && tracker.ActiveCount == 3, "only the valid descendant should be added");
        Assert(tracker.MarkExited(101, now.AddSeconds(4)), "exit must mark an active process");
        Assert(!tracker.IsTracked(101) && tracker.GetName(101) == "child.exe", "exited processes stay in the report but leave the active set");
        Assert(!tracker.RootExited, "root is still active");
        Assert(tracker.TryGetAttribution(101, now.AddSeconds(4.2), out var lateName) && lateName == "child.exe",
            "late events from a recently exited process must stay attributable");
        Assert(!tracker.TryGetAttribution(101, now.AddSeconds(20), out _),
            "attribution grace must expire for an exited process");
        Assert(tracker.MarkExited(100, now.AddSeconds(5)) && tracker.RootExited, "root exit must be reported");
        Assert(tracker.TrackedCount == 3 && tracker.ActiveCount == 1, "exit bookkeeping must keep report and active counts separate");
        Assert(tracker.TryAddChild(100, 102, "reused-pid.exe", now.AddSeconds(6)),
            "a descendant may reuse the root PID after the original root exits");
        Assert(tracker.RootExited && tracker.GetRootInfo().ProcessId == 100 && tracker.GetRootInfo().ExitedUtc is not null,
            "the original root record must remain the root record after PID reuse");
        Assert(tracker.ActiveCount == 2 && tracker.TrackedCount == 4 &&
            tracker.Snapshot().Count(item => item.ProcessId == 100) == 2,
            "PID reuse must preserve the exited generation and the new generation");
        Assert(tracker.TryGetAttribution(100, now.AddSeconds(6.5), out var reusedName) && reusedName == "reused-pid.exe",
            "new events after PID reuse must resolve to the new generation");
        Assert(tracker.TryGetAttribution(100, now.AddSeconds(4.5), out var oldRootName) && oldRootName == "root.exe",
            "late events before PID reuse must still resolve to the exited root generation");
    }

    private static void TestKernelNetworkDecoder()
    {
        static ushort WirePort(int port) => BinaryPrimitives.ReverseEndianness((ushort)port);
        var timestamp = new DateTimeOffset(2026, 12, 27, 0, 1, 0, TimeSpan.Zero);
        var loopbackWord = BinaryPrimitives.ReadUInt32LittleEndian([127, 0, 0, 1]);
        Assert(KernelNetworkEventDecoder.TryDecode(
            KernelNetworkEventDecoder.TcpConnectIpv4EventId, 1234, loopbackWord, WirePort(443), WirePort(51234), null,
            "app.exe", timestamp, out var loopback), "IPv4 TCP connect should decode");
        Assert(loopback is not null && loopback.Kind == ObservedEventKind.TcpConnect &&
            loopback.DestinationAddress == "127.0.0.1" && loopback.DestinationPort == 443 &&
            loopback.IsLoopback && loopback.IpVersion == "IPv4", "loopback destination should be normalized");

        var externalWord = BinaryPrimitives.ReadUInt32LittleEndian([192, 168, 1, 10]);
        Assert(KernelNetworkEventDecoder.TryDecode(
            KernelNetworkEventDecoder.UdpSendIpv4EventId, 4321, externalWord, WirePort(53), WirePort(50000), 512,
            "child.exe", timestamp, out var udp), "IPv4 UDP send should decode");
        Assert(udp is not null && udp.Kind == ObservedEventKind.UdpDatagram && udp.DestinationAddress == "192.168.1.10" &&
            udp.DisplayTarget == "192.168.1.10:53" && udp.PayloadBytes == 512 && !udp.IsLoopback, "UDP payload details should be preserved");

        var ipv6Loopback = new byte[16];
        ipv6Loopback[15] = 1;
        Assert(KernelNetworkEventDecoder.TryDecode(
            KernelNetworkEventDecoder.TcpConnectIpv6EventId, 99, ipv6Loopback, WirePort(8443), WirePort(60000), null,
            "v6.exe", timestamp, out var v6), "IPv6 TCP connect should decode");
        Assert(v6 is not null && v6.DestinationAddress == "::1" && v6.IpVersion == "IPv6" &&
            v6.IsLoopback && v6.DisplayTarget == "[::1]:8443", "IPv6 loopback formatting should use brackets");

        var ipv6Mapped = IPAddress.Parse("::ffff:203.0.113.7").GetAddressBytes();
        Assert(KernelNetworkEventDecoder.TryDecode(
            KernelNetworkEventDecoder.UdpSendIpv6EventId, 7, ipv6Mapped, WirePort(5353), WirePort(5353), 24,
            "mapped.exe", timestamp, out var mapped), "IPv4-mapped IPv6 should decode");
        Assert(mapped is not null && mapped.DestinationAddress == "203.0.113.7" && mapped.IpVersion == "IPv4",
            "IPv4-mapped IPv6 should be normalized to IPv4");

        Assert(KernelNetworkEventDecoder.TryDecode(
            KernelNetworkEventDecoder.TcpDataSentIpv4EventId, 77, externalWord, WirePort(443), WirePort(51000), 4096,
            "chatty.exe", timestamp, out var tcpSend), "TCP data-send event should decode");
        Assert(tcpSend is not null && tcpSend.Kind == ObservedEventKind.TcpDataSent &&
            tcpSend.DestinationPort == 443 && tcpSend.PayloadBytes == 4096 && !tcpSend.IsLoopback,
            "existing-connection traffic must be reported as outbound TCP activity");

        Assert(!KernelNetworkEventDecoder.TryDecode(11, 1, loopbackWord, 80, 1, null, "x", timestamp, out _), "unrelated event ids must be ignored");
        Assert(!KernelNetworkEventDecoder.TryDecode(KernelNetworkEventDecoder.TcpConnectIpv4EventId, 1, loopbackWord, 70000, 1, null, "x", timestamp, out _), "invalid ports must be rejected");
        Assert(!KernelNetworkEventDecoder.TryDecode(KernelNetworkEventDecoder.TcpConnectIpv6EventId, 1, new byte[4], 80, 1, null, "x", timestamp, out _), "short IPv6 addresses must be rejected");
        Assert(KernelNetworkEventDecoder.TryToUInt32((long)42, out var longValue) && longValue == 42, "integer conversions must cover TraceEvent numeric types");
    }

    private static void TestEvidenceRecorder()
    {
        var recorder = new EvidenceRecorder(maxDetailedEvents: 3);
        var ts = DateTimeOffset.UtcNow;
        recorder.Add(new ObservedEvent { TimestampUtc = ts, Kind = ObservedEventKind.TcpConnect, ProcessId = 1, DestinationAddress = "203.0.113.1", DestinationPort = 443, IpVersion = "IPv4" });
        recorder.Add(new ObservedEvent { TimestampUtc = ts, Kind = ObservedEventKind.UdpDatagram, ProcessId = 1, DestinationAddress = "203.0.113.1", DestinationPort = 53, IpVersion = "IPv4" });
        recorder.Add(new ObservedEvent { TimestampUtc = ts, Kind = ObservedEventKind.TcpConnect, ProcessId = 1, DestinationAddress = "127.0.0.1", DestinationPort = 9000, IpVersion = "IPv4", IsLoopback = true });
        recorder.Add(new ObservedEvent { TimestampUtc = ts, Kind = ObservedEventKind.DnsQuery, ProcessId = 1, DomainName = "example.com", DnsQueryType = 1 });
        recorder.Add(new ObservedEvent { TimestampUtc = ts, Kind = ObservedEventKind.TcpConnect, ProcessId = 1, DestinationAddress = "198.51.100.2", DestinationPort = 80, IpVersion = "IPv4" });
        recorder.Add(new ObservedEvent { TimestampUtc = ts, Kind = ObservedEventKind.TcpDataSent, ProcessId = 1, DestinationAddress = "203.0.113.1", DestinationPort = 443, IpVersion = "IPv4", PayloadBytes = 128 });
        recorder.AddParseFailure();
        recorder.AddUnattributedDrop(2);

        var summary = recorder.SnapshotSummary(eventsLost: 5);
        Assert(summary.OutboundTcpAttempts == 2 && summary.OutboundTcpSends == 1 && summary.OutboundUdpDatagrams == 1 &&
            summary.DnsQueryRequests == 1 && summary.LoopbackEvents == 1 && summary.LoopbackTcpAttempts == 1 &&
            summary.LoopbackTcpSends == 0 && summary.LoopbackUdpDatagrams == 0 && summary.TotalObservedRequests == 6,
            "all events including loopback must be counted even after the detail cap is reached");
        Assert(summary.DetailedEventsRecorded == 3 && summary.DetailedEventsDropped == 3, "detail storage must be bounded");
        Assert(summary.ParseFailures == 1 && summary.EventsLost == 5 && summary.UnattributedEventsDropped == 2,
            "failure, loss, and unattributed-drop counters must be preserved");
        Assert(recorder.SnapshotEvents().Count == 3, "event snapshot must respect the cap");
    }

    private static void TestVerdicts()
    {
        var clean = VerdictEvaluator.Evaluate(new EvidenceSummary(), null);
        Assert(clean.Code == VerdictCodes.NoNetworkRequestsObserved && clean.Statement.Contains("No outbound TCP"), "zero evidence should produce a clean, scoped verdict");

        var loopback = VerdictEvaluator.Evaluate(new EvidenceSummary
        {
            LoopbackEvents = 2,
            LoopbackTcpAttempts = 1,
            LoopbackTcpSends = 1
        }, null);
        Assert(loopback.Code == VerdictCodes.NetworkRequestsObserved && loopback.Statement.Contains("2 loopback") &&
            loopback.Statement.Contains("1 TCP connect") && loopback.Statement.Contains("1 TCP data send"),
            "loopback connections must be reported as observed activity, not as a clean result");

        var observed = VerdictEvaluator.Evaluate(new EvidenceSummary { OutboundUdpDatagrams = 1, DnsQueryRequests = 2 }, null);
        Assert(observed.Code == VerdictCodes.NetworkRequestsObserved && observed.Statement.Contains("1 outbound UDP"), "observed traffic must be reported with counters");

        var baseline = VerdictEvaluator.Evaluate(new EvidenceSummary { PreExistingTcpConnections = 1 }, null);
        Assert(baseline.Code == VerdictCodes.NetworkRequestsObserved && baseline.Statement.Contains("1 pre-existing TCP connection"),
            "a silent connection present at monitoring start must prevent a clean zero-activity verdict");

        var lost = VerdictEvaluator.Evaluate(new EvidenceSummary { EventsLost = 1 }, null);
        Assert(lost.Code == VerdictCodes.IncompleteEventsLost, "lost events must prevent a zero-request verdict");

        var unattributed = VerdictEvaluator.Evaluate(new EvidenceSummary { UnattributedEventsDropped = 1 }, null);
        Assert(unattributed.Code == VerdictCodes.IncompleteEventsLost, "dropped pending events must prevent a zero-request verdict");

        var parse = VerdictEvaluator.Evaluate(new EvidenceSummary { ParseFailures = 1 }, null);
        Assert(parse.Code == VerdictCodes.IncompleteMonitorError, "decode failures must prevent a zero-request verdict");

        var fault = VerdictEvaluator.Evaluate(new EvidenceSummary(), "test fault");
        Assert(fault.Code == VerdictCodes.IncompleteMonitorError && fault.Statement.Contains("test fault"), "monitoring faults must be disclosed");
    }

    private static void TestReportFactoryAndWriter()
    {
        var started = new DateTimeOffset(2026, 12, 27, 0, 0, 0, TimeSpan.Zero);
        var stopped = started.AddMilliseconds(1234);
        var target = new TargetProcessInfo
        {
            RootProcessId = 100,
            RootProcessName = "root.exe",
            RootExecutablePath = @"C:\demo\root.exe",
            RootExecutableSha256 = new string('a', 64),
            Processes =
            [
                new TrackedProcessInfo { ProcessId = 100, Name = "root.exe", FirstSeenUtc = started, IsRoot = true },
                new TrackedProcessInfo { ProcessId = 101, ParentProcessId = 100, Name = "child.exe", FirstSeenUtc = started.AddMilliseconds(10) }
            ],
            IncludedRoots =
            [
                new IncludedRootInfo { ProcessId = 90, ProcessName = "root-service.exe", Reason = "Linked service" }
            ]
        };
        var summary = new EvidenceSummary { DnsQueryRequests = 1, PreExistingTcpConnections = 1, DetailedEventsRecorded = 1 };
        var events = new List<ObservedEvent>
        {
            new() { TimestampUtc = started.AddMilliseconds(500), Kind = ObservedEventKind.DnsQuery, ProcessId = 101, ProcessName = "child.exe", DomainName = "example.com", DnsQueryType = 1 }
        };
        var existingConnections = new List<ExistingConnectionInfo>
        {
            new()
            {
                TimestampUtc = started,
                ProcessId = 100,
                ProcessName = "root.exe",
                LocalAddress = "127.0.0.1",
                LocalPort = 50000,
                RemoteAddress = "127.0.0.1",
                RemotePort = 7897,
                State = "ESTABLISHED",
                IsLoopback = true
            }
        };
        var report = MonitoringReportFactory.Create(started, stopped, target, summary, events, null, stopped.AddSeconds(1), existingConnections);
        Assert(report.Monitoring.DurationMilliseconds == 1234 && report.Target == target && report.Summary == summary, "report must preserve timing, target, and summary");
        Assert(report.Verdict.Code == VerdictCodes.NetworkRequestsObserved, "report must embed the verdict");
        Assert(report.Limitations.Count >= 4 && report.Tool.Version.Length > 0 && report.Tool.Engine.Contains("ETW"), "report must disclose methodology and limitations");

        var json = ReportWriter.Serialize(report);
        using var document = JsonDocument.Parse(json);
        var root = document.RootElement;
        Assert(root.GetProperty("schemaVersion").GetInt32() == 3, "schema version must be serialized");
        Assert(root.GetProperty("verdict").GetProperty("code").GetString() == VerdictCodes.NetworkRequestsObserved, "verdict code must be serialized");
        Assert(root.GetProperty("events")[0].GetProperty("kind").GetString() == "dnsQuery", "enums should serialize as readable camelCase strings");
        Assert(root.GetProperty("summary").GetProperty("totalObservedRequests").GetInt32() == 2, "computed totals must be exported");
        Assert(root.GetProperty("summary").GetProperty("preExistingTcpConnections").GetInt32() == 1,
            "baseline connection count must be exported");
        Assert(root.GetProperty("existingConnections")[0].GetProperty("remotePort").GetInt32() == 7897,
            "baseline connection details must be exported");
        Assert(root.GetProperty("target").GetProperty("includedRoots")[0].GetProperty("processId").GetInt32() == 90,
            "additional background roots must be disclosed in the report");

        var temp = Path.Combine(Path.GetTempPath(), "netproof-tests-" + Guid.NewGuid().ToString("N"), "report.json");
        try
        {
            ReportWriter.WriteJson(report, temp);
            var bytes = File.ReadAllBytes(temp);
            Assert(bytes.Length > 2 && bytes[0] == (byte)'{' && bytes[1] != 0xEF, "report must be UTF-8 JSON without a BOM");
            using var written = JsonDocument.Parse(bytes);
            Assert(written.RootElement.GetProperty("target").GetProperty("rootProcessId").GetInt32() == 100, "file round-trip must preserve the target");
            Assert(Directory.GetFiles(Path.GetDirectoryName(temp)!).Length == 1, "atomic write must leave no temporary file behind");
        }
        finally
        {
            var directory = Path.GetDirectoryName(temp);
            if (Directory.Exists(directory)) Directory.Delete(directory, recursive: true);
        }
    }

    private static void TestWin32ProcessTable()
    {
        var pid = Process.GetCurrentProcess().Id;
        var snapshot = Win32ProcessTable.CaptureSnapshot();
        Assert(snapshot.TryGetValue(pid, out var self) && self.Name.Length > 0, "current process must appear in the Toolhelp snapshot");
        var tree = Win32ProcessTable.ResolveTree(pid, snapshot);
        Assert(tree.ContainsKey(pid) && tree[pid].ExecutablePath is { Length: > 0 }, "current process executable path must resolve");
        var apps = Win32ProcessTable.GetVisibleApplications();
        if (apps is null) throw new InvalidOperationException("visible application enumeration must not fail");
        var all = Win32ProcessTable.GetAllApplications();
        Assert(all.Any(item => item.ProcessId == pid), "all-process enumeration must include the current process");
        Assert(apps.All(visible => all.Any(item => item.ProcessId == visible.ProcessId && item.WindowTitle == visible.WindowTitle)),
            "all-process enumeration must preserve visible window titles");
        Assert(all.Count >= apps.Count && all.All(item => item.WindowTitle.Length > 0),
            "all-process enumeration must label background processes without dropping visible applications");
    }

    private static void TestRelatedServiceDiscovery()
    {
        var snapshot = new Dictionary<int, RawProcessEntry>
        {
            [100] = new(100, 1, "explorer.exe"),
            [200] = new(200, 100, "proxy-gui.exe"),
            [300] = new(300, 200, "embedded-view.exe"),
            [400] = new(400, 900, "proxy-service.exe"),
            [500] = new(500, 400, "proxy-core.exe"),
            [600] = new(600, 900, "other-service.exe")
        };
        var paths = new Dictionary<int, string>
        {
            [200] = @"D:\Product Folder\proxy-gui.exe",
            [300] = @"D:\Product Folder\embedded-view.exe",
            [400] = @"D:\Product Folder\resources\proxy-service.exe",
            [500] = @"D:\Product Folder\resources\proxy-core.exe",
            [600] = @"D:\Other App\other-service.exe"
        };
        var services = new[]
        {
            new RunningServiceInfo(400, "proxy_service", "Proxy Service"),
            new RunningServiceInfo(600, "other_service", "Other Service")
        };
        var related = RelatedServiceDiscovery.FindRelatedServiceRoots(
            200, snapshot, pid => paths.TryGetValue(pid, out var path) ? path : null, services);
        Assert(related.Count == 1 && related[0].ProcessId == 400 && related[0].ServiceName == "proxy_service",
            "a running service inside the target product directory must be discovered without unrelated services");

        paths[400] = @"C:\Program Files\service.exe";
        paths[200] = @"C:\Program Files\app.exe";
        var denied = RelatedServiceDiscovery.FindRelatedServiceRoots(
            200, snapshot, pid => paths.TryGetValue(pid, out var path) ? path : null,
            [new RunningServiceInfo(400, "generic", "Generic")]);
        Assert(denied.Count == 0, "generic install roots must not be treated as a product directory");
    }

    private static void TestLoopbackListenerOwnerResolver()
    {
        var pid = Process.GetCurrentProcess().Id;
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;
            var owners = LoopbackTcpOwnerResolver.GetListeningProcessIds("127.0.0.1", port);
            Assert(owners.Contains(pid), "a local TCP listener on loopback must resolve to its owning process");
        }
        finally
        {
            listener.Stop();
        }
    }

    private static void TestTcpConnectionBaselineSnapshot()
    {
        var pid = Process.GetCurrentProcess().Id;
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;
            using var client = new TcpClient();
            client.Connect(IPAddress.Loopback, port);
            using var accepted = listener.AcceptTcpClient();
            var snapshot = Win32ProcessTable.CaptureSnapshot();
            var existing = TcpConnectionSnapshot.Capture([pid], snapshot, DateTimeOffset.UtcNow);
            Assert(existing.Any(item => item.ProcessId == pid && item.RemotePort == port &&
                item.IsLoopback && item.State == "ESTABLISHED" && item.DisplayKind == "Existing TCP"),
                "an already established TCP connection must appear in the start baseline snapshot");
            Assert(existing.All(item => item.State != "LISTEN" && item.RemotePort > 0),
                "listening sockets must not be reported as existing connections");
        }
        finally
        {
            listener.Stop();
        }
    }

    private static void TestEtwCounterQuery()
    {
        var ok = EtwSessionCounters.TryQuery("NetProof-Nonexistent-" + Guid.NewGuid().ToString("N"), out var eventsLost,
            out var realTimeLost, out var logLost, out var error);
        Assert(!ok && error.Length > 0 && eventsLost == 0 && realTimeLost == 0 && logLost == 0,
            "querying a missing ETW session must fail cleanly with an error message");
    }

    private static void TestEtwIntegration()
    {
        if (!MonitoringSession.IsProcessElevated)
        {
            Console.WriteLine("SKIP  elevated ETW integration: process is not elevated");
            return;
        }

        var pid = Process.GetCurrentProcess().Id;
        var baselineListener = new TcpListener(IPAddress.Loopback, 0);
        baselineListener.Start();
        var baselinePort = ((IPEndPoint)baselineListener.LocalEndpoint).Port;
        using var baselineClient = new TcpClient();
        baselineClient.Connect(IPAddress.Loopback, baselinePort);
        using var baselineAccepted = baselineListener.AcceptTcpClient();

        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;
            var sawTcpConnect = 0;
            var sawTcpDataSend = 0;
            using var monitor = MonitoringSession.Start(pid, item =>
            {
                if (!item.IsLoopback || item.DestinationPort != port) return;
                if (item.Kind == ObservedEventKind.TcpConnect) Interlocked.Exchange(ref sawTcpConnect, 1);
                else if (item.Kind == ObservedEventKind.TcpDataSent) Interlocked.Exchange(ref sawTcpDataSend, 1);
            });
            Assert(monitor.GetSnapshot().Summary.PreExistingTcpConnections >= 1,
                "a connection established before monitoring starts must be included in the baseline count immediately");
            var deadline = DateTime.UtcNow.AddSeconds(15);
            var payload = new byte[] { 1 };
            // Kernel provider registration is asynchronous, so keep generating loopback traffic
            // until the live session reports both a new connection and data on that connection.
            while (DateTime.UtcNow < deadline &&
                (Volatile.Read(ref sawTcpConnect) == 0 || Volatile.Read(ref sawTcpDataSend) == 0))
            {
                using (var client = new TcpClient())
                {
                    client.Connect(IPAddress.Loopback, port);
                    using var accepted = listener.AcceptTcpClient();
                    using var stream = client.GetStream();
                    stream.Write(payload, 0, payload.Length);
                    stream.Flush();
                    using var udpLoopback = new UdpClient();
                    udpLoopback.Send(payload, payload.Length, new IPEndPoint(IPAddress.Loopback, port));
                    // Allow the real-time ETW buffers to flush before checking or stopping.
                    Thread.Sleep(300);
                }
            }
            monitor.Stop();
            var report = monitor.BuildReport();
            Assert(report.Summary.ParseFailures == 0, "the kernel network decoder must parse live events");
            Assert(report.Monitoring.Error is null, "ETW processing must not report an error");
            Assert(report.Target.RootExecutableSha256 is { Length: 64 }, "the target executable hash must be captured");
            Assert(report.Summary.PreExistingTcpConnections >= 1 &&
                report.ExistingConnections.Any(item => item.ProcessId == pid && item.RemotePort == baselinePort &&
                    item.IsLoopback && item.State == "ESTABLISHED"),
                "a silent connection established before monitoring must be reported in the baseline snapshot");
            var captured = report.Summary.LoopbackEvents >= 2 &&
                report.Events.Any(item => item.Kind == ObservedEventKind.TcpConnect && item.DestinationAddress == "127.0.0.1" && item.DestinationPort == port) &&
                report.Events.Any(item => item.Kind == ObservedEventKind.TcpDataSent && item.DestinationAddress == "127.0.0.1" && item.DestinationPort == port);
            if (!captured)
            {
                Console.WriteLine("DIAGNOSTIC summary=" + JsonSerializer.Serialize(report.Summary, ReportWriter.JsonOptions));
                Console.WriteLine("DIAGNOSTIC eventCount=" + report.Events.Count + " expectedPort=" + port);
                Console.WriteLine($"DIAGNOSTIC callbacks connect={Volatile.Read(ref sawTcpConnect)} dataSend={Volatile.Read(ref sawTcpDataSend)}");
                foreach (var item in report.Events.Take(20))
                    Console.WriteLine($"DIAGNOSTIC event {item.Kind} pid={item.ProcessId} target={item.DisplayTarget} loopback={item.IsLoopback}");
            }
            Assert(captured, "a loopback TCP connection and its data-send event should be captured for the selected process");
        }
        finally
        {
            listener.Stop();
            baselineListener.Stop();
        }
    }
}
