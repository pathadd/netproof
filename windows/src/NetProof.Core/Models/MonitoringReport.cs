using System.Text.Json.Serialization;

namespace NetProof.Core.Models;

public static class VerdictCodes
{
    public const string NoNetworkRequestsObserved = "NO_NETWORK_REQUESTS_OBSERVED";
    public const string NetworkRequestsObserved = "NETWORK_REQUESTS_OBSERVED";
    public const string IncompleteEventsLost = "INCOMPLETE_EVENTS_LOST";
    public const string IncompleteMonitorError = "INCOMPLETE_MONITOR_ERROR";
}

public sealed record ToolInfo
{
    public string Name { get; init; } = "NetProof";
    public string Version { get; init; } = "";
    public string Engine { get; init; } = "";
    public string ReportSchemaVersion { get; init; } = "3.0";
}

public sealed record MonitoringWindow
{
    public required DateTimeOffset StartedAtUtc { get; init; }
    public required DateTimeOffset StoppedAtUtc { get; init; }
    public required long DurationMilliseconds { get; init; }
    public required int EventsLost { get; init; }
    public bool RootExitedBeforeStop { get; init; }
    public string? Error { get; init; }
}

public sealed record TrackedProcessInfo
{
    public required int ProcessId { get; init; }
    public int? ParentProcessId { get; init; }
    public string Name { get; init; } = "";
    public string? ExecutablePath { get; init; }
    public required DateTimeOffset FirstSeenUtc { get; init; }
    public DateTimeOffset? ExitedUtc { get; init; }
    public bool IsRoot { get; init; }
}

public sealed record IncludedRootInfo
{
    public required int ProcessId { get; init; }
    public string ProcessName { get; init; } = "";
    public string? ExecutablePath { get; init; }
    public string Reason { get; init; } = "";
}

public sealed record AdditionalRootRequest
{
    public required int ProcessId { get; init; }
    public string Reason { get; init; } = "";
}

public sealed record ExistingConnectionInfo
{
    public DateTimeOffset TimestampUtc { get; init; }
    public required int ProcessId { get; init; }
    public string ProcessName { get; init; } = "";
    public string Protocol { get; init; } = "TCP";
    public string LocalAddress { get; init; } = "";
    public int LocalPort { get; init; }
    public string RemoteAddress { get; init; } = "";
    public int RemotePort { get; init; }
    public string State { get; init; } = "";
    public bool IsLoopback { get; init; }

    [JsonIgnore]
    public string DisplayKind => "Existing TCP";

    [JsonIgnore]
    public string DisplayTarget
    {
        get
        {
            var address = string.IsNullOrWhiteSpace(RemoteAddress) ? "(unknown address)" : RemoteAddress;
            var endpoint = RemoteAddress.IndexOf(':') >= 0 ? $"[{address}]:{RemotePort}" : $"{address}:{RemotePort}";
            return IsLoopback ? endpoint + " (loopback)" : endpoint;
        }
    }
}

public sealed record TargetProcessInfo
{
    public required int RootProcessId { get; init; }
    public string RootProcessName { get; init; } = "";
    public string? RootExecutablePath { get; init; }
    public string? RootExecutableSha256 { get; init; }
    public required IReadOnlyList<TrackedProcessInfo> Processes { get; init; }
    public IReadOnlyList<IncludedRootInfo> IncludedRoots { get; init; } = [];
}

public sealed record EvidenceSummary
{
    public int OutboundTcpAttempts { get; init; }
    public int OutboundTcpSends { get; init; }
    public int OutboundUdpDatagrams { get; init; }
    public int DnsQueryRequests { get; init; }
    public int LoopbackEvents { get; init; }
    public int LoopbackTcpAttempts { get; init; }
    public int LoopbackTcpSends { get; init; }
    public int LoopbackUdpDatagrams { get; init; }
    public int PreExistingTcpConnections { get; init; }
    public int TotalObservedRequests => OutboundTcpAttempts + OutboundTcpSends + OutboundUdpDatagrams + DnsQueryRequests +
        LoopbackEvents + PreExistingTcpConnections;
    public int DetailedEventsRecorded { get; init; }
    public int DetailedEventsDropped { get; init; }
    public int ParseFailures { get; init; }
    public int EventsLost { get; init; }
    public int UnattributedEventsDropped { get; init; }
}

public sealed record Verdict
{
    public required string Code { get; init; }
    public required string Statement { get; init; }
}

public sealed record MonitoringReport
{
    public int SchemaVersion { get; init; } = 3;
    public required ToolInfo Tool { get; init; }
    public required DateTimeOffset GeneratedAtUtc { get; init; }
    public required MonitoringWindow Monitoring { get; init; }
    public required TargetProcessInfo Target { get; init; }
    public required EvidenceSummary Summary { get; init; }
    public IReadOnlyList<ExistingConnectionInfo> ExistingConnections { get; init; } = [];
    public required IReadOnlyList<ObservedEvent> Events { get; init; }
    public required Verdict Verdict { get; init; }
    public required IReadOnlyList<string> Limitations { get; init; }
}

public sealed record MonitoringSnapshot
{
    public required DateTimeOffset StartedAtUtc { get; init; }
    public DateTimeOffset? StoppedAtUtc { get; init; }
    public required bool IsRunning { get; init; }
    public required int TrackedProcessCount { get; init; }
    public required int ActiveProcessCount { get; init; }
    public required bool RootExited { get; init; }
    public required EvidenceSummary Summary { get; init; }
}
