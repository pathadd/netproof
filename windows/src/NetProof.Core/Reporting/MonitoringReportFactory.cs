using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using NetProof.Core.Models;

namespace NetProof.Core.Reporting;

public static class MonitoringReportFactory
{
    public const string EngineDescription =
        "Windows ETW: Microsoft-Windows-Kernel-Network, Microsoft-Windows-DNS-Client, and NT Kernel Process events";

    public static readonly IReadOnlyList<string> Limitations =
    [
        "The report covers the selected root process, its descendants, and any additional background roots listed in target.includedRoots during the recorded monitoring window. External TCP/UDP/DNS/loopback activity from descendant child processes is included; only application-internal IPC is outside the network scope.",
        "A process can delegate network activity to a pre-existing service or helper outside the audited scope. Activity by processes not listed in target.processes is not attributed; inspect target.includedRoots and include the relevant service when it is the networking component being audited.",
        "Loopback TCP connections to a local port owned by another process are followed automatically when observed, up to eight dynamically discovered forwarder roots per session. UDP loopback forwarders, named pipes, ALPC/COM/RPC, ICMP/raw IP, and endpoints that cannot be resolved to a single listening process are not followed.",
        "TCP connections already established when monitoring starts are recorded as a baseline in existingConnections and preExistingTcpConnections. They may have been created before the monitoring window; UDP has no equivalent established-connection baseline.",
        "The auditor records outbound TCP connection attempts, outbound TCP data sends on established connections, outbound UDP datagrams, and DNS query requests reported by Windows ETW. It does not inspect packet payload contents.",
        "Successful coverage depends on Windows ETW delivering events without loss. When events are lost or decoding fails, the verdict is marked incomplete.",
        "Results are evidence for the recorded interval, not a warranty about activity outside that interval."
    ];

    public static MonitoringReport Create(
        DateTimeOffset startedAtUtc,
        DateTimeOffset stoppedAtUtc,
        TargetProcessInfo target,
        EvidenceSummary summary,
        IReadOnlyList<ObservedEvent> events,
        string? monitorError,
        DateTimeOffset? generatedAtUtc = null,
        IReadOnlyList<ExistingConnectionInfo>? existingConnections = null)
    {
        if (target is null) throw new ArgumentNullException(nameof(target));
        if (summary is null) throw new ArgumentNullException(nameof(summary));
        if (events is null) throw new ArgumentNullException(nameof(events));
        if (stoppedAtUtc < startedAtUtc) stoppedAtUtc = startedAtUtc;

        var version = typeof(MonitoringReportFactory).Assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        if (string.IsNullOrWhiteSpace(version))
            version = typeof(MonitoringReportFactory).Assembly.GetName().Version?.ToString(3) ?? "0.1.0";
        var plusIndex = version!.IndexOf('+');
        if (plusIndex >= 0) version = version.Substring(0, plusIndex);

        return new MonitoringReport
        {
            Tool = new ToolInfo
            {
                Name = "NetProof",
                Version = version,
                Engine = EngineDescription
            },
            GeneratedAtUtc = generatedAtUtc ?? DateTimeOffset.UtcNow,
            Monitoring = new MonitoringWindow
            {
                StartedAtUtc = startedAtUtc,
                StoppedAtUtc = stoppedAtUtc,
                DurationMilliseconds = (long)Math.Round((stoppedAtUtc - startedAtUtc).TotalMilliseconds),
                EventsLost = summary.EventsLost,
                RootExitedBeforeStop = target.Processes.Any(item => item.IsRoot && item.ExitedUtc is not null),
                Error = string.IsNullOrWhiteSpace(monitorError) ? null : monitorError!.Trim()
            },
            Target = target,
            Summary = summary,
            ExistingConnections = existingConnections ?? [],
            Events = events,
            Verdict = VerdictEvaluator.Evaluate(summary, monitorError),
            Limitations = Limitations
        };
    }
}

public static class ReportWriter
{
    public static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.CamelCase) }
    };

    public static string Serialize(MonitoringReport report)
    {
        if (report is null) throw new ArgumentNullException(nameof(report));
        return JsonSerializer.Serialize(report, JsonOptions);
    }

    public static void WriteJson(MonitoringReport report, string path)
    {
        if (report is null) throw new ArgumentNullException(nameof(report));
        if (string.IsNullOrWhiteSpace(path)) throw new ArgumentException("Report path is required.", nameof(path));

        var fullPath = Path.GetFullPath(path);
        var directory = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);

        var tempPath = fullPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            var json = Serialize(report);
            using (var stream = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            using (var writer = new StreamWriter(stream, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false)))
            {
                writer.Write(json);
                writer.Flush();
                stream.Flush(flushToDisk: true);
            }
            if (File.Exists(fullPath)) File.Replace(tempPath, fullPath, null);
            else File.Move(tempPath, fullPath);
        }
        finally
        {
            if (File.Exists(tempPath)) File.Delete(tempPath);
        }
    }
}
