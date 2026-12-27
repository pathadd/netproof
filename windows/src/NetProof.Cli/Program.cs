using System.Globalization;
using NetProof.Core.Models;
using NetProof.Core.Monitoring;
using NetProof.Core.Processes;
using NetProof.Core.Reporting;

namespace NetProof.Cli;

internal static class Program
{
    private static int Main(string[] args)
    {
        Console.OutputEncoding = System.Text.Encoding.UTF8;
        try
        {
            if (args.Length == 0 || IsHelp(args[0]))
            {
                PrintUsage();
                return 0;
            }
            if (args[0] is "--version" or "version")
            {
                var version = typeof(Program).Assembly.GetName().Version;
                Console.WriteLine("NetProof " + (version is null ? "0.0.0" : version.ToString(3)));
                return 0;
            }
            if (args[0] == "list") return ListCommand(args.Skip(1).ToArray());
            if (args[0] == "monitor") return MonitorCommand(args.Skip(1).ToArray());
            Console.Error.WriteLine($"Unknown command: {args[0]}");
            PrintUsage();
            return 2;
        }
        catch (MonitoringPrivilegeException ex)
        {
            Console.Error.WriteLine("ERROR: " + ex.Message);
            Console.Error.WriteLine("Run this command from an elevated (administrator) terminal.");
            return 2;
        }
        catch (Exception ex) when (ex is ArgumentException or ProcessNotFoundException or InvalidOperationException or IOException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine("ERROR: " + ex.Message);
            return 1;
        }
    }

    private static bool IsHelp(string value) => value is "--help" or "-h" or "help";

    private static void PrintUsage()
    {
        Console.WriteLine("""
            NetProof - independent local process network auditor

            USAGE
              netproof-cli list [--all]
              netproof-cli monitor --pid <pid> [--duration <seconds>] [--output <file.json>] [--no-linked-services]
              netproof-cli --version

            COMMANDS
              list       Show visible application windows with their process tree root PID.
                         Use --all to show every running process with its parent PID.
              monitor    Observe outbound TCP connection attempts, TCP data sends, outbound
                         UDP datagrams, and DNS query requests for the selected process and
                         its descendants. A running Windows service installed in the same
                         product folder and observed loopback TCP forwarders are included
                         automatically unless --no-linked-services is specified; included
                         roots are recorded in the report. TCP connections already present
                         at monitoring start are recorded as baseline connections.
                         Requires an elevated process for Windows ETW. Without --duration,
                         monitoring continues until Ctrl+C.
            """);
    }

    private static int ListCommand(string[] args)
    {
        var all = args.Contains("--all", StringComparer.OrdinalIgnoreCase);
        if (!all)
        {
            var apps = Win32ProcessTable.GetVisibleApplications();
            Console.WriteLine($"{"PID",8}  {"PROCESS",-28}  WINDOW");
            foreach (var app in apps)
            {
                var marker = app.IsForegroundWindow ? "*" : " ";
                Console.WriteLine($"{marker}{app.ProcessId,7}  {Fit(app.ProcessName, 28)}  {app.WindowTitle}");
            }
            Console.WriteLine();
            Console.WriteLine("Select the PID of the application whose process tree you want to monitor.");
            return 0;
        }

        var snapshot = Win32ProcessTable.CaptureSnapshot();
        Console.WriteLine($"{"PID",8}  {"PPID",8}  PROCESS");
        foreach (var process in snapshot.Values.OrderBy(item => item.Name, StringComparer.OrdinalIgnoreCase).ThenBy(item => item.ProcessId))
            Console.WriteLine($"{process.ProcessId,8}  {process.ParentProcessId,8}  {process.Name}");
        return 0;
    }

    private static int MonitorCommand(string[] args)
    {
        int? pid = null;
        double? durationSeconds = null;
        string? output = null;
        var noLinkedServices = false;
        for (var i = 0; i < args.Length; i++)
        {
            var option = args[i];
            if (option == "--no-linked-services")
            {
                noLinkedServices = true;
            }
            else if (option == "--pid" && i + 1 < args.Length)
            {
                if (!int.TryParse(args[++i], NumberStyles.None, CultureInfo.InvariantCulture, out var parsed) || parsed <= 0)
                    throw new ArgumentException("--pid must be a positive integer.");
                pid = parsed;
            }
            else if (option == "--duration" && i + 1 < args.Length)
            {
                if (!double.TryParse(args[++i], NumberStyles.Float, CultureInfo.InvariantCulture, out var seconds) ||
                    double.IsNaN(seconds) || double.IsInfinity(seconds) || seconds <= 0 || seconds > 86400)
                    throw new ArgumentException("--duration must be a number of seconds between 0 and 86400.");
                durationSeconds = seconds;
            }
            else if (option == "--output" && i + 1 < args.Length)
            {
                output = args[++i];
            }
            else
            {
                throw new ArgumentException("Invalid or incomplete option: " + option);
            }
        }
        if (pid is null) throw new ArgumentException("--pid is required. Run 'netproof-cli list' to find a process.");

        IReadOnlyList<AdditionalRootRequest> additionalRoots = Array.Empty<AdditionalRootRequest>();
        if (!noLinkedServices)
        {
            var snapshot = Win32ProcessTable.CaptureSnapshot();
            additionalRoots = RelatedServiceDiscovery.FindRelatedServiceRoots(pid.Value, snapshot)
                .Select(item => new AdditionalRootRequest
                {
                    ProcessId = item.ProcessId,
                    Reason = $"Linked Windows service '{item.DisplayName}' ({item.ServiceName}) runs from the same product directory as the selected application."
                })
                .ToArray();
        }
        using var stopSignal = new ManualResetEventSlim(false);
        using var monitor = MonitoringSession.Start(
            pid.Value,
            item => Console.WriteLine($"[{item.TimestampUtc:O}] {item.Kind,-11} pid={item.ProcessId} {item.ProcessName} {item.DisplayTarget}" +
                (item.IsLoopback ? " (loopback)" : "")),
            message =>
            {
                Console.Error.WriteLine("Monitoring fault: " + message);
                stopSignal.Set();
            },
            additionalRoots,
            !noLinkedServices);
        foreach (var included in monitor.IncludedRoots)
            Console.WriteLine($"Included linked root: {included.ProcessName} (PID {included.ProcessId}) - {included.Reason}");
        var existingConnections = monitor.ExistingConnections;
        if (existingConnections.Count > 0)
        {
            Console.WriteLine($"Pre-existing TCP connections at monitoring start: {existingConnections.Count}");
            foreach (var conn in existingConnections)
                Console.WriteLine($"  pid={conn.ProcessId} {conn.ProcessName} {conn.LocalAddress}:{conn.LocalPort} -> {conn.DisplayTarget} [{conn.State}]");
        }
        ConsoleCancelEventHandler cancelHandler = (_, eventArgs) =>
        {
            eventArgs.Cancel = true;
            stopSignal.Set();
        };
        Console.CancelKeyPress += cancelHandler;
        try
        {
            if (durationSeconds is { } seconds)
            {
                Console.WriteLine($"Monitoring process tree rooted at PID {pid.Value} for {seconds.ToString("0.###", CultureInfo.InvariantCulture)} second(s).");
                stopSignal.Wait(TimeSpan.FromSeconds(seconds));
            }
            else
            {
                Console.WriteLine($"Monitoring process tree rooted at PID {pid.Value}. Press Ctrl+C to stop.");
                stopSignal.Wait();
            }
        }
        finally
        {
            Console.CancelKeyPress -= cancelHandler;
        }

        var report = monitor.StopAndBuildReport();
        output ??= $"netproof-report-pid{pid.Value}-{report.GeneratedAtUtc:yyyyMMdd-HHmmss}.json";
        ReportWriter.WriteJson(report, output);

        Console.WriteLine();
        Console.WriteLine($"Verdict: {report.Verdict.Code}");
        Console.WriteLine(report.Verdict.Statement);
        Console.WriteLine($"Outbound TCP attempts: {report.Summary.OutboundTcpAttempts}");
        Console.WriteLine($"Outbound TCP data-send events: {report.Summary.OutboundTcpSends}");
        Console.WriteLine($"Outbound UDP datagrams: {report.Summary.OutboundUdpDatagrams}");
        Console.WriteLine($"DNS query requests: {report.Summary.DnsQueryRequests}");
        Console.WriteLine($"Loopback events: {report.Summary.LoopbackEvents}");
        Console.WriteLine($"Pre-existing TCP connections at start: {report.Summary.PreExistingTcpConnections}");
        Console.WriteLine($"Events lost: {report.Summary.EventsLost}");
        Console.WriteLine($"Unattributed events dropped: {report.Summary.UnattributedEventsDropped}");
        Console.WriteLine($"Parse failures: {report.Summary.ParseFailures}");
        Console.WriteLine($"Tracked processes: {report.Target.Processes.Count}");
        Console.WriteLine($"Report: {Path.GetFullPath(output)}");
        return 0;
    }

    private static string Fit(string value, int width) =>
        value.Length <= width ? value.PadRight(width) : value.Substring(0, width - 1) + "~";
}
