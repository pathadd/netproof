using NetProof.Core.Models;

namespace NetProof.Core.Reporting;

public static class VerdictEvaluator
{
    public static Verdict Evaluate(EvidenceSummary summary, string? monitorError)
    {
        if (summary is null) throw new ArgumentNullException(nameof(summary));

        if (!string.IsNullOrWhiteSpace(monitorError) || summary.ParseFailures > 0)
        {
            var details = !string.IsNullOrWhiteSpace(monitorError)
                ? $" Monitoring error: {monitorError!.Trim()}"
                : $" {summary.ParseFailures} matching kernel event(s) could not be decoded.";
            return new Verdict
            {
                Code = VerdictCodes.IncompleteMonitorError,
                Statement = "The monitoring session was incomplete, so a zero-request conclusion cannot be established." + details
            };
        }

        if (summary.EventsLost > 0 || summary.UnattributedEventsDropped > 0)
        {
            return new Verdict
            {
                Code = VerdictCodes.IncompleteEventsLost,
                Statement = $"Coverage is incomplete: {summary.EventsLost} ETW event(s) were reported lost and " +
                    $"{summary.UnattributedEventsDropped} pending event(s) could not be attributed. " +
                    "A zero-request conclusion cannot be established; repeat the monitoring session."
            };
        }

        if (summary.TotalObservedRequests > 0)
        {
            var loopbackDetail = summary.LoopbackEvents > 0
                ? $", and {summary.LoopbackEvents} loopback event(s) ({summary.LoopbackTcpAttempts} TCP connect, " +
                  $"{summary.LoopbackTcpSends} TCP data send, {summary.LoopbackUdpDatagrams} UDP)"
                : "";
            var baselineDetail = summary.PreExistingTcpConnections > 0
                ? $" {summary.PreExistingTcpConnections} pre-existing TCP connection(s) were already present in the audited scope at monitoring start."
                : "";
            return new Verdict
            {
                Code = VerdictCodes.NetworkRequestsObserved,
                Statement = $"Observed {summary.OutboundTcpAttempts} outbound TCP connection attempt(s), " +
                    $"{summary.OutboundTcpSends} outbound TCP data-send event(s), " +
                    $"{summary.OutboundUdpDatagrams} outbound UDP datagram(s), {summary.DnsQueryRequests} DNS query request(s)" +
                    loopbackDetail + " attributed to the audited scope during this monitoring window." + baselineDetail +
                    " All observed connections, including loopback activity, are reported as activity; loopback traffic can indicate " +
                    "local IPC or delegation to a local proxy or service."
            };
        }

        return new Verdict
        {
            Code = VerdictCodes.NoNetworkRequestsObserved,
            Statement = "No outbound TCP connection attempts, outbound TCP data-send events, outbound UDP datagrams, DNS query requests, " +
                "loopback events, or pre-existing TCP connections were observed for the audited scope during this monitoring window. " +
                "Network activity delegated to a separate service or process outside the processes listed in the report is outside this result's scope."
        };
    }
}
