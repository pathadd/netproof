using System.Text.Json.Serialization;

namespace NetProof.Core.Models;

public enum ObservedEventKind
{
    TcpConnect,
    TcpDataSent,
    UdpDatagram,
    DnsQuery
}

public sealed record ObservedEvent
{
    public required DateTimeOffset TimestampUtc { get; init; }
    public required ObservedEventKind Kind { get; init; }
    public required int ProcessId { get; init; }
    public string ProcessName { get; init; } = "";
    public string? DestinationAddress { get; init; }
    public int? DestinationPort { get; init; }
    public int? SourcePort { get; init; }
    public string? IpVersion { get; init; }
    public string? DomainName { get; init; }
    public int? DnsQueryType { get; init; }
    public int? PayloadBytes { get; init; }
    public bool IsLoopback { get; init; }

    [JsonIgnore]
    public string DisplayKind => Kind switch
    {
        ObservedEventKind.TcpConnect => "TCP connect",
        ObservedEventKind.TcpDataSent => "TCP data send",
        ObservedEventKind.UdpDatagram => "UDP send",
        ObservedEventKind.DnsQuery => "DNS query",
        _ => Kind.ToString()
    };

    [JsonIgnore]
    public string DisplayTarget => Kind == ObservedEventKind.DnsQuery
        ? FormatDnsTarget()
        : FormatEndpoint();

    private string FormatDnsTarget()
    {
        var name = string.IsNullOrWhiteSpace(DomainName) ? "(unknown name)" : DomainName!;
        return DnsQueryType is null ? name : $"{name} (type {DnsQueryType})";
    }

    private string FormatEndpoint()
    {
        var address = DestinationAddress ?? "(unknown address)";
        if (DestinationPort is null) return address;
        return IpVersion == "IPv6" ? $"[{address}]:{DestinationPort}" : $"{address}:{DestinationPort}";
    }
}
