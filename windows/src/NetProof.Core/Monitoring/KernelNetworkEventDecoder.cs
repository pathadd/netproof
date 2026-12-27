using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using NetProof.Core.Models;

namespace NetProof.Core.Monitoring;

/// <summary>
/// Decodes the payload contract of Microsoft-Windows-Kernel-Network events 10/26 (IPv4/IPv6 TCP data sent),
/// 12/28 (IPv4/IPv6 TCP connect), and 42/58 (IPv4/IPv6 UDP send). Kept free of TraceEvent
/// types so it can be covered by normal unit tests.
/// </summary>
public static class KernelNetworkEventDecoder
{
    public const int TcpDataSentIpv4EventId = 10;
    public const int TcpDataSentIpv6EventId = 26;
    public const int TcpConnectIpv4EventId = 12;
    public const int TcpConnectIpv6EventId = 28;
    public const int UdpSendIpv4EventId = 42;
    public const int UdpSendIpv6EventId = 58;

    public static bool IsRelevantEventId(int eventId) =>
        eventId is TcpDataSentIpv4EventId or TcpDataSentIpv6EventId or TcpConnectIpv4EventId or TcpConnectIpv6EventId or UdpSendIpv4EventId or UdpSendIpv6EventId;

    public static bool TryDecode(
        int eventId,
        uint processId,
        object? destinationAddress,
        object? destinationPort,
        object? sourcePort,
        object? payloadSize,
        string processName,
        DateTimeOffset timestampUtc,
        out ObservedEvent? result)
    {
        result = null;
        if (!IsRelevantEventId(eventId) || processId == 0) return false;

        var ipv6 = eventId is TcpDataSentIpv6EventId or TcpConnectIpv6EventId or UdpSendIpv6EventId;
        var carriesSize = eventId is TcpDataSentIpv4EventId or TcpDataSentIpv6EventId or UdpSendIpv4EventId or UdpSendIpv6EventId;
        IPAddress? address;
        if (ipv6)
        {
            if (destinationAddress is not byte[] { Length: 16 } bytes) return false;
            address = new IPAddress(bytes);
        }
        else
        {
            if (!TryToUInt32(destinationAddress, out var word)) return false;
            var bytes = new byte[4];
            // Kernel network events carry in_addr in network byte order. On Windows' little-endian
            // ABI the manifest UInt32 value therefore has the address bytes in host-order positions.
            BinaryPrimitives.WriteUInt32LittleEndian(bytes, word);
            address = new IPAddress(bytes);
        }

        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        if (!TryToPort(destinationPort, out var destinationPortValue)) return false;
        if (!TryToPort(sourcePort, out var sourcePortValue)) return false;

        int? size = null;
        if (carriesSize && TryToUInt32(payloadSize, out var bytesSent))
            size = bytesSent > int.MaxValue ? int.MaxValue : unchecked((int)bytesSent);

        var kind = eventId is UdpSendIpv4EventId or UdpSendIpv6EventId
            ? ObservedEventKind.UdpDatagram
            : eventId is TcpDataSentIpv4EventId or TcpDataSentIpv6EventId
                ? ObservedEventKind.TcpDataSent
                : ObservedEventKind.TcpConnect;
        var isIpv4 = address.AddressFamily == AddressFamily.InterNetwork;
        result = new ObservedEvent
        {
            TimestampUtc = timestampUtc,
            Kind = kind,
            ProcessId = unchecked((int)processId),
            ProcessName = processName,
            DestinationAddress = address.ToString(),
            DestinationPort = destinationPortValue,
            SourcePort = sourcePortValue,
            IpVersion = isIpv4 ? "IPv4" : "IPv6",
            PayloadBytes = size,
            IsLoopback = IPAddress.IsLoopback(address)
        };
        return true;
    }

    public static bool TryToUInt32(object? value, out uint result)
    {
        switch (value)
        {
            case uint u: result = u; return true;
            case int i: result = unchecked((uint)i); return true;
            case ushort us: result = us; return true;
            case short s: result = unchecked((uint)(ushort)s); return true;
            case ulong ul when ul <= uint.MaxValue: result = (uint)ul; return true;
            case long l when l is >= 0 and <= uint.MaxValue: result = (uint)l; return true;
            case byte[] { Length: 4 } bytes: result = BinaryPrimitives.ReadUInt32LittleEndian(bytes); return true;
            default: result = 0; return false;
        }
    }

    private static bool TryToPort(object? value, out int port)
    {
        port = 0;
        if (!TryToUInt32(value, out var raw) || raw > ushort.MaxValue) return false;
        // The provider metadata marks dport/sport as TDH_OUTTYPE_PORT: the raw 16-bit
        // payload is in network byte order and must be swapped on little-endian Windows.
        port = BinaryPrimitives.ReverseEndianness((ushort)raw);
        return true;
    }
}
