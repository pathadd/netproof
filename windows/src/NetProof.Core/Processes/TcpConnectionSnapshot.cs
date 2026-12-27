using System.Buffers.Binary;
using System.Net;
using System.Runtime.InteropServices;
using NetProof.Core.Models;

namespace NetProof.Core.Processes;

/// <summary>
/// Captures TCP sockets that already exist when a monitoring session starts. ETW only
/// reports packets and connection state changes; a silent long-lived socket needs this
/// baseline snapshot so it is not mistaken for no network presence at all.
/// </summary>
public static class TcpConnectionSnapshot
{
    private const int AfInet = 2;
    private const int AfInet6 = 23;
    private const int TcpTableOwnerPidAll = 5;
    private const uint NoError = 0;
    private const uint ErrorInsufficientBuffer = 122;
    private const uint StateListen = 2;
    private const uint StateDeleteTcb = 12;

    public static IReadOnlyList<ExistingConnectionInfo> Capture(
        IReadOnlyCollection<int> processIds,
        IReadOnlyDictionary<int, RawProcessEntry> processSnapshot,
        DateTimeOffset observedAtUtc) =>
        Capture(processIds, processSnapshot, observedAtUtc, out _);

    public static IReadOnlyList<ExistingConnectionInfo> Capture(
        IReadOnlyCollection<int> processIds,
        IReadOnlyDictionary<int, RawProcessEntry> processSnapshot,
        DateTimeOffset observedAtUtc,
        out string? error)
    {
        error = null;
        if (processIds is null || processIds.Count == 0) return Array.Empty<ExistingConnectionInfo>();
        var tracked = new HashSet<int>(processIds);
        var result = new List<ExistingConnectionInfo>();
        var ipv4Error = ReadTable(AfInet, isIpv6: false, tracked, processSnapshot, observedAtUtc, result);
        var ipv6Error = ReadTable(AfInet6, isIpv6: true, tracked, processSnapshot, observedAtUtc, result);
        var errors = new[] { ipv4Error, ipv6Error }.Where(item => !string.IsNullOrWhiteSpace(item)).ToArray();
        if (errors.Length > 0) error = string.Join("; ", errors);
        return result
            .OrderBy(item => item.ProcessId)
            .ThenBy(item => item.RemoteAddress, StringComparer.OrdinalIgnoreCase)
            .ThenBy(item => item.RemotePort)
            .ThenBy(item => item.LocalPort)
            .ToArray();
    }

    private static string? ReadTable(
        int addressFamily,
        bool isIpv6,
        HashSet<int> tracked,
        IReadOnlyDictionary<int, RawProcessEntry> processSnapshot,
        DateTimeOffset observedAtUtc,
        List<ExistingConnectionInfo> result)
    {
        var bufferSize = 0;
        var status = GetExtendedTcpTable(IntPtr.Zero, ref bufferSize, true, addressFamily, TcpTableOwnerPidAll, 0);
        if (status != ErrorInsufficientBuffer || bufferSize <= 0) bufferSize = 64 * 1024;
        var buffer = Marshal.AllocHGlobal(bufferSize);
        try
        {
            status = GetExtendedTcpTable(buffer, ref bufferSize, true, addressFamily, TcpTableOwnerPidAll, 0);
            if (status != NoError) return $"GetExtendedTcpTable({addressFamily}) failed with status {status}";
            var count = Marshal.ReadInt32(buffer);
            if (count <= 0) return null;
            if (!isIpv6)
            {
                var stride = Marshal.SizeOf<MibTcpRowOwnerPid>();
                for (var i = 0; i < count; i++)
                {
                    var row = Marshal.PtrToStructure<MibTcpRowOwnerPid>(IntPtr.Add(buffer, 4 + i * stride));
                    var pid = unchecked((int)row.OwningPid);
                    if (!tracked.Contains(pid) || row.State == StateListen || row.State == StateDeleteTcb) continue;
                    var localPort = NetworkPortToHost(row.LocalPort);
                    var remotePort = NetworkPortToHost(row.RemotePort);
                    if (remotePort <= 0) continue;
                    var local = Normalize(new IPAddress((long)row.LocalAddr));
                    var remote = Normalize(new IPAddress((long)row.RemoteAddr));
                    result.Add(CreateInfo(pid, processSnapshot, observedAtUtc, local, localPort, remote, remotePort, row.State));
                }
            }
            else
            {
                var stride = Marshal.SizeOf<MibTcp6RowOwnerPid>();
                for (var i = 0; i < count; i++)
                {
                    var row = Marshal.PtrToStructure<MibTcp6RowOwnerPid>(IntPtr.Add(buffer, 4 + i * stride));
                    var pid = unchecked((int)row.OwningPid);
                    if (!tracked.Contains(pid) || row.State == StateListen || row.State == StateDeleteTcb) continue;
                    var localPort = NetworkPortToHost(row.LocalPort);
                    var remotePort = NetworkPortToHost(row.RemotePort);
                    if (remotePort <= 0) continue;
                    var local = Normalize(new IPAddress(row.LocalAddr));
                    var remote = Normalize(new IPAddress(row.RemoteAddr));
                    result.Add(CreateInfo(pid, processSnapshot, observedAtUtc, local, localPort, remote, remotePort, row.State));
                }
            }
            return null;
        }
        catch (ArgumentException)
        {
            // A malformed native row must not fail the whole monitoring session.
            return $"GetExtendedTcpTable({addressFamily}) returned a malformed row";
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static ExistingConnectionInfo CreateInfo(
        int pid,
        IReadOnlyDictionary<int, RawProcessEntry> processSnapshot,
        DateTimeOffset observedAtUtc,
        IPAddress local,
        int localPort,
        IPAddress remote,
        int remotePort,
        uint state)
    {
        var processName = processSnapshot.TryGetValue(pid, out var process) ? process.Name : $"PID {pid}";
        return new ExistingConnectionInfo
        {
            TimestampUtc = observedAtUtc,
            ProcessId = pid,
            ProcessName = processName,
            LocalAddress = local.ToString(),
            LocalPort = localPort,
            RemoteAddress = remote.ToString(),
            RemotePort = remotePort,
            State = StateName(state),
            IsLoopback = IPAddress.IsLoopback(remote)
        };
    }

    private static IPAddress Normalize(IPAddress address) =>
        address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;

    private static int NetworkPortToHost(uint rawPort) =>
        BinaryPrimitives.ReverseEndianness((ushort)(rawPort & 0xFFFF));

    private static string StateName(uint state) => state switch
    {
        3 => "SYN_SENT",
        4 => "SYN_RCVD",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        _ => "STATE_" + state
    };

    [StructLayout(LayoutKind.Sequential)]
    private struct MibTcpRowOwnerPid
    {
        public uint State;
        public uint LocalAddr;
        public uint LocalPort;
        public uint RemoteAddr;
        public uint RemotePort;
        public uint OwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MibTcp6RowOwnerPid
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] LocalAddr;
        public uint LocalScopeId;
        public uint LocalPort;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] RemoteAddr;
        public uint RemoteScopeId;
        public uint RemotePort;
        public uint State;
        public uint OwningPid;
    }

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(
        IntPtr tcpTable,
        ref int size,
        [MarshalAs(UnmanagedType.Bool)] bool sort,
        int addressFamily,
        int tableClass,
        uint reserved);
}
