using System.Buffers.Binary;
using System.Net;
using System.Runtime.InteropServices;

namespace NetProof.Core.Processes;

/// <summary>
/// Resolves the process that owns a local TCP listening socket for a loopback
/// destination observed in the audited tree. This lets NetProof follow an application
/// that delegates its network egress to a local proxy on another port/process.
/// </summary>
public static class LoopbackTcpOwnerResolver
{
    private const int AfInet = 2;
    private const int AfInet6 = 23;
    private const int TcpTableOwnerPidListener = 3;
    private const uint NoError = 0;
    private const uint ErrorInsufficientBuffer = 122;

    public static IReadOnlyList<int> GetListeningProcessIds(string destinationAddress, int destinationPort)
    {
        if (string.IsNullOrWhiteSpace(destinationAddress) || destinationPort <= 0 || destinationPort > 65535)
            return Array.Empty<int>();

        var isIpv6 = destinationAddress!.IndexOf(':') >= 0;
        var addressFamily = isIpv6 ? AfInet6 : AfInet;
        var bufferSize = 0;
        var result = GetExtendedTcpTable(IntPtr.Zero, ref bufferSize, true, addressFamily, TcpTableOwnerPidListener, 0);
        if (result != ErrorInsufficientBuffer || bufferSize <= 0) bufferSize = 64 * 1024;
        var buffer = Marshal.AllocHGlobal(bufferSize);
        try
        {
            result = GetExtendedTcpTable(buffer, ref bufferSize, true, addressFamily, TcpTableOwnerPidListener, 0);
            if (result != NoError) return Array.Empty<int>();

            var count = Marshal.ReadInt32(buffer);
            if (count <= 0) return Array.Empty<int>();
            var owners = new List<int>();
            if (!isIpv6)
            {
                var stride = Marshal.SizeOf<MibTcpRowOwnerPid>();
                for (var i = 0; i < count; i++)
                {
                    var row = Marshal.PtrToStructure<MibTcpRowOwnerPid>(IntPtr.Add(buffer, 4 + i * stride));
                    if (NetworkPortToHost(row.LocalPort) != destinationPort) continue;
                    if (!CanAcceptLoopback(new IPAddress((long)row.LocalAddr))) continue;
                    AddOwner(owners, row.OwningPid);
                }
            }
            else
            {
                var stride = Marshal.SizeOf<MibTcp6RowOwnerPid>();
                for (var i = 0; i < count; i++)
                {
                    var row = Marshal.PtrToStructure<MibTcp6RowOwnerPid>(IntPtr.Add(buffer, 4 + i * stride));
                    if (NetworkPortToHost(row.LocalPort) != destinationPort) continue;
                    if (!CanAcceptLoopback(Normalize(new IPAddress(row.LocalAddr)))) continue;
                    AddOwner(owners, row.OwningPid);
                }
            }
            return owners;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static IPAddress Normalize(IPAddress address) =>
        address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;

    private static bool CanAcceptLoopback(IPAddress localAddress)
    {
        var address = Normalize(localAddress);
        return IPAddress.IsLoopback(address) ||
            (address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && address.Equals(IPAddress.Any)) ||
            (address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 && address.Equals(IPAddress.IPv6Any));
    }

    private static void AddOwner(List<int> owners, uint rawPid)
    {
        var pid = unchecked((int)rawPid);
        if (pid > 0 && !owners.Contains(pid)) owners.Add(pid);
    }

    private static int NetworkPortToHost(uint rawPort) =>
        BinaryPrimitives.ReverseEndianness((ushort)(rawPort & 0xFFFF));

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
