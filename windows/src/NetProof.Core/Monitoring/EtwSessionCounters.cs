using System.Runtime.InteropServices;

namespace NetProof.Core.Monitoring;

/// <summary>
/// Queries final-ish kernel loss counters from an active ETW session. TraceEvent's
/// EventsLost property only reads EVENTS_LOST and performs a query that can fail after
/// stopping, so the session statistics are read natively while the session is still alive.
/// </summary>
public static class EtwSessionCounters
{
    private const uint EventTraceControlQuery = 0;

    [StructLayout(LayoutKind.Sequential)]
    private struct WnodeHeader
    {
        public uint BufferSize;
        public uint ProviderId;
        public ulong HistoricalContext;
        public ulong TimeStamp;
        public Guid Guid;
        public uint ClientContext;
        public uint Flags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct EventTraceProperties
    {
        public WnodeHeader Wnode;
        public uint BufferSize;
        public uint MinimumBuffers;
        public uint MaximumBuffers;
        public uint MaximumFileSize;
        public uint LogFileMode;
        public uint FlushTimer;
        public uint EnableFlags;
        public int AgeLimit;
        public uint NumberOfBuffers;
        public uint FreeBuffers;
        public uint EventsLost;
        public uint BuffersWritten;
        public uint LogBuffersLost;
        public uint RealTimeBuffersLost;
        public IntPtr LoggerThreadId;
        public uint LogFileNameOffset;
        public uint LoggerNameOffset;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint ControlTraceW(ulong traceHandle, string? instanceName, IntPtr properties, uint controlCode);

    public static bool TryQuery(string sessionName, out int eventsLost, out int realTimeBuffersLost,
        out int logBuffersLost, out string error)
    {
        eventsLost = 0;
        realTimeBuffersLost = 0;
        logBuffersLost = 0;
        error = "";
        if (string.IsNullOrWhiteSpace(sessionName))
        {
            error = "The ETW session name is empty.";
            return false;
        }

        var size = Marshal.SizeOf<EventTraceProperties>() + 4096;
        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            for (var i = 0; i < size; i++) Marshal.WriteByte(buffer, i, 0);
            Marshal.WriteInt32(buffer, 0, size);
            var status = ControlTraceW(0, sessionName, buffer, EventTraceControlQuery);
            if (status != 0)
            {
                error = $"ControlTrace(QUERY) failed with Win32 status {status}.";
                return false;
            }
            var properties = Marshal.PtrToStructure<EventTraceProperties>(buffer);
            eventsLost = ClampToInt(properties.EventsLost);
            realTimeBuffersLost = ClampToInt(properties.RealTimeBuffersLost);
            logBuffersLost = ClampToInt(properties.LogBuffersLost);
            return true;
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or SEHException)
        {
            error = ex.Message;
            return false;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static int ClampToInt(uint value) => value > int.MaxValue ? int.MaxValue : unchecked((int)value);
}
