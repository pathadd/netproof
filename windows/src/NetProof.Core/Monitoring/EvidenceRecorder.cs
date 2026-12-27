using NetProof.Core.Models;

namespace NetProof.Core.Monitoring;

/// <summary>
/// Bounded, thread-safe evidence collector. Totals always include every event; only the
/// detail list is capped so a noisy process cannot exhaust memory during a long session.
/// </summary>
public sealed class EvidenceRecorder
{
    private readonly object _gate = new();
    private readonly List<ObservedEvent> _events = [];
    private readonly int _maxDetailedEvents;
    private int _outboundTcp;
    private int _outboundTcpSends;
    private int _outboundUdp;
    private int _dnsQueries;
    private int _loopbackEvents;
    private int _loopbackTcpAttempts;
    private int _loopbackTcpSends;
    private int _loopbackUdp;
    private int _droppedDetailed;
    private int _parseFailures;
    private int _unattributedDropped;

    public EvidenceRecorder(int maxDetailedEvents = 10_000)
    {
        if (maxDetailedEvents < 0) throw new ArgumentOutOfRangeException(nameof(maxDetailedEvents));
        _maxDetailedEvents = maxDetailedEvents;
    }

    /// <summary>Records an event and returns true only when its detail was retained.</summary>
    public bool Add(ObservedEvent item)
    {
        if (item is null) throw new ArgumentNullException(nameof(item));
        lock (_gate)
        {
            if (item.Kind == ObservedEventKind.DnsQuery)
            {
                _dnsQueries++;
            }
            else
            {
                if (item.IsLoopback)
                {
                    _loopbackEvents++;
                    if (item.Kind == ObservedEventKind.TcpConnect) _loopbackTcpAttempts++;
                    else if (item.Kind == ObservedEventKind.TcpDataSent) _loopbackTcpSends++;
                    else _loopbackUdp++;
                }
                else if (item.Kind == ObservedEventKind.TcpConnect) _outboundTcp++;
                else if (item.Kind == ObservedEventKind.TcpDataSent) _outboundTcpSends++;
                else _outboundUdp++;
            }

            if (_events.Count < _maxDetailedEvents)
            {
                _events.Add(item);
                return true;
            }
            _droppedDetailed++;
            return false;
        }
    }

    public void AddParseFailure()
    {
        lock (_gate) _parseFailures++;
    }

    public void AddUnattributedDrop(int count = 1)
    {
        if (count <= 0) return;
        lock (_gate) _unattributedDropped += count;
    }

    public IReadOnlyList<ObservedEvent> SnapshotEvents()
    {
        lock (_gate) return _events.ToArray();
    }

    public EvidenceSummary SnapshotSummary(int eventsLost = 0)
    {
        lock (_gate)
        {
            return new EvidenceSummary
            {
                OutboundTcpAttempts = _outboundTcp,
                OutboundTcpSends = _outboundTcpSends,
                OutboundUdpDatagrams = _outboundUdp,
                DnsQueryRequests = _dnsQueries,
                LoopbackEvents = _loopbackEvents,
                LoopbackTcpAttempts = _loopbackTcpAttempts,
                LoopbackTcpSends = _loopbackTcpSends,
                LoopbackUdpDatagrams = _loopbackUdp,
                DetailedEventsRecorded = _events.Count,
                DetailedEventsDropped = _droppedDetailed,
                ParseFailures = _parseFailures,
                EventsLost = eventsLost,
                UnattributedEventsDropped = _unattributedDropped
            };
        }
    }
}
