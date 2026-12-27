using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Media;
using System.Windows.Threading;
using Microsoft.Win32;
using NetProof.Core.Models;
using NetProof.Core.Monitoring;
using NetProof.Core.Processes;
using NetProof.Core.Reporting;

namespace NetProof.App;

public partial class MainWindow : Window
{
    private enum BannerTone { Info, Success, Warning, Error }

    private sealed class EventRow
    {
        public EventRow(DateTimeOffset timestampUtc, string displayKind, string processName, string displayTarget)
        {
            TimestampUtc = timestampUtc;
            DisplayKind = displayKind;
            ProcessName = processName;
            DisplayTarget = displayTarget;
        }

        public DateTimeOffset TimestampUtc { get; }
        public string DisplayKind { get; }
        public string ProcessName { get; }
        public string DisplayTarget { get; }
    }

    private readonly ObservableCollection<VisibleApplication> _targets = [];
    private readonly ObservableCollection<EventRow> _events = [];
    private readonly DispatcherTimer _timer;
    private readonly DispatcherTimer _targetRefreshTimer;
    private readonly bool _isElevated;
    private bool _targetRefreshInitialized;
    private MonitoringSession? _session;
    private MonitoringSession? _uiSession;
    private MonitoringReport? _lastReport;
    private VisibleApplication? _selectedTarget;
    private bool _isMonitoring;
    private bool _isStopping;

    public MainWindow()
    {
        InitializeComponent();
        TargetList.ItemsSource = _targets;
        EventsList.ItemsSource = _events;
        _isElevated = MonitoringSession.IsProcessElevated;
        _timer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(200) };
        _timer.Tick += TimerTick;
        _targetRefreshTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(3) };
        _targetRefreshTimer.Tick += (_, _) => RefreshTargets(live: true);
        Loaded += MainWindowLoaded;
        UpdateEventsChrome();
        UpdateUiState();
    }

    private void MainWindowLoaded(object sender, RoutedEventArgs e)
    {
        RefreshTargets();
        _targetRefreshTimer.Start();
        if (!_isElevated)
        {
            SetHeaderStatus("ADMIN REQUIRED", "#451A03", "#B45309", "#FBBF24", "#FEF3C7");
            SetVerdictBadge("ADMIN REQUIRED", "#FFFBEB", "#FCD34D", "#92400E");
            SetBanner("Windows ETW event tracing requires an elevated process. Restart NetProof as administrator to monitor a process tree.", BannerTone.Error);
            MonitorStateText.Text = "Administrator privileges are required for ETW observation.";
        }
        else
        {
            SetHeaderStatus("READY", "#1E293B", "#334155", "#94A3B8", "#E2E8F0");
            SetVerdictBadge("READY", "#F1F5F9", "#CBD5E1", "#64748B");
            SetBanner("Ready. Choose an application or service, then start monitoring its process tree.", BannerTone.Info);
        }
        UpdateUiState();
    }

    private void RefreshClicked(object sender, RoutedEventArgs e) => RefreshTargets();

    private void ProcessScopeChanged(object sender, RoutedEventArgs e)
    {
        if (IsLoaded && !_isMonitoring) RefreshTargets();
    }

    private void LinkedServicesOptionChanged(object sender, RoutedEventArgs e)
    {
        if (IsLoaded && !_isMonitoring) UpdateSelectionSummary();
    }

    private void RefreshTargets(bool live = false)
    {
        if (_isMonitoring && !live) return;
        try
        {
            var previous = _selectedTarget;
            var source = ShowBackgroundCheckBox.IsChecked == true
                ? Win32ProcessTable.GetAllApplications()
                : Win32ProcessTable.GetVisibleApplications();
            var desired = source
                .Where(item => item.ProcessId != Process.GetCurrentProcess().Id)
                .ToArray();
            var freshByPid = desired.ToDictionary(item => item.ProcessId);

            // Remove closed processes and entries whose PID was reused by a different executable.
            for (var index = _targets.Count - 1; index >= 0; index--)
            {
                var current = _targets[index];
                if (!freshByPid.TryGetValue(current.ProcessId, out var fresh) || !SameTargetIdentity(current, fresh))
                    _targets.RemoveAt(index);
            }

            // Update existing rows in place and append newly started processes as selectable entries.
            foreach (var fresh in desired)
            {
                var index = -1;
                for (var i = 0; i < _targets.Count; i++)
                {
                    if (_targets[i].ProcessId == fresh.ProcessId) { index = i; break; }
                }
                if (index < 0) _targets.Add(fresh);
                else if (!_targets[index].Equals(fresh)) _targets[index] = fresh;
            }

            if (previous is not null)
            {
                var restore = _targets.FirstOrDefault(item => SameTargetIdentity(previous, item));
                if (!ReferenceEquals(TargetList.SelectedItem, restore)) TargetList.SelectedItem = restore;
            }
            else if (!_targetRefreshInitialized && _targets.Count > 0)
            {
                TargetList.SelectedItem = _targets[0];
            }
            _targetRefreshInitialized = true;

            if (TargetList.SelectedItem is null)
            {
                _selectedTarget = null;
                SelectionSummaryText.Text = ShowBackgroundCheckBox.IsChecked == true
                    ? "No matching processes found. New processes will appear automatically."
                    : "No visible application windows found. New applications will appear automatically.";
            }
        }
        catch (Exception ex) when (ex is InvalidOperationException or Win32Exception or UnauthorizedAccessException)
        {
            if (!live) SetBanner("Could not enumerate running processes: " + ex.Message, BannerTone.Error);
        }
    }

    private static bool SameTargetIdentity(VisibleApplication left, VisibleApplication right) =>
        left.ProcessId == right.ProcessId &&
        string.Equals(left.ProcessName, right.ProcessName, StringComparison.OrdinalIgnoreCase) &&
        string.Equals(left.ExecutablePath ?? "", right.ExecutablePath ?? "", StringComparison.OrdinalIgnoreCase);

    private void TargetSelectionChanged(object sender, System.Windows.Controls.SelectionChangedEventArgs e)
    {
        _selectedTarget = TargetList.SelectedItem as VisibleApplication;
        UpdateSelectionSummary();
        UpdateUiState();
    }

    private void UpdateSelectionSummary()
    {
        if (_selectedTarget is not { } target)
        {
            SelectionSummaryText.Text = "Select an application or service.";
            return;
        }
        try
        {
            var snapshot = Win32ProcessTable.CaptureSnapshot();
            var tree = ProcessTreeResolver.Resolve(target.ProcessId, snapshot);
            var scopeIds = new HashSet<int>(tree);
            var related = FindLinkedServices(target, snapshot);
            foreach (var service in related)
                scopeIds.UnionWith(ProcessTreeResolver.Resolve(service.ProcessId, snapshot));
            if (related.Count > 0)
            {
                var linked = string.Join(", ", related.Select(item => $"{item.ProcessName} (PID {item.ProcessId})"));
                SelectionSummaryText.Text = $"{target.ProcessName} (PID {target.ProcessId}) | scope: {scopeIds.Count} processes | linked service: {linked}";
            }
            else
            {
                SelectionSummaryText.Text = $"{target.ProcessName} (PID {target.ProcessId}) | current tree: {scopeIds.Count} process{(scopeIds.Count == 1 ? "" : "es")}";
            }
        }
        catch (ProcessNotFoundException)
        {
            SelectionSummaryText.Text = $"{target.ProcessName} (PID {target.ProcessId}) | process is no longer running";
        }
    }

    private IReadOnlyList<RelatedProcessRoot> FindLinkedServices(
        VisibleApplication target,
        IReadOnlyDictionary<int, RawProcessEntry> snapshot)
    {
        if (IncludeLinkedServicesCheckBox.IsChecked != true) return Array.Empty<RelatedProcessRoot>();
        return RelatedServiceDiscovery.FindRelatedServiceRoots(
            target.ProcessId,
            snapshot,
            pid => pid == target.ProcessId && !string.IsNullOrWhiteSpace(target.ExecutablePath)
                ? target.ExecutablePath
                : Win32ProcessTable.TryGetExecutablePath(pid));
    }

    private void StartClicked(object sender, RoutedEventArgs e)
    {
        if (_isMonitoring || _selectedTarget is not { } target) return;
        if (!_isElevated)
        {
            SetBanner("NetProof must be restarted as administrator to use ETW tracing.", BannerTone.Error);
            return;
        }

        try
        {
            _events.Clear();
            _lastReport = null;
            UpdateEventsChrome();
            ResetMetrics();
            var snapshot = Win32ProcessTable.CaptureSnapshot();
            var additionalRoots = FindLinkedServices(target, snapshot)
                .Select(item => new AdditionalRootRequest
                {
                    ProcessId = item.ProcessId,
                    Reason = $"Linked Windows service '{item.DisplayName}' ({item.ServiceName}) runs from the same product directory as the selected application."
                })
                .ToArray();
            var callbackSession = new MonitoringSession?[1];
            var session = MonitoringSession.Start(
                target.ProcessId,
                item => Dispatcher.BeginInvoke(new Action(() =>
                {
                    if (callbackSession[0] is { } active) OnLiveEvent(active, item);
                })),
                message => Dispatcher.BeginInvoke(new Action(() =>
                {
                    if (callbackSession[0] is { } active) OnSessionFaulted(active, message);
                })),
                additionalRoots,
                IncludeLinkedServicesCheckBox.IsChecked == true);
            callbackSession[0] = session;
            _session = session;
            _uiSession = session;
            _isMonitoring = true;

            var existingRows = session.ExistingConnections;
            foreach (var existing in existingRows) _events.Add(FromExistingConnection(existing));
            UpdateEventsChrome();
            var included = session.IncludedRoots;
            var includedNote = included.Count == 0
                ? ""
                : " Linked service root(s) included: " + string.Join(", ", included.Select(item => $"{item.ProcessName} (PID {item.ProcessId})")) + ".";
            var baselineNote = existingRows.Count == 0
                ? ""
                : $" {existingRows.Count} pre-existing TCP connection(s) were already present at start.";
            TargetHashText.Text = "Target SHA-256: captured; finalized in report";
            _timer.Start();
            SetHeaderStatus("MONITORING", "#064E3B", "#10B981", "#34D399", "#D1FAE5");
            SetVerdictBadge("OBSERVING", "#F0FDFA", "#99F6E4", "#0F766E");
            MonitorStateText.Text = $"Monitoring PID {target.ProcessId} since {session.StartedAtUtc:HH:mm:ss} UTC. Exercise the target application now.";
            SetBanner("Monitoring is active. Perform the sensitive workflow in the target application, then stop monitoring to produce a report." + includedNote + baselineNote, BannerTone.Info);
            UpdateUiState();
            UpdateMetrics();
        }
        catch (MonitoringPrivilegeException ex)
        {
            SetBanner(ex.Message, BannerTone.Error);
        }
        catch (ProcessNotFoundException)
        {
            SetBanner("The selected process is no longer running. Choose another running process.", BannerTone.Error);
            RefreshTargets(live: true);
        }
        catch (Exception ex) when (ex is InvalidOperationException or UnauthorizedAccessException or Win32Exception or System.Security.SecurityException)
        {
            SetBanner("Could not start monitoring: " + ex.Message, BannerTone.Error);
        }
    }

    private async void StopClicked(object sender, RoutedEventArgs e) => await StopMonitoringAsync();

    private async Task StopMonitoringAsync(string? unexpectedFault = null)
    {
        if (_isStopping) return;
        if (!_isMonitoring || _session is not { } session)
        {
            if (_session is not null)
            {
                _session.Dispose();
                _session = null;
            }
            _isMonitoring = false;
            _timer.Stop();
            UpdateUiState();
            return;
        }

        _isStopping = true;
        _timer.Stop();
        UpdateUiState();
        try
        {
            var result = await Task.Run(() =>
            {
                try { return (Report: session.StopAndBuildReport(), Error: (string?)null); }
                catch (Exception ex) { return (Report: (MonitoringReport?)null, Error: (string?)ex.Message); }
            });

            if (result.Report is not { } report)
            {
                SetBanner("Could not finalize the monitoring report: " + result.Error, BannerTone.Error);
                return;
            }

            _lastReport = report;
            _events.Clear();
            foreach (var existing in report.ExistingConnections) _events.Add(FromExistingConnection(existing));
            foreach (var item in report.Events) _events.Add(FromEvent(item));
            UpdateEventsChrome();
            ApplyReportMetrics(report);
            ApplyVerdict(report);

            if (unexpectedFault is not null)
                SetBanner("Monitoring stopped unexpectedly: " + unexpectedFault + " You can still save the incomplete report.", BannerTone.Error);
            else if (report.Verdict.Code == VerdictCodes.NetworkRequestsObserved)
                SetBanner("Network activity was observed. Review the events before saving the report.", BannerTone.Warning);
            else if (report.Verdict.Code == VerdictCodes.NoNetworkRequestsObserved)
                SetBanner("No outbound network requests were observed in the audited scope. Check target.processes and target.includedRoots in the saved report; an application that delegates networking to another process requires that process to be in scope.", BannerTone.Success);
            else
                SetBanner("Monitoring ended without a complete zero-request conclusion: " + report.Verdict.Statement, BannerTone.Warning);
        }
        finally
        {
            _session = null;
            _uiSession = null;
            _isMonitoring = false;
            _isStopping = false;
            try { session.Dispose(); }
            catch { /* The UI must still return to a usable state. */ }
            UpdateUiState();
        }
    }

    private void OnLiveEvent(MonitoringSession session, ObservedEvent item)
    {
        if (!_isMonitoring || !ReferenceEquals(_uiSession, session)) return;
        if (_events.Count >= 10_000) return;
        _events.Add(FromEvent(item));
        UpdateEventsChrome();
    }

    private static EventRow FromEvent(ObservedEvent item) =>
        new(item.TimestampUtc, item.DisplayKind, item.ProcessName, item.DisplayTarget);

    private static EventRow FromExistingConnection(ExistingConnectionInfo item) =>
        new(item.TimestampUtc, item.DisplayKind, item.ProcessName, item.DisplayTarget);

    private void OnSessionFaulted(MonitoringSession session, string message)
    {
        if (!_isMonitoring || _isStopping || !ReferenceEquals(_uiSession, session)) return;
        _ = StopMonitoringAsync(message);
    }

    private void SaveClicked(object sender, RoutedEventArgs e)
    {
        if (_lastReport is not { } report) return;
        var dialog = new SaveFileDialog
        {
            Title = "Save NetProof report",
            Filter = "NetProof JSON report (*.json)|*.json",
            DefaultExt = ".json",
            AddExtension = true,
            OverwritePrompt = true,
            FileName = $"netproof-report-pid{report.Target.RootProcessId}-{DateTime.Now:yyyyMMdd-HHmmss}.json"
        };
        if (dialog.ShowDialog(this) != true) return;
        try
        {
            ReportWriter.WriteJson(report, dialog.FileName);
            SetBanner("Report saved locally: " + dialog.FileName, BannerTone.Success);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            SetBanner("Could not save the report: " + ex.Message, BannerTone.Error);
        }
    }

    private void TimerTick(object? sender, EventArgs e) => UpdateMetrics();

    private void UpdateMetrics()
    {
        if (!_isMonitoring || _session is not { } session) return;
        var snapshot = session.GetSnapshot();
        var duration = (snapshot.StoppedAtUtc ?? DateTimeOffset.UtcNow) - snapshot.StartedAtUtc;
        if (duration < TimeSpan.Zero) duration = TimeSpan.Zero;
        DurationText.Text = FormatDuration(duration);
        ProcessesText.Text = $"{snapshot.ActiveProcessCount} / {snapshot.TrackedProcessCount}";
        TcpText.Text = (snapshot.Summary.OutboundTcpAttempts + snapshot.Summary.OutboundTcpSends +
            snapshot.Summary.LoopbackTcpAttempts + snapshot.Summary.LoopbackTcpSends + snapshot.Summary.PreExistingTcpConnections).ToString();
        UdpText.Text = (snapshot.Summary.OutboundUdpDatagrams + snapshot.Summary.LoopbackUdpDatagrams).ToString();
        DnsText.Text = snapshot.Summary.DnsQueryRequests.ToString();
        SummaryNoteText.Text = FormatSummaryNote(snapshot.Summary);

        var targetName = _selectedTarget?.ProcessName ?? "target";
        if (snapshot.Summary.ParseFailures > 0 || snapshot.Summary.EventsLost > 0)
        {
            SetHeaderStatus("INCOMPLETE SIGNAL", "#451A03", "#B45309", "#FBBF24", "#FEF3C7");
            SetVerdictBadge("CHECK TRACE", "#FFFBEB", "#FCD34D", "#92400E");
        }
        else if (snapshot.Summary.TotalObservedRequests > 0)
        {
            SetHeaderStatus("ACTIVITY OBSERVED", "#450A0A", "#B91C1C", "#F87171", "#FEE2E2");
            SetVerdictBadge("REQUESTS OBSERVED", "#FEF2F2", "#FCA5A5", "#991B1B");
        }
        else
        {
            SetHeaderStatus("MONITORING", "#064E3B", "#10B981", "#34D399", "#D1FAE5");
            SetVerdictBadge("OBSERVING", "#F0FDFA", "#99F6E4", "#0F766E");
        }

        var included = session.IncludedRoots;
        var includedSuffix = included.Count == 0
            ? ""
            : $" | audited linked roots: {string.Join(", ", included.Select(item => $"{item.ProcessName} ({item.ProcessId})"))}";
        MonitorStateText.Text = snapshot.RootExited
            ? $"Monitoring PID {session.RootProcessId} | root process exited; still tracking active descendants." + includedSuffix
            : $"Monitoring {targetName} (PID {session.RootProcessId}) since {snapshot.StartedAtUtc:HH:mm:ss} UTC." + includedSuffix;
    }

    private void ApplyReportMetrics(MonitoringReport report)
    {
        DurationText.Text = FormatDuration(TimeSpan.FromMilliseconds(report.Monitoring.DurationMilliseconds));
        var active = report.Target.Processes.Count(item => item.ExitedUtc is null);
        ProcessesText.Text = $"{active} / {report.Target.Processes.Count}";
        TcpText.Text = (report.Summary.OutboundTcpAttempts + report.Summary.OutboundTcpSends +
            report.Summary.LoopbackTcpAttempts + report.Summary.LoopbackTcpSends + report.Summary.PreExistingTcpConnections).ToString();
        UdpText.Text = (report.Summary.OutboundUdpDatagrams + report.Summary.LoopbackUdpDatagrams).ToString();
        DnsText.Text = report.Summary.DnsQueryRequests.ToString();
        SummaryNoteText.Text = FormatSummaryNote(report.Summary);
        TargetHashText.Text = report.Target.RootExecutableSha256 is { Length: 64 } hash
            ? "Target SHA-256: " + hash
            : "Target SHA-256: unavailable";
        var rootState = report.Monitoring.RootExitedBeforeStop ? " | root exited before stop" : "";
        var includedSuffix = report.Target.IncludedRoots.Count == 0
            ? ""
            : $" | audited linked roots: {string.Join(", ", report.Target.IncludedRoots.Select(item => $"{item.ProcessName} ({item.ProcessId})"))}";
        MonitorStateText.Text = $"Stopped at {report.Monitoring.StoppedAtUtc:HH:mm:ss} UTC | " +
            $"{report.Target.RootProcessName} (PID {report.Target.RootProcessId}){rootState}" + includedSuffix;
    }

    private void ApplyVerdict(MonitoringReport report)
    {
        switch (report.Verdict.Code)
        {
            case VerdictCodes.NoNetworkRequestsObserved:
                SetHeaderStatus("OBSERVATION COMPLETE", "#064E3B", "#10B981", "#34D399", "#D1FAE5");
                SetVerdictBadge("NO REQUESTS OBSERVED", "#ECFDF5", "#6EE7B7", "#065F46");
                break;
            case VerdictCodes.NetworkRequestsObserved:
                SetHeaderStatus("ACTIVITY OBSERVED", "#450A0A", "#B91C1C", "#F87171", "#FEE2E2");
                SetVerdictBadge("REQUESTS OBSERVED", "#FEF2F2", "#FCA5A5", "#991B1B");
                break;
            default:
                SetHeaderStatus("INCOMPLETE EVIDENCE", "#451A03", "#B45309", "#FBBF24", "#FEF3C7");
                SetVerdictBadge("INCOMPLETE", "#FFFBEB", "#FCD34D", "#92400E");
                break;
        }
    }

    private void ResetMetrics()
    {
        DurationText.Text = "00:00:00";
        ProcessesText.Text = "0 / 0";
        TcpText.Text = "0";
        UdpText.Text = "0";
        DnsText.Text = "0";
        SummaryNoteText.Text = "Pre-existing TCP: 0 (in TCP ACTIVITY)  |  Loopback events: 0 (in TCP/UDP tiles)  |  Dropped detail: 0  |  Lost: 0  |  Unattributed: 0  |  Parse failures: 0";
        TargetHashText.Text = "Target SHA-256: pending";
    }

    private void UpdateEventsChrome()
    {
        var count = _events.Count;
        EventCountText.Text = count == 1 ? "1 event" : $"{count} events";
        EmptyEventsText.Visibility = count == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private void UpdateUiState()
    {
        var running = _isMonitoring && _session is not null;
        var busy = running || _isStopping;
        TargetList.IsEnabled = !busy;
        ShowBackgroundCheckBox.IsEnabled = !busy;
        IncludeLinkedServicesCheckBox.IsEnabled = !busy;
        RefreshButton.IsEnabled = !busy;
        StartButton.IsEnabled = !busy && _isElevated && _selectedTarget is not null;
        StopButton.IsEnabled = running && !_isStopping;
        SaveButton.IsEnabled = !busy && _lastReport is not null;
    }

    private void SetBanner(string text, BannerTone tone)
    {
        BannerText.Text = text;
        (StatusBanner.Background, StatusBanner.BorderBrush, BannerText.Foreground) = tone switch
        {
            BannerTone.Success => (Hex("#ECFDF5"), Hex("#6EE7B7"), Hex("#065F46")),
            BannerTone.Warning => (Hex("#FFFBEB"), Hex("#FCD34D"), Hex("#92400E")),
            BannerTone.Error => (Hex("#FEF2F2"), Hex("#FCA5A5"), Hex("#991B1B")),
            _ => (Hex("#EFF6FF"), Hex("#BFDBFE"), Hex("#1E3A8A"))
        };
    }

    private void SetHeaderStatus(string text, string background, string border, string dot, string foreground)
    {
        HeaderStatusText.Text = text;
        HeaderStatusText.Foreground = Hex(foreground);
        HeaderStatusDot.Fill = Hex(dot);
        HeaderStatusBadge.Background = Hex(background);
        HeaderStatusBadge.BorderBrush = Hex(border);
    }

    private void SetVerdictBadge(string text, string background, string border, string foreground)
    {
        VerdictBadgeText.Text = text;
        VerdictBadgeText.Foreground = Hex(foreground);
        VerdictBadge.Background = Hex(background);
        VerdictBadge.BorderBrush = Hex(border);
    }

    private static string FormatDuration(TimeSpan value) =>
        $"{(int)value.TotalHours:00}:{value.Minutes:00}:{value.Seconds:00}";

    private static string FormatSummaryNote(EvidenceSummary summary) =>
        $"Pre-existing TCP: {summary.PreExistingTcpConnections} (in TCP ACTIVITY)  |  Loopback events: {summary.LoopbackEvents} (in TCP/UDP tiles)  |  " +
        $"Dropped detail: {summary.DetailedEventsDropped}  |  Lost: {summary.EventsLost}  |  Unattributed: {summary.UnattributedEventsDropped}  |  Parse failures: {summary.ParseFailures}";

    private static SolidColorBrush Hex(string value)
    {
        var text = value.TrimStart('#');
        return new SolidColorBrush(Color.FromRgb(
            Convert.ToByte(text.Substring(0, 2), 16),
            Convert.ToByte(text.Substring(2, 2), 16),
            Convert.ToByte(text.Substring(4, 2), 16)));
    }

    private void WindowClosing(object? sender, CancelEventArgs e)
    {
        _timer.Stop();
        _targetRefreshTimer.Stop();
        if (_isStopping) return;
        try { _session?.Dispose(); }
        catch { /* Closing must still complete if ETW teardown reports an error. */ }
        _session = null;
        _uiSession = null;
    }
}
