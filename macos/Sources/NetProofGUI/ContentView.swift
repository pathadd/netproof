import SwiftUI
import Combine

struct ContentView: View {
    @EnvironmentObject private var model: HelperClientModel
    @State private var now = Date()
    @State private var showProcessPicker = false
    private let clock = Timer.publish(every: 0.1, on: .main, in: .common).autoconnect()

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            header
            controls
            helperNotice
            metrics
            scope
            eventPanel
            footer
        }
        .padding(16)
        .frame(minWidth: 960, minHeight: 660)
        .background(Color(nsColor: .windowBackgroundColor))
        .onAppear { model.connect() }
        .onDisappear { model.disconnect() }
        .onReceive(clock) { now = $0 }
    }

    private var header: some View {
        HStack(alignment: .center, spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text("NetProof").font(.system(size: 26, weight: .semibold))
                Text("Local process network audit  |  schema v4  |  no telemetry  |  reports stay local")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Text(model.statusText)
                .font(.system(.callout, design: .monospaced).weight(.semibold))
                .padding(.horizontal, 12)
                .padding(.vertical, 6)
                .background(statusColor.opacity(0.14))
                .foregroundStyle(statusColor)
                .clipShape(Capsule())
                .overlay(Capsule().stroke(statusColor.opacity(0.45), lineWidth: 1))
                .accessibilityLabel("Monitor status")
                .accessibilityValue(model.statusText)
        }
    }

    private var statusColor: Color {
        if !model.helperAvailable { return .red }
        switch model.phase {
        case .idle:
            return .gray
        case .running:
            return model.currentSummary.hasObservedActivity ? .orange : .blue
        case .finished:
            guard let code = model.state?.report?.verdict.code else { return .gray }
            switch code {
            case .networkRequests:
                return .orange
            case .noNetworkRequests:
                return .green
            case .incompleteEventsLost, .incompleteMonitorError:
                return .red
            }
        }
    }

    private var controls: some View {
        HStack(spacing: 10) {
            Text("TARGET APP").font(.caption2).foregroundStyle(.secondary)
            Button {
                showProcessPicker.toggle()
            } label: {
                HStack(spacing: 8) {
                    Image(systemName: "app.badge")
                    Text(model.selectedProcessLabel)
                        .lineLimit(1)
                        .truncationMode(.middle)
                    Spacer(minLength: 4)
                    Image(systemName: "chevron.up.chevron.down")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                .frame(width: 300, alignment: .leading)
            }
            .buttonStyle(.bordered)
            .disabled(!model.helperAvailable)
            .popover(isPresented: $showProcessPicker, arrowEdge: .bottom) {
                ProcessPickerPopover(model: model, isPresented: $showProcessPicker)
            }

            Button("Refresh") { model.refreshProcesses() }
                .disabled(!model.helperAvailable)
            Button("Start") { model.start() }
                .disabled(!model.helperAvailable || model.selectedPid == nil || model.phase == .running)
            Button("Stop") { model.stop() }
                .disabled(!model.helperAvailable || model.phase != .running)
            Spacer()
            Button("Save report") { model.saveReport() }
                .disabled(model.state?.report == nil)
        }
    }

    @ViewBuilder
    private var helperNotice: some View {
        if !model.helperAvailable {
            HStack(alignment: .top, spacing: 8) {
                Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.red)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Root helper unavailable").font(.callout).bold()
                    Text(model.helperMessage).font(.caption).textSelection(.enabled)
                    Text("Build and install it with: sudo scripts/install-helper.sh")
                        .font(.system(.caption, design: .monospaced))
                        .textSelection(.enabled)
                }
                Spacer()
            }
            .padding(10)
            .background(Color.red.opacity(0.08))
            .clipShape(RoundedRectangle(cornerRadius: 8))
        } else if let saved = model.savedMessage {
            HStack(spacing: 8) {
                Image(systemName: "checkmark.circle.fill").foregroundStyle(.green)
                Text(saved).font(.caption).textSelection(.enabled)
                Spacer()
            }
            .padding(8)
            .background(Color.green.opacity(0.08))
            .clipShape(RoundedRectangle(cornerRadius: 8))
        }
    }

    private var metrics: some View {
        let summary = model.currentSummary
        let columns = [GridItem(.adaptive(minimum: 155), spacing: 10)]
        return LazyVGrid(columns: columns, alignment: .leading, spacing: 10) {
            MetricCard(title: "DURATION", value: formatDuration(model.durationSeconds), tint: .primary)
            MetricCard(title: "ACTIVE / TRACKED PROCESSES", value: "\(model.trackedProcessCount) / \(model.trackedProcessCount)", tint: .primary)
            MetricCard(title: "TCP ACTIVITY", value: "\(summary.outboundTcpAttempts) conn / \(summary.outboundTcpSends) send", tint: .orange)
            MetricCard(title: "UDP SENDS", value: "\(summary.outboundUdpDatagrams)", tint: .blue)
            MetricCard(title: "DNS QUERIES", value: "\(summary.dnsQueryRequests)", tint: .blue)
            MetricCard(title: "PRE-EXISTING TCP", value: "\(summary.preExistingTcpConnections)", tint: .purple)
            MetricCard(title: "LOOPBACK", value: "\(summary.loopbackEvents)", tint: .teal)
            MetricCard(title: "RPC CALLS", value: "\(summary.rpcClientCalls)", tint: .indigo)
            MetricCard(title: "DROPPED / LOST / PARSE FAILURES",
                       value: "\(summary.detailedEventsDropped) / \(summary.eventsLost) / \(summary.parseFailures)",
                       tint: summary.eventsLost > 0 || summary.parseFailures > 0 ? .red : .primary)
        }
    }

    private var scope: some View {
        HStack(alignment: .top, spacing: 8) {
            Text("INCLUDED ROOTS").font(.caption2).foregroundStyle(.secondary)
            Text(model.includedScopeText)
                .font(.system(.caption, design: .monospaced))
                .textSelection(.enabled)
                .lineLimit(2)
            Spacer()
        }
        .padding(8)
        .background(Color.secondary.opacity(0.07))
        .clipShape(RoundedRectangle(cornerRadius: 6))
    }

    private var eventPanel: some View {
        let rows = model.displayRows()
        return VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text("LIVE EVENTS").font(.caption2).foregroundStyle(.secondary)
                Spacer()
                Text("showing \(rows.count) latest item(s); recorded \(model.currentSummary.detailedEventsRecorded)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            VStack(spacing: 0) {
                HStack(spacing: 8) {
                    Text("TIME (UTC)").frame(width: 195, alignment: .leading)
                    Text("TYPE").frame(width: 130, alignment: .leading)
                    Text("PROCESS").frame(width: 185, alignment: .leading)
                    Text("DESTINATION / QUERY").frame(maxWidth: .infinity, alignment: .leading)
                }
                .font(.system(.caption2, design: .monospaced).weight(.semibold))
                .foregroundStyle(.secondary)
                .padding(.horizontal, 8)
                .padding(.vertical, 6)
                Divider()
                if rows.isEmpty {
                    Text(model.phase == .running ? "Observing... waiting for tracked network activity." : "No events recorded yet.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    ScrollViewReader { reader in
                        ScrollView {
                            LazyVStack(spacing: 0) {
                                ForEach(rows) { row in
                                    HStack(alignment: .top, spacing: 8) {
                                        Text(row.timestamp).frame(width: 195, alignment: .leading)
                                        Text(row.type).frame(width: 130, alignment: .leading)
                                        Text(row.process).frame(width: 185, alignment: .leading)
                                        Text(row.target).frame(maxWidth: .infinity, alignment: .leading)
                                    }
                                    .font(.system(.caption, design: .monospaced))
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 4)
                                    .id(row.id)
                                    Divider().opacity(0.35)
                                }
                            }
                        }
                        .onChange(of: rows.last?.id) { _, newValue in
                            if let newValue {
                                withAnimation(.easeOut(duration: 0.1)) {
                                    reader.scrollTo(newValue, anchor: .bottom)
                                }
                            }
                        }
                    }
                }
            }
            .frame(minHeight: 200, maxHeight: .infinity)
            .background(Color(nsColor: .textBackgroundColor).opacity(0.7))
            .clipShape(RoundedRectangle(cornerRadius: 6))
            .overlay(RoundedRectangle(cornerRadius: 6).stroke(Color.secondary.opacity(0.25), lineWidth: 1))
        }
    }

    private var footer: some View {
        VStack(alignment: .leading, spacing: 4) {
            if !model.statusDetail.isEmpty {
                Text(model.statusDetail)
                    .font(.caption)
                    .foregroundStyle(model.phase == .finished && model.state?.report?.verdict.code != .networkRequests ? .secondary : .primary)
                    .textSelection(.enabled)
                    .lineLimit(3)
            }
            Text("Open-buildable BPF/libpcap mode. RPC/XPC and Mach IPC are not observable without Apple-granted Endpoint Security entitlements; see the report limitations. NetProof never detects, blocks, deletes, or executes target content.")
                .font(.caption2)
                .foregroundStyle(.secondary)
                .lineLimit(2)
        }
    }

    private func formatDuration(_ seconds: TimeInterval) -> String {
        let total = max(0, seconds)
        let minutes = Int(total) / 60
        return String(format: "%02d:%05.2f", minutes, total - Double(minutes * 60))
    }
}

private struct ProcessPickerPopover: View {
    @ObservedObject var model: HelperClientModel
    @Binding var isPresented: Bool
    @FocusState private var searchFocused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("APPLICATION LAYER")
                .font(.system(size: 9, weight: .semibold, design: .monospaced))
                .foregroundStyle(.secondary)
            HStack(spacing: 6) {
                Image(systemName: "magnifyingglass").foregroundStyle(.secondary)
                TextField("Search by app name, PID, or path...", text: $model.processSearch)
                    .textFieldStyle(.roundedBorder)
                    .focused($searchFocused)
            }
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 2) {
                    ForEach(model.filteredProcesses) { process in
                        Button {
                            model.selectedPid = process.processId
                            isPresented = false
                        } label: {
                            HStack(alignment: .center, spacing: 8) {
                                VStack(alignment: .leading, spacing: 1) {
                                    Text(process.processName)
                                        .font(.callout.weight(.medium))
                                        .lineLimit(1)
                                    Text("pid \(process.processId)  -  \(process.executablePath ?? "")")
                                        .font(.system(size: 10, design: .monospaced))
                                        .foregroundStyle(.secondary)
                                        .lineLimit(1)
                                        .truncationMode(.middle)
                                }
                                Spacer()
                                if model.selectedPid == process.processId {
                                    Image(systemName: "checkmark.circle.fill").foregroundStyle(Color.accentColor)
                                }
                            }
                            .padding(.horizontal, 8)
                            .padding(.vertical, 6)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(model.selectedPid == process.processId ? Color.accentColor.opacity(0.12) : Color.clear)
                            .clipShape(RoundedRectangle(cornerRadius: 5))
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                    }
                    if model.filteredProcesses.isEmpty {
                        Text(model.processes.isEmpty ? "No application-layer processes found." : "No matching applications.")
                            .font(.callout)
                            .foregroundStyle(.secondary)
                            .padding(10)
                            .frame(maxWidth: .infinity, alignment: .center)
                    }
                }
            }
            .frame(height: 260)
            HStack {
                Text("\(model.filteredProcesses.count) of \(model.processes.count) app(s)  |  live refresh")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                Spacer()
                Button("Refresh") { model.refreshProcesses() }
                    .controlSize(.small)
            }
        }
        .padding(12)
        .frame(width: 460)
        .onAppear {
            searchFocused = true
            model.refreshProcesses()
        }
    }
}

private struct MetricCard: View {
    let title: String
    let value: String
    let tint: Color

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title)
                .font(.system(size: 9, weight: .semibold, design: .monospaced))
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .minimumScaleFactor(0.8)
            Text(value)
                .font(.system(size: 17, weight: .semibold, design: .monospaced))
                .foregroundStyle(tint)
                .lineLimit(1)
                .minimumScaleFactor(0.7)
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.secondary.opacity(0.08))
        .clipShape(RoundedRectangle(cornerRadius: 8))
        .overlay(RoundedRectangle(cornerRadius: 8).stroke(Color.secondary.opacity(0.18), lineWidth: 1))
        .accessibilityElement(children: .combine)
        .accessibilityLabel(title)
        .accessibilityValue(value)
    }
}
