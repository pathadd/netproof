import Foundation

public struct ProcessRefreshResult {
    public var added: [ProcessRecord]
    public var helperRoots: [ProcessRecord]
    public var removedPids: [Int32]
    public var rootExited: Bool
    public var rootAlive: Bool
    public var helperReason: String?
}

public final class ProcessTracker {
    public let root: ProcessRecord
    public let rootStartToken: String
    public let bundleRoot: String?
    public let productDirectory: String?
    public private(set) var tracked: [Int32: ProcessRecord] = [:]
    public private(set) var rootExited = false
    public private(set) var forwarderRootCount = 0
    private var extraRoots: [Int32: (record: ProcessRecord, reason: String, token: String)] = [:]

    public init(root: ProcessRecord) {
        self.root = root
        self.rootStartToken = root.startToken
        if let path = root.executablePath, let range = path.range(of: ".app/", options: .backwards) {
            // Use the innermost bundle that owns the executable (nested framework apps are not their parent app).
            self.bundleRoot = String(path[..<range.lowerBound]) + ".app"
            self.productDirectory = nil
        } else if let path = root.executablePath {
            let directory = URL(fileURLWithPath: path).deletingLastPathComponent().path
            if ProcessTracker.isSystemDirectory(directory) {
                self.productDirectory = nil
            } else {
                self.productDirectory = directory
            }
            self.bundleRoot = nil
        } else {
            self.bundleRoot = nil
            self.productDirectory = nil
        }
    }

    private static func isSystemDirectory(_ path: String) -> Bool {
        let normalized = path.hasSuffix("/") ? String(path.dropLast()) : path
        let blocked = ["/bin", "/sbin", "/usr", "/usr/bin", "/usr/sbin", "/usr/libexec", "/System", "/Library", "/Applications"]
        return blocked.contains(normalized)
    }

    private func isInProductScope(_ path: String) -> Bool {
        if let bundleRoot {
            return path == bundleRoot || path.hasPrefix(bundleRoot + "/")
        }
        if let productDirectory {
            return path.hasPrefix(productDirectory + "/")
        }
        return false
    }

    @discardableResult
    public func refresh(all processes: [ProcessRecord]) -> ProcessRefreshResult {
        let byPid = Dictionary(processes.map { ($0.pid, $0) }, uniquingKeysWith: { _, latest in latest })
        var children: [Int32: [ProcessRecord]] = [:]
        for process in processes { children[process.ppid, default: []].append(process) }

        var next: [Int32: ProcessRecord] = [:]
        var queue: [ProcessRecord] = []
        let oldTracked = tracked
        var rootAlive = false

        if let current = byPid[root.pid], current.startToken == rootStartToken {
            rootAlive = true
            next[current.pid] = current
            queue.append(current)
        } else if !rootExited {
            rootExited = true
        }

        for (pid, old) in oldTracked {
            if let current = byPid[pid], current.startToken == old.startToken {
                next[pid] = current
                queue.append(current)
            }
        }

        for (pid, extra) in extraRoots {
            guard let current = byPid[pid], current.startToken == extra.token else { continue }
            if next[current.pid] == nil {
                next[current.pid] = current
                queue.append(current)
            }
        }

        var expanded: Set<Int32> = []
        func expandDescendants() {
            while let process = queue.popLast() {
                if !expanded.insert(process.pid).inserted { continue }
                for child in children[process.pid] ?? [] where child.startToken != "" {
                    if let existing = next[child.pid], existing.startToken != child.startToken { continue }
                    if next[child.pid] == nil {
                        next[child.pid] = child
                        queue.append(child)
                    }
                }
            }
        }
        // Descendants of the target root and already-known roots are regular children, not helper roots.
        expandDescendants()

        var helperRoots: [ProcessRecord] = []
        for process in processes {
            guard let path = process.executablePath, isInProductScope(path) else { continue }
            if next[process.pid]?.startToken == process.startToken { continue }
            // A PID reused by a different image must not inherit an old tracked identity.
            if let old = oldTracked[process.pid], old.startToken != process.startToken { continue }
            next[process.pid] = process
            queue.append(process)
            helperRoots.append(process)
        }
        expandDescendants()

        let added = next.values.filter { candidate in
            if let old = oldTracked[candidate.pid] { return old.startToken != candidate.startToken }
            return true
        }.sorted { $0.pid < $1.pid }
        let removed = oldTracked.keys.filter { next[$0] == nil }
        tracked = next
        return ProcessRefreshResult(added: added, helperRoots: helperRoots, removedPids: removed,
                                    rootExited: rootExited, rootAlive: rootAlive,
                                    helperReason: bundleRoot != nil ? "sameBundle" : (productDirectory != nil ? "sameProductDirectory" : nil))
    }

    public func isTracked(pid: Int32, token: String) -> Bool {
        guard let record = tracked[pid] else { return false }
        return record.startToken == token
    }

    public func currentRecord(for pid: Int32) -> ProcessRecord? {
        tracked[pid]
    }

    public func addForwarderRoot(_ record: ProcessRecord, reason: String = "loopbackForwarder") -> Bool {
        if tracked[record.pid]?.startToken == record.startToken { return false }
        if forwarderRootCount >= NetProofConstants.maxForwarderRoots { return false }
        forwarderRootCount += 1
        return addAuxiliaryRoot(record, reason: reason)
    }

    /// Adds a process that belongs to the target app's network behavior but is launched
    /// outside the app bundle (for example Apple's per-app WebKit Networking XPC service).
    public func addAuxiliaryRoot(_ record: ProcessRecord, reason: String) -> Bool {
        if tracked[record.pid]?.startToken == record.startToken { return false }
        extraRoots[record.pid] = (record, reason, record.startToken)
        tracked[record.pid] = record
        return true
    }

    public func hasReachedForwarderLimit() -> Bool {
        forwarderRootCount >= NetProofConstants.maxForwarderRoots
    }
}
