import Foundation

/// WKWebView does not open network sockets in the app process. Apple's per-app
/// `com.apple.WebKit.Networking` XPC service owns them and keeps its WebKit data under
/// `~/Library/WebKit/<bundle-id>/`. These helpers map that service back to the target app.
public enum WebKitNetworkingMatcher {
    public static func appBundlePath(forExecutablePath path: String?) -> String? {
        guard let path, let range = path.range(of: ".app/") else { return nil }
        return String(path[..<range.lowerBound]) + ".app"
    }

    public static func bundleIdentifier(forExecutablePath path: String?) -> String? {
        guard let bundlePath = appBundlePath(forExecutablePath: path) else { return nil }
        let infoPath = bundlePath + "/Contents/Info.plist"
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: infoPath)),
              let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
              let identifier = plist["CFBundleIdentifier"] as? String,
              !identifier.isEmpty else { return nil }
        return identifier
    }

    public static func webKitDataPathFragment(bundleIdentifier: String) -> String {
        "/Library/WebKit/\(bundleIdentifier)/"
    }

    public static func isWebKitNetworkingProcess(_ process: ProcessRecord) -> Bool {
        guard let path = process.executablePath else { return false }
        return path.contains("/WebKit.framework/")
            && path.hasSuffix("/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking")
    }
}
