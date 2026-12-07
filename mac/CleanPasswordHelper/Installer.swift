import Foundation

/// Tells Chrome (and the other Chromium browsers) where the helper is: a
/// native-messaging manifest in each one's NativeMessagingHosts folder,
/// naming the extensions allowed to start it. Unpacked extensions each get
/// an id of their own, so which ones are allowed is set up from the
/// extension's settings (or pasted here).
enum Installer {
    static let hostName = "com.cleanpassword.helper"

    /// Browser name, and its folder in ~/Library/Application Support.
    static let browsers: [(name: String, folder: String)] = [
        ("Google Chrome", "Google/Chrome"),
        ("Chrome Beta", "Google/Chrome Beta"),
        ("Chrome Dev", "Google/Chrome Dev"),
        ("Chrome Canary", "Google/Chrome Canary"),
        ("Chromium", "Chromium"),
        ("Microsoft Edge", "Microsoft Edge"),
        ("Brave", "BraveSoftware/Brave-Browser"),
        ("Vivaldi", "Vivaldi"),
        ("Arc", "Arc/User Data"),
    ]

    private static let allowedKey = "allowedExtensions"

    /// Extension ids: 32 letters a–p.
    static func isExtensionId(_ s: String) -> Bool {
        s.count == 32 && s.allSatisfy { ("a"..."p").contains($0) }
    }

    static var allowed: [String] {
        UserDefaults.standard.stringArray(forKey: allowedKey) ?? []
    }

    static func allow(_ id: String) throws {
        guard isExtensionId(id) else { throw InstallError.badId }
        if !allowed.contains(id) { UserDefaults.standard.set(allowed + [id], forKey: allowedKey) }
        try install()
    }

    /// No longer allowed: Chrome won't start the helper for it, and its keys go.
    static func disallow(_ id: String) throws {
        UserDefaults.standard.set(allowed.filter { $0 != id }, forKey: allowedKey)
        KeychainKey.removeAll(extensionId: id)
        try install()
    }

    private static var support: URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
    }

    /// The browsers installed (that have their folder).
    static var installedBrowsers: [(name: String, folder: String)] {
        browsers.filter { FileManager.default.fileExists(atPath: support.appendingPathComponent($0.folder).path) }
    }

    /// Writes the manifests, pointing at this copy of the app (so opening it
    /// again after moving it puts things right); removes them when no
    /// extension is allowed.
    static func install() throws {
        let fm = FileManager.default
        for browser in installedBrowsers {
            let dir = support.appendingPathComponent(browser.folder).appendingPathComponent("NativeMessagingHosts")
            let file = dir.appendingPathComponent("\(hostName).json")
            if allowed.isEmpty {
                try? fm.removeItem(at: file)
                continue
            }
            try fm.createDirectory(at: dir, withIntermediateDirectories: true)
            let manifest: [String: Any] = [
                "name": hostName,
                "description": "CleanPassword Helper: unlocks CleanPassword with Touch ID",
                "path": Bundle.main.executablePath ?? CommandLine.arguments[0],
                "type": "stdio",
                "allowed_origins": allowed.map { "chrome-extension://\($0)/" },
            ]
            let data = try JSONSerialization.data(withJSONObject: manifest, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
            try data.write(to: file, options: .atomic)
        }
    }

    enum InstallError: LocalizedError {
        case badId
        var errorDescription: String? { "That isn't an extension ID (32 letters, a to p)." }
    }
}
