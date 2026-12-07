import Foundation

/// The helper as Chrome's native-messaging host: Chrome starts it with the
/// calling extension's origin ("chrome-extension://<id>/") as its first
/// argument, and each message, both ways, is a 32-bit length in native byte
/// order and that much UTF-8 JSON, on stdin and stdout. Chrome only starts it
/// for the extensions its manifest allows (see Installer).
///
/// Requests, each with `vault` (the vault's id):
/// - `status`: `{available, biometry, stored}`: whether Touch ID is there,
///   and whether a key is kept for this vault.
/// - `store` with `key`: keeps the vault key behind Touch ID.
/// - `read`: asks for Touch ID, then `{key}`; or `error` "cancelled" or
///   "missing" (no key kept: turned off, or the fingers changed).
/// - `remove`: forgets the key.
/// Every reply has `ok`, and `error` when it's false.
struct NativeHost {
    let extensionId: String

    init?(arguments: [String]) {
        guard let origin = arguments.dropFirst().first(where: { $0.hasPrefix("chrome-extension://") }),
              let id = URL(string: origin)?.host, Installer.isExtensionId(id)
        else { return nil }
        extensionId = id
    }

    func run() {
        while let message = Self.readMessage() {
            Self.write(handle(message))
        }
    }

    func handle(_ m: [String: Any]) -> [String: Any] {
        guard let type = m["type"] as? String, let vault = m["vault"] as? String else { return failure("bad request") }
        let account = "\(extensionId)/\(vault)"
        switch type {
        case "status":
            return ["ok": true, "available": KeychainKey.isAvailable, "biometry": "Touch ID", "stored": !vault.isEmpty && KeychainKey.exists(account: account)]
        case "store":
            guard !vault.isEmpty, let key = m["key"] as? String, !key.isEmpty else { return failure("bad request") }
            guard KeychainKey.isAvailable else { return failure("Touch ID isn't set up on this Mac: add a fingerprint in System Settings → Touch ID & Password.") }
            do {
                try KeychainKey.store(key: key, account: account)
                return ["ok": true]
            } catch {
                return failure(error.localizedDescription)
            }
        case "read":
            switch KeychainKey.read(account: account, reason: "unlock CleanPassword") {
            case .key(let key): return ["ok": true, "key": key]
            case .cancelled: return failure("cancelled")
            case .missing: return failure("missing")
            case .failed(let why): return failure(why)
            }
        case "remove":
            KeychainKey.remove(account: account)
            return ["ok": true]
        default:
            return failure("unknown request \(type)")
        }
    }

    private func failure(_ error: String) -> [String: Any] {
        ["ok": false, "error": error]
    }

    // MARK: The wire

    /// Chrome sends at most 4 GB, but nothing here is near 1 MB.
    private static let maxLength = 1 << 20

    private static func readMessage() -> [String: Any]? {
        let stdin = FileHandle.standardInput
        let header = stdin.readData(ofLength: 4)
        guard header.count == 4 else { return nil }
        let length = Int(header.withUnsafeBytes { $0.loadUnaligned(as: UInt32.self) })
        guard length <= maxLength else { return nil }
        let body = stdin.readData(ofLength: length)
        guard body.count == length else { return nil }
        return (try? JSONSerialization.jsonObject(with: body)) as? [String: Any] ?? [:]
    }

    private static func write(_ reply: [String: Any]) {
        guard let body = try? JSONSerialization.data(withJSONObject: reply) else { return }
        var length = UInt32(body.count)
        let header = Data(bytes: &length, count: 4)
        FileHandle.standardOutput.write(header + body)
    }
}
