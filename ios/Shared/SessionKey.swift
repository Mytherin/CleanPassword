import Foundation
import Security

/// The vault key, kept for a while after CleanPassword was last used (the
/// "Lock After" time), so that opening the app again, or AutoFill, doesn't
/// ask for the PIN (or Face ID, or the master password) every time. In
/// this device's keychain only, readable only while the iPhone is unlocked
/// (in the App Group's access group, so the AutoFill extension can use it).
/// Lock Now, the time passing, or "Immediately" forgets it.
enum SessionKey {
    private static let service = "com.cleanpassword.session-key"

    /// "Lock After", in seconds (0: at once): in the App Group's defaults,
    /// so AutoFill keeps to it too.
    static let autoLockKey = "autoLockSeconds"
    static let defaultAutoLock = 300
    static var defaults: UserDefaults { UserDefaults(suiteName: AppGroup.id) ?? .standard }

    static var autoLockSeconds: Int {
        defaults.object(forKey: autoLockKey) as? Int ?? defaultAutoLock
    }

    /// The setting from before it moved to the App Group.
    static func migrateAutoLock() {
        guard defaults.object(forKey: autoLockKey) == nil, let old = UserDefaults.standard.object(forKey: autoLockKey) as? Int else { return }
        defaults.set(old, forKey: autoLockKey)
    }

    private struct Entry: Codable {
        var key: String
        var expires: Date
    }

    private static func query(vaultId: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: vaultId,
            kSecAttrAccessGroup as String: AppGroup.id,
        ]
    }

    /// Keeps the key until "Lock After" from now; with "Immediately", not
    /// at all.
    static func remember(key: String, vaultId: String) {
        let seconds = autoLockSeconds
        guard seconds > 0 else { return remove(vaultId: vaultId) }
        write(Entry(key: key, expires: Date().addingTimeInterval(TimeInterval(seconds))), vaultId: vaultId)
    }

    /// Counts "Lock After" from now again, for the key already kept.
    static func extend(vaultId: String) {
        guard let entry = entry(vaultId: vaultId) else { return }
        remember(key: entry.key, vaultId: vaultId)
    }

    /// The key, while its time hasn't passed.
    static func read(vaultId: String) -> String? {
        guard let entry = entry(vaultId: vaultId) else { return nil }
        // Also when the clock was turned back past when it was kept.
        let seconds = TimeInterval(autoLockSeconds)
        guard entry.expires > Date(), entry.expires.timeIntervalSinceNow <= seconds else {
            remove(vaultId: vaultId)
            return nil
        }
        return entry.key
    }

    static func remove(vaultId: String) {
        SecItemDelete(query(vaultId: vaultId) as CFDictionary)
    }

    private static func entry(vaultId: String) -> Entry? {
        var q = query(vaultId: vaultId)
        q[kSecReturnData as String] = true
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let data = out as? Data else { return nil }
        return try? JSONDecoder().decode(Entry.self, from: data)
    }

    private static func write(_ entry: Entry, vaultId: String) {
        guard let data = try? JSONEncoder().encode(entry) else { return }
        remove(vaultId: vaultId)
        var q = query(vaultId: vaultId)
        q[kSecValueData as String] = data
        q[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        SecItemAdd(q as CFDictionary, nil)
    }
}
