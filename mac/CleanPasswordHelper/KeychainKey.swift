import Foundation
import LocalAuthentication
import Security

/// The vault key, kept as the iPhone app's BiometricKey keeps it: in the
/// keychain, on this Mac only, readable only after Touch ID, and forgotten
/// when the enrolled fingers change. One per extension and vault: the
/// account is "<extension id>/<vault id>", the extension id being the one
/// Chrome says started the helper, so another extension allowed to talk to
/// the helper can't read this one's keys.
enum KeychainKey {
    private static let service = "com.cleanpassword.helper.vault-key"

    /// Whether Touch ID is there and has fingers enrolled.
    static var isAvailable: Bool {
        LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
    }

    private static func query(account: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            // The iOS-style keychain, where access control (Touch ID) is
            // enforced; it needs the keychain-access-groups entitlement.
            kSecUseDataProtectionKeychain as String: true,
        ]
    }

    static func store(key: String, account: String) throws {
        remove(account: account)
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .biometryCurrentSet, &error) else {
            throw error!.takeRetainedValue() as Error
        }
        var q = query(account: account)
        q[kSecValueData as String] = Data(key.utf8)
        q[kSecAttrAccessControl as String] = access
        let status = SecItemAdd(q as CFDictionary, nil)
        guard status == errSecSuccess else { throw KeychainError(status: status) }
    }

    enum ReadResult {
        case key(String)
        case cancelled
        case missing
        case failed(String)
    }

    /// The key, after Touch ID. `reason` finishes macOS's sentence
    /// "CleanPassword Helper is trying to …".
    static func read(account: String, reason: String) -> ReadResult {
        let ctx = LAContext()
        ctx.localizedReason = reason
        var q = query(account: account)
        q[kSecReturnData as String] = true
        q[kSecUseAuthenticationContext as String] = ctx
        var out: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &out)
        switch status {
        case errSecSuccess:
            guard let data = out as? Data, let key = String(data: data, encoding: .utf8) else { return .failed("The kept key is damaged.") }
            return .key(key)
        case errSecUserCanceled:
            return .cancelled
        case errSecItemNotFound:
            return .missing
        default:
            return .failed(KeychainError(status: status).localizedDescription)
        }
    }

    /// Whether a key is kept, without asking for Touch ID.
    static func exists(account: String) -> Bool {
        let ctx = LAContext()
        ctx.interactionNotAllowed = true
        var q = query(account: account)
        q[kSecUseAuthenticationContext as String] = ctx
        let status = SecItemCopyMatching(q as CFDictionary, nil)
        return status == errSecSuccess || status == errSecInteractionNotAllowed
    }

    static func remove(account: String) {
        SecItemDelete(query(account: account) as CFDictionary)
    }

    /// Every key kept for an extension, as when it's no longer allowed.
    static func removeAll(extensionId: String) {
        var q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecUseDataProtectionKeychain as String: true,
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitAll,
        ]
        let ctx = LAContext()
        ctx.interactionNotAllowed = true
        q[kSecUseAuthenticationContext as String] = ctx
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let items = out as? [[String: Any]] else { return }
        for item in items {
            if let account = item[kSecAttrAccount as String] as? String, account.hasPrefix(extensionId + "/") {
                remove(account: account)
            }
        }
    }
}

struct KeychainError: LocalizedError {
    let status: OSStatus

    var errorDescription: String? {
        if status == errSecMissingEntitlement {
            return "CleanPassword Helper isn't signed with its keychain entitlement (see mac/README.md)."
        }
        let message = SecCopyErrorMessageString(status, nil) as String? ?? "error"
        return "Keychain: \(message) (\(status))."
    }
}
