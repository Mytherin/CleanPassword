import SwiftUI

/// The app's state: set up, locked or unlocked, the items, and syncing.
/// Everything the vault does happens in the Rust core (`Core`).
@MainActor
final class VaultStore: ObservableObject {
    enum Phase: Equatable {
        case setup
        case locked(LockedVault)
        case unlocked
    }

    @Published var phase: Phase = .setup
    @Published var items: [VaultItem] = []
    /// Recently Deleted.
    @Published var trash: [VaultItem] = []
    /// Weak and reused passwords (the Security tile).
    @Published var findings: [AuditFinding] = []
    /// Logins that are copies of another for the same site (saved once per
    /// host by a browser), to merge.
    @Published var duplicates: UInt64 = 0
    @Published var syncing = false
    @Published var syncMessage: String?
    @Published var lastSync: Date?
    @Published var notice: String?

    /// Lock after this many seconds in the background (0: at once). Until
    /// then, the app and AutoFill open again without the PIN.
    @AppStorage(SessionKey.autoLockKey, store: SessionKey.defaults) var autoLockSeconds = SessionKey.defaultAutoLock
    private var backgroundedAt: Date?

    init() {
        SessionKey.migrateAutoLock()
        refreshPhase()
        // Locked as the iPhone locks (whatever the auto-lock delay): the
        // passwords aren't left decrypted in memory on a locked phone. The
        // key is kept (readable only once the iPhone is unlocked again), so
        // coming back before "Lock After" needs no PIN.
        NotificationCenter.default.addObserver(forName: UIApplication.protectedDataWillBecomeUnavailableNotification, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in
                if self?.phase == .unlocked { self?.lock(keepingKey: true) }
            }
        }
    }

    var vaultId: String? {
        SavedVault.load().flatMap { lockedVault(saved: $0) }?.vaultId
    }

    /// `unlocked`: when known (locking), so as not to wait for the core's
    /// queue, which a running sync holds.
    func refreshPhase(unlocked: Bool? = nil) {
        if let saved = SavedVault.load(), let info = lockedVault(saved: saved) {
            phase = (unlocked ?? Core.shared.isUnlocked) ? .unlocked : .locked(info)
            lastSync = info.lastSync.map { Date(timeIntervalSince1970: TimeInterval($0)) }
        } else {
            phase = .setup
        }
    }

    // MARK: Setting up and unlocking

    func probe(settings: S3Settings, keys: AwsKeys) async throws -> RemoteVault? {
        try await Core.shared.detached { try fetchRemoteVault(settings: settings, keys: keys) }
    }

    func create(settings: S3Settings, keys: AwsKeys, password: String) async throws {
        let s = try await Core.shared.detached { try VaultSession.create(settings: settings, keys: keys, password: password) }
        await opened(s)
    }

    func join(settings: S3Settings, keys: AwsKeys, remote: RemoteVault, password: String) async throws {
        let s = try await Core.shared.detached { try VaultSession.join(settings: settings, keys: keys, remote: remote, password: password) }
        await opened(s)
    }

    func unlock(password: String) async throws {
        guard let saved = SavedVault.load() else { return refreshPhase() }
        let s = try await Core.shared.detached { try VaultSession.unlock(saved: saved, password: password) }
        await opened(s, from: saved)
        // Face ID's copy of the key may be from before a master password
        // change (made elsewhere, or taken up by the AutoFill extension).
        if let id = vaultId, BiometricKey.exists(vaultId: id), let key = try? await Core.shared.run({ $0.key() }) {
            try? BiometricKey.store(key: key, vaultId: id)
        }
    }

    /// Unlocks with the key in the keychain, after Face ID. False if that
    /// isn't set up, or was cancelled.
    func unlockWithBiometrics() async -> Bool {
        guard let saved = SavedVault.load(), let id = vaultId else { return false }
        let key = await Core.shared.detachedValue { BiometricKey.read(vaultId: id, reason: "Unlock CleanPassword") }
        guard let key, let s = try? await Core.shared.detached({ try VaultSession.unlockWithKey(saved: saved, key: key) }) else { return false }
        await opened(s, from: saved)
        return true
    }

    /// Unlocks without asking, with the key kept since CleanPassword was
    /// last used, if "Lock After" hasn't passed since. False if it has.
    func resume() async -> Bool {
        guard case .locked = phase, let saved = SavedVault.load(), let id = vaultId, let key = SessionKey.read(vaultId: id) else { return false }
        guard let s = try? await Core.shared.detached({ try VaultSession.unlockWithKey(saved: saved, key: key) }) else {
            SessionKey.remove(vaultId: id)
            return false
        }
        await opened(s, from: saved)
        return true
    }

    /// Keeps the key until "Lock After" from now (or forgets it, with
    /// "Immediately").
    func rememberKey() async {
        guard phase == .unlocked, let id = vaultId, let key = try? await Core.shared.run({ $0.key() }) else { return }
        SessionKey.remember(key: key, vaultId: id)
    }

    /// Unlocks with the PIN. Nil when unlocked, else what to tell the user
    /// (a wrong PIN, how many tries are left, or that PIN unlock is off).
    func unlockWithPin(_ pin: String) async -> String? {
        guard let saved = SavedVault.load(), let id = vaultId else { return "There's no vault on this \(ThisDevice.name)." }
        let outcome = await Core.shared.detachedValue { PinKey.unlock(pin: pin, vaultId: id) }
        guard case .key(let key) = outcome else {
            objectWillChange.send()
            return PinKey.explain(outcome)
        }
        do {
            let s = try await Core.shared.detached { try VaultSession.unlockWithKey(saved: saved, key: key) }
            await opened(s, from: saved)
            return nil
        } catch {
            // The right PIN, but its key is from before the master password
            // changed: PIN unlock can't work again until it's set up anew.
            PinKey.remove(vaultId: id)
            objectWillChange.send()
            return "The master password was changed, so PIN unlock was turned off. Use the master password."
        }
    }

    var pinOn: Bool {
        vaultId.map { PinKey.exists(vaultId: $0) } ?? false
    }

    /// Turns PIN unlock on with this PIN, or off (nil).
    func setPin(_ pin: String?) async throws {
        guard let id = vaultId else { return }
        if let pin {
            let key = try await Core.shared.run { $0.key() }
            try await Core.shared.detached { try PinKey.store(key: key, pin: pin, vaultId: id) }
        } else {
            PinKey.remove(vaultId: id)
        }
        objectWillChange.send()
    }

    private func opened(_ s: VaultSession, from saved: String? = nil) async {
        await Core.shared.open(s, from: saved)
        try? await Core.shared.persist()
        // Unlocked with a master password changed on another device: this
        // iPhone moved to the new vault key.
        if (try? await Core.shared.run({ $0.keyChanged() })) == true { await keyChanged() }
        phase = .unlocked
        await rememberKey()
        await reload()
        if let d = lockedDraft {
            lockedDraft = nil
            reopenDraft = d
        }
        sync()
    }

    // MARK: Drafts

    /// An editor's unsaved work.
    struct Draft: Identifiable {
        let id = UUID()
        var itemId: String?
        var original: ItemFields
        var edited: ItemFields
    }

    /// What the open editor holds, as it's typed (not published: it changes
    /// with every key).
    var editing: Draft?
    /// The editor that was open when the vault locked, until it's unlocked.
    private var lockedDraft: Draft?
    /// That editor, to open again now that the vault is unlocked.
    @Published var reopenDraft: Draft?

    /// An `otpauth://` link opened in the app, to set up on a login (once
    /// unlocked).
    struct CodeLink: Identifiable {
        let id = UUID()
        let link: String
    }
    @Published var codeLink: CodeLink?
    /// A link for the editor that's open (it takes it as the code).
    @Published var editorCodeLink: String?

    /// An `otpauth://` link: into the open editor (the user came back from
    /// scanning the site's QR code with the Camera app), or into the
    /// editor that's reopened after unlocking; else to choose a login for.
    func open(url: URL) {
        let text = url.absoluteString
        guard url.scheme?.lowercased() == "otpauth" else { return }
        guard isValidTotp(secret: text) else {
            notice = "That verification code link isn't valid."
            return
        }
        if phase == .unlocked, let d = editing, d.edited.kind == .login {
            editorCodeLink = text
        } else if phase != .unlocked, var d = lockedDraft, d.edited.kind == .login {
            d.edited.totp = text
            lockedDraft = d
        } else {
            codeLink = CodeLink(link: text)
        }
    }

    /// Whether the unlock screen starts Face ID by itself. Not right after
    /// Lock Now: the user is looking at the phone, so it would unlock again.
    private(set) var offerBiometrics = true

    /// Locks, and forgets what was shown (passwords included); an open
    /// editor's work is kept to reopen after unlocking. `keepingKey`: as the
    /// iPhone locks, the key stays until "Lock After" (see `resume`).
    func lock(manually: Bool = false, keepingKey: Bool = false) {
        offerBiometrics = !manually
        if !keepingKey, let id = vaultId { SessionKey.remove(vaultId: id) }
        if let d = editing { lockedDraft = d }
        editing = nil
        Core.shared.lock()
        items = []
        trash = []
        findings = []
        refreshPhase(unlocked: false)
    }

    /// Removes the vault from this device (not from S3).
    func forget() {
        editing = nil
        lockedDraft = nil
        reopenDraft = nil
        if let id = vaultId {
            BiometricKey.remove(vaultId: id)
            PinKey.remove(vaultId: id)
            SessionKey.remove(vaultId: id)
        }
        Core.shared.lock()
        SavedVault.remove()
        SuggestionStore.clear()
        SiteIcons.clear()
        codeLink = nil
        editorCodeLink = nil
        items = []
        trash = []
        findings = []
        refreshPhase(unlocked: false)
    }

    // MARK: Items

    func reload() async {
        // Locked meanwhile (lock() already cleared what was shown): leave
        // the suggestions above the keyboard as they are.
        guard let all = try? await Core.shared.run({ s in (s.items(), s.trash(), s.audit(), s.duplicates()) }) else { return }
        (items, trash, findings, duplicates) = all
        SuggestionStore.update(with: items)
    }

    /// Runs a change, saves, reloads and syncs.
    @discardableResult
    func change<T>(_ body: @escaping (VaultSession) throws -> T) async throws -> T {
        let r = try await Core.shared.run(body)
        try await Core.shared.persist()
        await reload()
        sync()
        return r
    }

    func save(id: String?, fields: ItemFields) async throws -> String {
        if let id {
            try await change { try $0.update(id: id, fields: fields) }
            return id
        }
        return try await change { try $0.add(fields: fields) }
    }

    // MARK: Syncing

    /// A change made while a sync was running, to upload when it's done.
    private var syncAgain = false

    func sync() {
        // Not Core.shared.isUnlocked: that waits for the core's queue, which
        // a running sync holds while it's on the network.
        guard !syncing else {
            syncAgain = true
            return
        }
        guard phase == .unlocked else { return }
        syncing = true
        syncAgain = false
        Task {
            defer {
                syncing = false
                if syncAgain { sync() }
            }
            do {
                let r = try await Core.shared.run { try $0.sync() }
                try await Core.shared.persist()
                lastSync = Date()
                syncMessage = nil
                if r.passwordChangedElsewhere {
                    notice = "The master password was changed on another device. Use the new one from now on."
                }
                await reload()
            } catch {
                syncMessage = message(error)
                // Another device changed the master password (and the vault
                // key): the new password unlocks, and moves this device to it.
                if (try? await Core.shared.run({ $0.passwordChangedElsewhere() })) == true {
                    lock()
                    notice = "The master password was changed on another device. Unlock with the new one."
                }
            }
        }
    }

    // MARK: Face ID

    /// The vault key changed (a new master password, here or on another
    /// device): Face ID's copy is replaced. A PIN can't seal the new key
    /// without the PIN, so PIN unlock is turned off.
    func keyChanged() async {
        guard let id = vaultId, let key = try? await Core.shared.run({ $0.key() }) else { return }
        if BiometricKey.exists(vaultId: id) { try? BiometricKey.store(key: key, vaultId: id) }
        if phase == .unlocked { SessionKey.remember(key: key, vaultId: id) }
        if PinKey.exists(vaultId: id) {
            PinKey.remove(vaultId: id)
            notice = "The master password changed, so PIN unlock was turned off. Choose a PIN again in Settings."
        }
        objectWillChange.send()
    }

    var biometricsOn: Bool {
        vaultId.map { BiometricKey.exists(vaultId: $0) } ?? false
    }

    func setBiometrics(_ on: Bool) async throws {
        guard let id = vaultId else { return }
        if on {
            let key = try await Core.shared.run { $0.key() }
            try BiometricKey.store(key: key, vaultId: id)
        } else {
            BiometricKey.remove(vaultId: id)
        }
        objectWillChange.send()
    }

    // MARK: Background

    func enteredBackground() {
        backgroundedAt = Date()
        if autoLockSeconds == 0 {
            lock()
        } else if phase == .unlocked, let id = vaultId {
            // "Lock After" counts from leaving the app.
            SessionKey.extend(vaultId: id)
        }
    }

    func enteredForeground() {
        if let t = backgroundedAt, Date().timeIntervalSince(t) >= TimeInterval(autoLockSeconds), phase == .unlocked {
            lock()
        } else if phase == .unlocked {
            Task {
                // The AutoFill extension may have saved a passkey meanwhile.
                // Otherwise the suggestions are registered again anyway:
                // iOS drops them while AutoFill is off, so turning it on in
                // Settings and coming back fills the keyboard's list.
                if await Core.shared.reloadIfChangedOnDisk() { await reload() } else { SuggestionStore.update(with: items) }
                sync()
            }
        }
        backgroundedAt = nil
    }
}
