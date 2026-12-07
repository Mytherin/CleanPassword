import SwiftUI

/// The window: which extensions may unlock with Touch ID, and in which
/// browsers the helper is set up. The extension's "Set Up CleanPassword
/// Helper" opens cleanpassword-helper://allow?extension=<id>, which asks
/// here before allowing it.
struct HelperApp: App {
    @StateObject private var model = HelperModel()

    var body: some Scene {
        Window("CleanPassword Helper", id: "main") {
            HelperView()
                .environmentObject(model)
                .onOpenURL { model.open($0) }
        }
        .windowResizability(.contentSize)
    }
}

@MainActor
final class HelperModel: ObservableObject {
    @Published var allowed = Installer.allowed
    @Published var pending: String?
    @Published var error: String?

    init() {
        // Points the manifests at this copy of the app, wherever it is now.
        refresh { try Installer.install() }
    }

    func open(_ url: URL) {
        guard url.scheme == "cleanpassword-helper", url.host == "allow",
              let id = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems?.first(where: { $0.name == "extension" })?.value
        else { return }
        if Installer.isExtensionId(id), !allowed.contains(id) { pending = id }
    }

    func allow(_ id: String) {
        pending = nil
        refresh { try Installer.allow(id) }
    }

    func disallow(_ id: String) {
        refresh { try Installer.disallow(id) }
    }

    private func refresh(_ f: () throws -> Void) {
        do {
            try f()
            error = nil
        } catch {
            self.error = error.localizedDescription
        }
        allowed = Installer.allowed
    }
}

struct HelperView: View {
    @EnvironmentObject private var model: HelperModel
    @State private var typed = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 12) {
                Image(systemName: "touchid").font(.system(size: 36)).foregroundStyle(.pink)
                VStack(alignment: .leading) {
                    Text("CleanPassword Helper").font(.title2.bold())
                    Text("Unlocks CleanPassword in Chrome with Touch ID. The vault key stays in this Mac's keychain, readable only after Touch ID.")
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            if !KeychainKey.isAvailable {
                Label("Touch ID isn't set up on this Mac: add a fingerprint in System Settings → Touch ID & Password.", systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.orange)
            }

            if let id = model.pending {
                GroupBox {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Let this extension unlock with Touch ID?").font(.headline)
                        Text(id).font(.system(.body, design: .monospaced)).textSelection(.enabled)
                        Text("Only allow it if it's the ID shown in CleanPassword's settings.").foregroundStyle(.secondary)
                        HStack {
                            Spacer()
                            Button("Don't Allow") { model.pending = nil }
                            Button("Allow") { model.allow(id) }.keyboardShortcut(.defaultAction)
                        }
                    }
                    .padding(4)
                }
            }

            GroupBox("Extensions") {
                VStack(alignment: .leading, spacing: 6) {
                    if model.allowed.isEmpty {
                        Text("None yet: in CleanPassword's settings, turn on Unlock with Touch ID, then choose Set Up CleanPassword Helper.")
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    ForEach(model.allowed, id: \.self) { id in
                        HStack {
                            Text(id).font(.system(.body, design: .monospaced)).textSelection(.enabled)
                            Spacer()
                            Button("Remove") { model.disallow(id) }
                        }
                    }
                    HStack {
                        TextField("Extension ID", text: $typed).font(.system(.body, design: .monospaced))
                        Button("Add") {
                            model.allow(typed.trimmingCharacters(in: .whitespaces))
                            typed = ""
                        }
                        .disabled(typed.isEmpty)
                    }
                }
                .padding(4)
            }

            Text(browsersLine).font(.footnote).foregroundStyle(.secondary)

            if let error = model.error {
                Text(error).foregroundStyle(.red)
            }
        }
        .padding(20)
        .frame(width: 480)
    }

    private var browsersLine: String {
        let names = Installer.installedBrowsers.map { $0.name }
        if names.isEmpty { return "No Chromium browser found." }
        return "Set up for \(names.formatted(.list(type: .and))). Keep this app where it is (in Applications): the browsers start it from here; open it again after moving it."
    }
}
