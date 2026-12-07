import Foundation

// Started by Chrome (with the extension's origin as an argument): the
// native-messaging host, without any window or Dock icon. Opened by the
// user: the window that sets it up.
if let host = NativeHost(arguments: CommandLine.arguments) {
    host.run()
    exit(0)
}
HelperApp.main()
