# CleanPassword Helper (Touch ID for Chrome on the Mac)

Chrome can't ask for Touch ID itself, so, as Bitwarden does with its desktop app, the extension asks a small Mac app: CleanPassword Helper. Chrome starts it when the extension needs it ([native messaging](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging)); it needn't be running.

- **The vault key is kept in the macOS keychain**, as the iPhone app keeps it for Face ID: on this Mac only, readable only after Touch ID, and forgotten when the enrolled fingers change. The extension hands it over when you turn Touch ID on (and again whenever the key changes: a new master password).
- **Unlocking:** the popup asks for Touch ID as it opens. The service worker does the unlocking, so it's done even if the popup closes meanwhile. The master password always works too, and is needed after the master password changes on another device.
- **Per extension:** Chrome tells the helper which extension started it, and keys are kept per extension and vault, so no other extension allowed to start the helper can read CleanPassword's key. Removing an extension in the helper's window deletes its keys.
- **Chrome, Edge, Brave, Vivaldi, Arc and Chromium**, as found in `~/Library/Application Support`.

## Building it

```sh
brew install xcodegen
cd mac && xcodegen && open CleanPasswordHelper.xcodeproj
```

Choose your team under Signing & Capabilities (or set `DEVELOPMENT_TEAM` in `project.yml`): the keychain item that needs Touch ID requires the `keychain-access-groups` entitlement, which only a signed app gets. Without it the helper answers "CleanPassword Helper isn't signed with its keychain entitlement". Build, then copy **CleanPassword Helper.app** to /Applications.

## Setting it up

1. Open CleanPassword Helper once. It registers itself with every Chromium browser it finds. Keep it in /Applications, since the browsers start it from there; if you move it, open it again.
2. In the extension: **Settings → Unlock with Touch ID**. Chrome asks for permission to "communicate with cooperating native applications". This permission is optional, so installing the extension doesn't ask for it.
3. The first time, the extension doesn't know about the helper yet: choose **Set Up CleanPassword Helper**. The helper opens and asks whether to allow this extension's ID. Allow it, then turn Touch ID on again. (Or paste the ID from **Copy Extension ID** into the helper's window.)

The helper needs the extension's ID because an unpacked extension gets an ID of its own on each computer.

## The protocol

Each message is a 32-bit length followed by JSON, as Chrome's native messaging works. Every request has `type` and `vault` (the vault's id):

| `type` | Reply |
| --- | --- |
| `status` | `{ok, available, biometry, stored}`: whether Touch ID is there, and whether a key is kept for this vault. |
| `store` (with `key`) | `{ok}`: keeps the key behind Touch ID. |
| `read` | `{ok, key}` after Touch ID, or `{ok: false, error: "cancelled" \| "missing" \| …}`. |
| `remove` | `{ok}`. |
