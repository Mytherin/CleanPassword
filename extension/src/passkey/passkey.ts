// The passkey window: "Sign in to example.com with a passkey?" or "Save a
// passkey for example.com?", opened by the service worker when a page asks
// (see the Passkeys section of src/background/index.ts). A window of its
// own, so the page can't cover it or click in it. It unlocks the vault if
// needed, and offers the browser's own passkeys ("another device") instead.

import type { PasskeyState } from "../shared/types";
import { ask, CoreError, h, monogram } from "../shared/ui";

const token = location.hash.slice(1);
const root = document.getElementById("root")!;
let shownAt = performance.now();

/** Acts only on trusted clicks, and not in the window's first moments. */
async function answer(e: Event, action: string, extra: Record<string, unknown> = {}): Promise<void> {
  if (!e.isTrusted || performance.now() - shownAt < 400) return;
  const r = await ask<{ error: string | null }>("passkey-answer", { token, action, ...extra }).catch((x: Error) => ({ error: x.message }));
  if (r.error) {
    root.append(h("div", { class: "error", role: "alert" }, r.error));
  } else {
    window.close();
  }
}

/** The browser's own passkeys instead: a security key (straight to "touch
 *  your key"), or the browser's chooser (a phone, Windows Hello, ...); then
 *  the last button (Cancel, or OK where the site has the passkey already). */
function otherWays(last: HTMLElement = h("button", { class: "btn", onclick: (e: Event) => void answer(e, "cancel") }, "Cancel")): HTMLElement {
  return h(
    "div",
    { class: "actions" },
    h("button", { class: "btn", onclick: (e: Event) => void answer(e, "security-key") }, "Use Security Key"),
    h("button", { class: "btn", onclick: (e: Event) => void answer(e, "fallback") }, "Use Phone or Another Device"),
    last,
  );
}

async function draw(): Promise<void> {
  const s = await ask<PasskeyState | null>("passkey-state", { token }).catch(() => null);
  if (!s) return window.close();
  shownAt = performance.now();
  const site = s.rpName || s.rpId;
  const title =
    s.kind === "get" ? `Sign in to ${s.host} with a passkey?` : s.excluded ? `A passkey for ${s.userName || "this account"} is already saved` : `Save a passkey for ${s.userName || "your account"} on ${s.rpId}?`;
  const head = h("div", { class: "head" }, monogram(site), h("h1", {}, title));
  const body: Node[] = [];
  // The site requires the user verified: the master password with the answer.
  const verify = h("input", { type: "password", placeholder: "Master password", autocomplete: "current-password" }) as HTMLInputElement;
  const withPassword = (extra: Record<string, unknown>) => (s.askPassword ? { ...extra, password: verify.value } : extra);
  if (s.askPassword && !s.locked && !s.excluded) {
    body.push(h("p", { class: "muted", style: "margin:0; text-align:center" }, `${s.host} asks you to confirm it's you.`), verify);
    setTimeout(() => verify.focus(), 0);
  }

  if (s.locked) {
    const pw = h("input", { type: "password", placeholder: "Master password", autocomplete: "current-password" });
    const err = h("div", { class: "error", role: "alert" });
    const form = h("form", { style: "display:flex; flex-direction:column; gap:8px" }, h("p", { class: "muted", style: "margin:0" }, "Unlock CleanPassword to continue."), pw, err,
      h("button", { class: "btn primary", type: "submit" }, "Unlock"));
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await ask("unlock", { password: pw.value });
        await draw();
      } catch (x) {
        err.textContent = x instanceof CoreError && x.kind === "WrongPassword" ? "That's not the master password." : (x as Error).message;
      }
    });
    body.push(form);
    setTimeout(() => pw.focus(), 0);
  } else if (s.kind === "get") {
    if (!s.choices.length) body.push(h("p", { class: "muted" }, `CleanPassword has no passkey for ${s.rpId}.`));
    else {
      body.push(h("div", { class: "list" }, ...s.choices.map((c) =>
        h("button", { class: "row", onclick: (e: Event) => void answer(e, "use", withPassword({ itemId: c.item_id, credentialId: c.credential_id })) },
          h("span", { class: "mono", style: "background:var(--accent)" }, "🔑"),
          h("span", { class: "text" }, h("div", { class: "title" }, c.user_name || c.user_display_name || c.item_name), h("div", { class: "sub" }, c.item_name))))));
    }
  } else if (s.excluded) {
    // The site's list of passkeys it has for the account holds the one in
    // CleanPassword: another one may still go on a security key or phone.
    body.push(h("p", { class: "muted", style: "text-align:center" }, `CleanPassword already has a passkey for this account on ${s.rpId}. To add another, use a security key or another device.`),
      otherWays(h("button", { class: "btn primary", onclick: (e: Event) => void answer(e, "excluded") }, "OK")));
  } else {
    const target = h("select", {}, h("option", { value: "" }, "A new login"), ...s.logins.map((l) => h("option", { value: l.id }, `${l.name}${l.username ? ` (${l.username})` : ""}`)));
    const same = s.logins.find((l) => l.username && l.username.toLowerCase() === s.userName.toLowerCase());
    if (same) target.value = same.id;
    body.push(h("p", { class: "muted", style: "margin:0; text-align:center" }, "A passkey lets you sign in without a password. It's kept in CleanPassword, encrypted, on all your devices."));
    if (s.logins.length) body.push(h("label", {}, "Save on", target));
    body.push(h("button", { class: "btn primary", onclick: (e: Event) => void answer(e, "create", withPassword({ itemId: target.value })) }, "Save Passkey"));
  }
  root.replaceChildren(head, ...(body.filter(Boolean) as Node[]), s.excluded ? h("div", {}) : otherWays());}

void draw();
