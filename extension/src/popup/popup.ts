// The popup (the toolbar button): setting up the vault, unlocking it, and
// everything done with it. All vault work happens in the service worker;
// this page asks it with messages.

import type { Credentials, Item, ItemData, Match, PromptState, Recipe, S3Config, Settings, SyncReport } from "../shared/types";
import { ask, copy, CoreError, h, monogram } from "../shared/ui";

const app = document.getElementById("app")!;
if (new URLSearchParams(location.search).has("window")) document.body.classList.add("window");

interface State {
  state: "setup" | "locked" | "unlocked";
  info: { config: S3Config; vault_id: string; last_sync: string | null; password_changed_elsewhere?: boolean } | null;
  lastSync: { at: string; error: string | null; report: SyncReport | null };
  unsynced: boolean;
}

/** Touch ID through CleanPassword Helper (Chrome on the Mac). */
interface TouchIdStatus {
  on: boolean;
  installed: boolean;
  available: boolean;
  biometry: string;
  stored: boolean;
  error?: string;
}

// ---- Plumbing ------------------------------------------------------------------------

function screen(title: string | Node, left: Node | null, right: Node[], ...body: (Node | null)[]): void {
  app.replaceChildren(
    h("header", {}, left, typeof title === "string" ? h("h1", {}, title) : title, ...right),
    h("div", { class: "content" }, ...body),
  );
}

/** A list's search box, in its header in place of the title (as on the
 *  main screen); it calls `onInput` with the query as it's typed. */
function searchBox(title: string, onInput: (query: string) => void): HTMLInputElement {
  const box = input({ class: "search", type: "search", placeholder: `Search ${title}`, "aria-label": `Search ${title}` });
  box.addEventListener("input", () => onInput(box.value));
  setTimeout(() => box.focus());
  return box;
}

/** Whether an item has every word of a query in its name, user name,
 *  websites, folder or notes (as the core's search). */
function itemMatches(i: Item, query: string): boolean {
  const hay = [i.name, i.username, ...i.uris.map((u) => u.uri), i.folder, i.notes].join("\n").toLowerCase();
  return query.toLowerCase().split(/\s+/).filter(Boolean).every((w) => hay.includes(w));
}

/** A searched list's "nothing found" line, hidden until nothing is. */
function noneFound(): HTMLElement {
  const p = h("p", { class: "muted", style: "padding: 12px" }, "Nothing found.");
  p.hidden = true;
  return p;
}

/** Hides the rows that don't match a query; shows `none` if all are hidden. */
function filterRows(rows: { i: Item; row: HTMLElement }[], none: HTMLElement, query: string): void {
  for (const r of rows) r.row.hidden = !!query && !itemMatches(r.i, query);
  none.hidden = !rows.length || rows.some((r) => !r.row.hidden);
}

function back(to: () => void): HTMLButtonElement {
  return h("button", { class: "icon", title: "Back", "aria-label": "Back", onclick: to }, "‹");
}

function errorBox(): HTMLDivElement {
  return h("div", { class: "error", role: "alert" });
}

async function run(err: HTMLElement, f: () => Promise<void>, button?: HTMLButtonElement): Promise<void> {
  err.textContent = "";
  if (button) button.disabled = true;
  try {
    await f();
  } catch (e) {
    err.textContent = e instanceof CoreError && e.kind === "WrongPassword" ? "That's not the master password." : (e as Error).message;
  } finally {
    if (button) button.disabled = false;
  }
}

/** A bar and a line saying what's going on, for the slow steps: deriving the
 *  key from the master password (a bar that moves, as there's no telling how
 *  far along it is) and downloading the vault (one that fills). */
function progressBox(): { el: HTMLElement; show: (text: string, done?: number, total?: number) => void; hide: () => void } {
  const bar = h("div", {});
  const label = h("div", { class: "small muted" });
  const el = h("div", { class: "progress", role: "status", "aria-live": "polite" }, h("div", { class: "meter" }, bar), label);
  el.hidden = true;
  return {
    el,
    show(text, done, total) {
      el.hidden = false;
      label.textContent = text;
      const known = total !== undefined && total > 0;
      bar.classList.toggle("busy", !known);
      bar.style.width = known ? `${Math.round(((done ?? 0) / total) * 100)}%` : "";
    },
    hide() {
      el.hidden = true;
    },
  };
}

/** Shows a step's progress while it runs; hides it if it fails. */
async function withProgress<T>(p: ReturnType<typeof progressBox>, text: string, f: () => Promise<T>): Promise<T> {
  p.show(text);
  try {
    return await f();
  } catch (e) {
    p.hide();
    throw e;
  }
}

/** The first download of a vault joined here, with how far it's got. */
async function download(p: ReturnType<typeof progressBox>): Promise<void> {
  const listener = (m: { type?: string; done?: number; total?: number }) => {
    if (m?.type === "sync-progress" && typeof m.done === "number" && typeof m.total === "number") {
      p.show("Downloading your passwords…", m.done, m.total);
    }
  };
  chrome.runtime.onMessage.addListener(listener);
  try {
    await withProgress(p, "Downloading your passwords…", () => ask("sync"));
  } finally {
    chrome.runtime.onMessage.removeListener(listener);
  }
}

function input(attrs: Record<string, string | boolean>): HTMLInputElement {
  return h("input", { autocomplete: "off", spellcheck: "false", ...attrs });
}

function strengthMeter(): { el: HTMLElement; update: (pw: string) => Promise<void> } {
  const bar = h("div", { style: "width:0" });
  const label = h("span", { class: "small muted" });
  const el = h("div", {}, h("div", { class: "meter" }, bar), label);
  return {
    el,
    update: async (pw: string) => {
      const s = await ask<{ bits: number; score: number }>("strength", { password: pw });
      const colors = ["#ff3b30", "#ff9500", "#ffcc00", "#34c759", "#30b158"];
      const words = ["Very weak", "Weak", "Fair", "Strong", "Very strong"];
      bar.style.width = `${(s.score + 1) * 20}%`;
      bar.style.background = colors[s.score];
      label.textContent = pw ? words[s.score] : "";
    },
  };
}

// ---- Start ------------------------------------------------------------------------------

/** `touchId`: ask for Touch ID straight away if it's set up (not right
 *  after Lock Now). */
async function start(touchId = true): Promise<void> {
  const s = await ask<State>("state");
  if (s.state === "setup") return setup();
  if (s.state === "locked") return unlock(s, touchId);
  return home();
}

// ---- Setup ----------------------------------------------------------------------------------

function setup(prefill?: { config: S3Config; credentials: Credentials }): void {
  const bucket = input({ placeholder: "my-bucket", value: prefill?.config.bucket ?? "" });
  const region = input({ placeholder: "us-east-1", value: prefill?.config.region ?? "us-east-1" });
  const prefix = input({ placeholder: "CleanPassword", value: prefill?.config.prefix ?? "CleanPassword" });
  const endpoint = input({ placeholder: "https://… (only for R2, MinIO, …)", value: prefill?.config.endpoint ?? "" });
  const keyId = input({ placeholder: "AKIA…", value: prefill?.credentials.access_key_id ?? "" });
  const secret = input({ type: "password", placeholder: "Secret access key", value: prefill?.credentials.secret_access_key ?? "" });
  const err = errorBox();
  const go = h("button", { class: "btn primary", type: "submit" }, "Continue");
  const form = h("form", { class: "form" },
    h("label", {}, "Bucket", bucket),
    h("label", {}, "Region", region),
    h("label", {}, "Folder in the bucket", prefix),
    h("details", {}, h("summary", { class: "small muted" }, "S3-compatible service"), h("label", { style: "margin-top:8px" }, "Endpoint", endpoint)),
    h("label", {}, "Access key ID", keyId),
    h("label", {}, "Secret access key", secret),
    err,
    h("div", { style: "display:flex; justify-content:flex-end" }, go),
  );
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    void run(err, async () => {
      const config: S3Config = { bucket: bucket.value.trim(), region: region.value.trim(), prefix: prefix.value.trim(), endpoint: endpoint.value.trim() || null };
      const credentials: Credentials = { access_key_id: keyId.value.trim(), secret_access_key: secret.value.trim() };
      if (config.endpoint) {
        // Another service's address needs the browser's permission.
        const origin = new URL(config.endpoint).origin + "/*";
        if (!(await chrome.permissions.request({ origins: [origin] }))) throw new Error("CleanPassword needs permission to reach that address.");
      }
      const { exists } = await ask<{ exists: boolean }>("probe", { config, credentials });
      choosePassword(config, credentials, exists);
    }, go);
  });
  screen("CleanPassword", null, [],
    h("div", { class: "welcome" },
      h("h2", {}, "Your passwords, in your own S3 bucket"),
      h("p", { class: "muted" }, "Everything is encrypted on this device with your master password before it goes to S3. Use an IAM user that can only reach this bucket (see the README)."),
    ),
    form,
  );
}

function choosePassword(config: S3Config, credentials: Credentials, exists: boolean): void {
  const pw = input({ type: "password", autocomplete: "new-password", placeholder: "Master password" });
  const again = input({ type: "password", autocomplete: "new-password", placeholder: "Again" });
  const meter = strengthMeter();
  const err = errorBox();
  const go = h("button", { class: "btn primary", type: "submit" }, exists ? "Unlock" : "Create vault");
  const progress = progressBox();
  pw.addEventListener("input", () => void meter.update(pw.value));
  const form = h("form", { class: "form" },
    exists
      ? h("p", { class: "muted" }, `There's a vault in ${config.bucket}/${config.prefix}. Enter its master password to use it here.`)
      : h("p", { class: "muted" }, "Choose a master password: at least 10 characters, ideally a few unrelated words. It can't be recovered if you forget it."),
    h("label", {}, "Master password", pw),
    exists ? null : meter.el,
    exists ? null : h("label", {}, "Confirm", again),
    err,
    h("div", { style: "display:flex; justify-content:flex-end" }, go),
    progress.el,
  );
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    void run(err, async () => {
      if (!exists && pw.value !== again.value) throw new Error("The passwords don't match.");
      await withProgress(progress, exists ? "Unlocking with your master password…" : "Creating your vault…", () =>
        ask(exists ? "join" : "create", { config, credentials, password: pw.value }));
      if (exists) await download(progress);
      await home();
    }, go);
  });
  screen(exists ? "Unlock vault" : "New vault", back(() => setup({ config, credentials })), [], form);
  pw.focus();
}

// ---- Unlock --------------------------------------------------------------------------------

function unlock(s: State, autoTouchId = false): void {
  const pw = input({ type: "password", autocomplete: "current-password", placeholder: "Master password" });
  const err = errorBox();
  const go = h("button", { class: "btn primary", type: "submit" }, "Unlock");
  const progress = progressBox();
  const form = h("form", { class: "form", style: "margin-top: 40px" },
    h("div", { style: "text-align:center; font-size:36px" }, "🔒"),
    h("p", { class: "muted", style: "text-align:center" }, s.info ? `${s.info.config.bucket}/${s.info.config.prefix}` : ""),
    s.info?.password_changed_elsewhere ? h("p", { class: "warn", style: "text-align:center" }, "The master password was changed on another device: unlock with the new one.") : "",
    pw, err,
    h("div", { style: "display:flex; justify-content:center" }, go),
    progress.el,
  );
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    void run(err, async () => {
      const r = await withProgress(progress, "Unlocking…", () => ask<{ back?: boolean }>("unlock", { password: pw.value }));
      // Opened by a page's menu: back to it (the menu shows the logins).
      if (r.back) return window.close();
      await home();
    }, go);
  });
  screen("CleanPassword", null, [], form,
    h("div", { style: "text-align:center; padding: 20px" },
      h("button", { class: "link small", onclick: () => void forget() }, "Remove the vault from this browser…")),
  );
  pw.focus();
  if (!s.info?.password_changed_elsewhere) void offerTouchId(form, go, err, progress, autoTouchId);
}

/** "Unlock with Touch ID" under the password, when it's set up here; asks
 *  straight away if `auto`. The worker does the unlocking, so it's done even
 *  if this popup closes while Touch ID asks. */
async function offerTouchId(form: HTMLElement, go: HTMLButtonElement, err: HTMLElement, progress: ReturnType<typeof progressBox>, auto: boolean): Promise<void> {
  if (!(await isMac())) return;
  const st = await ask<TouchIdStatus>("touchid-status").catch(() => null);
  if (!st?.on || !st.installed || !st.available || !st.stored || !form.isConnected) return;
  const button = h("button", { class: "btn", type: "button" }, `Unlock with ${st.biometry}`);
  const tryIt = () =>
    void run(err, async () => {
      const r = await withProgress(progress, `Waiting for ${st.biometry}…`, () => ask<{ ok: boolean; cancelled?: boolean; error?: string; back?: boolean }>("touchid-unlock"));
      progress.hide();
      if (r.ok && r.back) return window.close();
      if (r.ok) return home();
      if (!r.cancelled) throw new Error(r.error || `${st.biometry} didn't unlock the vault.`);
    }, button);
  button.addEventListener("click", tryIt);
  go.parentElement!.append(button);
  if (auto) tryIt();
}

let mac: Promise<boolean> | null = null;
/** Touch ID is offered on the Mac only (where the helper runs). */
function isMac(): Promise<boolean> {
  mac ??= chrome.runtime.getPlatformInfo().then((p) => p.os === "mac", () => false);
  return mac;
}

async function forget(): Promise<void> {
  if (!confirm("Remove the vault from this browser? It stays in S3 (unless changes here haven't synced yet), and you can add it again with the bucket's keys and the master password.")) return;
  await ask("forget");
  await start();
}

// ---- Home: suggestions for this page, and everything --------------------------------------

let query = "";

async function home(): Promise<void> {
  const search = input({ class: "search", type: "search", placeholder: "Search", value: query });
  const list = h("div", {});
  const status = h("div", { class: "status" });
  // The page in the current tab: a new item starts as a login for it.
  let site: Site | null = null;
  const right = [
    h("button", { class: "icon", title: "New item", "aria-label": "New item", onclick: () => edit(null, site) }, "+"),
    h("button", { class: "icon", title: "Generator", "aria-label": "Password generator", onclick: () => void generator() }, "⚄"),
    h("button", { class: "icon", title: "Settings", "aria-label": "Settings", onclick: () => void settingsView() }, "⚙"),
    h("button", { class: "icon", title: "Lock", "aria-label": "Lock", onclick: async () => (await ask("lock"), await start(false)) }, "🔒"),
  ];
  screen(search, null, right, list);
  app.append(status);
  const draw = async () => {
    query = search.value;
    const [tab, items] = await Promise.all([
      ask<{ host: string; site: Site | null; matches: Match[]; pending: PromptState | null }>("tab-matches"),
      ask<Item[]>(query ? "search" : "items", { query }),
    ]);
    site = tab.site;
    const nodes: Node[] = [];
    if (tab.pending && !query) nodes.push(pendingBanner(tab.pending, draw));
    if (tab.matches.length && !query) {
      nodes.push(h("div", { class: "section" }, `For ${tab.host}`));
      for (const m of tab.matches) nodes.push(matchRow(m));
    }
    if (query) {
      nodes.push(h("div", { class: "section" }, `${items.length} found`));
      for (const i of items) nodes.push(itemRow(i));
      return list.replaceChildren(...nodes);
    }
    // The tiles of Apple's Passwords app, then the folders.
    const [findings, trash] = await Promise.all([ask<unknown[]>("audit"), ask<Item[]>("trash")]);
    const codes = items.filter((i) => i.totp);
    const withPasskeys = items.filter((i) => i.passkeys?.length);
    nodes.push(h("div", { class: "tiles" },
      tile("All", "🔑", "#0a84ff", items.length, () => void category("All", items)),
      tile("Passkeys", "👤", "#34c759", withPasskeys.length, () => void category("Passkeys", withPasskeys)),
      tile("Codes", "⏱", "#5e5ce6", codes.length, () => void codesView(codes)),
      tile("Security", "⚠", "#ff3b30", findings.length, () => void audit(home)),
      tile("Deleted", "🗑", "#ff9500", trash.length, () => void trashView(home)),
    ));
    const folders = [...new Set(items.map((i) => i.folder).filter(Boolean))].sort((a, b) => a.localeCompare(b));
    if (folders.length) {
      nodes.push(h("div", { class: "section" }, "Folders"));
      for (const f of folders) {
        const inside = items.filter((i) => i.folder === f);
        nodes.push(h("button", { class: "row", onclick: () => void category(f, inside) },
          h("span", { class: "text" }, h("div", { class: "title" }, `📁 ${f}`)), h("span", { class: "muted" }, String(inside.length))));
      }
    }
    if (!items.length) nodes.push(h("p", { class: "muted", style: "padding: 0 12px" }, "No passwords yet. Add one with +, or import from Bitwarden in Settings."));
    list.replaceChildren(...nodes);
  };
  search.addEventListener("input", () => void draw());
  await draw();
  await drawStatus(status);
  search.focus();
}

async function drawStatus(el: HTMLElement): Promise<void> {
  const s = await ask<State>("state");
  const when = s.lastSync.at ? new Date(s.lastSync.at).toLocaleTimeString() : "never";
  el.replaceChildren(
    h("span", {}, s.lastSync.error ? `⚠ ${s.lastSync.error}` : `Synced ${when}${s.unsynced ? " · changes waiting" : ""}`),
    h("button", { class: "link small", onclick: async () => {
      el.firstChild!.textContent = "Syncing…";
      await ask("sync");
      await drawStatus(el);
    } }, "Sync now"),
  );
}

/** A save waiting in the tab (the sign-in went on to another site), with
 *  the user name to fill in or correct, as the prompt in the page. */
function pendingBanner(p: PromptState, redraw: () => void): HTMLElement {
  const update = p.kind === "update";
  const label = p.kind === "username"
    ? `The new password for ${p.host} has no user name. Which account is it for?`
    : `${update ? "Update" : "Save"} the password for ${p.host}${p.usernameFixed ? ` (${p.username})` : ""}?`;
  let field: HTMLInputElement | null = null;
  let note: HTMLElement | null = null;
  const send = async (answer: string) => {
    await ask("tab-answer-prompt", { answer, ...(field ? { username: field.value } : {}) });
    redraw();
  };
  const save = h("button", { class: "link", onclick: () => void send("save") }, update ? "Update" : "Save");
  if (!p.usernameFixed) {
    const listId = "pending-names";
    field = input({ value: p.username || p.suggestions[0] || "", placeholder: "User name or email", list: listId, "aria-label": "User name" });
    field.style.cssText = "width:100%;margin:6px 0 2px";
    note = h("div", { class: "small" });
    const refresh = () => {
      const empty = !field!.value.trim();
      field!.style.outline = empty ? "2px solid var(--danger)" : "";
      note!.style.color = empty ? "var(--danger)" : "";
      note!.textContent = empty ? "No user name: most sites need one with the password." : !p.username && field!.value === p.suggestions[0] ? "Not found on the page: check it's this account's." : "";
      if (p.kind === "username") save.disabled = empty;
    };
    field.addEventListener("input", refresh);
    refresh();
    return h("div", { class: "warn", style: "margin: 4px" },
      label, field, h("datalist", { id: listId }, ...p.suggestions.map((u) => h("option", { value: u }))), note,
      h("div", {}, save, " · ", h("button", { class: "link", onclick: () => void send("dismiss") }, "Not now")),
    );
  }
  return h("div", { class: "warn", style: "margin: 4px" },
    `${label} `, save, " · ", h("button", { class: "link", onclick: () => void send("dismiss") }, "Not now"),
  );
}

function matchRow(m: Match): HTMLElement {
  const fill = h("button", { class: "btn small fill", onclick: async (e: Event) => {
    e.stopPropagation();
    const r = await ask<{ error: string | null }>("tab-fill", { id: m.id });
    if (r.error) alert(r.error);
    else window.close();
  } }, "Fill");
  return h("div", { class: "row", role: "button", tabindex: "0", onclick: () => void detail(m.id) },
    monogram(m.name), h("span", { class: "text" }, h("div", { class: "title" }, m.name), h("div", { class: "sub" }, m.username || "No user name")), fill);
}

/// A card's, identity's or SSH key's details: the item fields they're kept
/// in, whether they're hidden, and whether the core works them out instead
/// of their being typed (as the core's CARD_DETAILS, IDENTITY_DETAILS and
/// SSH_KEY_DETAILS).
const DETAILS: Partial<Record<Item["kind"], [string, boolean, computed?: boolean][]>> = {
  card: [["Cardholder name", false], ["Brand", false], ["Number", true], ["Expiry month", false], ["Expiry year", false], ["Security code", true]],
  identity: [
    ["Title", false], ["First name", false], ["Middle name", false], ["Last name", false], ["Company", false], ["Email", false], ["Phone", false],
    ["Address line 1", false], ["Address line 2", false], ["Address line 3", false], ["City", false], ["State or province", false], ["Postal code", false],
    ["Country", false], ["User name", false], ["Social security number", true], ["Passport number", true], ["License number", true],
  ],
  sshkey: [["Private key", true], ["Public key", false], ["Fingerprint", false, true]],
};

/// Details typed over several lines.
const MULTILINE = new Set(["Private key", "Public key"]);

function subtitle(i: Item): string {
  const field = (name: string) => i.fields.find((f) => f.name === name)?.value ?? "";
  switch (i.kind) {
    case "note": return "Secure note";
    case "wifi": return "Wi-Fi network";
    case "card": {
      const n = field("Number").replace(/\D/g, "");
      return n.length >= 4 ? `Card •••• ${n.slice(-4)}` : "Card";
    }
    case "identity": return [field("First name"), field("Last name")].filter(Boolean).join(" ") || field("Email") || "Identity";
    case "sshkey": return field("Public key").split(/\s+/)[0] || "SSH key";
    default: return i.username || hostOf(i.uris[0]?.uri) || "";
  }
}

function itemRow(i: Item): HTMLElement {
  const sub = subtitle(i);
  return h("button", { class: "row", onclick: () => void detail(i.id) },
    monogram(i.name), h("span", { class: "text" }, h("div", { class: "title" }, i.name), h("div", { class: "sub" }, sub)),
    i.folder ? h("span", { class: "pill" }, i.folder) : null);
}

function hostOf(u: string | undefined): string {
  if (!u) return "";
  try {
    return new URL(u.includes("://") ? u : `https://${u}`).hostname;
  } catch {
    return u;
  }
}

// ---- An item ------------------------------------------------------------------------------

function copyButton(text: () => string, label = "Copy"): HTMLButtonElement {
  const b = h("button", { class: "btn small" }, label);
  b.addEventListener("click", async () => {
    await copy(text());
    b.textContent = "Copied";
    setTimeout(() => (b.textContent = label), 1200);
  });
  return b;
}

function field(k: string, v: Node | string, ...buttons: Node[]): HTMLElement {
  return h("div", { class: "field" }, h("div", { class: "grow" }, h("div", { class: "k" }, k), h("div", { class: "v" }, v)), ...buttons);
}

function secretField(k: string, value: string): HTMLElement {
  const v = h("span", { class: "secret" }, "••••••••••");
  let shown = false;
  const reveal = h("button", { class: "btn small" }, "Show");
  reveal.addEventListener("click", () => {
    shown = !shown;
    v.textContent = shown ? value : "••••••••••";
    reveal.textContent = shown ? "Hide" : "Show";
  });
  return field(k, v, reveal, copyButton(() => value));
}

async function detail(id: string): Promise<void> {
  const i = await ask<Item | null>("get", { id });
  if (!i) return home();
  const cards: Node[] = [];
  const main: Node[] = [];
  if (i.username) main.push(field("User name", i.username, copyButton(() => i.username)));
  if (i.password) main.push(secretField("Password", i.password));
  let timer: ReturnType<typeof setInterval> | undefined;
  if (i.totp) {
    const code = h("span", { class: "secret totp" });
    const left = h("span", { class: "small muted" });
    let current = "";
    const tick = async () => {
      try {
        const c = await ask<{ code: string; remaining: number }>("totp", { id });
        current = c.code;
        code.textContent = c.code.length === 6 ? `${c.code.slice(0, 3)} ${c.code.slice(3)}` : c.code;
        left.textContent = ` ${c.remaining}s`;
      } catch {
        code.textContent = "Invalid secret";
      }
    };
    await tick();
    timer = setInterval(() => void tick(), 1000);
    main.push(field("One-time code", h("span", {}, code, left), copyButton(() => current)));
  }
  if (main.length) cards.push(h("div", { class: "card" }, ...main));
  if (i.uris.length) {
    cards.push(h("div", { class: "card" }, ...i.uris.map((u) =>
      // Only websites open: an imported or synced item's "website" could be
      // a data:, file: or other URL.
      /^https?:\/\//i.test(u.uri) || !u.uri.includes("://")
        ? field("Website", u.uri, h("button", { class: "btn small", onclick: () => chrome.tabs.create({ url: u.uri.includes("://") ? u.uri : `https://${u.uri}` }) }, "Open"))
        : field("Website", u.uri))));
  }
  if (i.passkeys?.length) {
    cards.push(h("div", { class: "card" }, ...i.passkeys.map((p) =>
      field("Passkey", `${p.user_name || "No user name"} · ${p.rp_id} · created ${new Date(p.created).toLocaleDateString()}`,
        h("button", { class: "btn small danger", onclick: async () => {
          if (!confirm(`Delete this passkey? You won't be able to sign in to ${p.rp_id} with it any more (remove it on the site too).`)) return;
          clearInterval(timer);
          await ask("delete-passkey", { id, credentialId: p.credential_id });
          await detail(id);
        } }, "Delete")))));
  }
  if (i.fields.length) cards.push(h("div", { class: "card" }, ...i.fields.map((f) => (f.hidden ? secretField(f.name, f.value) : field(f.name, f.value, copyButton(() => f.value))))));
  if (i.notes) cards.push(h("div", { class: "card" }, field("Notes", h("div", { style: "white-space:pre-wrap" }, i.notes))));
  if (i.history.length) {
    cards.push(h("details", { class: "card", style: "padding: 8px 12px" },
      h("summary", { class: "small muted" }, `Password history (${i.history.length})`),
      ...i.history.map((p) => field(new Date(p.retired).toLocaleString(), h("span", { class: "secret" }, p.password), copyButton(() => p.password)))));
  }
  const leave = (to: () => void) => () => {
    clearInterval(timer);
    to();
  };
  cards.push(h("p", { class: "small muted", style: "padding: 0 12px" }, `Modified ${new Date(i.modified).toLocaleString()}${i.folder ? ` · ${i.folder}` : ""}`));
  screen(h("div", { style: "display:flex; gap:8px; align-items:center; flex:1; min-width:0" }, monogram(i.name), h("h1", {}, i.name)),
    back(leave(() => void home())),
    [
      h("button", { class: "btn small", onclick: leave(() => edit(i)) }, "Edit"),
    ],
    ...cards,
    h("div", { class: "actions" },
      h("button", { class: "btn danger", onclick: async () => {
        if (!confirm(`Move “${i.name}” to the trash?`)) return;
        clearInterval(timer);
        await ask("delete", { id });
        await home();
      } }, "Delete"),
    ),
  );
}

// ---- Editing --------------------------------------------------------------------------------

/** A web page a new login can be for: its name and its website. */
interface Site {
  name: string;
  uri: string;
}

/** Edits an item, or makes a new one: a login for `site` when it's given. */
function edit(item: Item | null, site: Site | null = null): void {
  const d: ItemData = item
    ? { kind: item.kind, name: item.name, username: item.username, password: item.password, uris: item.uris, totp: item.totp, notes: item.notes, folder: item.folder, favorite: item.favorite, fields: item.fields }
    : { kind: "login", name: site?.name ?? "", username: "", password: "", uris: site ? [{ uri: site.uri, match: null }] : [], totp: "", notes: "", folder: "", favorite: false, fields: [] };
  const kind = h("select", {}, h("option", { value: "login" }, "Login"), h("option", { value: "note" }, "Secure note"), h("option", { value: "wifi" }, "Wi-Fi network"), h("option", { value: "card" }, "Card"), h("option", { value: "identity" }, "Identity"), h("option", { value: "sshkey" }, "SSH key"));
  kind.value = d.kind;
  const name = input({ value: d.name, placeholder: "Name" });
  const username = input({ value: d.username, placeholder: "User name or email" });
  const password = input({ value: d.password, type: "password", autocomplete: "new-password", placeholder: "Password" });
  const meter = strengthMeter();
  password.addEventListener("input", () => void meter.update(password.value));
  void meter.update(d.password);
  const reveal = h("button", { class: "btn small", type: "button", onclick: () => (password.type = password.type === "password" ? "text" : "password") }, "👁");
  const gen = h("button", { class: "btn small", type: "button", title: "Generate", onclick: async () => {
    const s = await ask<Settings>("settings");
    password.value = await ask<string>("generate", { recipe: s.recipe });
    password.type = "text";
    void meter.update(password.value);
  } }, "Generate");
  const copyPassword = copyButton(() => password.value);
  copyPassword.type = "button";
  const uris = h("div", { style: "display:flex; flex-direction:column; gap:6px" });
  const addUri = (v = "") => {
    const i = input({ value: v, placeholder: "https://example.com" });
    const row = h("div", { class: "inline" }, i, h("button", { class: "btn small", type: "button", onclick: () => row.remove() }, "−"));
    uris.append(row);
  };
  d.uris.forEach((u) => addUri(u.uri));
  if (!d.uris.length) addUri("");
  const uriMatch = new Map(d.uris.map((u) => [u.uri, u.match]));
  const totp = input({ value: d.totp, placeholder: "otpauth://… or the secret" });
  const folder = input({ value: d.folder, placeholder: "Folder", list: "folders" });
  const folders = h("datalist", { id: "folders" });
  void ask<string[]>("folders").then((fs) => folders.replaceChildren(...fs.map((f) => h("option", { value: f }))));
  const favorite = h("input", { type: "checkbox", checked: d.favorite });
  const notes = h("textarea", {}, d.notes);
  const err = errorBox();
  const save = h("button", { class: "btn primary", type: "submit" }, "Save");
  const passwordRow = h("label", {}, "Password", h("div", { class: "inline" }, password, reveal, gen, copyPassword), meter.el);
  // A random user name: a word, or a tagged address when an email is typed
  // there (me@example.com → me+k3x9q2va@example.com).
  const genUser = h("button", { class: "btn small", type: "button", title: "Generate a user name", onclick: async () => {
    const typed = username.value.trim();
    const recipe = /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(typed) ? { kind: "plusAddress", email: typed } : { kind: "word", capitalize: false, number: true };
    username.value = await ask<string>("generate-username", { recipe });
  } }, "Generate");
  const loginOnly = [h("label", {}, "User name", h("div", { class: "inline" }, username, genUser)),h("label", {}, "Websites", uris, h("button", { class: "link small", type: "button", style: "align-self:flex-start", onclick: () => addUri() }, "Add website")), h("label", {}, "One-time code (TOTP)", totp)];
  // A card's, identity's or SSH key's details, one input each (kept across
  // kind changes). Computed ones (an SSH key's fingerprint) aren't typed:
  // the core works them out when the item is saved.
  const detailInputs = new Map<string, HTMLInputElement | HTMLTextAreaElement>();
  const detailBox = h("div", { style: "display:flex; flex-direction:column; gap:8px" });
  const detailSpecs = () => (DETAILS[kind.value as Item["kind"]] ?? []).filter(([, , computed]) => !computed);
  const drawDetails = () => {
    detailBox.replaceChildren(...detailSpecs().map(([label, hidden]) => {
      let i = detailInputs.get(label);
      if (!i) {
        const value = d.fields.find((f) => f.name === label)?.value ?? "";
        i = MULTILINE.has(label)
          ? h("textarea", { placeholder: label, spellcheck: "false", autocomplete: "off", rows: "4", class: hidden ? "key masked" : "key" }, value)
          : input({ value, placeholder: label, type: hidden ? "password" : "text", autocomplete: "off" });
        detailInputs.set(label, i);
      }
      return h("label", {}, label, i);
    }));
  };
  // Logins have everything; a Wi-Fi network only its name and password;
  // cards, identities and SSH keys their details; a note none of these.
  const sync = () => {
    loginOnly.forEach((n) => (n.style.display = kind.value === "login" ? "" : "none"));
    passwordRow.style.display = kind.value === "login" || kind.value === "wifi" ? "" : "none";
    name.placeholder = kind.value === "wifi" ? "Network name" : "Name";
    drawDetails();
  };
  kind.addEventListener("change", sync);
  sync();
  const form = h("form", { class: "form" },
    h("label", {}, "Kind", kind), h("label", {}, "Name", name), detailBox, loginOnly[0], passwordRow, ...loginOnly.slice(1),
    h("label", {}, "Folder", folder, folders), h("label", { class: "check" }, favorite, "Favorite"), h("label", {}, "Notes", notes),
    err, h("div", { style: "display:flex; justify-content:flex-end; gap:8px" }, save),
  );
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    void run(err, async () => {
      const data: ItemData = {
        ...d,
        kind: kind.value as ItemData["kind"],
        name: name.value,
        username: username.value,
        password: password.value,
        uris: Array.from(uris.querySelectorAll("input")).map((i) => i.value.trim()).filter(Boolean).map((uri) => ({ uri, match: uriMatch.get(uri) ?? null })),
        totp: totp.value.trim(),
        folder: folder.value,
        favorite: favorite.checked,
        notes: notes.value,
      };
      // Only logins have user names, websites and codes; only they and
      // networks have passwords.
      if (data.kind !== "login") Object.assign(data, { username: "", uris: [], totp: "" });
      if (data.kind !== "login" && data.kind !== "wifi") data.password = "";
      // A card's, identity's or SSH key's details first, then the other
      // fields (not the computed details: the core works them out again).
      const specs = detailSpecs();
      const labels = new Set((DETAILS[data.kind] ?? []).map(([label]) => label));
      const details = specs
        .map(([label, hidden]) => ({ name: label, value: (detailInputs.get(label)?.value ?? "").trim(), hidden }))
        .filter((f) => f.value);
      data.fields = [...details, ...d.fields.filter((f) => !labels.has(f.name))];
      if (item) {
        await ask("update", { id: item.id, data });
        await detail(item.id);
      } else {
        const id = await ask<string>("add", { data });
        await detail(id);
      }
    }, save);
  });
  screen(item ? "Edit" : "New item", back(() => (item ? void detail(item.id) : void home())), [], form);
  // For the current page the name and website are filled in: on to the user name.
  (!item && site ? username : name).focus();
}

// ---- Generator ---------------------------------------------------------------------------------

async function generator(): Promise<void> {
  const st = await ask<Settings>("settings");
  let recipe: Recipe = st.recipe;
  const out = h("div", { class: "generated secret" });
  const options = h("div", { class: "form" });
  const kinds: [Recipe["kind"], string][] = [["apple", "Apple-style"], ["random", "Random"], ["passphrase", "Words"]];
  const seg = h("div", { class: "seg" });
  const regenerate = async () => {
    out.textContent = await ask<string>("generate", { recipe });
    await ask("set-settings", { settings: { recipe } });
  };
  const drawOptions = () => {
    seg.replaceChildren(...kinds.map(([k, label]) => h("button", { class: recipe.kind === k ? "on" : "", onclick: () => {
      recipe = k === "apple" ? { kind: "apple" } : k === "random" ? { kind: "random", length: 20, lowercase: true, uppercase: true, digits: true, symbols: true, avoid_ambiguous: false } : { kind: "passphrase", words: 5, separator: "-", capitalize: false, number: true };
      drawOptions();
      void regenerate();
    } }, label)));
    const r = recipe;
    const nodes: Node[] = [];
    const check = (label: string, key: string) => {
      const c = h("input", { type: "checkbox", checked: (r as unknown as Record<string, boolean>)[key] });
      c.addEventListener("change", () => {
        (recipe as unknown as Record<string, boolean>)[key] = c.checked;
        void regenerate();
      });
      return h("label", { class: "check" }, c, label);
    };
    if (r.kind === "random") {
      const len = input({ type: "range", min: "8", max: "64", value: String(r.length) });
      const lenLabel = h("span", {}, `Length ${r.length}`);
      len.addEventListener("input", () => {
        r.length = Number(len.value);
        lenLabel.textContent = `Length ${r.length}`;
        void regenerate();
      });
      nodes.push(h("label", {}, lenLabel, len), check("a–z", "lowercase"), check("A–Z", "uppercase"), check("0–9", "digits"), check("!@#$…", "symbols"), check("Avoid look-alikes (l, 1, O, 0)", "avoid_ambiguous"));
    } else if (r.kind === "passphrase") {
      const words = input({ type: "range", min: "3", max: "10", value: String(r.words) });
      const wl = h("span", {}, `${r.words} words`);
      words.addEventListener("input", () => {
        r.words = Number(words.value);
        wl.textContent = `${r.words} words`;
        void regenerate();
      });
      nodes.push(h("label", {}, wl, words), check("Capitalize", "capitalize"), check("Add a number", "number"));
    } else {
      nodes.push(h("p", { class: "muted small" }, "Like Safari's: three groups of six letters with one capital and one digit. Easy to type, about 71 bits, accepted almost everywhere."));
    }
    options.replaceChildren(seg, ...nodes);
  };
  drawOptions();
  await regenerate();
  screen("Generator", back(() => void home()), [], h("div", { class: "card" }, out), h("div", { class: "actions" },
    h("button", { class: "btn", onclick: () => void regenerate() }, "Regenerate"), copyButton(() => out.textContent ?? "")), options);
}

// ---- Settings ---------------------------------------------------------------------------------

async function settingsView(): Promise<void> {
  const st = await ask<Settings>("settings");
  const acct = await ask<{ config: S3Config; accessKeyId: string; lastSync: string | null }>("account");
  const save = (patch: Partial<Settings>) => void ask("set-settings", { settings: patch });
  const lockMin = h("select", {}, ...[1, 5, 15, 30, 60, 240, 0].map((m) => h("option", { value: String(m) }, m === 0 ? "When the browser closes" : `After ${m} minutes`)));
  lockMin.value = String(st.autoLockMinutes);
  lockMin.addEventListener("change", () => save({ autoLockMinutes: Number(lockMin.value) }));
  const toggle = (label: string, key: keyof Settings) => {
    const c = h("input", { type: "checkbox", checked: !!st[key] });
    c.addEventListener("change", () => save({ [key]: c.checked } as Partial<Settings>));
    return h("label", { class: "check" }, c, label);
  };
  const exceptions = st.neverSave.length + st.menuOff.length;
  screen("Settings", back(() => void home()), [],
    h("div", { class: "section" }, "Vault"),
    h("div", { class: "card" },
      field("S3", `${acct.config.bucket}/${acct.config.prefix} (${acct.config.region})${acct.config.endpoint ? ` · ${acct.config.endpoint}` : ""}`),
      field("Access key", acct.accessKeyId, h("button", { class: "btn small", onclick: () => changeKeys() }, "Change")),
    ),
    h("div", { class: "section" }, "Security"),
    h("div", { class: "form" }, h("label", {}, "Lock automatically", lockMin), toggle("Lock when the computer locks", "lockOnIdle"), (await isMac()) ? touchIdSetting(st.touchId) : null),
    h("div", { class: "card" },
      h("button", { class: "row", onclick: () => changePassword() }, h("span", { class: "text" }, h("div", { class: "title" }, "Change master password"))),
    ),
    h("div", { class: "section" }, "Autofill"),
    h("div", { class: "form" }, toggle("Show suggestions in sign-in fields", "inlineMenu"), toggle("Offer to save passwords", "offerToSave"),
      toggle("Turn off Chrome's own password manager", "replaceChrome"),
      exceptions ? h("button", { class: "link small", style: "align-self:flex-start", onclick: () => { save({ neverSave: [], menuOff: [] }); void settingsView(); } }, `Forget ${exceptions} site exception(s)`) : null),
    h("div", { class: "section" }, "Data"),
    h("div", { class: "card" },
      h("button", { class: "row", onclick: () => importView() }, h("span", { class: "text" }, h("div", { class: "title" }, "Import"), h("div", { class: "sub" }, "From Bitwarden (JSON or CSV), Chrome, Safari, Firefox, 1Password, LastPass"))),
      h("button", { class: "row", onclick: () => exportVault() }, h("span", { class: "text" }, h("div", { class: "title" }, "Export"), h("div", { class: "sub" }, "As unencrypted Bitwarden JSON"))),
    ),
    h("div", { class: "actions", style: "margin-top: 12px" }, h("button", { class: "btn danger", onclick: () => void forget() }, "Remove vault from this browser")),
  );
}

/** "Unlock with Touch ID": the key goes to CleanPassword Helper, which keeps
 *  it in the keychain behind Touch ID. Without the helper, how to get it. */
function touchIdSetting(on: boolean): HTMLElement {
  const c = h("input", { type: "checkbox", checked: on });
  const err = errorBox();
  const help = h("div", { class: "small muted" });
  help.hidden = true;
  c.addEventListener("change", () => {
    const want = c.checked;
    help.hidden = true;
    void run(err, async () => {
      try {
        // A permission asked for only now, so installing the extension
        // doesn't warn about native apps.
        if (want && !(await chrome.permissions.request({ permissions: ["nativeMessaging"] }))) throw new Error("Touch ID needs Chrome's permission to talk to CleanPassword Helper.");
        await ask("touchid-set", { on: want });
      } catch (e) {
        c.checked = !want;
        if (e instanceof CoreError && e.kind === "HelperMissing") {
          helperHelp(help);
          return;
        }
        throw e;
      }
    });
  });
  return h("div", {}, h("label", { class: "check" }, c, "Unlock with Touch ID"), err, help);
}

/** How to install CleanPassword Helper and set it up for this extension. */
function helperHelp(box: HTMLElement): void {
  const id = chrome.runtime.id;
  box.replaceChildren(
    h("p", {}, "Touch ID needs CleanPassword Helper, a small Mac app that keeps the key in the keychain (as Bitwarden's desktop app does). Install it (see mac/README.md), then set it up for this extension:"),
    h("div", { class: "actions" },
      h("button", { class: "btn small", onclick: () => void chrome.tabs.create({ url: `cleanpassword-helper://allow?extension=${id}` }) }, "Set Up CleanPassword Helper"),
      h("button", { class: "btn small", onclick: () => void copy(id) }, "Copy Extension ID")),
    h("p", {}, "Then turn Touch ID on again."),
  );
  box.hidden = false;
}

function changeKeys(): void {
  const keyId = input({ placeholder: "Access key ID" });
  const secret = input({ type: "password", placeholder: "Secret access key" });
  const err = errorBox();
  const go = h("button", { class: "btn primary", type: "submit" }, "Save");
  const form = h("form", { class: "form" }, h("label", {}, "Access key ID", keyId), h("label", {}, "Secret access key", secret), err, h("div", { style: "display:flex; justify-content:flex-end" }, go));
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    void run(err, async () => {
      await ask("set-credentials", { credentials: { access_key_id: keyId.value.trim(), secret_access_key: secret.value.trim() } });
      const r = await ask<{ error: string | null }>("sync");
      if (r.error) throw new Error(r.error);
      await settingsView();
    }, go);
  });
  screen("AWS access key", back(() => void settingsView()), [], form);
}

function changePassword(): void {
  const current = input({ type: "password", autocomplete: "current-password" });
  const pw = input({ type: "password", autocomplete: "new-password" });
  const again = input({ type: "password", autocomplete: "new-password" });
  const meter = strengthMeter();
  pw.addEventListener("input", () => void meter.update(pw.value));
  const err = errorBox();
  const go = h("button", { class: "btn primary", type: "submit" }, "Change");
  const form = h("form", { class: "form" },
    h("label", {}, "Current master password", current), h("label", {}, "New master password", pw), meter.el, h("label", {}, "Confirm", again),
    h("p", { class: "small muted" }, "Other devices will need the new password from their next sync on."), err,
    h("div", { style: "display:flex; justify-content:flex-end" }, go));
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    void run(err, async () => {
      if (pw.value !== again.value) throw new Error("The new passwords don't match.");
      await ask("change-password", { current: current.value, password: pw.value });
      await ask("sync");
      await settingsView();
    }, go);
  });
  screen("Master password", back(() => void settingsView()), [], form);
}

// ---- The tiles: All (or a folder), Codes, Security, Deleted -------------------------

function tile(title: string, icon: string, color: string, count: number, open: () => void): HTMLElement {
  return h("button", { class: "tile", onclick: open },
    h("span", { class: "tile-icon", style: `background:${color}`, "aria-hidden": "true" }, icon),
    h("span", { class: "tile-count" }, String(count)),
    h("span", { class: "tile-title" }, title));
}

/// Items by name, in letter sections (All, or a folder).
function category(title: string, items: Item[]): void {
  const list = h("div", {});
  const draw = (query: string) => {
    const nodes: Node[] = [];
    let letter = "";
    for (const i of items) {
      if (query && !itemMatches(i, query)) continue;
      const first = i.name.trim().charAt(0).toUpperCase();
      const l = /\p{L}/u.test(first) ? first : "#";
      if (l !== letter) {
        letter = l;
        nodes.push(h("div", { class: "section" }, l));
      }
      nodes.push(itemRow(i));
    }
    list.replaceChildren(...(nodes.length ? nodes : [h("p", { class: "muted", style: "padding: 12px" }, query ? "Nothing found." : "No passwords.")]));
  };
  screen(searchBox(title, draw), back(() => void home()), [], list);
  draw("");
}

/// Items with one-time codes, each with its current code: click to copy.
async function codesView(items: Item[]): Promise<void> {
  const rows = items.map((i) => {
    const code = h("span", { class: "secret totp" });
    const left = h("span", { class: "small muted" });
    let current = "";
    const row = h("button", { class: "row", onclick: async () => {
      await copy(current);
      left.textContent = " Copied";
    } }, monogram(i.name), h("span", { class: "text" }, h("div", { class: "title" }, i.name), h("div", { class: "sub" }, i.username)), code, left);
    return { i, code, left, row, set: (c: string) => (current = c) };
  });
  const tick = async () => {
    for (const r of rows) {
      try {
        const c = await ask<{ code: string; remaining: number }>("totp", { id: r.i.id });
        r.set(c.code);
        r.code.textContent = c.code.length === 6 ? `${c.code.slice(0, 3)} ${c.code.slice(3)}` : c.code;
        if (r.left.textContent !== " Copied") r.left.textContent = ` ${c.remaining}s`;
      } catch {
        r.code.textContent = "Invalid";
      }
    }
  };
  await tick();
  const timer = setInterval(() => void tick(), 1000);
  const none = noneFound();
  screen(searchBox("Codes", (q) => filterRows(rows, none, q)), back(() => (clearInterval(timer), void home())), [],
    ...(rows.length ? [...rows.map((r) => r.row), none] : [h("p", { class: "muted", style: "padding: 12px" }, "No verification codes. Add a setup key to a password to keep its codes here.")]));
}

async function audit(from: () => unknown = settingsView): Promise<void> {
  const entries = await ask<{ id: string; name: string; weak: boolean; reused: number }[]>("audit");
  const duplicates = await ask<number>("duplicates");
  // Browsers save a login once per host (marktplaats.nl, www.marktplaats.nl),
  // and their exports bring each in as an item.
  const merge = duplicates
    ? h("div", { style: "padding: 8px 12px" },
      h("p", { class: "small muted" }, `${duplicates} login${duplicates === 1 ? " is a copy" : "s are copies"} of another for the same site, user name and password (saved once per host by a browser). Merging keeps every website; the copies go to Deleted.`),
      h("button", { class: "btn", onclick: async () => {
        await ask<number>("merge-duplicates");
        void audit(from);
      } }, `Merge ${duplicates} duplicate${duplicates === 1 ? "" : "s"}`))
    : null;
  screen("Security", back(() => void from()), [], merge,
    entries.length
      ? h("div", {}, ...entries.map((e) => h("button", { class: "row", onclick: () => void detail(e.id) }, monogram(e.name),
        h("span", { class: "text" }, h("div", { class: "title" }, e.name), h("div", { class: "sub" }, [e.reused ? `Reused on ${e.reused} other site${e.reused === 1 ? "" : "s"}` : "", e.weak ? "Weak" : ""].filter(Boolean).join(" · "))))))
      : h("p", { class: "muted", style: "padding: 12px" }, "No weak or reused passwords. 👍"));
}

async function trashView(from: () => unknown = settingsView): Promise<void> {
  const items = await ask<Item[]>("trash");
  const none = noneFound();
  const rows = items.map((i) => ({ i, row: h("div", { class: "row" }, monogram(i.name), h("span", { class: "text" }, h("div", { class: "title" }, i.name), h("div", { class: "sub" }, i.username)),
      h("button", { class: "btn small", onclick: async () => (await ask("restore", { id: i.id }), trashView(from)) }, "Recover"),
      h("button", { class: "btn small danger", onclick: async () => {
        if (confirm(`Delete “${i.name}” for good, on every device?`)) {
          await ask("purge", { id: i.id });
          await trashView(from);
        }
      } }, "Delete")) }));
  screen(searchBox("Deleted", (q) => filterRows(rows, none, q)), back(() => void from()), [],
    h("p", { class: "small muted", style: "padding: 0 12px" }, "Items are deleted for good after 30 days."),
    ...rows.map((r) => r.row), none);
}

function importView(): void {
  const file = h("input", { type: "file", accept: ".json,.csv,text/csv,application/json" });
  const pw = input({ type: "password", placeholder: "The export's password" });
  const pwLabel = h("label", { style: "display:none" }, "This export is password-protected", pw);
  const err = errorBox();
  const result = h("div", {});
  const go = h("button", { class: "btn primary", type: "submit" }, "Import");
  let text = "";
  file.addEventListener("change", async () => {
    text = (await file.files?.[0]?.text()) ?? "";
    pwLabel.style.display = (await ask<boolean>("import-needs-password", { text })) ? "" : "none";
  });
  const form = h("form", { class: "form" },
    h("p", { class: "small muted" }, "In Bitwarden: Tools → Export vault, as .json. Choosing “Password protected” keeps the file encrypted; CleanPassword decrypts it here. Delete unencrypted exports once imported."),
    file, pwLabel, err, result, h("div", { style: "display:flex; justify-content:flex-end" }, go));
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    void run(err, async () => {
      if (!text) throw new Error("Choose the export file.");
      const r = await ask<{ added: number; skipped: number; merged: number; warnings: string[] }>("import", { text, password: pw.value });
      text = "";
      const also = [r.merged ? `${r.merged} merged into a login for the same site` : "", r.skipped ? `${r.skipped} were already here` : ""].filter(Boolean).join("; ");
      result.replaceChildren(h("p", {}, `Imported ${r.added} item(s)${also ? `; ${also}` : ""}.`), ...r.warnings.map((w) => h("p", { class: "warn" }, w)));
      void ask("sync");
    }, go);
  });
  screen("Import", back(() => void settingsView()), [], form);
}

/** Every item, unencrypted: only with the master password again (an
 *  unlocked browser alone isn't enough). */
function exportVault(): void {
  const pw = input({ type: "password", autocomplete: "current-password" });
  const err = errorBox();
  const go = h("button", { class: "btn primary", type: "submit" }, "Export");
  const form = h("form", { class: "form" },
    h("p", { class: "warn" }, "The export holds every password unencrypted. Keep it safe, and delete it when you're done."),
    h("label", {}, "Master password", pw), err,
    h("div", { style: "display:flex; justify-content:flex-end" }, go));
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    void run(err, async () => {
      const json = await ask<string>("export", { password: pw.value });
      pw.value = "";
      const url = URL.createObjectURL(new Blob([json], { type: "application/json" }));
      const a = h("a", { href: url, download: `cleanpassword-export-${new Date().toISOString().slice(0, 10)}.json` });
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 10_000);
      await settingsView();
    }, go);
  });
  screen("Export", back(() => void settingsView()), [], form);
  setTimeout(() => pw.focus(), 0);
}

start().catch((e: Error) => {
  app.replaceChildren(h("div", { class: "form" }, h("div", { class: "error" }, e.message)));
});
