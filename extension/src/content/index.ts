// The content script, in every frame of every web page. It finds sign-in
// forms, shows the inline menu on them, fills what the service worker sends
// after the user picked a login, and notices sign-ins to offer saving them.
// It never holds the vault: it gets the values for one fill at a time.

import type { FillValues, Submission } from "../shared/types";
import { deepContains, scan, type Group } from "./classify";
import { fillGroup } from "./fill";
import { Overlay } from "./overlay";

let groups: Group[] = [];
const menu = new Overlay("menu.html", "below");
const prompt = new Overlay("prompt.html", "corner");
let menuToken: string | null = null;
let menuField: HTMLInputElement | null = null;
/** No menu while a fill moves the focus through the fields, and just after. */
let fillingUntil = 0;

function send<T = unknown>(msg: Record<string, unknown>): Promise<T | null> {
  return chrome.runtime
    .sendMessage(msg)
    .then((r: { ok: boolean; value: T } | undefined) => (r?.ok ? r.value : null))
    .catch(() => null);
}

// ---- Scanning --------------------------------------------------------------------

let scanTimer: ReturnType<typeof setTimeout> | undefined;
function rescan(): void {
  groups = scan(document);
}
function rescanSoon(): void {
  clearTimeout(scanTimer);
  scanTimer = setTimeout(rescan, 350);
}

function groupOf(el: Element | null): Group | undefined {
  if (!(el instanceof HTMLInputElement)) return undefined;
  return groups.find((g) => g.roles.has(el));
}

/** An element's shadow root, closed ones too (through chrome.dom). */
function shadowRootOf(el: Element): ShadowRoot | null {
  if (el.shadowRoot) return el.shadowRoot;
  try {
    return chrome.dom?.openOrClosedShadowRoot?.(el as HTMLElement) ?? null;
  } catch {
    return null;
  }
}

/** The focused element inside `el`'s shadow roots, or `el`. */
function focusedWithin(el: Element | null): Element | null {
  let a = el;
  for (let r = a && shadowRootOf(a); r?.activeElement; r = shadowRootOf(a!)) a = r.activeElement;
  return a;
}

/** The element with the focus, inside shadow roots too. */
function deepActive(): Element | null {
  return focusedWithin(document.activeElement);
}

/** The element an event is for. Events from inside a closed shadow root
 *  reach the document as if from its host: then it's the focused element
 *  inside that host (where a click or a key goes). */
function eventTarget(e: Event): Element | null {
  const t = e.composedPath()[0] as Element;
  return t instanceof HTMLInputElement ? t : focusedWithin(t);
}

// ---- The inline menu ---------------------------------------------------------------
//
// A field in a frame (a sign-in from another site, embedded in the page) has
// its menu shown by the top page's content script, over the frame, when it
// can: a frame can't show anything above the page around it, and anything of
// the page's drawn over the frame (even an empty, click-through layer, as
// iCloud's notifications) makes Chrome report the menu covered, so it
// would ignore every click. The frame's script keeps watching the field and
// the service worker passes on what each side needs to know. The top page
// finds the frame's element by the id Chrome gives the frame
// (runtime.getFrameId, where there is one) or else by a random code the frame
// posts it; the worst a page can do with that is have the menu shown over
// another of its frames, the fill still going to the frame Chrome knows.
// Where it can't be done (a frame inside a frame), the frame shows the menu
// itself.

/** A menu the top page shows for a field of this frame. */
let remote: { token: string; field: HTMLInputElement; rect: string; timer: ReturnType<typeof setInterval> } | null = null;
/** In the top page: the frame whose field the menu is shown for. */
let hoist: { frame: HTMLElement; rect: DOMRectInit } | null = null;

menu.onClose = (byMenu) => {
  if (menuToken) void send({ type: "menu-closed", token: menuToken, byMenu });
  menuToken = null;
  menuField = null;
  hoist = null;
};

function menuIsOpen(): boolean {
  return menu.isOpen || !!remote;
}

function closeMenu(): void {
  menu.close();
  endRemote(true);
}

/** The field's box, as the top page is told it. */
function boxOf(field: HTMLInputElement): DOMRectInit {
  const r = field.getBoundingClientRect();
  return { x: r.x, y: r.y, width: r.width, height: r.height };
}

function endRemote(tell: boolean): void {
  if (!remote) return;
  clearInterval(remote.timer);
  if (tell) void send({ type: "menu-closed", token: remote.token });
  remote = null;
}

function startRemote(token: string, field: HTMLInputElement, box: DOMRectInit): void {
  const timer = setInterval(() => {
    if (!remote) return;
    if (!field.isConnected) return endRemote(true);
    const b = boxOf(field);
    if (b.y! + b.height! < 0 || b.y! > window.innerHeight) return endRemote(true);
    const rect = JSON.stringify(b);
    if (rect !== remote.rect) {
      remote.rect = rect;
      void send({ type: "menu-anchor", token, rect: b });
    }
  }, 250);
  remote = { token, field, rect: JSON.stringify(box), timer };
}

/** In the top page: the codes frames posted it, with the window each came
 *  from (the first one only). */
const framesPosted = new Map<string, { source: MessageEventSource; at: number }>();
if (window === window.top) {
  window.addEventListener("message", (e) => {
    const code = (e.data as { cleanpasswordFrame?: unknown } | null)?.cleanpasswordFrame;
    if (typeof code !== "string" || !/^[0-9a-f]{32}$/.test(code) || !e.source) return;
    const now = Date.now();
    for (const [k, v] of framesPosted) if (now - v.at > 10_000) framesPosted.delete(k);
    if (!framesPosted.has(code)) framesPosted.set(code, { source: e.source, at: now });
  });
}

function randomCode(): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (x) => x.toString(16).padStart(2, "0")).join("");
}

/** The frame (iframe or frame element, in shadow roots too) Chrome knows by
 *  this id, or else the one whose window posted this code (waiting a moment
 *  for it), if it's one of this document's own. */
async function frameElementOf(frameId: number, code: string): Promise<HTMLElement | null> {
  const getFrameId = (chrome.runtime as { getFrameId?: (el: Element) => number }).getFrameId;
  for (let i = 0; !getFrameId && !framesPosted.has(code) && i < 10; i++) await new Promise((r) => setTimeout(r, 50));
  const source = framesPosted.get(code)?.source;
  if (!getFrameId && !source) return null;
  const search = (root: Document | ShadowRoot): HTMLElement | null => {
    for (const el of root.querySelectorAll<HTMLElement>("iframe, frame")) {
      try {
        if (getFrameId ? getFrameId(el) === frameId : (el as HTMLIFrameElement).contentWindow === source) return el;
      } catch {}
    }
    for (const el of root.querySelectorAll("*")) {
      const r = shadowRootOf(el);
      const found = r && search(r);
      if (found) return found;
    }
    return null;
  };
  return search(document);
}

/** A box inside a frame, in this window: offset by where the frame's
 *  content starts (inside its border and padding). */
function inFrame(frame: HTMLElement, box: DOMRectInit): DOMRect {
  const f = frame.getBoundingClientRect();
  const s = getComputedStyle(frame);
  const x = f.left + (parseFloat(s.borderLeftWidth) || 0) + (parseFloat(s.paddingLeft) || 0);
  const y = f.top + (parseFloat(s.borderTopWidth) || 0) + (parseFloat(s.paddingTop) || 0);
  return new DOMRect(x + (box.x ?? 0), y + (box.y ?? 0), box.width ?? 0, box.height ?? 0);
}

/** In the top page: shows the menu for a field of one of its frames. */
async function showFor(token: string, frameId: number, code: string, box: DOMRectInit): Promise<boolean> {
  if (window !== window.top) return false;
  const frame = await frameElementOf(frameId, code);
  if (!frame) return false;
  const h = { frame, rect: box };
  menu.show(token, frame, () => inFrame(h.frame, h.rect));
  if (!menu.isOpen) return false;
  menuToken = token;
  menuField = null;
  hoist = h;
  // Open while the focus is in that frame or in the menu.
  menu.keepOpen = () => deepActive() === frame || document.activeElement === menu.element;
  return true;
}

/** The field a menu is being asked for (focus and click both ask). */
let opening: HTMLInputElement | null = null;
/** The fields of the last menus shown for fields here (by this page or the
 *  top one), by token: a locked menu's "Unlock" brings the menu back on its
 *  field, unlocked. (Not just the last one: clicking "Unlock" gives the field
 *  the focus back, which opens another menu.) */
const recentMenus = new Map<string, HTMLInputElement>();
function shownFor(token: string, field: HTMLInputElement): void {
  recentMenus.set(token, field);
  for (const k of recentMenus.keys()) if (recentMenus.size > 5) recentMenus.delete(k);
}

/** Every field the form would fill already holds something (the browser
 *  filled it, or the user typed it): there's nothing to fill. */
function isFilled(g: Group): boolean {
  for (const el of g.roles.keys()) if (!el.value) return false;
  return true;
}

async function openMenu(field: HTMLInputElement): Promise<void> {
  const g = groupOf(field);
  const role = g?.roles.get(field);
  if (!g || !role || menu.disabled) return;
  // A form already filled in: no menu (the toolbar popup and the keyboard
  // shortcut still fill it, when asked).
  if (isFilled(g)) return;
  if (Date.now() < fillingUntil) return;
  if ((menuField === field && menu.isOpen) || remote?.field === field || opening === field) return;
  const r = field.getBoundingClientRect();
  if (r.width < 60) return;
  opening = field;
  let res: { token: string } | null;
  try {
    res = await send<{ token: string }>({ type: "menu-open", role, kind: g.kind, groupId: g.id, passwordRules: g.passwordRules });
  } finally {
    if (opening === field) opening = null;
  }
  if (!res) return;
  // The focus may have moved on meanwhile.
  if (deepActive() !== field) {
    void send({ type: "menu-closed", token: res.token });
    return;
  }
  endRemote(true);
  if (window !== window.top && window.parent === window.top) {
    // Shown by the top page, if it can; it knows this frame by the code.
    const box = boxOf(field);
    const code = randomCode();
    window.parent.postMessage({ cleanpasswordFrame: code }, "*");
    const shown = await send<boolean>({ type: "menu-hoist", token: res.token, rect: box, code });
    if (shown) {
      shownFor(res.token, field);
      if (deepActive() === field) startRemote(res.token, field, box);
      else void send({ type: "menu-closed", token: res.token });
      return;
    }
  }
  // Showing closes the menu before (which reports its own token closed).
  menu.show(res.token, field);
  if (menu.isOpen) {
    menuToken = res.token;
    menuField = field;
    shownFor(res.token, field);
  }
}

document.addEventListener(
  "focusin",
  (e) => {
    if (!e.isTrusted) return;
    const target = eventTarget(e);
    if (!(target instanceof HTMLInputElement)) return;
    if (!groupOf(target)) rescan();
    void openMenu(target);
  },
  true,
);

document.addEventListener(
  "click",
  (e) => {
    if (!e.isTrusted) return;
    const target = eventTarget(e);
    if (target instanceof HTMLInputElement && groupOf(target) && !menuIsOpen()) void openMenu(target);
    if (target) maybeSubmitClick(target);
  },
  true,
);

document.addEventListener(
  "focusout",
  () => {
    // Moving into the menu itself keeps it open.
    setTimeout(() => {
      const a = document.activeElement;
      if (menu.isOpen && a !== menu.element && deepActive() !== (menuField ?? hoist?.frame)) menu.close();
      // A menu shown by the top page: the focus leaving this frame may be
      // going into it (the top page closes it otherwise), but the focus
      // moving on within this frame closes it.
      if (remote && document.hasFocus() && deepActive() !== remote.field) endRemote(true);
    }, 150);
  },
  true,
);

document.addEventListener(
  "keydown",
  (e) => {
    if (!e.isTrusted) return;
    const target = eventTarget(e);
    if (menu.isOpen && target === menuField) {
      if (e.key === "Escape") menu.close();
      else if (e.key === "ArrowDown") {
        e.preventDefault();
        menu.focusInside();
      }
    }
    if (remote && target === remote.field) {
      if (e.key === "Escape") endRemote(true);
      else if (e.key === "ArrowDown") {
        e.preventDefault();
        void send({ type: "menu-focus", token: remote.token });
      }
    }
    if (e.key === "Enter" && target instanceof HTMLInputElement) {
      const g = groupOf(target);
      if (g) capture(g);
    }
  },
  true,
);

document.addEventListener(
  "input",
  (e) => {
    // Typing: the menu steps aside (as Safari's does).
    if (!e.isTrusted) return;
    const target = eventTarget(e);
    if (menu.isOpen && target === menuField) menu.close();
    if (remote && target === remote.field) endRemote(true);
  },
  true,
);

window.addEventListener("resize", () => closeMenu());

// ---- The save prompt -------------------------------------------------------------------

let promptToken: string | null = null;

/** Shows the save prompt, unless it's already showing this one (showing it
 *  again would start its click delay over). */
function showPrompt(token: string): void {
  if (prompt.isOpen && promptToken === token) return;
  promptToken = token;
  prompt.show(token, null);
}

// ---- Noticing sign-ins ---------------------------------------------------------------

const sentAt = new WeakMap<Element, number>();

function valueOf(g: Group, role: string): string {
  const f = g.fields.find((x) => g.roles.get(x.el) === role);
  return f?.el.value ?? "";
}

function capture(g: Group): void {
  const s: Submission = {
    kind: g.kind,
    username: valueOf(g, "username"),
    password: valueOf(g, "current-password"),
    newPassword: valueOf(g, "new-password"),
  };
  if (!s.username && !s.password && !s.newPassword) return;
  const last = sentAt.get(g.root) ?? 0;
  if (Date.now() - last < 3000) return;
  sentAt.set(g.root, Date.now());
  void send({ type: "submitted", data: s });
}

document.addEventListener(
  "submit",
  (e) => {
    const form = e.composedPath()[0];
    for (const g of groups) if (g.root === form || (form instanceof Element && deepContains(form, g.root))) capture(g);
  },
  true,
);

const SUBMITISH = /log.?in|sign.?in|sign.?up|register|continue|next|submit|save|change|update|create|join|weiter|anmelden|suivant|siguiente|entrar|accedi/i;

function maybeSubmitClick(target: Element): void {
  const button = target.closest?.("button, input[type=submit], input[type=button], [role=button], a");
  if (!button) return;
  const text = `${(button as HTMLInputElement).value ?? ""} ${button.textContent ?? ""} ${button.getAttribute("aria-label") ?? ""} ${button.id}`;
  const isSubmit = button.matches("[type=submit]") || SUBMITISH.test(text);
  if (!isSubmit) return;
  for (const g of groups) {
    if (deepContains(g.root, button) || g.fields.some((f) => f.el.value && deepContains(button.parentElement?.parentElement ?? button, f.el))) {
      capture(g);
    }
  }
}

// ---- Messages from the service worker ------------------------------------------------

chrome.runtime.onMessage.addListener((msg: { type: string; [k: string]: unknown }, sender, reply) => {
  if (sender.id !== chrome.runtime.id) return false;
  switch (msg.type) {
    case "fill": {
      rescan();
      const g = groups.find((x) => x.id === msg.groupId);
      if (!g) {
        reply({ ok: false });
        return false;
      }
      closeMenu();
      fillingUntil = Infinity;
      fillGroup(g, msg.values as FillValues)
        .then(reply, () => reply({ ok: false }))
        .finally(() => (fillingUntil = Date.now() + 500));
      return true;
    }
    case "fill-target": {
      // The popup asks where to fill: the focused form, or the first one.
      rescan();
      const g = groupOf(deepActive()) ?? groups.find((x) => x.kind === "login") ?? groups.find((x) => x.kind !== "signup" && x.kind !== "reset-password");
      reply(g ? { groupId: g.id, kind: g.kind } : null);
      return false;
    }
    case "command": {
      // A keyboard shortcut or the context menu: the frame with the focus
      // answers.
      if (!document.hasFocus()) return false;
      rescan();
      const g = groupOf(deepActive());
      if (g) void send({ type: "command-target", which: msg.which, groupId: g.id, kind: g.kind, passwordRules: g.passwordRules });
      return false;
    }
    // A menu for a field in a frame of this page (see "The inline menu").
    case "menu-show-for-frame": {
      showFor(String(msg.token), Number(msg.frameId), String(msg.code), msg.rect as DOMRectInit).then(reply, () => reply(false));
      return true;
    }
    case "menu-move":
      if (hoist && menuToken === msg.token) hoist.rect = msg.rect as DOMRectInit;
      return false;
    case "menu-focus":
      if (hoist && menuToken === msg.token) menu.focusInside();
      return false;
    case "menu-hide":
      if (hoist && menuToken === msg.token) menu.close();
      return false;
    // The top page's menu for a field here is gone.
    case "menu-ended":
      if (remote && remote.token === msg.token) {
        const field = remote.field;
        endRemote(false);
        if (msg.refocus) field.focus({ preventScroll: true });
      }
      return false;
    case "show-prompt":
      if (window === window.top) showPrompt(String(msg.token));
      return false;
    // Unlocked through this field's menu (its "Unlock" opened the popup,
    // which has closed): the menu again, now with the logins.
    case "menu-reopen": {
      const field = recentMenus.get(String(msg.token));
      if (!field?.isConnected) return false;
      recentMenus.clear();
      closeMenu();
      field.focus({ preventScroll: true });
      rescan();
      void openMenu(field);
      return false;
    }
  }
  return false;
});

// ---- Start -------------------------------------------------------------------------

new MutationObserver(() => rescanSoon()).observe(document.documentElement, {
  childList: true,
  subtree: true,
  attributes: true,
  attributeFilter: ["type", "autocomplete", "name", "id", "placeholder", "aria-label", "style", "hidden", "disabled", "readonly"],
});
rescan();

if (window === window.top) {
  // A save waiting from the sign-in that led here.
  void send<{ token: string }>({ type: "prompt-pending" }).then((r) => r && showPrompt(r.token));
}
