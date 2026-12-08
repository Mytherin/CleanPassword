// Click safety for the extension's iframes in web pages (the inline menu and
// the save prompt): a page can't click them itself (only trusted events
// count), and can't trick the user into clicking them while they're covered,
// see-through or just appeared (Intersection Observer v2 reports whether the
// frame is really visible, also through the page's styling of its ancestors).
//
// "Just appeared" is the trick of showing the frame where a click is about to
// land. A pointer that moved onto the frame from outside, after it appeared,
// was aimed at it: its click counts as soon as Chrome reports the frame fully
// visible. (A page could still get the cursor moving and show the frame in
// its path, a click faster than the user can react; a trade made for a menu
// that doesn't make the user wait.) A frame that appeared under the cursor,
// and keys, wait the full time.
//
// Until a click would count, the document's root carries the class
// "arming" (the rows are dimmed then), so a click too soon is seen to do nothing
// rather than looking like a slow fill.

/** How long the frame must have existed before a click counts. */
const SHOWN_MS = 500;
/** How long Chrome must have reported it fully visible. Runs alongside
 *  SHOWN_MS (the first report comes 100-200 ms after the frame appears). */
const VISIBLE_MS = 300;
/** The same two, for a pointer that came onto the frame from outside: only
 *  a moment, and reported visible (Chrome's first report, 100-200 ms after
 *  the frame appears, is the real floor). */
const AIMED_SHOWN_MS = 100;
const AIMED_VISIBLE_MS = 0;
/** How near the frame's edge a pointer first seen inside it must be to have
 *  come in from outside (it moves several pixels between events). */
const EDGE_PX = 24;

let visibleSince = 0;
let ioSupported = false;
const shownAt = performance.now();
/** Whether the pointer came onto the frame from outside (decided by the
 *  first pointer event the frame gets; null before one). */
let aimed: boolean | null = null;
let timer: ReturnType<typeof setTimeout> | undefined;

/** Milliseconds until a click counts (0: now; Infinity: not while hidden). */
function wait(pointer: boolean): number {
  const fast = pointer && aimed === true;
  const now = performance.now();
  const shown = (fast ? AIMED_SHOWN_MS : SHOWN_MS) - (now - shownAt);
  if (!ioSupported) return Math.max(0, shown);
  if (!visibleSince) return Infinity;
  return Math.max(0, shown, (fast ? AIMED_VISIBLE_MS : VISIBLE_MS) - (now - visibleSince));
}

function update(): void {
  clearTimeout(timer);
  const w = wait(true);
  document.documentElement.classList.toggle("arming", w > 0);
  if (w > 0 && w !== Infinity) timer = setTimeout(update, w + 1);
}

addEventListener(
  "pointermove",
  (e) => {
    if (aimed !== null || !e.isTrusted || e.pointerType !== "mouse") return;
    const nearEdge = e.clientX < EDGE_PX || e.clientY < EDGE_PX || innerWidth - e.clientX < EDGE_PX || innerHeight - e.clientY < EDGE_PX;
    aimed = nearEdge;
    update();
  },
  true,
);
// The pointer left: if it comes back, that's from outside again (but not
// once it was first seen in the middle: the frame appeared under it).
addEventListener("pointerout", (e) => {
  if (e.isTrusted && !e.relatedTarget && aimed === true) aimed = null;
});

try {
  const io = new IntersectionObserver(
    (entries) => {
      for (const e of entries) {
        const vis = (e as IntersectionObserverEntry & { isVisible?: boolean }).isVisible;
        if (vis === undefined) continue;
        ioSupported = true;
        visibleSince = vis ? visibleSince || performance.now() : 0;
      }
      update();
    },
    { threshold: [1], trackVisibility: true, delay: 100 } as IntersectionObserverInit,
  );
  io.observe(document.body);
} catch {}
update();

/** Whether `e` is a click the user meant: trusted, and on a frame that's
 *  been there, and fully visible, for a moment. */
export function safeToAct(e: Event): boolean {
  if (!e.isTrusted) return false;
  // A click from the mouse (a key's click on a button has no detail).
  const pointer = e instanceof MouseEvent && e.detail > 0;
  return wait(pointer) === 0;
}
