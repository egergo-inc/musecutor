// Viewport anchoring across re-renders (#845). The app rebuilds
// #app from scratch on every live update, so scroll state is
// captured before the rebuild and restored after it. Restoring
// the absolute scrollY is not enough: when a card arrives above
// the reader or output above them grows, the same offset shows
// different content. Instead the page is anchored to the keyed
// element crossing the top of the visible area (cards and output
// blocks carry data-scroll-anchor), and each output block's inner
// scroll is preserved by its data-output-key, following the tail
// only when the reader was pinned to the bottom.

/**
 * @typedef {object} OutputScroll
 * @property {number} top
 * @property {number} left
 * @property {boolean} pinned reader was at (or within a few
 *   pixels of) the bottom, so new output should keep the tail
 *   in view instead of restoring the old offset
 */

/**
 * @typedef {object} ScrollState
 * @property {number} scrollY absolute offset, the fallback when
 *   the anchored element is gone after the rebuild
 * @property {{key: string, top: number} | null} anchor keyed
 *   element at the top of the visible area and its viewport top
 * @property {Map<string, OutputScroll>} outputs inner scroll per
 *   output block key
 */

// Fractional scroll offsets and sub-pixel layout mean "at the
// bottom" is a small range, not an exact value.
const PINNED_TOLERANCE_PX = 4;

/**
 * Capture page and output-block scroll state under root before a
 * re-render replaces its children.
 * @param {ParentNode} root
 * @returns {ScrollState}
 */
export function captureScrollState(root) {
  /** @type {Map<string, OutputScroll>} */
  const outputs = new Map();
  root.querySelectorAll("pre.out[data-output-key]").forEach((el) => {
    const pre = /** @type {HTMLElement} */ (el);
    const key = pre.dataset.outputKey;
    if (!key) return;
    outputs.set(key, {
      top: pre.scrollTop,
      left: pre.scrollLeft,
      pinned:
        pre.scrollHeight - pre.clientHeight - pre.scrollTop <=
        PINNED_TOLERANCE_PX,
    });
  });

  const scrollY = window.scrollY;
  // At the very top the reader's context is the top itself: new
  // arrivals above must appear, not push the view down to keep
  // the previously first card in place.
  if (scrollY <= 0) return { scrollY, anchor: null, outputs };

  // The sticky top bar covers the top of the viewport, so the
  // reading line is its bottom edge.
  const topbar = document.querySelector(".topbar");
  const line = topbar ? topbar.getBoundingClientRect().bottom : 0;
  /** @type {{key: string, top: number} | null} */
  let anchor = null;
  /** @type {{key: string, top: number} | null} */
  let below = null;
  root.querySelectorAll("[data-scroll-anchor]").forEach((el) => {
    const key = /** @type {HTMLElement} */ (el).dataset.scrollAnchor;
    if (!key) return;
    const rect = el.getBoundingClientRect();
    if (rect.top <= line && rect.bottom > line) {
      // Later matches are nested inside earlier ones (an output
      // block inside its card); the deepest element crossing the
      // line is the content actually being read.
      anchor = { key, top: rect.top };
    } else if (!below && rect.top > line) {
      // The line sits in a gap between cards; anchor to the next
      // card below it, whose top is what the reader sees first.
      below = { key, top: rect.top };
    }
  });
  return { scrollY, anchor: anchor ?? below, outputs };
}

/**
 * Restore scroll state captured by captureScrollState after the
 * rebuild. Restoration is instant: the global smooth
 * scroll-behavior must not turn it into a visible glide.
 * @param {ParentNode} root
 * @param {ScrollState} state
 */
export function restoreScrollState(root, state) {
  root.querySelectorAll("pre.out[data-output-key]").forEach((el) => {
    const pre = /** @type {HTMLElement} */ (el);
    const key = pre.dataset.outputKey;
    const saved = key ? state.outputs.get(key) : undefined;
    if (!saved) return;
    // A bottom-pinned block follows the tail as output grows; a
    // scrolled-up block keeps its exact offset (the browser
    // clamps it if the content shrank).
    pre.scrollTop = saved.pinned ? pre.scrollHeight : saved.top;
    pre.scrollLeft = saved.left;
  });

  if (state.scrollY <= 0) {
    scrollInstantly(0);
    return;
  }
  if (state.anchor) {
    const { key, top } = state.anchor;
    for (const el of root.querySelectorAll("[data-scroll-anchor]")) {
      if (/** @type {HTMLElement} */ (el).dataset.scrollAnchor !== key) {
        continue;
      }
      // Move the page by exactly the anchored element's shift,
      // so it lands back at the same viewport position whatever
      // arrived, grew, or shrank above it.
      const delta = el.getBoundingClientRect().top - top;
      if (Math.abs(delta) > 0.5) scrollInstantly(window.scrollY + delta);
      return;
    }
  }
  // The anchored card is gone (finished, filtered out, screen
  // changed): fall back to the absolute offset.
  scrollInstantly(state.scrollY);
}

/** @param {number} top */
function scrollInstantly(top) {
  window.scrollTo({ left: window.scrollX, top, behavior: "instant" });
}
