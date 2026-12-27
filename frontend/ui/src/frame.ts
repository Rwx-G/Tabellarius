/** What a browser tells of a page it framed, and lets the keyboard do. */

/**
 * Whether one of `entries` is of an answer that let this origin know of it
 * (`Timing-Allow-Origin`). A frame says that it loaded when its host is out of reach
 * too: all it has then is the page of the browser.
 */
export const hasCome = (entries: readonly PerformanceEntry[]): boolean =>
  entries.some((entry) => (entry as PerformanceResourceTiming).requestStart > 0);

/** Lets the keyboard reach an element while it scrolls. Not every browser does. */
export const scrolls = (element: HTMLElement): (() => void) => {
  const own = element.getAttribute("tabindex");
  const look = () => {
    if (element.scrollHeight > element.clientHeight + 1) element.tabIndex = 0;
    else if (own === null) element.removeAttribute("tabindex");
    else element.setAttribute("tabindex", own);
  };
  const size = new ResizeObserver(look);
  size.observe(element);
  // At its full height, it does not grow with its text.
  const text = new MutationObserver(look);
  text.observe(element, { characterData: true, childList: true, subtree: true });
  return () => {
    size.disconnect();
    text.disconnect();
  };
};
