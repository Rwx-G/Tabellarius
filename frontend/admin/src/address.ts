/** The views, by what the address bar has after `#/`: nothing else is there. */
export const VIEWS = ["queue", "list", "differences", "report"] as const;
export type View = (typeof VIEWS)[number];

export const hashOf = (view: View): string => `#/${view}`;

/**
 * Whether something else than this page brought the browser here, by its
 * `navigations`: a link in a message can have the address of this very page. What
 * shows or counts something then waits for a gesture.
 */
export const isFromOutside = ([last]: readonly { type?: string }[]): boolean =>
  last?.type !== "reload" && last?.type !== "back_forward";

/** What an address opens: the token of a link, or a view. */
export type Opened = { token: string } | { view: View };

export function opened(hash: string): Opened {
  const rest = hash.slice(1);
  if (rest && !rest.startsWith("/")) return { token: rest };
  return { view: VIEWS.find((view) => view === rest.slice(1)) ?? "queue" };
}
