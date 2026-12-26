import type { Label } from "./api.ts";
import { type Change, type Gesture, kindsOf } from "./gestures.ts";
import { type Key, t } from "./text.ts";

/** A gesture that the server did not keep, or that it may not have kept. */
export interface Unsaved {
  gesture: Gesture;
  /** What is left of it to be done. */
  changes: Change[];
  /** Whether it was to be taken back. */
  isUndo: boolean;
  /** Whether nothing of it is kept, for all that is known. Else an answer was lost. */
  isSure: boolean;
}

/** A label that this page did not replace, for another window gave it meanwhile. */
export interface Conflict {
  /** The gesture that would have. */
  gesture: Gesture;
  message: string;
  subject: string;
  /** The label that stays. */
  label: Label | null;
  /** The one that was to be given; none when it was to be taken away. */
  wanted: Label | null;
}

/** What `unsaved` was, for whoever is asked whether to do it again. */
export function offerOf({ changes, isUndo, isSure }: Unsaved): string {
  const what: Key = isUndo
    ? isSure
      ? "unsaved.undo"
      : "unsaved.undo.maybe"
    : isSure
      ? "unsaved.labels"
      : "unsaved.labels.maybe";
  return t(what, kindsOf(changes));
}

/** What there is to know of the labels when the session ends, `ticks` being of the list. */
export function endOf(unsaved: readonly Unsaved[], ticks: number): string[] {
  const said = unsaved.length > 0 ? unsaved.map(offerOf) : [t("saved.all")];
  if (ticks > 0) said.push(t("saved.ticks", { count: ticks }));
  if (unsaved.length > 0 || ticks > 0) said.push(t("saved.stays"));
  return said;
}

/** What is left of `all` once something else is done to `messages`. */
export const without = (all: readonly Unsaved[], messages: ReadonlySet<string>): Unsaved[] =>
  all.flatMap((one) => {
    const changes = one.changes.filter(({ message }) => !messages.has(message));
    return changes.length > 0 ? [{ ...one, changes }] : [];
  });
