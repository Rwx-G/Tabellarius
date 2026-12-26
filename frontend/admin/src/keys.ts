export type Act = "spam" | "wanted" | "skip" | "undo";

const LETTERS: Record<string, Act> = { s: "spam", w: "wanted", k: "skip", z: "undo" };

/** Where the choice of the letters is kept: the one thing this page keeps. */
const LETTERS_KEPT = "tabellarius.letters";

export const areLettersOn = (storage: Storage): boolean => storage.getItem(LETTERS_KEPT) !== "off";
export const keepLetters = (storage: Storage, isOn: boolean): void =>
  storage.setItem(LETTERS_KEPT, isOn ? "on" : "off");

const TEXT_FIELDS = "input:not([type=checkbox]), textarea, select, [contenteditable]";

/** Whether a key is for its `target`, where text is typed, or for a dialog. */
export const isTaken = (
  target: { closest?: (selector: string) => unknown } | null,
  page: { querySelector: (selector: string) => unknown },
): boolean =>
  page.querySelector("dialog[open]") !== null || Boolean(target?.closest?.(TEXT_FIELDS));

export interface Pressed {
  key: string;
  ctrlKey: boolean;
  metaKey: boolean;
  altKey: boolean;
  shiftKey: boolean;
  /** Whether the key is held down: one press labels one message. */
  repeat: boolean;
}

/** What a key does: nothing when it is taken, and a letter only when they are on. */
export function actOf(pressed: Pressed, isTaken: boolean, areLetters: boolean): Act | undefined {
  if (isTaken || pressed.repeat || pressed.altKey || pressed.shiftKey) return undefined;
  const act = LETTERS[pressed.key.toLowerCase()];
  if (pressed.ctrlKey || pressed.metaKey) return act === "undo" ? act : undefined;
  return areLetters ? act : undefined;
}
