import type { View } from "./address.ts";
import type { Label, LabelChange, Row } from "./api.ts";
import { subjectOf } from "./text.ts";

/** How many gestures can be taken back. */
export const GESTURES_KEPT = 20;

/** What a gesture does to one message. */
export interface Change {
  message: string;
  /** Its subject, for whoever is told of it later. */
  subject: string;
  before: Label | null;
  after: Label;
}

/** One gesture: what it labelled, and what the labels were before. */
export interface Gesture {
  view: View;
  /** The message on the screen, for a gesture on one: skipped, it has no change. */
  message: string | null;
  /** The week of the list, for a gesture on one. */
  week: number | null;
  changes: Change[];
}

/** The last gestures, for an undo to take back one at a time. */
export class Gestures {
  readonly #done: Gesture[] = [];

  get last(): Gesture | undefined {
    return this.#done.at(-1);
  }

  add(gesture: Gesture): void {
    this.#done.push(gesture);
    if (this.#done.length > GESTURES_KEPT) this.#done.shift();
  }

  /** Forgets one that was taken back. */
  drop(gesture: Gesture): void {
    const at = this.#done.lastIndexOf(gesture);
    if (at >= 0) this.#done.splice(at, 1);
  }

  /** Forgets all of them: their messages are gone. */
  clear(): void {
    this.#done.length = 0;
  }
}

/** The labels that `changes` give. */
export const given = (changes: readonly Change[]): LabelChange[] =>
  changes.map(({ message, before, after }) => ({ message, before, label: after }));

/** The labels that take `changes` back. */
export const takenBack = (changes: readonly Change[]): LabelChange[] =>
  changes.map(({ message, before, after }) => ({ message, before: after, label: before }));

/** The gesture that labels `rows` of the list of `week`: spam where there is a tick. */
export const ofList = (
  week: number,
  rows: readonly Row[],
  ticks: { has(message: string): boolean },
): Gesture => ({
  view: "list",
  message: null,
  week,
  changes: rows.map((row) => ({
    message: row.message,
    subject: subjectOf(row),
    before: null,
    after: ticks.has(row.message) ? "spam" : "wanted",
  })),
});

/** How many labels of each kind `changes` give. */
export const kindsOf = (changes: readonly Change[]): { spam: number; wanted: number } => {
  const spam = changes.filter(({ after }) => after === "spam").length;
  return { spam, wanted: changes.length - spam };
};
