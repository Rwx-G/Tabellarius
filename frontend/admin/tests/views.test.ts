/** What the components say, by the markup they give before anything is done. */
import "./compiled.ts";
import assert from "node:assert/strict";
import { test } from "node:test";
import { render } from "svelte/server";
import type { Gesture } from "../src/gestures.ts";
import { endOf, type Unsaved } from "../src/saved.ts";

const { default: Door } = await import("../src/Door.svelte");

const textOf = (markup: string) => markup.replace(/<[^>]*>/g, " ").replace(/\s+/g, " ").trim();
const change = (message: string, after: "spam" | "wanted") => ({ message, subject: "", before: null, after });
const gesture: Gesture = {
  view: "list",
  message: null,
  week: 0,
  changes: [change("1", "spam"), change("2", "wanted"), change("3", "wanted")],
};

test("nobody is told that a label is saved which is not", () => {
  const door = (unsaved: Unsaved[], ticks: number) => {
    const props = { door: "signed_out" as const, labels: endOf(unsaved, ticks), onretry() {} };
    return textOf(render(Door, { props }).body);
  };
  const saved = "Every label you gave is saved.";
  const stays = "Leave this page open";
  assert(door([], 0).includes(saved));
  assert(!door([], 0).includes(stays));
  const ticked = door([], 2);
  assert(ticked.includes("2 messages of the list have a tick and no label yet."));
  assert(ticked.includes(stays));
  const kinds = "1 spam and 2 wanted.";
  for (const [isUndo, isSure, said] of [
    [false, true, `Not saved: ${kinds}`],
    [false, false, `Perhaps not saved: ${kinds}`],
    [true, true, `Not taken back: ${kinds}`],
    [true, false, `Perhaps not taken back: ${kinds}`],
  ] as const) {
    const lost = door([{ gesture, changes: gesture.changes, isUndo, isSure }], 0);
    assert(lost.includes(said) && lost.includes(stays), lost);
    assert(!lost.includes(saved), lost);
  }
});
