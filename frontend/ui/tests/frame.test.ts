/** Whether the page of a message came, by what the browser says of its loading. */
import assert from "node:assert/strict";
import { test } from "node:test";
import { hasCome } from "../src/frame.ts";

const entry = (requestStart: number) => ({ requestStart }) as PerformanceResourceTiming;

test("a page came when the times of its answer are told", () => {
  assert.equal(hasCome([]), false);
  // Out of reach, or refused: the browser says no more than that something was asked.
  assert.equal(hasCome([entry(0)]), false);
  assert.equal(hasCome([entry(0), entry(12.5)]), true);
});
