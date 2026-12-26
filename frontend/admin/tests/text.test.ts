import assert from "node:assert/strict";
import { globSync, readFileSync } from "node:fs";
import { test } from "node:test";
import type { Found, Week } from "../src/api.ts";
import en from "../src/en.json" with { type: "json" };
import { reportOf } from "../src/report.ts";
import { day, otherSender, points, senderOf, subjectOf } from "../src/text.ts";

const SOURCES = new URL("../src/", import.meta.url);

test("every sentence of the catalog is said somewhere", () => {
  const sources = globSync("**/*.{ts,svelte}", { cwd: SOURCES })
    .map((path) => readFileSync(new URL(path.replaceAll("\\", "/"), SOURCES), "utf8"))
    .join("\n");
  const unused = Object.keys(en).filter((key) => !sources.includes(`"${key}"`));
  assert.deepEqual(unused, []);
});

test("the mark is that of the brand", () => {
  const brand = "../../../docs/prd/ux-designs/ux-tabellarius-2026-12-06/brand/";
  const file = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");
  assert.equal(file("../src/mark.svg"), file(`${brand}logo-tabellarius-mark.svg`));
});

const row = {
  message: "1",
  from: [{ name: "Prize Desk", address: "desk@example.org" }],
  envelope_sender: "DESK@example.org",
  subject: " ",
  preview: "",
};

test("a message without a subject or a sender still has something to read", () => {
  assert.equal(subjectOf(row), "(no subject)");
  assert.equal(senderOf(row), "Prize Desk <desk@example.org>");
  assert.equal(senderOf({ ...row, from: [] }), "DESK@example.org");
  assert.equal(senderOf({ ...row, from: [], envelope_sender: null }), "(no sender)");
  assert.equal(senderOf({ ...row, from: [{ name: null, address: null }] }), "DESK@example.org");
});

test("another address than the one it says is told", () => {
  assert.equal(otherSender(row), null);
  assert.equal(otherSender({ ...row, envelope_sender: null }), null);
  assert.equal(otherSender({ ...row, envelope_sender: "a@example.com" }), "a@example.com");
});

test("numbers are those of the command", () => {
  assert.equal(day(Date.UTC(2026, 11, 14)), "2026-12-14");
  assert.deepEqual([520, -5, 0].map(points), ["5.20", "-0.05", "0.00"]);
});

const AT = Date.UTC(2026, 11, 14);
const week: Week = {
  week_unix_ms: AT,
  inbox: 520,
  inbox_in_sample: 520,
  inbox_labeled: 52,
  missed: 0,
  undecided: 0,
  missed_at_most: 28,
  to_label: 370,
  caught: 0,
  caught_labeled: 0,
  false_positives: 0,
  known_false_positives: 0,
  from_list: 0,
  revised: 0,
  not_drawn: 0,
};
const found: Found = {
  is_lost: false,
  labeled: 52,
  labeled_spam: 0,
  counts: [],
  sample: [],
  weeks: [week],
  withheld: [],
  proof: { shown: "not_yet", conditions: [] },
  needs: { days: 14, labels: 300, spam: 50, missed_per_week: 1 },
};
const sentences = (more: Partial<Week>, counts: Found["counts"] = []) =>
  reportOf({ ...found, counts, weeks: [{ ...week, ...more }] }).weeks[0]?.sentences;

// The browsers compare what this says with what the command prints. Here is what
// one sample cannot have: every case of a sentence.
test("a week says what is known, and what may be", () => {
  const first = (more: Partial<Week>) => sentences(more)?.[0];
  assert.equal(
    first({}),
    "52 of 520 are labelled, and none was spam. Up to 28 may have been missed (95 percent confidence). Label 370 more to show that it is one at most.",
  );
  const all = { inbox_labeled: 520, missed: 1, missed_at_most: 1 };
  assert.equal(
    first(all),
    "All 520 messages that would have reached the Inbox are labelled. 1 was spam.",
  );
  assert.match(first({ to_label: 0 }) ?? "", /That shows that it is one at most\.$/);
  assert.match(first({ to_label: null }) ?? "", /not enough to show that it is one at most\.$/);
  assert.match(first({ missed: 2 }) ?? "", /2 were spam\. .* \(95 percent confidence\)\.$/);
  assert.equal(first({ inbox: 0 }), "None would have reached the Inbox.");
  assert.equal(
    first({ inbox: 1, inbox_labeled: 1 }),
    "The one message that would have reached the Inbox is labelled. None was spam.",
  );
});

test("a week says what was caught, and what was not looked at", () => {
  const more = { caught: 4, caught_labeled: 3, false_positives: 2, known_false_positives: 1 };
  const count = (what: string, name: string, count: number) => ({
    week_unix_ms: AT,
    what,
    name,
    count,
  });
  const counts = [
    count("evaluated", "reputation", 7),
    count("not-evaluated", "reputation timed out", 2),
    count("not-evaluated", "reputation off", 1),
    count("evaluated", "content", 10),
    count("missed", "not-judged", 2),
  ];
  const said = sentences({ ...more, undecided: 1, not_drawn: 2 }, counts);
  assert.match(said?.[0] ?? "", /^2 more copies are in none of these numbers: not judged 2$/);
  assert.deepEqual(said?.slice(2), [
    "1 was opened and not labelled, and counted as spam.",
    "3 of 4 that were caught are labelled. 2 were wanted, 1 of them from a Known correspondent.",
    "Nothing is said of 2 copies, too large for the sample or not written to it: what would have reached the Inbox counts as spam that may have been missed.",
    "The layer reputation was not evaluated 3 of 10 times: timed out 2, off 1",
  ]);
});

test("a week that waits says why, and nothing else", () => {
  for (const [waits, said] of [
    ["under_way", /^This week is not over/],
    ["queue", /^Messages of this week are in the queue/],
  ] as const) {
    const { weeks } = reportOf({ ...found, withheld: [{ week_unix_ms: AT - 1, waits }] });
    assert.equal(weeks.length, 2);
    assert.equal(weeks[0]?.sentences.length, 1);
    assert.match(weeks[0]?.sentences[0] ?? "", said);
  }
});

test("more labels are asked for unless more spam was missed than may be", () => {
  const allowed = found.needs.missed_per_week;
  const missed = (more: object) =>
    sentences({ inbox: 520, inbox_labeled: 52, to_label: 370, ...more })?.[0] ?? "";
  assert.match(missed({ missed: 0 }), /Label 370 more to show/);
  assert.match(missed({ missed: allowed }), /Label 370 more to show/);
  assert.match(missed({ missed: allowed, to_label: 0 }), /That shows that it is one at most/);
  assert.match(missed({ missed: allowed, to_label: null }), /not enough to show/);
  assert.match(missed({ missed: allowed + 1 }), /\(95 percent confidence\)\.$/);
});
