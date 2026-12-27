/** What the views share: the session, the labels that are lost with it, the undo. */
import "./compiled.ts";
import assert from "node:assert/strict";
import { afterEach, beforeEach, test } from "node:test";
import type { Label, LabelChange } from "../src/api.ts";
import type { Gesture } from "../src/gestures.ts";
import { ACTIVITY_MS, WARN_MS } from "../src/session.ts";
import { areLettersOn, keepLetters } from "../src/keys.ts";

const { Desk, SLOW_MS } = await import("../src/desk.svelte.ts");

/** A server, as far as the desk asks it. */
class Server {
  labels = new Map<string, Label | null>();
  gone = new Set<string>();
  /** What it answers instead of what it is asked for. */
  refuses: { status: number; code?: string } | "no answer" | undefined;
  asked: string[] = [];
  /** How many of its next answers to labels are lost on their way. */
  loses = 0;
  /** What its next answer waits for. */
  held: Promise<void> | undefined;
  /** How long the session has, in minutes. */
  left = { idle: 15, all: 480 };

  async answer(path: string, init?: RequestInit): Promise<Response> {
    this.asked.push(path);
    await this.held;
    if (this.refuses === "no answer") throw new TypeError("failed to fetch");
    if (this.refuses) {
      const { status, code } = this.refuses;
      return new Response(JSON.stringify({ code }), { status });
    }
    const minutes = 60_000;
    if (path.endsWith("session") && init?.method === "POST") {
      return new Response(null, { status: 204 });
    }
    if (path.endsWith("session") || path.endsWith("activity")) {
      const { idle, all } = this.left;
      return Response.json({ idle_left_ms: idle * minutes, left_ms: all * minutes });
    }
    if (path === "/shadow/next") {
      return Response.json({ message: null, progress: { labeled: 9 } });
    }
    assert.equal(path, "/shadow/labels");
    const { labels } = JSON.parse(String(init?.body)) as { labels: LabelChange[] };
    const gone = [];
    const changed = [];
    for (const { message, before, label } of labels) {
      const now = this.labels.get(message) ?? null;
      if (this.gone.has(message)) gone.push(message);
      else if (now !== before && now !== label) changed.push({ message, label: now });
      else this.labels.set(message, label);
    }
    const labeled = [...this.labels.values()].filter(Boolean).length;
    if (this.loses > 0) {
      this.loses -= 1;
      throw new TypeError("failed to fetch");
    }
    const progress = { labeled, labels_needed: 300, spam: 0, spam_needed: 50 };
    return Response.json({ gone, changed, progress });
  }
}

let server: Server;
let replaced: string[];
let stored: Map<string, string>;
let desk: InstanceType<typeof Desk>;
const page = globalThis as Record<string, unknown>;

beforeEach(async () => {
  server = new Server();
  replaced = [];
  page.fetch = (path: string, init?: RequestInit) => server.answer(path, init);
  page.location = { hash: "#/list" };
  page.history = {
    replaceState: (_: unknown, __: unknown, hash: string) => {
      replaced.push(`${hash} after ${server.asked.length}`);
      (page.location as { hash: string }).hash = hash;
    },
  };
  stored = new Map();
  page.localStorage = {
    getItem: (name: string) => stored.get(name) ?? null,
    setItem: (name: string, value: string) => stored.set(name, value),
  };
  desk = new Desk();
  await desk.start();
});

// The clock of the session would keep the test from ending.
afterEach(async () => {
  server.refuses = { status: 401 };
  if (desk.door === "none") await desk.look();
});

const gesture = (messages: string[], after: Label = "spam"): Gesture => ({
  view: "list",
  message: null,
  week: 7,
  changes: messages.map((message) => ({ message, subject: `of ${message}`, before: null, after })),
});
const inQueue = (message: string, after: Label = "spam"): Gesture => ({
  ...gesture([message], after),
  view: "queue",
  message,
  week: null,
});
/** A gesture as it is kept when it is not saved. */
const kept = (one: Gesture, isUndo: boolean, isSure: boolean) => ({
  gesture: one,
  changes: one.changes,
  isUndo,
  isSure,
});
const says = (count: number) => `${count} done`;

test("the token of a link leaves the address before it is sent", async () => {
  server.asked = [];
  page.location = { hash: "#a-token" };
  await desk.start(true);
  assert.deepEqual(replaced, ["#/queue after 0"]);
  assert.deepEqual(server.asked, ["/shadow/session", "/shadow/session"]);
  assert.equal(desk.door, "none");
});

test("the letters stay off when a link has the browser forget", async () => {
  for (const isOn of [true, false]) {
    keepLetters(localStorage, isOn);
    page.location = { hash: "#a-token" };
    page.fetch = (path: string, init?: RequestInit) => {
      if (init?.method === "POST") stored.clear();
      return server.answer(path, init);
    };
    await desk.start(true);
    assert.equal(desk.door, "none");
    assert.equal(areLettersOn(localStorage), isOn);
  }
});

test("what something else opened asks nothing before a gesture", async () => {
  server.asked = [];
  page.location = { hash: "#/report" };
  await desk.start(true);
  assert.deepEqual([desk.door, desk.view, server.asked], ["outside", "report", []]);
  await desk.look();
  await desk.isActive();
  assert.deepEqual(server.asked, []);
  await desk.retry();
  assert.deepEqual([desk.door, desk.view], ["none", "report"]);
});

for (const [name, refuses, door] of [
  ["session", { status: 401 }, "signed_out"],
  ["mode", { status: 404, code: "mode_ended" }, "mode_ended"],
] as const) {
  test(`labels that come after the end of the ${name} are kept, and said not to be saved`, async () => {
    desk.tick("1", 7);
    server.refuses = refuses;
    assert.equal(await desk.does(gesture(["1", "2"]), says), undefined);
    assert.equal(desk.door, door);
    assert.equal(desk.said.text, "", "nothing was done");
    assert.deepEqual(desk.unsaved, [kept(gesture(["1", "2"]), false, true)]);
    assert.equal(desk.isHolding, door === "signed_out");

    // Another session: the same gesture again, or none of a mode that is over.
    server.refuses = undefined;
    page.location = { hash: "#another" };
    await desk.start();
    assert.equal(desk.door, "none");
    if (door === "mode_ended") {
      assert.deepEqual([desk.unsaved.length, desk.ticks.size], [0, 0]);
      return;
    }
    assert(desk.ticks.has("1"));
    let redone = 0;
    desk.redone = (messages) => (redone += messages.size);
    await desk.again();
    assert.deepEqual([...server.labels], [["1", "spam"], ["2", "spam"]]);
    assert.deepEqual([desk.unsaved.length, desk.said.text, redone], [0, "2 messages labelled.", 2]);
    assert.equal(desk.ticks.size, 0);
  });
}

test("what could not be taken back is taken back again, and nothing else", async () => {
  await desk.does(gesture(["1"]), says);
  server.refuses = { status: 401 };
  assert.equal(await desk.undo(), false);
  assert.equal(desk.unsaved[0]?.isUndo, true);
  await desk.retry();
  assert.equal(desk.door, "signed_out", "it is still over");
  server.refuses = undefined;
  await desk.retry();
  await desk.does(gesture(["2"]), says);
  await desk.again();
  assert.deepEqual([...server.labels], [["1", null], ["2", "spam"]]);
  assert.deepEqual([desk.unsaved.length, desk.canUndo], [0, true]);
  // It is taken back: what is left to undo is the other one alone.
  assert.equal(await desk.undo(), true);
  assert.deepEqual([...server.labels], [["1", null], ["2", null]]);
  assert.deepEqual([desk.canUndo, await desk.undo()], [false, false]);
});

test("without an answer, nothing on the page changes but what is said", async () => {
  desk.tick("1", 7);
  // Once an answer was lost, a refusal does not say what became of the first try.
  for (const [refuses, isSure, said] of [
    [{ status: 500 }, true, /refused/],
    ["no answer", false, /did not answer/],
    [{ status: 500 }, false, /refused/],
  ] as const) {
    server.refuses = refuses;
    assert.equal(await desk.does(gesture(["1", "2"]), says), undefined);
    assert.match(desk.trouble, said);
    assert.deepEqual([desk.door, desk.ticks.size, desk.canUndo], ["none", 1, false]);
    assert.deepEqual(desk.unsaved, [kept(gesture(["1", "2"]), false, isSure)]);
    assert.equal(desk.said.text, "");
    assert(desk.isHolding);
  }
  // Each gesture that is not saved is kept, but for one on the same messages.
  await desk.does(gesture(["3"], "wanted"), says);
  await desk.does(gesture(["1", "2"], "wanted"), says);
  assert.equal(desk.unsaved.length, 2);
  // The session ends then: what was not saved is still known.
  server.refuses = { status: 401 };
  await desk.look();
  assert.deepEqual([desk.door, desk.unsaved.length], ["signed_out", 2]);
  server.refuses = undefined;
  await desk.retry();
  // The server had one of them, and the answer was lost.
  server.labels.set("1", "wanted");
  const done = await desk.does(gesture(["1", "2"], "wanted"), says);
  assert.deepEqual(done?.changed, []);
  assert.deepEqual([desk.trouble, desk.unsaved.length], ["", 1]);
  desk.forget();
  assert(!desk.isHolding);
});

test("a label of another window stays, and is said", async () => {
  server.labels.set("1", "wanted");
  const one = await desk.does(gesture(["1"]), says);
  assert.deepEqual(one?.changed, [{ message: "1", label: "wanted" }]);
  assert.equal(server.labels.get("1"), "wanted");
  assert.match(desk.said.text, /^1 message got another label in another window/);
  const [met] = desk.conflicts;
  assert.deepEqual([met?.subject, met?.label, met?.wanted], ["of 1", "wanted", "spam"]);
  assert.equal(desk.canUndo, false, "nothing was done");

  server.gone.add("3");
  await desk.does(gesture(["1", "2", "3"]), says);
  assert.match(desk.said.text, /^1 done 1 message left the sample .* 1 message got another/);
  // The other window changes that one too: an undo leaves it.
  server.labels.set("2", "wanted");
  assert.equal(await desk.undo(), true);
  assert.equal(server.labels.get("2"), "wanted");
  assert.match(desk.said.text, /^1 message got another label/);
  assert.deepEqual(desk.conflicts.map(({ message, wanted }) => [message, wanted]), [
    ["1", "spam"],
    ["2", null],
  ]);
  // Who sees it otherwise says so, of the one that has a label to give.
  for (const conflict of desk.conflicts) await desk.overrules(conflict);
  assert.deepEqual([...server.labels], [["1", "spam"], ["2", "wanted"]]);
  assert.deepEqual(desk.conflicts.map(({ message }) => message), ["2"]);
  desk.seen();
  assert.equal(desk.conflicts.length, 0);

  // On the screen of the queue, the message itself says it.
  await desk.does(inQueue("2"), says);
  assert.match(desk.said.text, /^Another window labelled that message: Wanted\./);
  assert.equal(desk.conflicts.length, 0);
});

test("a label whose answer was lost is no label of another window", async () => {
  for (const [message, after, isStored] of [
    ["1", "wanted", true],
    ["2", "spam", true],
    ["3", "wanted", false],
  ] as const) {
    if (isStored) server.loses = 1;
    else server.refuses = "no answer";
    assert.equal(await desk.does(inQueue(message), says), undefined);
    assert.equal(server.labels.get(message), isStored ? "spam" : undefined);
    server.refuses = undefined;
    // Somebody who sees it otherwise by now, or who says the same again.
    const done = await desk.does(inQueue(message, after), says);
    assert.deepEqual([done?.changed, desk.said.text], [[], "1 done"]);
    assert.deepEqual([server.labels.get(message), desk.unsaved.length], [after, 0]);
    await desk.undo();
    assert.equal(server.labels.get(message), null, "as it was before both");
  }
  // The answer to the second try is lost as well, and the label of the first stays.
  server.loses = 1;
  await desk.does(inQueue("4"), says);
  const { answer } = server;
  let sent = 0;
  server.answer = async (path, init) => {
    if (path === "/shadow/labels" && (sent += 1) === 2) throw new TypeError("failed to fetch");
    return answer.call(server, path, init);
  };
  assert.equal(await desk.does(inQueue("4", "wanted"), says), undefined);
  assert.deepEqual([sent, server.labels.get("4"), desk.unsaved[0]?.isSure], [2, "spam", false]);
  server.answer = answer;
  await desk.again();
  assert.deepEqual([server.labels.get("4"), desk.conflicts.length], ["wanted", 0]);
  // What another window gives after an answer that came is of that window.
  server.loses = 1;
  await desk.does(inQueue("5"), says);
  await desk.again();
  await desk.undo();
  server.labels.set("5", "spam");
  const done = await desk.does(inQueue("5", "wanted"), says);
  assert.deepEqual(done?.changed, [{ message: "5", label: "spam" }]);
});

test("a tick after a failure changes what is done again", async () => {
  desk.listed = new Set(["1", "2", "3"]);
  desk.tick("1", 7);
  const list = gesture(["1", "2", "3"], "wanted");
  list.changes = list.changes.map((one) => (one.message === "1" ? { ...one, after: "spam" } : one));
  server.loses = 1;
  await desk.does(list, says);
  desk.tick("1", 7);
  desk.tick("2", 7);
  assert.deepEqual(desk.here?.changes.map(({ after }) => after), ["wanted", "spam", "wanted"]);
  // The button of the list does it, and no other one.
  assert.equal(desk.elsewhere.length, 0);
  await desk.again();
  assert.equal(desk.unsaved.length, 1);
  desk.listed = new Set();
  assert.deepEqual([desk.here, desk.elsewhere.length], [undefined, 1]);
  await desk.again();
  assert.deepEqual([...server.labels], [["1", "wanted"], ["2", "spam"], ["3", "wanted"]]);
  assert.deepEqual([desk.ticks.size, desk.unsaved.length, desk.conflicts.length], [0, 0, 0]);
});

test("a tick goes with its message, and is held until then", async () => {
  for (const [message, week] of [["1", 7], ["2", 7], ["3", 8]] as const) desk.tick(message, week);
  assert(desk.isHolding);
  desk.lists(7, new Set(["1", "4"]));
  assert.deepEqual([...desk.ticks.keys()], ["1", "3"]);
  assert.match(desk.said.text, /^1 message with a tick is not in this list any more/);
  desk.lists(7, new Set());
  desk.lists(8, new Set());
  assert(!desk.isHolding);
});

test("an undo whose answer was lost takes no label of another window away", async () => {
  await desk.does(inQueue("1"), says);
  await desk.does(inQueue("2"), says);
  server.loses = 1;
  assert.equal(await desk.undo(), false);
  assert.equal(server.labels.get("2"), null, "it was taken back");
  // Another window gives the same one: whoever labels hears of it first.
  server.labels.set("2", "spam");
  assert.equal(await desk.undo(), false);
  assert.equal(server.labels.get("2"), "spam");
  assert.match(desk.said.text, /^Nothing was taken back yet/);
  assert.equal(desk.unsaved[0]?.isSure, true);
  assert.equal(await desk.undo(), true);
  assert.equal(server.labels.get("2"), null);
  // Nobody gave it again: there is nothing left to do.
  server.loses = 1;
  await desk.undo();
  await desk.again();
  assert.deepEqual([server.labels.get("1"), desk.unsaved.length, desk.canUndo], [null, 0, false]);
});

test("all that is not saved is done at once, and counted", async () => {
  page.location = { hash: "#/queue" };
  desk.view = "queue";
  await desk.does(inQueue("1"), says);
  server.refuses = { status: 500 };
  await desk.undo();
  for (const message of ["2", "3", "4"]) await desk.does(inQueue(message), says);
  assert.equal(desk.unsaved.length, 4);
  // One that is refused is the last that is asked.
  server.asked = [];
  await desk.again();
  assert.deepEqual([server.asked.length, desk.unsaved.length], [1, 4]);
  server.refuses = undefined;
  server.labels.set("3", "wanted");
  // The view asks something of its own when a gesture is taken back.
  desk.undone = () => void desk.run(() => desk.api.session());
  const labelled: string[] = [];
  desk.redone = (messages) => void labelled.push(...messages);
  await desk.again();
  const labels = ["1", "2", "3", "4"].map((message) => server.labels.get(message));
  assert.deepEqual(labels, [null, "spam", "wanted", "spam"]);
  assert.deepEqual([desk.unsaved.length, labelled], [0, ["2", "4"]]);
  assert.match(desk.said.text, /^2 messages labelled\. Taken back\. 1 message got another label/);
  assert.deepEqual(desk.conflicts.map(({ message }) => message), ["3"]);
});

test("a server that is slow is said to be, and that a key did nothing", async (context) => {
  context.mock.timers.enable({ apis: ["setTimeout"] });
  let go = () => {};
  server.held = new Promise((done) => (go = done));
  const first = desk.does(gesture(["1"]), says);
  context.mock.timers.tick(SLOW_MS - 1);
  assert.equal(desk.isSlow, false);
  context.mock.timers.tick(1);
  assert.deepEqual([desk.isSlow, desk.isMissed], [true, false]);
  await desk.undo();
  assert.equal(desk.isMissed, true);
  go();
  await first;
  assert.deepEqual([desk.isSlow, desk.isMissed], [false, false]);
  // The clock of the session was set before, and is stopped as it was.
  context.mock.timers.reset();
});

test("one gesture is taken at a time", async () => {
  let go = () => {};
  server.held = new Promise((done) => (go = done));
  const first = desk.does(gesture(["1"]), says);
  assert.equal(desk.isBusy, true);
  assert.equal(await desk.does(gesture(["1"], "wanted"), says), undefined);
  assert.equal(await desk.undo(), false);
  go();
  await first;
  assert.equal(desk.isBusy, false);
  assert.equal(server.labels.get("1"), "spam");
});

test("the same words twice are said twice", async () => {
  await desk.does(gesture(["1"]), says);
  const { said } = desk;
  await desk.does(gesture(["2"]), says);
  assert.equal(desk.said.text, said.text);
  assert.notEqual(desk.said, said);
});

test("the end of the mode is told as such, when it is looked at and after a reload", async () => {
  server.refuses = { status: 404, code: "mode_ended" };
  await desk.look();
  assert.equal(desk.door, "mode_ended");
  const loaded = new Desk();
  await loaded.start();
  assert.equal(loaded.door, "mode_ended");
});

/** Until what was asked has its answer. */
const answered = () => new Promise((done) => setImmediate(done));

test("the end of the session is said before it comes, and what keeps the session", async (context) => {
  // The clock of the desk that was opened before is no mock.
  server.refuses = { status: 401 };
  await desk.look();
  server.refuses = undefined;
  const { timers } = context.mock;
  timers.enable({ apis: ["Date", "setTimeout"] });
  const minutes = (count: number) => count * 60_000;
  desk = new Desk();
  await desk.start();
  const pass = async (time: number) => {
    server.asked = [];
    timers.tick(time);
    await answered();
    return server.asked;
  };
  assert.deepEqual(await pass(minutes(15) - WARN_MS - 1), []);
  server.left.idle = WARN_MS / minutes(1);
  assert.deepEqual(await pass(1), ["/shadow/session"]);
  assert.equal(desk.standing, "idle_ends");
  // A key is no answer to what the page asks then.
  server.asked = [];
  await desk.isActive();
  assert.deepEqual(server.asked, []);
  server.left.idle = 15;
  await desk.stay();
  assert.deepEqual([server.asked, desk.standing], [["/shadow/activity"], "on"]);

  // Somebody who is there keeps it, and the server is not told at each key.
  server.asked = [];
  for (let key = 0; key < 3; key += 1) await desk.isActive();
  assert.deepEqual(server.asked, ["/shadow/activity"]);
  await pass(ACTIVITY_MS);
  await desk.isActive();
  assert.deepEqual(server.asked, ["/shadow/activity"]);

  // Without an answer it is asked again, a little later.
  server.refuses = "no answer";
  server.asked = [];
  await desk.stay();
  assert.deepEqual(server.asked, ["/shadow/activity", "/shadow/session"]);
  assert.deepEqual([desk.door, desk.standing], ["none", "on"]);
  server.refuses = undefined;
  assert.deepEqual(await pass(minutes(1)), ["/shadow/session"]);

  // The end that nothing puts off is said once in a session.
  server.left = { idle: 15, all: WARN_MS / minutes(1) };
  await desk.look();
  assert.equal(desk.standing, "ends");
  desk.warned();
  assert.equal(desk.standing, "on");
  await desk.look();
  assert.equal(desk.standing, "on");
  server.refuses = { status: 401 };
  await desk.look();
  server.refuses = undefined;
  await desk.retry();
  assert.equal(desk.standing, "ends", "it is another session");
  server.refuses = { status: 401 };
  await desk.look();
  assert.deepEqual([desk.door, desk.standing], ["signed_out", "on"]);
});

test("how far the labelling is comes with each answer", async () => {
  await desk.count();
  assert.equal(desk.progress?.labeled, 9);
  await desk.does(gesture(["1", "2"]), says);
  assert.equal(desk.progress?.labeled, 2);
});

test("whoever takes a gesture back sees what it was about", async () => {
  const back: (string | null)[] = [];
  desk.undone = ({ message }) => void back.push(message);
  await desk.does(inQueue("1"), says);
  await desk.does(gesture(["2"]), says);
  await desk.does(inQueue("3"), says);
  desk.view = "queue";
  page.location = { hash: "#/queue" };
  await desk.undo();
  assert.deepEqual([back, desk.current, location.hash], [["3"], "3", "#/queue"]);
  // The view of the next one is another: the address opens it.
  await desk.undo();
  assert.deepEqual([back, desk.week, location.hash], [["3"], 7, "#/list"]);
  desk.view = "list";
  await desk.undo();
  assert.deepEqual([back, desk.current, location.hash], [["3"], "1", "#/queue"]);
});

test("nothing is left of a mode that ended", async () => {
  server.labels.set("2", "wanted");
  await desk.does(gesture(["1", "2"]), says);
  assert.deepEqual([desk.conflicts.length, desk.canUndo], [1, true]);
  [desk.current, desk.week] = ["1", 7];
  server.refuses = { status: 404, code: "mode_ended" };
  await desk.look();
  const left = [desk.current, desk.week, desk.progress, desk.conflicts.length, desk.canUndo];
  assert.deepEqual(left, [null, null, undefined, 0, false]);
  assert.equal(await desk.undo(), false);
});

test("a link that does not open says why", async () => {
  for (const [refuses, door] of [
    [{ status: 401 }, "refused"],
    ["no answer", "unreachable"],
  ] as const) {
    server.refuses = refuses;
    page.location = { hash: "#a-token" };
    await desk.start();
    assert.equal(desk.door, door);
  }
  // It was good, and the browser kept no cookie.
  server.refuses = undefined;
  page.location = { hash: "#a-token" };
  page.fetch = (path: string, init?: RequestInit) => {
    if (init?.method !== "POST") server.refuses = { status: 401 };
    return server.answer(path, init);
  };
  await desk.start();
  assert.equal(desk.door, "no_cookie");
});

test("the view hears of the label that overrules another window", async () => {
  server.labels.set("1", "wanted");
  await desk.does(gesture(["1"]), says);
  const heard: string[] = [];
  desk.redone = (messages) => void heard.push(...messages);
  const [met] = desk.conflicts;
  assert(met);
  await desk.overrules(met);
  assert.deepEqual([heard, server.labels.get("1")], [["1"], "spam"]);
});

test("a message that is gone is told by the view, and is no trouble", async () => {
  server.refuses = { status: 404, code: "message_gone" };
  const outcome = await desk.run(() => desk.api.message("1"));
  assert.deepEqual([outcome, desk.trouble], [{ failure: "message_gone" }, ""]);
});

test("a tick changes no gesture of the queue, and none that is taken back", async () => {
  await desk.does(gesture(["1"]), says);
  server.refuses = { status: 500 };
  await desk.undo();
  await desk.does(inQueue("2"), says);
  const { unsaved } = desk;
  // Twice: it would be another label by then.
  for (const message of ["1", "2", "1", "2"]) {
    desk.tick(message, 7);
    assert.deepEqual(desk.unsaved, unsaved);
  }
});
