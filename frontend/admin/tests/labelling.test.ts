/** What the view does without a page: keys, undo, session, address, requests. */
import assert from "node:assert/strict";
import { test } from "node:test";
import { hashOf, isFromOutside, opened, VIEWS } from "../src/address.ts";
import { ANSWER_MS, Api, ApiError, type Row } from "../src/api.ts";
import {
  type Change,
  type Gesture,
  Gestures,
  GESTURES_KEPT,
  given,
  kindsOf,
  ofList,
  takenBack,
} from "../src/gestures.ts";
import { actOf, areLettersOn, isTaken, keepLetters } from "../src/keys.ts";
import { ACTIVITY_MS, SessionClock, WARN_MS } from "../src/session.ts";

const key = (key: string, more = {}) => ({
  key,
  ctrlKey: false,
  metaKey: false,
  altKey: false,
  shiftKey: false,
  repeat: false,
  ...more,
});

test("a letter does one thing, once, and nothing in a text or with another key", () => {
  const acts = ["s", "w", "k", "z", "S", "a", "Enter"].map((name) => actOf(key(name), false, true));
  assert.deepEqual(acts, ["spam", "wanted", "skip", "undo", "spam", undefined, undefined]);
  assert.equal(actOf(key("s"), true, true), undefined);
  for (const held of ["ctrlKey", "metaKey", "altKey", "shiftKey", "repeat"]) {
    assert.equal(actOf(key("s", { [held]: true }), false, true), undefined, held);
  }
});

test("Control+Z works without the letters, which work without it", () => {
  assert.equal(actOf(key("s"), false, false), undefined);
  assert.equal(actOf(key("z"), false, false), undefined);
  assert.equal(actOf(key("z", { ctrlKey: true }), false, false), "undo");
  assert.equal(actOf(key("z", { metaKey: true }), false, false), "undo");
  assert.equal(actOf(key("z", { ctrlKey: true }), true, true), undefined);
  assert.equal(actOf(key("z", { ctrlKey: true, shiftKey: true }), false, true), undefined);
});

test("a key is not for the page where text is typed, nor while a dialog is open", () => {
  const page = (isOpen: boolean) => ({ querySelector: () => (isOpen ? {} : null) });
  const inside = (isText: boolean) => ({ closest: () => (isText ? {} : null) });
  assert.equal(isTaken(inside(false), page(false)), false);
  assert.equal(isTaken(null, page(false)), false);
  assert.equal(isTaken(inside(true), page(false)), true);
  assert.equal(isTaken(inside(false), page(true)), true);
  assert.equal(isTaken(null, page(true)), true);
});

test("the choice of the letters is kept, and they are on before one is made", () => {
  const kept = new Map<string, string>();
  const storage = {
    getItem: (name: string) => kept.get(name) ?? null,
    setItem: (name: string, value: string) => void kept.set(name, value),
  } as Storage;
  assert.equal(areLettersOn(storage), true);
  for (const isOn of [false, true]) {
    keepLetters(storage, isOn);
    assert.equal(areLettersOn(storage), isOn);
  }
  assert.equal(kept.size, 1);
});

const gesture = (message: string): Gesture => ({
  view: "queue",
  message,
  week: null,
  changes: [{ message, subject: "", before: null, after: "spam" }],
});

test("the last gestures are taken back one at a time, the last one first", () => {
  const gestures = new Gestures();
  for (let at = 0; at <= GESTURES_KEPT; at += 1) gestures.add(gesture(`${at}`));
  const back = [];
  for (let last = gestures.last; last; last = gestures.last) {
    back.push(last.message);
    gestures.drop(gestures.last as Gesture);
  }
  const kept = Array.from({ length: GESTURES_KEPT }, (_, at) => `${GESTURES_KEPT - at}`);
  assert.deepEqual(back, kept);
});

test("what is taken back has the label it had", () => {
  const changed: Change[] = [
    { message: "1", subject: "", before: "wanted", after: "spam" },
    { message: "2", subject: "", before: null, after: "spam" },
  ];
  assert.deepEqual(takenBack(changed), [
    { message: "1", before: "spam", label: "wanted" },
    { message: "2", before: "spam", label: null },
  ]);
  assert.deepEqual(given(changed), [
    { message: "1", before: "wanted", label: "spam" },
    { message: "2", before: null, label: "spam" },
  ]);
});

test("a tick of the list is spam, and the rest is wanted", () => {
  const rows = ["1", "2", "3"].map((message) => ({ message, subject: `of ${message}` }) as Row);
  const gesture = ofList(5, rows, new Set(["2", "9"]));
  assert.equal(gesture.week, 5);
  assert.deepEqual(gesture.changes, [
    { message: "1", subject: "of 1", before: null, after: "wanted" },
    { message: "2", subject: "of 2", before: null, after: "spam" },
    { message: "3", subject: "of 3", before: null, after: "wanted" },
  ]);
  assert.deepEqual(kindsOf(gesture.changes), { spam: 1, wanted: 2 });
});

test("the page warns before the end that comes first", () => {
  const minutes = (count: number) => count * 60_000;
  const clock = new SessionClock();
  clock.says({ idle_left_ms: minutes(15), left_ms: minutes(480) }, 0);
  assert.equal(clock.standing(0), "on");
  assert.equal(clock.wait(0), minutes(15) - WARN_MS);
  assert.equal(clock.standing(minutes(15) - WARN_MS), "idle_ends");
  assert.equal(clock.wait(minutes(14)), minutes(1));
  assert.equal(clock.standing(minutes(15)), "over");
  clock.says({ idle_left_ms: minutes(15), left_ms: minutes(10) }, 0);
  assert.equal(clock.standing(minutes(9)), "ends");
  clock.says({ idle_left_ms: minutes(2), left_ms: minutes(2) }, 0);
  assert.equal(clock.standing(0), "ends");
});

test("the server hears of somebody at most once in a while", () => {
  const clock = new SessionClock();
  const heard = [0, 1, ACTIVITY_MS - 1, ACTIVITY_MS, ACTIVITY_MS + 1].map((at) => clock.tells(at));
  assert.deepEqual(heard, [true, false, false, true, false]);
});

test("an address has a token or a view, and what is neither opens the first one", () => {
  assert.deepEqual(opened("#abc_-9"), { token: "abc_-9" });
  for (const view of VIEWS) assert.deepEqual(opened(hashOf(view)), { view });
  for (const hash of ["", "#", "#/", "#/other"]) assert.deepEqual(opened(hash), { view: "queue" });
});

test("a page that is loaded again is not opened from outside, and any other is", () => {
  assert.equal(isFromOutside([{ type: "reload" }]), false);
  assert.equal(isFromOutside([{ type: "back_forward" }]), false);
  assert.equal(isFromOutside([{ type: "navigate" }]), true);
  assert.equal(isFromOutside([]), true);
});

const answering = (status: number, body: string | null) => {
  const asked: [string, RequestInit | undefined][] = [];
  const api = new Api(async (path, init) => {
    asked.push([String(path), init]);
    return new Response(body, { status });
  });
  return { api, asked };
};

test("a change says that it is one, and an id stays the text it was", async () => {
  const { api, asked } = answering(200, '{"gone":[],"changed":[],"progress":{}}');
  await api.label([{ message: "9007199254740993", before: "spam", label: null }]);
  const [[path, init] = []] = asked;
  assert.equal(path, "/shadow/labels");
  assert.equal(init?.method, "POST");
  assert.equal(new Headers(init?.headers).get("tabellarius-request"), "1");
  const change = '{"message":"9007199254740993","before":"spam","label":null}';
  assert.equal(init?.body, `{"labels":[${change}]}`);
  assert.equal(init?.cache, "no-store");
  assert.equal(init?.credentials, "same-origin");
});

test("a server that says nothing is out of reach after a while", async (context) => {
  context.mock.method(AbortSignal, "timeout", (after: number) => {
    assert.equal(after, ANSWER_MS);
    return AbortSignal.abort(new DOMException("too late", "TimeoutError"));
  });
  const silent = new Api((_, init) => {
    init?.signal?.throwIfAborted();
    return new Promise(() => {});
  });
  await assert.rejects(silent.session(), { failure: "unreachable" });
});

test("a refusal says which one it is", async () => {
  const failure = async (status: number, body: string) => {
    const error = await answering(status, body).api.report().catch((error) => error);
    assert(error instanceof ApiError);
    return [error.failure, error.detail];
  };
  assert.deepEqual(await failure(401, '{"detail":"over"}'), ["signed_out", "over"]);
  assert.deepEqual(await failure(404, '{"code":"mode_ended"}'), ["mode_ended", ""]);
  assert.deepEqual(await failure(404, '{"code":"message_gone"}'), ["message_gone", ""]);
  assert.deepEqual(await failure(500, '{"detail":"no log"}'), ["refused", "no log"]);
  assert.deepEqual(await failure(502, "<html>"), ["refused", ""]);
  // A tunnel that breaks in the middle of an answer.
  assert.deepEqual(await failure(200, '{"weeks"'), ["unreachable", ""]);
  const lost = new Api(() => Promise.reject(new TypeError("failed to fetch")));
  await assert.rejects(lost.session(), { failure: "unreachable" });
});

test("what has no body is no failure", async () => {
  assert.equal(await answering(204, null).api.redeem("token"), undefined);
});
