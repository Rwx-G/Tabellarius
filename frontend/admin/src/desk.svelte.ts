import { SvelteMap } from "svelte/reactivity";
import { hashOf, opened, type View } from "./address.ts";
import {
  Api,
  ApiError,
  type Failure,
  type Label,
  type LabelChange,
  type Labeled,
  type Progress,
} from "./api.ts";
import { type Change, type Gesture, Gestures, given, takenBack } from "./gestures.ts";
import { areLettersOn, keepLetters } from "./keys.ts";
import { type Conflict, type Unsaved, without } from "./saved.ts";
import { SessionClock, type Standing } from "./session.ts";
import { labelName, t } from "./text.ts";

/** What stands in the way of the sample, or nothing when it is open. */
export type Door =
  | "opening"
  /** Something else than this page opened it. */
  | "outside"
  | "refused"
  | "signed_out"
  | "no_link"
  | "no_cookie"
  | "unreachable"
  | "mode_ended"
  | "none";

export type Outcome<Value> = { value: Value } | { failure: Failure };

/** What became of the labels of a gesture: those that were not given. */
export type Done = Pick<Labeled, "gone" | "changed">;

/** What every view shares: the session, how far the labelling is, and the undo. */
export class Desk {
  readonly api = new Api((path, init) => fetch(path, init));
  readonly #clock = new SessionClock();
  readonly #gestures = new Gestures();
  #timer: ReturnType<typeof setTimeout> | undefined;
  #isWarned = false;
  /** Whether the mode ended: what this page has is of messages that are gone. */
  #isOver = false;
  /** How many requests are under way that a gesture waits for. */
  #asked = $state(0);
  #slowly: ReturnType<typeof setTimeout> | undefined;
  /** By message, the labels that were sent without an answer: it may have them. */
  readonly #perhaps = new Map<string, Set<Label | null>>();

  door: Door = $state("opening");
  view: View = $state("queue");
  progress: Progress | undefined = $state.raw();
  /** What was done last. It is another object each time, though the words are the same. */
  said: { text: string } = $state.raw({ text: "" });
  /** What went wrong last; empty when nothing did. */
  trouble = $state("");
  canUndo = $state(false);
  standing: Standing = $state("on");
  /** The gestures that are not saved, to be done again. */
  unsaved: readonly Unsaved[] = $state.raw([]);
  /** The labels of other windows that stay where this one was to give another. */
  conflicts: readonly Conflict[] = $state.raw([]);
  /** The messages of the lists that whoever labels ticked, with the week of each. */
  readonly ticks = new SvelteMap<string, number>();
  /** The messages of the list on the screen, whose button labels them all. */
  listed: ReadonlySet<string> = $state.raw(new Set());
  /** Whether the server has been silent for longer than it takes. */
  isSlow = $state(false);
  /** Whether something was pressed since, which did nothing. */
  isMissed = $state(false);

  /** The message of the queue on the screen, for whoever comes back to it. */
  current: string | null = null;
  /** The week of the list on the screen, for the same. */
  week: number | null = null;
  /** What the view on the screen does when one of its gestures is taken back. */
  undone: ((gesture: Gesture, done: Done) => void) | undefined;
  /** The same for labels that were not saved, and are now: those of `messages`. */
  redone: ((messages: ReadonlySet<string>) => void) | undefined;

  /** Whether something is asked, during which no gesture is taken. */
  get isBusy(): boolean {
    return this.#asked > 0;
  }

  /** What is not saved, but for what the button of the list on the screen does. */
  get elsewhere(): readonly Unsaved[] {
    return this.unsaved.filter((one) => !this.#isListed(one));
  }

  /** What is not saved of the list on the screen. */
  get here(): Unsaved | undefined {
    return this.unsaved.find((one) => this.#isListed(one));
  }

  #isListed({ changes, isUndo }: Unsaved): boolean {
    return !isUndo && changes.some(({ message }) => this.listed.has(message));
  }

  /** Whether the page has something that goes when it is closed. */
  get isHolding(): boolean {
    return !this.#isOver && (this.unsaved.length > 0 || this.ticks.size > 0);
  }

  /**
   * Opens what the address says. A token leaves it before anything else. When the
   * page `isFromOutside`, a view waits for whoever is there to say so.
   */
  async start(isFromOutside = false): Promise<void> {
    const what = opened(location.hash);
    if ("token" in what) {
      this.door = "opening";
      history.replaceState(null, "", hashOf("queue"));
      this.view = "queue";
      await this.#redeem(what.token);
      return;
    }
    this.view = what.view;
    if (isFromOutside) this.door = "outside";
    else await this.retry();
  }

  /** Goes in with the session that may be there by now. */
  async retry(): Promise<void> {
    const otherwise = this.door === "signed_out" ? this.door : "no_link";
    this.door = "opening";
    await this.#enter(otherwise);
  }

  async #redeem(token: string): Promise<void> {
    const areLetters = areLettersOn(localStorage);
    try {
      await this.api.redeem(token);
      // The answer has the browser forget all that this origin kept.
      if (!areLetters) keepLetters(localStorage, areLetters);
    } catch (error) {
      const failure = error instanceof ApiError ? error.failure : "refused";
      this.door = failure === "unreachable" ? "unreachable" : "refused";
      return;
    }
    await this.#enter("no_cookie");
  }

  /** Goes in with the session of the cookie, or says `otherwise`. */
  async #enter(otherwise: Door): Promise<void> {
    try {
      this.#clock.says(await this.api.session(), Date.now());
      if (this.#isOver) this.forget();
      this.#isOver = false;
      this.door = "none";
      this.#isWarned = false;
      this.#watch();
    } catch (error) {
      const failure = error instanceof ApiError ? error.failure : "refused";
      if (failure === "mode_ended") this.#leave(failure);
      else this.door = failure === "signed_out" ? otherwise : "unreachable";
    }
  }

  /** Does `ask`, and shows what went wrong unless the view can say it better. */
  async run<Value>(ask: () => Promise<Value>): Promise<Outcome<Value>> {
    this.#asked += 1;
    this.#slowly ??= setTimeout(() => (this.isSlow = true), SLOW_MS);
    try {
      const value = await ask();
      this.trouble = "";
      return { value };
    } catch (error) {
      if (!(error instanceof ApiError)) throw error;
      const { failure, detail } = error;
      if (failure === "signed_out" || failure === "mode_ended") {
        this.#leave(failure);
      } else if (failure !== "message_gone") {
        this.trouble =
          failure === "unreachable"
            ? t("failure.unreachable")
            : detail
              ? t("failure.refused", { detail })
              : t("failure.refused.unknown");
      }
      return { failure };
    } finally {
      this.#asked -= 1;
      if (this.#asked === 0) {
        clearTimeout(this.#slowly);
        this.#slowly = undefined;
        this.isSlow = false;
        this.isMissed = false;
      }
    }
  }

  /** Something was pressed that does nothing while something is asked. */
  missed(): void {
    this.isMissed = true;
  }

  /**
   * Has the server give `labels`. A label that this page sent before, and had no
   * answer for, is its own: it is replaced, and no other one is.
   */
  async #send(labels: LabelChange[]): Promise<Done | undefined> {
    const first = await this.#ask(labels);
    if (!first) return undefined;
    const own = new Map(
      first.changed
        .filter(({ message, label }) => this.#perhaps.get(message)?.has(label))
        .map(({ message, label }) => [message, label]),
    );
    for (const { message } of labels) if (!own.has(message)) this.#perhaps.delete(message);
    if (own.size === 0) return first;
    const rest = labels.filter(({ message }) => own.has(message));
    const second = await this.#ask(
      rest.map((one) => ({ ...one, before: own.get(one.message) ?? null })),
    );
    if (!second) return undefined;
    for (const { message } of rest) this.#perhaps.delete(message);
    const others = first.changed.filter(({ message }) => !own.has(message));
    return {
      gone: [...first.gone, ...second.gone],
      changed: [...others, ...second.changed],
    };
  }

  /** Asks for `labels` once, and keeps which of them had no answer. */
  async #ask(labels: LabelChange[]): Promise<Done | undefined> {
    const outcome = await this.run(() => this.api.label(labels));
    if ("value" in outcome) {
      this.progress = outcome.value.progress;
      return outcome.value;
    }
    if (outcome.failure !== "unreachable") return undefined;
    for (const { message, label } of labels) {
      const sent = this.#perhaps.get(message) ?? new Set();
      this.#perhaps.set(message, sent.add(label));
    }
    return undefined;
  }

  /**
   * Looks which of `changes` are taken back already, by asking for the label that is
   * expected and for nothing else. Gives those that are not, or nothing without an
   * answer. A label that is there again may be of another window: whoever labels
   * says whether to take it away.
   */
  async #look(changes: Change[]): Promise<Change[] | undefined> {
    const same = changes.map(({ message, before }) => ({ message, before, label: before }));
    const found = await this.#ask(same);
    if (!found) return undefined;
    for (const { message } of changes) this.#perhaps.delete(message);
    return changes.filter(({ message }) => isIn(found, message));
  }

  /** Saves `changes` of `gesture`, or keeps them to be done again. */
  async #save(
    gesture: Gesture,
    isUndo: boolean,
    changes: Change[] = gesture.changes,
  ): Promise<Done | undefined> {
    if (changes.length === 0) return { gone: [], changed: [] };
    let left = changes;
    let done: Done | undefined;
    const isLost = ({ message, before }: Change) => this.#perhaps.get(message)?.has(before);
    if (isUndo && changes.some(isLost)) {
      const found = await this.#look(changes);
      left = found ?? changes;
      if (found?.length === 0) done = { gone: [], changed: [] };
      else if (found) this.says(t("unsaved.looked"));
    } else {
      done = await this.#send(isUndo ? takenBack(changes) : given(changes));
    }
    // What was not saved before of the same messages is of no use any more.
    const others = without(this.unsaved, new Set(changes.map(({ message }) => message)));
    if (done) {
      this.unsaved = others;
    } else {
      const isSure = !left.some(({ message }) => this.#perhaps.has(message));
      const kept = { gesture, changes: left, isUndo, isSure };
      // Tried once more, it keeps its turn.
      const isSame = (one: Unsaved) => one.gesture === gesture && one.isUndo === isUndo;
      this.unsaved = this.unsaved.some(isSame)
        ? this.unsaved.map((one) => (isSame(one) ? kept : one))
        : [...others, kept];
    }
    return done;
  }

  /** Gives the labels of `changes`, and says how many it gave. */
  async #give(gesture: Gesture, changes?: Change[]): Promise<Did | undefined> {
    const done = await this.#save(gesture, false, changes);
    if (!done) return undefined;
    const all = changes ?? gesture.changes;
    // They have a label now, or are gone: there is no list they are in.
    for (const { message } of all) this.ticks.delete(message);
    const kept = all.filter(({ message }) => !isIn(done, message));
    if (kept.length > 0 || all.length === 0) {
      this.#gestures.add({ ...gesture, changes: kept });
      this.canUndo = true;
    }
    return { ...done, count: kept.length };
  }

  /** Takes the labels of `changes` back, and says how many it took. */
  async #take(gesture: Gesture, changes?: Change[]): Promise<Did | undefined> {
    const done = await this.#save(gesture, true, changes);
    if (!done) return undefined;
    this.#gestures.drop(gesture);
    this.canUndo = this.#gestures.last !== undefined;
    const all = changes ?? gesture.changes;
    return { ...done, count: all.filter(({ message }) => !isIn(done, message)).length };
  }

  /**
   * Does `gesture`, which `said` tells for so many labels. Gives those that were
   * not given, or nothing when it was not done: all is as it was then.
   */
  async does(gesture: Gesture, said: (count: number) => string): Promise<Done | undefined> {
    if (this.isBusy) {
      this.missed();
      return undefined;
    }
    const did = await this.#give(gesture);
    if (!did) return undefined;
    const isDone = did.count > 0 || gesture.changes.length === 0;
    if (gesture.view === "list") this.#keep(gesture, gesture.changes, false, did);
    this.#tells(isDone ? said(did.count) : "", did, gesture.view !== "list");
    return did;
  }

  /** Takes the last gesture back, and says whether it did. */
  async undo(): Promise<boolean> {
    if (this.isBusy) {
      this.missed();
      return false;
    }
    const gesture = this.#gestures.last;
    if (!gesture) return false;
    const did = await this.#take(gesture);
    if (!did) return false;
    const isDone = did.count > 0 || gesture.changes.length === 0;
    if (gesture.view === "list") this.#keep(gesture, gesture.changes, true, did);
    this.#tells(isDone ? undoneOf(did.count) : "", did, gesture.view !== "list");
    this.#goBack(gesture, did);
    return true;
  }

  /** Shows what `gesture` was about, once it is taken back. */
  #goBack(gesture: Gesture, done: Done): void {
    const { message, week, view } = gesture;
    if (view === "queue") this.current = message;
    if (view === "list") this.week = week;
    if (view === this.view) this.undone?.(gesture, done);
    else location.hash = hashOf(view);
  }

  /** Does what is not saved {@link elsewhere}, one after the other for as long as it goes. */
  async again(): Promise<void> {
    if (this.isBusy) {
      this.missed();
      return;
    }
    const all: Did = { count: 0, gone: [], changed: [] };
    const labelled = new Set<string>();
    const { said } = this;
    let taken = 0;
    let last: { gesture: Gesture; did: Did; isUndo: boolean } | undefined;
    for (const { gesture, changes, isUndo } of this.elsewhere) {
      const did = isUndo ? await this.#take(gesture, changes) : await this.#give(gesture, changes);
      if (!did) break;
      last = { gesture, did, isUndo };
      this.#keep(gesture, changes, isUndo, did);
      if (isUndo) taken += did.count;
      else all.count += did.count;
      const kept = changes.filter(({ message }) => !isIn(did, message));
      if (!isUndo) for (const { message } of kept) labelled.add(message);
      all.gone.push(...did.gone);
      all.changed.push(...did.changed);
    }
    if (!last) return;
    const given = all.count > 0 ? t("done.list", { count: all.count }) : "";
    // Why the next one was not done, if that was said.
    const stopped = this.said === said ? "" : this.said.text;
    this.#tells([given, taken > 0 ? undoneOf(taken) : "", stopped].filter(Boolean).join(" "), all);
    if (last.isUndo) this.#goBack(last.gesture, last.did);
    else this.redone?.(labelled);
  }

  /** Keeps the labels of other windows on the screen that `gesture` met. */
  #keep(gesture: Gesture, all: Change[], isUndo: boolean, { changed }: Done): void {
    const met = all.flatMap(({ message, subject, before, after }): Conflict[] => {
      const other = changed.find((one) => one.message === message);
      if (!other) return [];
      return [{ gesture, message, subject, label: other.label, wanted: isUndo ? before : after }];
    });
    const messages = new Set(met.map(({ message }) => message));
    this.conflicts = [...this.conflicts.filter(({ message }) => !messages.has(message)), ...met];
  }

  /** Gives the label of this window all the same, by whoever saw the other one. */
  async overrules(conflict: Conflict): Promise<void> {
    const { gesture, message, subject, label, wanted } = conflict;
    if (wanted === null) return;
    const changes = [{ message, subject, before: label, after: wanted }];
    const one = { ...gesture, message, changes };
    // It is of one message, which is on the screen here and in no list.
    const done = await this.does(one, () => t("done.list", { count: 1 }));
    if (!done) return;
    const [other] = done.changed;
    this.conflicts = this.conflicts.flatMap((kept) =>
      kept.message !== message ? [kept] : other ? [{ ...kept, label: other.label }] : [],
    );
    this.redone?.(new Set([message]));
  }

  /** Whoever labels has seen the labels of the other windows. */
  seen(): void {
    this.conflicts = [];
  }

  /**
   * Ticks `message` of the list of `week`, or takes its tick away. A gesture that
   * has it and is not saved does what is on the screen.
   */
  tick(message: string, week: number): void {
    const isSpam = !this.ticks.delete(message);
    if (isSpam) this.ticks.set(message, week);
    const after: Label = isSpam ? "spam" : "wanted";
    this.unsaved = this.unsaved.map((one) => {
      if (one.isUndo || one.gesture.view !== "list") return one;
      const changes = one.changes.map((change) =>
        change.message === message ? { ...change, after } : change,
      );
      return { ...one, changes };
    });
  }

  /** The list of `week` has `messages`: a tick on another one is of no use. */
  lists(week: number, messages: ReadonlySet<string>): void {
    const left = [...this.ticks].filter(([message, of]) => of === week && !messages.has(message));
    for (const [message] of left) this.ticks.delete(message);
    if (left.length > 0) this.says(t("list.left", { count: left.length }));
  }

  /** Lets go of what is not saved. */
  forget(): void {
    this.unsaved = [];
  }

  says(text: string): void {
    this.said = { text };
  }

  /** Says what was done; `isShown` when the message of another window is on the screen. */
  #tells(said: string, { gone, changed }: Done, isShown = false): void {
    const [first] = changed;
    const missing = gone.length > 0 ? t("done.gone", { count: gone.length }) : "";
    const other =
      isShown && first
        ? t("done.changed", { label: labelName(first.label) })
        : changed.length > 0
          ? t("done.changed.list", { count: changed.length })
          : "";
    this.says([said, missing, other].filter(Boolean).join(" "));
  }

  #leave(door: Door): void {
    clearTimeout(this.#timer);
    this.standing = "on";
    this.door = door;
    if (door !== "mode_ended") return;
    this.#isOver = true;
    this.#gestures.clear();
    this.canUndo = false;
    this.ticks.clear();
    this.conflicts = [];
    this.#perhaps.clear();
    this.current = null;
    this.week = null;
    this.progress = undefined;
  }

  /** Waits for the next thing to say of the session. */
  #watch(): void {
    clearTimeout(this.#timer);
    const now = Date.now();
    const standing = this.#clock.standing(now);
    this.standing = standing === "ends" && this.#isWarned ? "on" : standing;
    this.#timer = setTimeout(() => this.look(), this.#clock.wait(now));
  }

  /**
   * Asks how the session stands: another tab may have kept it, and a computer that
   * slept has late clocks.
   */
  async look(): Promise<void> {
    if (this.door !== "none") return;
    try {
      this.#clock.says(await this.api.session(), Date.now());
      this.#watch();
    } catch (error) {
      const failure = error instanceof ApiError ? error.failure : "refused";
      if (failure === "signed_out" || failure === "mode_ended") this.#leave(failure);
      // What is asked next says that the server is out of reach.
      else this.#timer = setTimeout(() => this.look(), RETRY_MS);
    }
  }

  /** Somebody is there: the server hears of it, once in a while. */
  async isActive(): Promise<void> {
    if (this.door !== "none" || this.standing !== "on") return;
    if (this.#clock.tells(Date.now())) await this.stay();
  }

  /** Counts the labels, for a view whose answers do not. */
  async count(): Promise<void> {
    const queue = await this.run(() => this.api.next(null));
    if ("value" in queue) this.progress = queue.value.progress;
  }

  /** Whoever labels knows that the session ends: that is said once. */
  warned(): void {
    this.#isWarned = true;
    if (this.door === "none") this.#watch();
  }

  /** Keeps the session, for as long as one may last. */
  async stay(): Promise<void> {
    if (this.door !== "none") return;
    try {
      this.#clock.says(await this.api.activity(), Date.now());
      this.#watch();
    } catch {
      await this.look();
    }
  }
}

/** What a gesture did, with how many labels. */
interface Did extends Done {
  count: number;
}

const isIn = ({ gone, changed }: Done, message: string): boolean =>
  gone.includes(message) || changed.some((other) => other.message === message);

const undoneOf = (count: number): string =>
  t(count > 1 ? "done.undone.list" : "done.undone", { count });

/** How long the server may take before the page says that it is slow. */
export const SLOW_MS = 2_000;

/** How long before the server is asked again how the session stands. */
const RETRY_MS = 15_000;
