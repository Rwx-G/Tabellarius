/** A server with a small sample, as far as the pages ask it. */
import type { Difference, Label, LabelChange, Message, Row } from "../../src/api.ts";

const MINUTE_MS = 60_000;
/** Two weeks of the sample, the first one with more to label. */
export const WEEKS = [Date.UTC(2026, 11, 7), Date.UTC(2026, 11, 14)] as const;
/** What the frame of a message has. */
export const CONTENT_HOST = "https://content.example.org";

export interface Answer {
  status?: number;
  body?: object;
}

/** A subject that takes more room than a heading has. */
const LONG = "subject ".repeat(125);

const row = (message: string, isLong = false): Row => ({
  message,
  from: [{ name: `Author ${message}`, address: `author${message}@example.org` }],
  envelope_sender: null,
  subject: `Subject ${message}${isLong ? ` ${LONG}` : ""}`,
  preview: `Words of ${message}`,
});

export class Server {
  /** What the queue has, in its order. */
  queue = ["1", "2", "3"];
  /** What the lists have, by week. */
  lists = new Map<number, string[]>([
    [WEEKS[0], ["11", "12", "13"]],
    [WEEKS[1], ["21"]],
  ]);
  /** Where the label is not what the filter decided, by page. */
  differing = [["31", "32"], ["33"]];
  labels = new Map<string, Label | null>([
    ["31", "spam"],
    ["32", "wanted"],
    ["33", "spam"],
  ]);
  /** The messages whose subject is too long to be seen whole. */
  long = new Set<string>();
  /** The messages that left the sample. */
  gone = new Set<string>();
  /** How long the session has, in minutes. */
  left = { idle: 15, all: 480 };
  /** What was asked: the method, the route and what came with it. */
  asked: { route: string; body: unknown }[] = [];
  /** What a route answers in place of what it would. */
  readonly instead = new Map<string, () => Answer | Promise<Answer>>();

  /** What came with each request to `route`, the first one first. */
  askedOf(route: string): unknown[] {
    return this.asked.filter((one) => one.route === route).map(({ body }) => body);
  }

  async answer(route: string, body: unknown): Promise<Answer> {
    this.asked.push({ route, body });
    const other = this.instead.get(route);
    return other ? other() : this.#answer(route, body as Record<string, never>);
  }

  #answer(route: string, body: Record<string, never>): Answer {
    switch (route) {
      case "POST session":
        return { status: 204 };
      case "GET session":
      case "POST activity":
        return {
          body: { idle_left_ms: this.left.idle * MINUTE_MS, left_ms: this.left.all * MINUTE_MS },
        };
      case "POST next":
        return { body: { message: this.#next(body.after), progress: this.#progress() } };
      case "POST message":
        return this.#message(body.message);
      case "POST labels":
        return this.#label(body.labels);
      case "GET weeks": {
        const weeks = [...this.lists.keys()].map((at) => ({
          week_unix_ms: at,
          messages: this.#unlabelled(at).length,
          waits: null,
        }));
        return { body: { weeks: weeks.filter(({ messages }) => messages > 0) } };
      }
      case "POST week":
        return { body: { messages: this.#unlabelled(body.week_unix_ms).map(row), waits: null } };
      case "POST differences":
        return this.#differences(body.after);
      case "POST report":
        return { body: this.#report() };
      default:
        throw new Error(`nothing answers ${route}`);
    }
  }

  #unlabelled(week: number): string[] {
    const all = this.lists.get(week) ?? [];
    return all.filter((message) => !this.labels.get(message) && !this.gone.has(message));
  }

  #next(after: string | null): string | null {
    const left = this.queue.filter((one) => !this.labels.get(one) && !this.gone.has(one));
    const start = after === null ? -1 : this.queue.indexOf(after);
    return left.find((one) => this.queue.indexOf(one) > start) ?? left[0] ?? null;
  }

  #progress() {
    const given = [...this.labels.values()];
    return {
      labeled: given.filter(Boolean).length,
      labels_needed: 300,
      spam: given.filter((label) => label === "spam").length,
      spam_needed: 50,
    };
  }

  #message(message: string): Answer {
    if (this.gone.has(message)) return { status: 404, body: { code: "message_gone" } };
    const shown: Message = {
      ...row(message, this.long.has(message)),
      received_at_unix_ms: WEEKS[0],
      recipients: ["user01@example.com"],
      files: [],
      frame: `${CONTENT_HOST}/${message}`,
      label: this.labels.get(message) ?? null,
    };
    return { body: shown };
  }

  #label(labels: LabelChange[]): Answer {
    const gone: string[] = [];
    const changed: { message: string; label: Label | null }[] = [];
    for (const { message, before, label } of labels) {
      const now = this.labels.get(message) ?? null;
      if (this.gone.has(message)) gone.push(message);
      else if (now !== before && now !== label) changed.push({ message, label: now });
      else this.labels.set(message, label);
    }
    return { body: { gone, changed, progress: this.#progress() } };
  }

  #differences(after: string | null): Answer {
    const at = after === null ? 0 : Number(after);
    const messages = (this.differing[at] ?? []).map((message): Difference => ({
      row: row(message),
      details: {
        message,
        label: this.labels.get(message) ?? null,
        verdicts: [{ recipients: [], outcome: "inbox", verdict: { state: "not_judged" } }],
      },
    }));
    const next = at + 1 < this.differing.length ? `${at + 1}` : null;
    return { body: { labeled: this.labels.size, messages, next } };
  }

  #report() {
    return {
      is_lost: false,
      labeled: this.#progress().labeled,
      labeled_spam: this.#progress().spam,
      counts: [],
      sample: [],
      weeks: [],
      withheld: [],
      proof: { shown: "not_yet", conditions: [["days", "not_yet"]] },
      needs: { days: 14, labels: 300, spam: 50, missed_per_week: 1 },
    };
  }
}
