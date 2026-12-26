/** What the server answers, as `crates/admin/src/labeling.rs` writes it. */

export type Label = "spam" | "wanted";
export type Shown = "shown" | "not_yet" | "not_met";

export interface SessionView {
  idle_left_ms: number;
  left_ms: number;
}

export interface Progress {
  labeled: number;
  labels_needed: number;
  spam: number;
  spam_needed: number;
}

export interface Next {
  message: string | null;
  progress: Progress;
}

export interface Correspondent {
  name: string | null;
  address: string | null;
}

export interface Row {
  message: string;
  from: Correspondent[];
  envelope_sender: string | null;
  subject: string;
  preview: string;
}

export interface Message extends Row {
  received_at_unix_ms: number;
  recipients: string[];
  files: { name: string | null; media_type: string }[];
  frame: string;
  label: Label | null;
}

export interface LabelChange {
  message: string;
  /** The label it has, as far as the page knows: another one is not replaced. */
  before: Label | null;
  label: Label | null;
}

export interface LabelNow {
  message: string;
  label: Label | null;
}

export interface Labeled {
  gone: string[];
  /** Those that got another label in another window: it stays. */
  changed: LabelNow[];
  progress: Progress;
}

export interface Signal {
  layer: string;
  name: string;
  score: number;
  detail: string | null;
  decisive: boolean;
}

export interface Judged {
  state: "judged";
  score: number;
  junk_threshold: number;
  refusal_threshold: number;
  layers: { name: string; not_evaluated: string | null }[];
  signals: Signal[];
  signals_left_out: number;
}

export interface Decided {
  recipients: string[];
  outcome: string;
  verdict: Judged | { state: "not_judged" } | { state: "unreadable"; why: string };
}

export interface Difference {
  row: Row;
  details: { message: string; label: Label | null; verdicts: Decided[] };
}

export interface Differences {
  /** The labels of the weeks that are told of: none when there is no such week. */
  labeled: number;
  messages: Difference[];
  next: string | null;
}

export interface Week {
  week_unix_ms: number;
  inbox: number;
  inbox_in_sample: number;
  inbox_labeled: number;
  missed: number;
  undecided: number;
  missed_at_most: number;
  to_label: number | null;
  caught: number;
  caught_labeled: number;
  false_positives: number;
  known_false_positives: number;
  from_list: number;
  revised: number;
  not_drawn: number;
}

/** Why nothing is told of a week yet: it is not over, or the queue has some of it. */
export type Waits = "under_way" | "queue";

/** What is left to label of a week. */
export interface WeekLeft {
  week_unix_ms: number;
  messages: number;
  /** Why there is no list of it yet. */
  waits: Waits | null;
}

export interface WeekList {
  /** None while the week waits. */
  messages: Row[];
  waits: Waits | null;
}

export interface Found {
  is_lost: boolean;
  labeled: number;
  labeled_spam: number;
  counts: { week_unix_ms: number; what: string; name: string; count: number }[];
  sample: { week_unix_ms: number; messages: number }[];
  weeks: Week[];
  /** The weeks that `weeks` says nothing of. */
  withheld: { week_unix_ms: number; waits: Waits }[];
  proof: { shown: Shown; conditions: [string, Shown][] };
  needs: { days: number; labels: number; spam: number; missed_per_week: number };
}

/** Why something was not done. */
export type Failure =
  /** The session is over. */
  | "signed_out"
  /** The mode ended, and its sample with it. */
  | "mode_ended"
  | "message_gone"
  /** The server did not answer. */
  | "unreachable"
  /** It refused, and says why. */
  | "refused";

export class ApiError extends Error {
  readonly failure: Failure;
  /** What the server says of it; empty when it says nothing. */
  readonly detail: string;

  constructor(failure: Failure, detail = "") {
    super(failure);
    this.failure = failure;
    this.detail = detail;
  }
}

const UNAUTHORIZED = 401;
const NO_CONTENT = 204;
/** How long the server has for an answer. A tunnel that is cut says nothing. */
export const ANSWER_MS = 30_000;

const failureOf = async (response: Response): Promise<ApiError> => {
  const problem: { code?: string; detail?: string } = await response.json().catch(() => ({}));
  const { code, detail } = problem;
  if (response.status === UNAUTHORIZED) return new ApiError("signed_out", detail);
  if (code === "mode_ended" || code === "message_gone") return new ApiError(code, detail);
  return new ApiError("refused", detail);
};

/** The requests of the view. Each throws an {@link ApiError}. */
export class Api {
  readonly #fetch: typeof fetch;

  constructor(send: typeof fetch) {
    this.#fetch = send;
  }

  async #ask<Answer>(path: string, init: RequestInit): Promise<Answer> {
    const signal = AbortSignal.timeout(ANSWER_MS);
    const request = { ...init, credentials: "same-origin", cache: "no-store", signal } as const;
    let response: Response;
    try {
      response = await this.#fetch(path, request);
    } catch {
      throw new ApiError("unreachable");
    }
    if (!response.ok) throw await failureOf(response);
    if (response.status === NO_CONTENT) return undefined as Answer;
    try {
      return (await response.json()) as Answer;
    } catch {
      throw new ApiError("unreachable");
    }
  }

  #post<Answer>(path: string, body?: object): Promise<Answer> {
    const headers = { "Content-Type": "application/json", "Tabellarius-Request": "1" };
    return this.#ask(path, { method: "POST", headers, body: JSON.stringify(body ?? {}) });
  }

  /** Uses up the token of a link: the answer brings the cookie of the session. */
  redeem = (token: string) => this.#post<void>("/shadow/session", { token });
  session = () => this.#ask<SessionView>("/shadow/session", {});
  activity = () => this.#post<SessionView>("/shadow/activity");
  next = (after: string | null) => this.#post<Next>("/shadow/next", { after });
  message = (message: string) => this.#post<Message>("/shadow/message", { message });
  label = (labels: LabelChange[]) => this.#post<Labeled>("/shadow/labels", { labels });
  weeks = () => this.#ask<{ weeks: WeekLeft[] }>("/shadow/weeks", {});
  week = (week_unix_ms: number) => this.#post<WeekList>("/shadow/week", { week_unix_ms });
  differences = (after: string | null) => this.#post<Differences>("/shadow/differences", { after });
  /** The server keeps that its numbers were shown. */
  report = () => this.#post<Found>("/shadow/report");
}
