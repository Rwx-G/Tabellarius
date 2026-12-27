import type { SessionView } from "./api.ts";

/** How long before an end of the session the page warns. */
export const WARN_MINUTES = 2;
export const WARN_MS = WARN_MINUTES * 60_000;
/** The server is told at most this often that somebody is there. */
export const ACTIVITY_MS = 60_000;

/** How the session stands: it goes on, or it ends soon for one of two reasons. */
export type Standing = "on" | "idle_ends" | "ends" | "over";

/** When the session ends, by what the server said last. */
export class SessionClock {
  #idleEnd = 0;
  #end = 0;
  #told = Number.NEGATIVE_INFINITY;

  /** The server said `view` at `now`. */
  says(view: SessionView, now: number): void {
    this.#idleEnd = now + view.idle_left_ms;
    this.#end = now + view.left_ms;
  }

  standing(now: number): Standing {
    const end = Math.min(this.#idleEnd, this.#end);
    if (now >= end) return "over";
    if (now < end - WARN_MS) return "on";
    return this.#end <= this.#idleEnd ? "ends" : "idle_ends";
  }

  /** How long until {@link standing} changes. */
  wait(now: number): number {
    const end = Math.min(this.#idleEnd, this.#end);
    return Math.max(0, (now < end - WARN_MS ? end - WARN_MS : end) - now);
  }

  /** Whether the server is to be told that somebody is there; it is, then. */
  tells(now: number): boolean {
    const isDue = now - this.#told >= ACTIVITY_MS;
    if (isDue) this.#told = now;
    return isDue;
  }
}
