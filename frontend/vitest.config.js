import { defineConfig } from "vitest/config";

/** How long a test waits for what does not come: far more than it takes. */
const WAIT_MS = 10_000;

// The tests that click: they run in the image of the browsers of tests/e2e/browser,
// on the pages that were built (scripts/check.sh). The others run on Node alone.
export default defineConfig({
  test: {
    include: ["admin/tests/pages/*.test.ts"],
    globalSetup: "admin/tests/pages/serve.ts",
    // Longer than each wait: the one that fails says what it waited for.
    testTimeout: 6 * WAIT_MS,
    expect: { poll: { timeout: WAIT_MS } },
    provide: { waitMs: WAIT_MS },
  },
});
