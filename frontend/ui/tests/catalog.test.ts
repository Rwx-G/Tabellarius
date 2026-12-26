import assert from "node:assert/strict";
import { test } from "node:test";
import { translator } from "../src/catalog.ts";

const t = translator("en", {
  plain: "Nothing to tell.",
  told: "{who} wrote to {whom}, and {who} waits.",
  plural: { by: "count", "=0": "None", one: "{count} message", other: "{count} messages" },
});

test("a sentence gets what it is told", () => {
  assert.equal(t("plain"), "Nothing to tell.");
  assert.equal(t("told", { who: "A", whom: "$& {who}" }), "A wrote to $& {who}, and A waits.");
});

test("a number chooses the form, and an exact one comes first", () => {
  const said = [0, 1, 2, 1000].map((count) => t("plural", { count }));
  assert.deepEqual(said, ["None", "1 message", "2 messages", "1000 messages"]);
});

test("a language has its own plurals", () => {
  const french = translator("fr", { files: { by: "n", one: "{n} fichier", other: "{n} fichiers" } });
  assert.deepEqual([0, 1, 2].map((n) => french("files", { n })), ["0 fichier", "1 fichier", "2 fichiers"]);
});

test("a sentence that is not told all it needs is an error, and not a hole", () => {
  assert.throws(() => t("told", { who: "A" }), /not told `whom`/);
  assert.throws(() => t("plural"), /no number `count`/);
  assert.throws(() => t("other" as "plain"), /no sentence `other`/);
});
