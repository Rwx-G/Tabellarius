/** The sentences of what the server tells, which its build reads too. */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { type Catalog, translator } from "../src/catalog.ts";

const FILE = new URL("../../../crates/types/catalog/en.json", import.meta.url);

test("every sentence of the server is one of this catalog", () => {
  const text = readFileSync(FILE, "utf8");
  const sentences = JSON.parse(text) as Catalog;
  const t = translator("en", sentences);
  const keys = Object.keys(sentences);
  assert(keys.length > 0);
  // Of a key that is there twice, one sentence would be lost without a word.
  assert.equal(text.match(/^ {2}"/gm)?.length, keys.length);
  for (const key of keys) {
    const entry = sentences[key];
    // Its build takes no plural.
    assert(typeof entry === "string", key);
    const names = [...entry.matchAll(/\{(\w+)\}/g)].map(([, name]) => String(name));
    const params = Object.fromEntries(names.map((name) => [name, `<${name}>`]));
    const said = t(key, params);
    assert(!/[{}]/.test(said), said);
    for (const name of names) assert(said.includes(`<${name}>`), said);
    if (names.length > 0) assert.throws(() => t(key), /is not told/);
  }
});
