import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { DESIGN, TOKENS } from "../scripts/paths.js";
import { contrast, frontMatter, themes, tokensCss } from "../scripts/tokens.js";

const design = readFileSync(DESIGN, "utf8");

test("tokens.css has the values of DESIGN.md", () => {
  assert.equal(readFileSync(TOKENS, "utf8"), tokensCss(design), "run `pnpm tokens`");
});

const TEXT = 4.5;
const SHAPE = 3;
const SURFACES = ["bg", "surface", "surface-2"];
const TINTS = ["passing", "warning", "failing", "unknown"];

/** What is read or seen on what, and the least contrast for it (WCAG 2.2 AA). */
const PAIRS: [string, string, number][] = [
  ...SURFACES.flatMap((on): [string, string, number][] => [
    ["heading", on, TEXT],
    ["text", on, TEXT],
    ["muted", on, TEXT],
    ["accent", on, TEXT],
    ["accent-text", on, TEXT],
    ["field-border", on, SHAPE],
  ]),
  ["text", "field", TEXT],
  ["heading", "field", TEXT],
  ["muted", "field", TEXT],
  ["field-border", "field", SHAPE],
  ["accent", "field", SHAPE],
  // A row that is ticked.
  ["text", "accent-soft", TEXT],
  ["heading", "accent-soft", TEXT],
  ["muted", "accent-soft", TEXT],
  ["accent-text", "accent-soft", TEXT],
  ["accent", "accent-soft", SHAPE],
  ["on-accent", "accent", TEXT],
  ["on-accent", "accent-hover", TEXT],
  // The toast, whose ink and paper change places.
  ["bg", "heading", TEXT],
  ...TINTS.map((tint): [string, string, number] => [`${tint}-text`, `${tint}-soft`, TEXT]),
];

test("what is read stands out from what is behind it, in both themes", () => {
  const colors = themes(frontMatter(design));
  for (const [theme, values] of Object.entries(colors)) {
    for (const [one, on, least] of PAIRS) {
      const found = contrast(values[one], values[on]);
      assert(found >= least, `${one} on ${on}, ${theme}: ${found.toFixed(2)}`);
    }
  }
  // Its button has the accent of the other theme.
  for (const [theme, other] of [["light", "dark"], ["dark", "light"]] as const) {
    assert(contrast(colors[other].accent, colors[theme].heading) >= TEXT, theme);
  }
});

test("a contrast is that of WCAG", () => {
  assert.equal(contrast("#000000", "#ffffff"), 21);
  assert.equal(contrast("#ffffff", "#ffffff"), 1);
  assert.equal(contrast("#767676", "#ffffff").toFixed(2), "4.54");
});
