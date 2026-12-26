/** What no component may have: markup from a text, a style of its own, words. */
import assert from "node:assert/strict";
import { globSync, readFileSync } from "node:fs";
import { test } from "node:test";
import { parse } from "svelte/compiler";
import { TOKENS } from "../scripts/paths.js";

const ROOT = new URL("../../", import.meta.url);
const sources = (pattern: string) =>
  globSync(pattern, { cwd: ROOT }).map((path) => {
    const text = readFileSync(new URL(path.replaceAll("\\", "/"), ROOT), "utf8");
    return { path, text };
  });

/** Attributes whose text somebody reads or hears. */
const SAID = new Set(["alt", "aria-description", "aria-label", "placeholder", "title"]);
const WRITES_MARKUP = /\b(innerHTML|outerHTML|insertAdjacentHTML|createContextualFragment|srcdoc)\b/g;
const WORD = /\p{L}/u;

interface Node {
  type?: string;
  name?: string;
  data?: string;
  value?: unknown;
}

function problems(source: string): string[] {
  const found = [...source.matchAll(WRITES_MARKUP)].map(([name]) => name);
  const visit = (node: Node | null, attribute?: string): void => {
    if (typeof node !== "object" || node === null) return;
    if (node.type === "HtmlTag") found.push("{@html}");
    if (node.type === "StyleDirective") found.push("style:");
    if (node.type === "Attribute" && node.name === "style") found.push("style");
    if (node.type === "Text" && WORD.test(node.data ?? "")) {
      if (attribute === undefined) found.push(`text: ${node.data?.trim()}`);
      else if (SAID.has(attribute)) found.push(`${attribute}: ${node.data}`);
    }
    const inside = node.type === "Attribute" ? node.name : attribute;
    for (const child of Object.values(node)) {
      if (Array.isArray(child)) for (const one of child) visit(one, inside);
      else visit(child as Node, inside);
    }
  };
  visit(parse(source, { modern: true }).fragment as Node);
  return found;
}

/** The lengths and the colours that `styles` writes itself. */
function values(styles: string): string[] {
  const written = styles
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/@media[^{]*/g, "")
    // A line, and what hides a text from the eyes alone.
    .replace(/\b[12]px solid\b/g, "")
    .replace(/(inline|block)-size: 1px/g, "");
  return written.match(/#[\da-f]{3,8}\b|\b(rgba?|hsla?|oklch)\(|\d(px|rem|em|pt)\b/gi) ?? [];
}

const components = sources("*/src/**/*.svelte");

test("no component writes markup, a style or words of its own", () => {
  assert(components.length > 5);
  for (const { path, text } of components) assert.deepEqual(problems(text), [], path);
  for (const { path, text } of sources("*/src/**/*.ts")) {
    assert.deepEqual(text.match(WRITES_MARKUP), null, path);
  }
});

test("tokens.css alone has values", () => {
  const styles = sources("*/src/**/*.css").filter(({ path }) => !TOKENS.pathname.endsWith(path));
  assert(styles.length > 0);
  for (const { path, text } of styles) assert.deepEqual(values(text), [], path);
  for (const { path, text } of components) {
    const [, style = ""] = /<style>([\s\S]*)<\/style>/.exec(text) ?? [];
    assert.deepEqual(values(style), [], path);
  }
});

/** The attributes of the frames of `source`, by name: none for one that is computed. */
function frames(source: string): Map<string, string | undefined>[] {
  const found: Map<string, string | undefined>[] = [];
  const visit = (node: Node | null): void => {
    if (typeof node !== "object" || node === null) return;
    if (node.type === "RegularElement" && node.name === "iframe") {
      const { attributes } = node as { attributes: Node[] };
      found.push(
        new Map(
          attributes.map(({ type, name = type === "SpreadAttribute" ? "..." : "", value }) => {
            const [text, ...more] = Array.isArray(value) ? (value as Node[]) : [];
            const isText = text?.type === "Text" && more.length === 0;
            return [name, isText ? text.data : undefined];
          }),
        ),
      );
    }
    for (const child of Object.values(node)) {
      if (Array.isArray(child)) child.forEach(visit);
      else visit(child as Node);
    }
  };
  visit(parse(source, { modern: true }).fragment as Node);
  return found;
}

test("what a message is shown in lets it do nothing but open a link", () => {
  const all = components.flatMap(({ text }) => frames(text));
  assert.equal(all.length, 1);
  for (const frame of all) {
    assert.equal(frame.get("sandbox"), "allow-popups allow-popups-to-escape-sandbox");
    assert.equal(frame.get("referrerpolicy"), "no-referrer");
    assert(!frame.has("...") && !frame.has("allow"));
  }
  const [computed] = frames("<iframe {...all} sandbox={what}></iframe>");
  assert.deepEqual([computed?.has("..."), computed?.get("sandbox")], [true, undefined]);
});

test("each of them is found", () => {
  assert.deepEqual(problems("<p>{@html text}</p>"), ["{@html}"]);
  assert.deepEqual(problems('<p style="color: red">{t("a")}</p>'), ["style"]);
  assert.deepEqual(problems("<p style:color={red}></p>"), ["style:"]);
  assert.deepEqual(problems("<p>{#if is}Some words{/if}</p>"), ["text: Some words"]);
  assert.deepEqual(problems('<img alt="A mark" class="mark" />'), ["alt: A mark"]);
  assert.deepEqual(problems("<script>node.innerHTML = text;</script>"), ["innerHTML"]);
  assert.deepEqual(values("a { color: #fff; margin: 4px; inset: 1.5rem; top: 0 }"), [
    "#fff",
    "4px",
    "5rem",
  ]);
});
