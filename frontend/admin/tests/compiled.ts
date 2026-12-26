/**
 * Lets a test import the parts of the view that Svelte compiles, as they are for a
 * server: a state is a plain variable then, and a component gives its markup.
 */
import { readFileSync } from "node:fs";
import { registerHooks, stripTypeScriptTypes } from "node:module";
import { fileURLToPath } from "node:url";
import { compile, compileModule } from "svelte/compiler";

const read = (url: string): string => readFileSync(fileURLToPath(url), "utf8");

function compiled(url: string): string | undefined {
  const filename = fileURLToPath(url);
  if (url.endsWith(".svelte")) return compile(read(url), { filename, generate: "server" }).js.code;
  if (!url.endsWith(".svelte.ts")) return undefined;
  const source = stripTypeScriptTypes(read(url));
  return compileModule(source, { filename, generate: "server" }).js.code;
}

registerHooks({
  load(url, context, next) {
    if (url.endsWith(".svg")) {
      return { format: "module", source: 'export default "/mark.svg";', shortCircuit: true };
    }
    const source = compiled(url);
    if (source === undefined) return next(url, context);
    return { format: "module", source, shortCircuit: true };
  },
});
