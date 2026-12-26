// Writes tokens.css from DESIGN.md.
import { readFileSync, writeFileSync } from "node:fs";
import { DESIGN, TOKENS } from "./paths.js";
import { tokensCss } from "./tokens.js";

writeFileSync(TOKENS, tokensCss(readFileSync(DESIGN, "utf8")));
