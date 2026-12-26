// Where the design is, and what is written from it.
const file = (path) => new URL(path, import.meta.url);

export const DESIGN = file(
  "../../../docs/prd/ux-designs/ux-tabellarius-2026-12-06/DESIGN.md",
);
export const TOKENS = file("../src/tokens.css");
