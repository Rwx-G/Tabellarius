// The tokens of the design, as custom properties of CSS. DESIGN.md is their one
// source: tokens.css is written from its front matter, and a test compares them.

const ROOT_FONT_PX = 16;
/** The groups whose values are lengths. */
const LENGTHS = { rounded: "radius", spacing: "space" };

/** The front matter of `design`: maps of maps of texts. */
export function frontMatter(design) {
  const [, head] = design.split(/^---$/m);
  const groups = {};
  let group;
  let entry;
  for (const line of head.split("\n")) {
    const [, indent, key, rest] = /^( *)'?([\w-]+)'?:\s*(.*)$/.exec(line) ?? [];
    if (key === undefined) continue;
    const value = rest.replace(/^'(.*)'$/, "$1");
    if (indent.length === 0) {
      group = groups[key] = value || {};
    } else if (indent.length === 2) {
      if (value) group[key] = value;
      else entry = group[key] = {};
    } else {
      entry[key] = value;
    }
  }
  return groups;
}

/** The value of each colour in the light theme and in the dark one. */
export function themes({ colors }) {
  const names = Object.keys(colors).filter((name) => !name.endsWith("-dark"));
  const theme = (suffix) =>
    Object.fromEntries(names.map((name) => [name, colors[name + suffix] ?? colors[name]]));
  return { light: theme(""), dark: theme("-dark") };
}

const rem = (size) => `${Number.parseFloat(size) / ROOT_FONT_PX}rem`;

/** The text of tokens.css. */
export function tokensCss(design) {
  const matter = frontMatter(design);
  const { light, dark } = themes(matter);
  const lines = [];
  for (const name of Object.keys(light)) {
    const value = light[name] === dark[name] ? light[name] : `light-dark(${light[name]}, ${dark[name]})`;
    lines.push(`--color-${name}: ${value};`);
  }
  const { body } = matter.typography;
  for (const [name, role] of Object.entries(matter.typography)) {
    const { fontFamily = body.fontFamily, fontSize, fontWeight = body.fontWeight, lineHeight } = role;
    lines.push(`--font-${name}: ${fontWeight} ${rem(fontSize)}/${lineHeight} ${fontFamily};`);
    if (role.letterSpacing) lines.push(`--tracking-${name}: ${role.letterSpacing};`);
  }
  for (const [group, prefix] of Object.entries(LENGTHS)) {
    for (const [name, value] of Object.entries(matter[group])) {
      lines.push(`--${prefix}-${name}: ${value};`);
    }
  }
  // What a component has of its own, and not from a token of the same theme.
  const raw = (value) =>
    value?.replace(/^\{colors\.([\w-]+)\}$/, (_, name) => matter.colors[name]);
  const linked = (value) =>
    value.replace(/\{colors\.([\w-]+)\}/g, (_, name) => (name in light ? `var(--color-${name})` : "{}"));
  for (const [component, parts] of Object.entries(matter.components)) {
    for (const [part, value] of Object.entries(parts)) {
      const twin = raw(parts[`${part}-dark`]);
      const own = linked(twin === undefined ? value : raw(value));
      if (part.endsWith("-dark") || !/^(-?\d|#|rgba\()[^{]*$/.test(own)) continue;
      lines.push(`--${component}-${part}: ${twin === undefined ? own : `light-dark(${own}, ${twin})`};`);
    }
  }
  const head = "/* Written from DESIGN.md by `pnpm tokens`: change it there. */";
  return `${head}\n:root {\n  color-scheme: light dark;\n  ${lines.join("\n  ")}\n}\n`;
}

const luminance = (color) => {
  const channels = [1, 3, 5].map((at) => Number.parseInt(color.slice(at, at + 2), 16) / 255);
  const [red, green, blue] = channels.map((channel) =>
    channel <= 0.04045 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4,
  );
  return 0.2126 * red + 0.7152 * green + 0.0722 * blue;
};

/** The contrast of two colours, as WCAG 2.2 defines it. */
export function contrast(one, other) {
  const [darker, lighter] = [luminance(one), luminance(other)].sort((a, b) => a - b);
  return (lighter + 0.05) / (darker + 0.05);
}
