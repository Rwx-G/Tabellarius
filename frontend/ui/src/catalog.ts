/** What a sentence is told: numbers choose its plural. */
export type Params = Record<string, string | number>;

/**
 * A sentence with the forms its number `by` takes: those of `Intl.PluralRules`,
 * or `=1` for one number alone. `other` is for all the rest.
 */
export interface Plural {
  by: string;
  other: string;
  [form: string]: string;
}

export type Catalog = Record<string, string | Plural>;

/** Gives the sentence of a key, with what it is told in the places it names. */
export type Translate<Key extends string> = (key: Key, params?: Params) => string;

/** The sentences of `catalog`, in the language `language`. */
export function translator<Entries extends Catalog>(
  language: string,
  catalog: Entries,
): Translate<keyof Entries & string> {
  const rules = new Intl.PluralRules(language);
  const form = (entry: Plural, params: Params): string => {
    const count = params[entry.by];
    if (typeof count !== "number") throw new Error(`no number \`${entry.by}\``);
    return entry[`=${count}`] ?? entry[rules.select(count)] ?? entry.other;
  };
  return (key, params = {}) => {
    const entry: string | Plural | undefined = catalog[key];
    if (entry === undefined) throw new Error(`no sentence \`${key}\``);
    const sentence = typeof entry === "string" ? entry : form(entry, params);
    return sentence.replace(/\{(\w+)\}/g, (_, name: string) => {
      const value = params[name];
      if (value === undefined) throw new Error(`\`${key}\` is not told \`${name}\``);
      return String(value);
    });
  };
}
