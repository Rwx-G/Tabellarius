/**
 * The sentences of the report, which are those of `tabellarius admin shadow
 * report` (`crates/tabellarius/src/shadow_reports.rs`): the tests in the browsers
 * compare the two.
 */
import type { Found, Shown, Waits, Week } from "./api.ts";
import { day, type Key, t } from "./text.ts";

export interface Report {
  proof: string;
  shown: Shown;
  conditions: { shown: Shown; text: string }[];
  notes: string[];
  weeks: { title: string; sentences: string[] }[];
  always: string[];
}

const SHOWN: Record<Shown, Key> = {
  shown: "report.shown",
  not_yet: "report.not_yet",
  not_met: "report.not_met",
};
export const shownName = (shown: Shown): string => t(SHOWN[shown]);

const WAITS: Record<Waits, Key> = {
  under_way: "report.week.under_way",
  queue: "report.week.queue",
};

const sum = <Item>(items: Item[], of: (item: Item) => number): number =>
  items.reduce((all, item) => all + of(item), 0);

function condition(name: string, { labeled, labeled_spam, needs }: Found): string {
  switch (name) {
    case "days":
      return t("report.days", { days: needs.days });
    case "labels":
      return t("report.labels", { labeled, labels: needs.labels });
    case "spam":
      return t("report.spam", { labeled: labeled_spam, spam: needs.spam });
    case "missed":
      return t("report.missed", { missed: needs.missed_per_week });
    case "caught_labeled":
      return t("report.caught_labeled");
    case "known_correspondents":
      return t("report.known_correspondents");
    default:
      return name;
  }
}

function missed(week: Week, allowed: number): string {
  const { inbox, inbox_labeled: labeled, missed_at_most: most, to_label: more } = week;
  if (inbox === 0) return t("report.week.no_inbox");
  if (labeled === inbox) {
    return t("report.week.all", {
      inbox,
      missed: t("report.were.first", { count: week.missed }),
    });
  }
  const were = t("report.were", { count: week.missed });
  const some = t("report.week.some", { labeled, inbox, missed: were, most });
  if (week.missed > allowed) return some;
  if (more === null) return `${some} ${t("report.week.never", { allowed })}`;
  return `${some} ${more === 0 ? t("report.week.enough", { allowed }) : t("report.week.more", { more, allowed })}`;
}

/** What each layer did not evaluate in a week, and why. */
function layers(counts: Found["counts"]): string[] {
  const all = new Map<string, { all: number; causes: { why: string; count: number }[] }>();
  const of = (layer: string) => {
    const known = all.get(layer) ?? { all: 0, causes: [] };
    all.set(layer, known);
    return known;
  };
  for (const { what, name, count } of counts) {
    if (what === "evaluated") {
      of(name).all += count;
    } else if (what === "not-evaluated") {
      const [layer = name, ...why] = name.split(" ");
      const known = of(layer);
      known.all += count;
      known.causes.push({ why: why.join(" "), count });
    }
  }
  const missing = [...all].filter(([, { causes }]) => causes.length > 0);
  missing.sort(([one], [other]) => (one < other ? -1 : 1));
  return missing.map(([layer, { all, causes }]) =>
    t("report.week.layer", {
      layer,
      all,
      missing: sum(causes, ({ count }) => count),
      causes: causes.map(({ why, count }) => `${why} ${count}`).join(", "),
    }),
  );
}

const isOf = (at: number) => (item: { week_unix_ms: number }) => item.week_unix_ms === at;

function titleOf(found: Found, at: number): string {
  const counts = found.counts.filter(isOf(at));
  const copies = counts.filter(({ what }) => what === "message");
  return t("report.week", {
    day: day(at),
    copies: sum(copies, ({ count }) => count),
    kept: sum(found.sample.filter(isOf(at)), ({ messages }) => messages),
  });
}

/** The copies of a week that were not judged, or whose result was lost. */
function missingOf(found: Found, at: number): string[] {
  const missing = found.counts.filter(isOf(at)).filter(({ what }) => what === "missed");
  if (missing.length === 0) return [];
  const causes = missing.map(({ name, count }) => `${name.replaceAll("-", " ")} ${count}`);
  const count = sum(missing, ({ count }) => count);
  return [t("report.week.missing", { count, causes: causes.join(", ") })];
}

function sentencesOf(found: Found, week: Week): string[] {
  const sentences = [missed(week, found.needs.missed_per_week)];
  if (week.undecided > 0) {
    sentences.push(t("report.week.undecided", { count: week.undecided }));
  }
  if (week.caught === 0) {
    sentences.push(t("report.week.none_caught"));
  } else {
    sentences.push(
      t("report.week.caught", {
        labeled: week.caught_labeled,
        caught: week.caught,
        wanted: t("report.were.first", { count: week.false_positives }),
        known: week.known_false_positives,
      }),
    );
  }
  if (week.not_drawn > 0) sentences.push(t("report.week.not_drawn", { count: week.not_drawn }));
  return [...sentences, ...layers(found.counts.filter(isOf(week.week_unix_ms)))];
}

export function reportOf(found: Found): Report {
  const { proof, counts, weeks, withheld } = found;
  const said = [
    ...weeks.map((week) => ({ at: week.week_unix_ms, sentences: sentencesOf(found, week) })),
    ...withheld.map(({ week_unix_ms: at, waits }) => ({ at, sentences: [t(WAITS[waits])] })),
  ].sort((one, other) => one.at - other.at);
  const notes = [];
  if (!counts.some(({ what }) => what === "known-correspondent")) {
    notes.push(t("report.nobody_known"));
  }
  return {
    proof: t("report.proof", { shown: shownName(proof.shown) }),
    shown: proof.shown,
    conditions: proof.conditions.map(([name, shown]) => ({ shown, text: condition(name, found) })),
    notes,
    weeks: said.map(({ at, sentences }) => ({
      title: titleOf(found, at),
      sentences: [...missingOf(found, at), ...sentences],
    })),
    always: [
      t("report.about"),
      t("report.from_list", { count: sum(weeks, (week) => week.from_list) }),
      t("report.revised", { count: sum(weeks, (week) => week.revised) }),
    ],
  };
}
