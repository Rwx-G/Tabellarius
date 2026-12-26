import { translator } from "@tabellarius/ui/catalog";
import type { Correspondent, Label, Row } from "./api.ts";
import en from "./en.json" with { type: "json" };

export type Key = keyof typeof en;

const LANGUAGE = "en";
export const t = translator(LANGUAGE, en);

const moment = new Intl.DateTimeFormat(LANGUAGE, { dateStyle: "medium", timeStyle: "short" });

/** A moment, in the time of whoever reads. */
export const time = (unixMs: number): string => moment.format(unixMs);

/** The day of a moment in UTC, as the command writes it. */
export const day = (unixMs: number): string => new Date(unixMs).toISOString().slice(0, 10);

/** Hundredths of a point, as points. */
export const points = (hundredths: number): string => (hundredths / 100).toFixed(2);

const LABELS: Record<Label, Key> = { spam: "label.spam", wanted: "label.wanted" };
export const labelName = (label: Label | null): string => t(label ? LABELS[label] : "label.none");

export const subjectOf = ({ subject }: { subject: string }): string =>
  subject.trim() || t("message.no_subject");

/** The address a message was sent from, when it is not one it says it is from. */
export const otherSender = ({ from, envelope_sender: sender }: Row): string | null => {
  const isSaid = from.some(({ address }) => address?.toLowerCase() === sender?.toLowerCase());
  return sender && !isSaid ? sender : null;
};

/** Who somebody says they are: the name and the address, or what there is. */
export const correspondent = ({ name, address }: Correspondent): string =>
  [name, address && name ? `<${address}>` : address].filter(Boolean).join(" ");

/** Whom a message is from. */
export const senderOf = ({ from, envelope_sender: sender }: Row): string =>
  from.map(correspondent).filter(Boolean).join(", ") || sender || t("message.no_sender");
