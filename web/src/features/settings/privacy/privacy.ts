// The privacy report in the structure "privacy-report/1" and the texts its
// statements are shown as. Interface, Markdown and the machine-readable form
// come from the same structure and show the same content.

import { t } from "$lib/i18n";

export interface PrivacyField { name: string; flags: string[] }
export interface PrivacyTerm { term: string; text: string }
export interface PrivacyRetention {
  kind: string; value: number | null; unit: string | null;
  from: string; from_text: string; setting: string; text: string;
}
export interface PrivacyTransfer {
  recipient: string; kind: string; data: string; purpose: string;
  location: string; country: string; state: string;
}
export interface PrivacyCategory {
  id: string; title: string; type: string; state: string;
  persons: string[]; fields: PrivacyField[]; purpose: string;
  origin: PrivacyTerm[]; storage: PrivacyTerm[]; retention: PrivacyRetention;
  deletion: PrivacyTerm; access: string[]; transfer: PrivacyTransfer[];
  flags: string[]; note: string;
}
export interface PrivacyReportData {
  schema: string; application: string; kind: string; version: string;
  installation: string; created: string; scope: string;
  categories: PrivacyCategory[]; notices: Record<string, string[]>;
}

/** The marks that are listed again under the notices, in their order. */
export const NOTICE_FLAGS = [
  "forever", "environment", "third_party", "third_country", "disabled", "special", "minors", "unclassified",
];

export function flagLabel(flag: string): string {
  return t(`privacy.flag.${flag}`);
}

/** Data fields joined with "; ", their marks in brackets. */
export function fieldsText(fields: PrivacyField[]): string {
  return fields
    .map((field) => (field.flags.length ? `${field.name} (${field.flags.map(flagLabel).join(", ")})` : field.name))
    .join("; ");
}

/** Fixed terms by their label, followed by their text. */
export function termsText(terms: PrivacyTerm[], label: (term: string) => string): string {
  return terms
    .map((term) => {
      const label_ = label(term.term);
      return term.text ? `${label_} – ${term.text}` : label_;
    })
    .join(", ");
}

/** Every recipient as "recipient (kind, location): data – purpose". */
export function transfersText(transfers: PrivacyTransfer[]): string {
  return transfers
    .map((transfer) => {
      let location = t(`privacy.location.${transfer.location}`);
      if (transfer.location === "third_country" && transfer.country) location += `: ${transfer.country}`;
      const details = [t(`privacy.transfer_kind.${transfer.kind}`), location];
      if (transfer.state === "disabled") details.push(t("privacy.state.disabled"));
      return `${transfer.recipient} (${details.join(", ")}): ${transfer.data} – ${transfer.purpose}`;
    })
    .join("; ");
}

/** The notices with the titles of the categories they concern. */
export function notices(report: PrivacyReportData): { flag: string; names: string[] }[] {
  const titles = new Map(report.categories.map((category) => [category.id, category.title]));
  return NOTICE_FLAGS
    .map((flag) => ({
      flag,
      names: (report.notices[flag] ?? []).map((id) => (flag === "unclassified" ? id : titles.get(id) ?? id)),
    }))
    .filter((notice) => notice.names.length > 0);
}

/** The statements five to thirteen of a category, in their fixed order. */
export function statements(category: PrivacyCategory): { label: string; value: string }[] {
  const none = t("privacy.none");
  return [
    { label: t("privacy.label.persons"), value: category.persons.join(", ") || none },
    { label: t("privacy.label.fields"), value: fieldsText(category.fields) || none },
    { label: t("privacy.label.purpose"), value: category.purpose },
    { label: t("privacy.label.origin"), value: termsText(category.origin, (term) => t(`privacy.origin_term.${term}`)) || none },
    { label: t("privacy.label.storage"), value: termsText(category.storage, (term) => t(`privacy.storage_term.${term}`)) || none },
    { label: t("privacy.label.retention"), value: category.retention.text },
    { label: t("privacy.label.deletion"), value: termsText([category.deletion], (term) => t(`privacy.deletion_term.${term}`)) },
    { label: t("privacy.label.access"), value: category.access.join(", ") || none },
    { label: t("privacy.label.transfer"), value: transfersText(category.transfer) || none },
  ];
}
