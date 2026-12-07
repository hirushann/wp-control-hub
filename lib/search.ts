// Site search on the dashboard: every word must appear in one of the site's fields (name, address, organization,
// host, server), ignoring case and accents, so "hostinger daisies" or "s1385" both work.
const fold = (s: string) => s.normalize("NFD").replace(/\p{Diacritic}/gu, "").toLowerCase();

export function siteMatches(q: string, fields: (string | null | undefined)[]) {
  const words = fold(q).split(/\s+/).filter(Boolean);
  if (!words.length) return true;
  const text = fold(fields.filter(Boolean).join(" "));
  return words.every((w) => text.includes(w));
}
