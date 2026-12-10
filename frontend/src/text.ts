/**
 * Mise en forme des textes venus des rapports de scan.
 *
 * Ces textes sont des données NON FIABLES (un rapport peut contenir du HTML, voire du
 * code malveillant). Règle du projet : ils sont toujours affichés comme du texte par
 * React (échappement automatique), jamais via dangerouslySetInnerHTML.
 *
 * `plainText` ne sert qu'au confort de lecture (ex. descriptions ZAP en <p>…</p>) :
 * ce n'est PAS une protection, la protection est l'échappement de React.
 */
export function plainText(value: string | null | undefined): string {
  if (!value) return "";
  return value
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<\/p>/gi, "\n")
    .replace(/<[^>]*>/g, "")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

export function formatDate(iso: string | null): string {
  if (!iso) return "—";
  const date = new Date(iso);
  return Number.isNaN(date.getTime())
    ? "—"
    : date.toLocaleString("fr-FR", { dateStyle: "short", timeStyle: "short" });
}
