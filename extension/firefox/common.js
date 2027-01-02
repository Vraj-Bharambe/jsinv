// common.js - small pieces the popup, the options page and the background share.
//
// No DOM and no browser API here: export.js imports this and runs in Node too.

export const DB_NAMES = { retire: "retire.js", osv: "OSV", snyk: "Snyk" };

/** A timestamp as "5 min ago". */
export function ago(ms) {
  const s = Math.max(0, (Date.now() - ms) / 1000);
  if (s < 45) return "just now";
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  const d = Math.round(s / 86400);
  return `${d} day${d === 1 ? "" : "s"} ago`;
}

/** "http://127.0.0.1:27850#<token>" - the code Burp copies to the clipboard. */
export function parsePairing(code) {
  const m = String(code || "").trim()
    .match(/^(http:\/\/(?:127\.0\.0\.1|localhost):\d{2,5})\/?#([0-9a-f]{16,128})$/i);
  return m ? { url: m[1], token: m[2] } : null;
}
