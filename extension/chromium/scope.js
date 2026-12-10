// scope.js - "In-scope only": is this page inside the engagement's scope?
//
// Two sources, in this order:
//   1. Burp's Target > Scope, carried by the Burp sync (the rules exactly as Burp
//      exports them: simple URL prefixes, or advanced protocol/host/port/file regexes);
//   2. host patterns typed in Settings: "acme.tld", "*.acme.tld", "portal.acme.tld:8443".
// The answer is null when neither source holds a rule: "no scope set" is shown as
// such, never treated as "everything is out of scope".
//
// Scope is judged on the PAGE, not on each script: a jQuery from cdnjs that an
// in-scope page loads is the client's finding, and stays visible.

/** One Burp scope rule against a parsed URL. */
function burpRuleMatches(rule, u) {
  if (!rule || rule.enabled === false) return false;
  if (typeof rule.prefix === "string" && rule.prefix) {
    // Simple mode: a URL prefix. Without a scheme it applies to http and https.
    const p = rule.prefix.toLowerCase();
    const full = u.href.toLowerCase();
    return p.includes("://") ? full.startsWith(p) : full.replace(/^https?:\/\//, "").startsWith(p);
  }
  const proto = String(rule.protocol || "any").toLowerCase();
  if (proto !== "any" && proto + ":" !== u.protocol) return false;
  const port = u.port || (u.protocol === "https:" ? "443" : "80");
  for (const [pattern, value] of [[rule.host, u.hostname], [rule.port, port], [rule.file, u.pathname + u.search]]) {
    if (!pattern) continue;                       // an empty field matches anything
    let re;
    try {
      re = new RegExp(pattern, "i");
    } catch {
      return false;                               // a rule we cannot read matches nothing
    }
    if (!re.test(value)) return false;
  }
  return true;
}

/** true / false by Burp's rules; null when the scope has no enabled include rule. */
export function burpScopeMatch(url, scope) {
  const include = (scope && Array.isArray(scope.include) ? scope.include : []).filter((r) => r && r.enabled !== false);
  if (!include.length) return null;
  let u;
  try {
    u = new URL(url);
  } catch {
    return false;
  }
  if (!include.some((r) => burpRuleMatches(r, u))) return false;
  const exclude = scope && Array.isArray(scope.exclude) ? scope.exclude : [];
  return !exclude.some((r) => burpRuleMatches(r, u));
}

/** true / false against typed host patterns; null when the list is empty. */
export function hostListMatch(url, list) {
  const patterns = String(list || "").split(/[\s,]+/).map((s) => s.trim().toLowerCase()).filter(Boolean);
  if (!patterns.length) return null;
  let u;
  try {
    u = new URL(url);
  } catch {
    return false;
  }
  const host = u.hostname.toLowerCase();
  const port = u.port || (u.protocol === "https:" ? "443" : "80");
  return patterns.some((raw) => {
    const p = raw.replace(/^https?:\/\//, "").replace(/\/.*$/, "");
    const [h, wantPort] = p.split(":");
    if (wantPort && wantPort !== port) return false;
    const bare = h.replace(/^\*\./, "");
    return host === bare || host.endsWith("." + bare);  // subdomains included, as in "Also in scope"
  });
}

/**
 * { inScope: true | false | null, source: "burp" | "list" | "" }.
 * Burp's scope wins when the sync carries one with rules; else the typed list.
 */
export function pageScope(url, { burpScope = null, hosts = "" } = {}) {
  const fromBurp = burpScopeMatch(url, burpScope);
  if (fromBurp !== null) return { inScope: fromBurp, source: "burp" };
  const fromList = hostListMatch(url, hosts);
  if (fromList !== null) return { inScope: fromList, source: "list" };
  return { inScope: null, source: "" };
}
