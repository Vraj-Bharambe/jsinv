// tests/scope-test.mjs - the browser's "In-scope only" rules (jsinv-ext/scope.js).
//   node tests/scope-test.mjs

import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const { burpScopeMatch, hostListMatch, pageScope } =
  await import(pathToFileURL(path.join(REPO, "jsinv-ext", "scope.js")).href);

let passed = 0, failed = 0;
const check = (name, got, want) => {
  if (got === want) passed++;
  else { failed++; console.log(`FAIL ${name}: got ${got}, want ${want}`); }
};

// Burp simple mode: URL prefixes, as Burp exports "target.scope"
const simple = { advanced_mode: false,
  include: [{ enabled: true, prefix: "https://portal.acme.tld/app" }, { enabled: true, prefix: "api.acme.tld" },
            { enabled: false, prefix: "https://disabled.acme.tld" }],
  exclude: [{ enabled: true, prefix: "https://portal.acme.tld/app/logout" }] };
check("simple: prefix match", burpScopeMatch("https://portal.acme.tld/app/home", simple), true);
check("simple: path outside prefix", burpScopeMatch("https://portal.acme.tld/other", simple), false);
check("simple: prefix without scheme, http", burpScopeMatch("http://api.acme.tld/v1", simple), true);
check("simple: excluded path", burpScopeMatch("https://portal.acme.tld/app/logout", simple), false);
check("simple: disabled rule is ignored", burpScopeMatch("https://disabled.acme.tld/", simple), false);

// Burp advanced mode: protocol + host/port/file regexes
const adv = { advanced_mode: true,
  include: [{ enabled: true, protocol: "https", host: "^.*\\.acme\\.tld$", port: "^443$", file: "" }],
  exclude: [{ enabled: true, protocol: "any", host: "^status\\.acme\\.tld$" }] };
check("advanced: host regex", burpScopeMatch("https://shop.acme.tld/cart", adv), true);
check("advanced: wrong protocol", burpScopeMatch("http://shop.acme.tld/cart", adv), false);
check("advanced: wrong port", burpScopeMatch("https://shop.acme.tld:8443/", adv), false);
check("advanced: excluded host", burpScopeMatch("https://status.acme.tld/", adv), false);
check("advanced: other domain", burpScopeMatch("https://acme.tld.evil.example/", adv), false);
check("advanced: broken regex matches nothing", burpScopeMatch("https://x.tld/",
  { include: [{ enabled: true, host: "([" }] }), false);
check("no include rules means no scope", burpScopeMatch("https://x.tld/", { include: [], exclude: [] }), null);
check("no scope object means no scope", burpScopeMatch("https://x.tld/", null), null);

// Typed host list
const list = "acme.tld  *.client.tld, portal.other.tld:8443";
check("list: exact host", hostListMatch("https://acme.tld/", list), true);
check("list: subdomain of a bare host", hostListMatch("https://www.acme.tld/", list), true);
check("list: wildcard", hostListMatch("https://a.b.client.tld/x", list), true);
check("list: lookalike is not a subdomain", hostListMatch("https://notacme.tld/", list), false);
check("list: port must match", hostListMatch("https://portal.other.tld/", list), false);
check("list: port matches", hostListMatch("https://portal.other.tld:8443/", list), true);
check("list: empty means no scope", hostListMatch("https://acme.tld/", "  "), null);

// Source order: Burp's scope first, then the typed list, else unknown
check("burp scope wins", pageScope("https://acme.tld/", { burpScope: adv, hosts: "acme.tld" }).source, "burp");
check("burp scope says out", pageScope("https://acme.tld/", { burpScope: adv, hosts: "acme.tld" }).inScope, false);
check("list when burp has no rules", pageScope("https://acme.tld/", { burpScope: { include: [] }, hosts: "acme.tld" }).source, "list");
check("nothing set", pageScope("https://acme.tld/", {}).inScope, null);

console.log(`${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
