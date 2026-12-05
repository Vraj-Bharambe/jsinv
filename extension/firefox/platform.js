// platform.js - the one place the two browser engines differ in JavaScript.
//
// Firefox exposes the WebExtension APIs twice: `browser.*` returns promises, and
// `chrome.*` is the older callback style. Chromium exposes only `chrome.*`, which
// returns promises under Manifest V3. Picking `browser` when it exists therefore
// gives promise-returning APIs on both engines, and every `await api.something()`
// in this extension behaves identically.
//
// Everything else in the extension is byte-for-byte the same on Chromium and
// Firefox; only manifest.json differs. That is deliberate: two copies of the
// source would drift, which is the failure this project has already paid for
// twice (the Burp extension's hand-copied detector tables fell to 49 signatures
// against the CLI's 79 and silently under-reported).

export const api = globalThis.browser ?? globalThis.chrome;

/** "firefox" | "chromium" - for messages that genuinely need to differ. */
export const ENGINE = globalThis.browser ? "firefox" : "chromium";

/**
 * Firefox treats host permissions in Manifest V3 as opt-in: they can be listed in
 * the manifest and still not be granted, in which case fetching page assets fails
 * silently. Chromium grants them at install. Diagnostics calls this so a missing
 * grant is reported as the cause rather than looking like "nothing was found".
 */
export async function hasHostAccess() {
  try {
    if (!api.permissions || !api.permissions.contains) return true;
    return await api.permissions.contains({ origins: ["<all_urls>"] });
  } catch {
    return true; // cannot tell; assume fine rather than cry wolf
  }
}

/** Ask for host access. Must be called from a user gesture (a button click). */
export async function requestHostAccess() {
  try {
    if (!api.permissions || !api.permissions.request) return true;
    return await api.permissions.request({ origins: ["<all_urls>"] });
  } catch {
    return false;
  }
}
