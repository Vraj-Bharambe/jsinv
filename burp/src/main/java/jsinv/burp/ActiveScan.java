package jsinv.burp;

import burp.api.montoya.http.message.HttpRequestResponse;

import java.net.MalformedURLException;
import java.net.URL;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import javax.swing.SwingUtilities;

import jsinv.engine.Core;
import jsinv.engine.Detect;

/**
 * Re-walks a host with the live session and hunts the files that list an app's
 * assets: service workers, asset manifests, Next.js build manifests, source maps,
 * webpack chunk maps. GET only. Logout and delete links are skipped.
 */
final class ActiveScan {
    private static final String[] SKIP = Jsinv.SKIP;
    private final Jsinv x;
    final AtomicBoolean stop = new AtomicBoolean();
    volatile boolean running;
    final AtomicInteger done = new AtomicInteger(), found = new AtomicInteger();
    private final Set<String> unsafeSkipped = new TreeSet<>();

    ActiveScan(Jsinv x) {
        this.x = x;
    }

    void noteUnsafe(String url) {
        synchronized (unsafeSkipped) {
            unsafeSkipped.add(url);
        }
    }

    void resetCounts() {
        done.set(0);
        found.set(0);
        synchronized (unsafeSkipped) {
            unsafeSkipped.clear();
        }
    }

    static String host(String u) {
        try {
            return new URL(u).getHost();
        } catch (MalformedURLException e) {
            return null;
        }
    }

    private static boolean offhostAsset(String u) {
        String p = u.split("\\?", 2)[0].toLowerCase();
        return p.endsWith(".js") || p.endsWith(".mjs") || p.endsWith(".cjs") || p.endsWith(".css");
    }

    void start(String target) {
        if (running) {
            x.log("[*] an active scan is already running");
            return;
        }
        if (target == null || target.isBlank()) {
            x.log("[!] pick a host first (the refresh button fills the list from proxy history)");
            return;
        }
        String base = target.strip().replaceAll("/+$", "");
        if (!base.startsWith("http")) base = "https://" + base;
        stop.set(false);
        running = true;
        done.set(0);
        found.set(0);
        x.ui.setActiveButtons(true);
        final String b = base;
        Thread t = new Thread(() -> {
            try {
                run(b);
            } catch (RuntimeException e) {
                x.log("[!] active scan", e);
            } finally {
                running = false;
                SwingUtilities.invokeLater(() -> x.ui.setActiveButtons(false));
                x.ui.setStatus(null);
            }
        }, "jsinv-active");
        t.setDaemon(true);
        t.start();
    }

    private void run(String base) {
        int[] opts = x.ui.activeOptions();
        int threads = opts[0], depth = opts[1], maxReq = opts[2];
        String host = host(base);
        int scanGen = x.inv.gen;
        boolean followUnsafe = x.ui.followUnsafe();
        synchronized (unsafeSkipped) {
            unsafeSkipped.clear();
        }
        x.log(String.format("[*] active scan %s (threads=%d depth=%d max=%d)", base, threads, depth, maxReq));
        if (!x.fetcher.hasSession(host)) {
            x.log("[!] no session captured for " + host + " - browse it through Burp first or this scan runs UNAUTHENTICATED");
        }

        Set<String> seeds = new LinkedHashSet<>();
        seeds.add(base + "/");
        // Seeds are read inside Burp's filters, which keep nothing: no copy of the history
        // or site map is built, only the URL strings of this host.
        try {
            x.api.proxy().history(item -> {
                try {
                    addSeed(seeds, item.finalRequest().url(), host, followUnsafe);
                } catch (RuntimeException ignored) {
                    // an unreadable history item does not stop the scan
                }
                return false;
            });
            x.api.siteMap().requestResponses(node -> {
                try {
                    addSeed(seeds, node.url(), host, followUnsafe);
                } catch (RuntimeException ignored) {
                    // as above
                }
                return false;
            });
        } catch (RuntimeException e) {
            x.log("[!] active scan seeds", e);
        }
        if (x.ui.manifests()) for (String p : Discover.MANIFEST_PATHS) seeds.add(base + p);
        x.log("[*] " + seeds.size() + " seed URLs");

        LinkedBlockingQueue<Object[]> q = new LinkedBlockingQueue<>();
        for (String s : seeds) q.add(new Object[]{s, 0});
        Set<String> localSeen = new LinkedHashSet<>(seeds);
        Object seenLock = new Object();
        int[] counter = {0};
        // Workers that are mid-fetch and may still enqueue more. Exiting on an empty
        // queue alone collapsed the pool while the first worker waited on the seed.
        int[] inFlight = {0};

        Runnable worker = () -> {
            while (!stop.get()) {
                Object[] job;
                try {
                    job = q.poll(3, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    return;
                }
                if (job == null) {
                    synchronized (seenLock) {
                        if (inFlight[0] == 0 && q.isEmpty()) return;
                    }
                    continue;
                }
                synchronized (seenLock) {
                    if (counter[0] >= maxReq) {
                        stop.set(true);
                        return;
                    }
                    counter[0]++;
                    inFlight[0]++;
                }
                try {
                    String url = (String) job[0];
                    int d = (Integer) job[1];
                    Fetcher.Result res = x.fetcher.fetch(url);
                    if (done.incrementAndGet() % 10 == 0) x.ui.setStatus(null);
                    if (res == null || res.status >= 400 || res.body.isEmpty()) continue;
                    found.incrementAndGet();
                    x.fetcher.rememberSession(res.rr.request());
                    x.analyze(url, res.body, res.mime, res.rr, "active", scanGen);
                    String h = host(url);
                    // A third-party script is analysed, not crawled from.
                    if (d >= depth || h == null || !h.equals(host)) continue;
                    for (String nxt : discover(url, res.body, res.mime)) {
                        String nh = host(nxt);
                        if ((nh == null || !nh.equals(host)) && !offhostAsset(nxt)) continue;
                        if (!followUnsafe && Core.isUnsafeUrl(nxt)) {
                            noteUnsafe(nxt);
                            continue;
                        }
                        synchronized (seenLock) {
                            if (localSeen.contains(nxt) || localSeen.size() > maxReq * 8) continue;
                            localSeen.add(nxt);
                        }
                        q.add(new Object[]{nxt, d + 1});
                    }
                } catch (RuntimeException e) {
                    x.log("[!] active worker", e);
                } finally {
                    synchronized (seenLock) {
                        inFlight[0]--;
                    }
                }
            }
        };
        List<Thread> pool = new ArrayList<>();
        for (int i = 0; i < threads; i++) {
            Thread t = new Thread(worker, "jsinv-active-" + i);
            t.setDaemon(true);
            t.start();
            pool.add(t);
        }
        for (Thread t : pool) {
            try {
                t.join();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        x.log(String.format("[*] active scan done: %d requests, %d usable responses, %d components",
                done.get(), found.get(), x.inv.rows.size()));
        List<String> sample;
        synchronized (unsafeSkipped) {
            sample = new ArrayList<>(unsafeSkipped);
        }
        if (!sample.isEmpty()) {
            x.log("[*] " + sample.size() + " logout/destructive-looking URL(s) not requested (Tools > Active scan "
                    + "follows logout/delete links to include them), e.g.:");
            for (String u : sample.subList(0, Math.min(5, sample.size()))) x.log("      " + (u.length() > 140 ? u.substring(0, 140) : u));
        }
    }

    private void addSeed(Set<String> seeds, String url, String host, boolean followUnsafe) {
        if (url == null || !host.equals(host(url))) return;
        if (!followUnsafe && Core.isUnsafeUrl(url)) {
            noteUnsafe(url);
            return;
        }
        seeds.add(url);
    }

    Set<String> discover(String baseUrl, String body, String mime) {
        Set<String> out = new LinkedHashSet<>();
        try {
            boolean html = mime.contains("html") || baseUrl.replaceAll("/+$", "").endsWith(".html");
            String low = baseUrl.split("\\?", 2)[0].toLowerCase();
            boolean manifest = mime.contains("json") || low.endsWith(".json") || low.endsWith("sw.js") || low.endsWith("service-worker.js");
            // a JSON manifest's keys are names ("742.chunk.js"), not paths: take only its values
            Set<String> raw = new LinkedHashSet<>(manifest && Discover.parsesAsJson(body)
                    ? Set.of() : Discover.extractLinks(body, html));
            if (manifest) raw.addAll(Discover.extractManifestAssets(body));
            if (x.ui.guessChunks()) raw.addAll(Discover.guessWebpackChunks(body, 500));
            // meta-refresh and JS location hops: no HTTP client follows these
            URL base = new URL(baseUrl);
            for (String r : Detect.extractRedirects(body)) {
                try {
                    String target = new URL(base, r).toString();
                    if (target.startsWith("http") && !target.equals(baseUrl)) {
                        x.noteRedirect(baseUrl, "client", target);
                        raw.add(target);
                    }
                } catch (MalformedURLException ignored) {
                    // not a URL
                }
            }
            java.util.regex.Matcher m = Discover.NEXT_BUILDID.matcher(body);
            if (m.find()) {
                raw.add("/_next/static/" + m.group(1) + "/_buildManifest.js");
                raw.add("/_next/static/" + m.group(1) + "/_ssgManifest.js");
            }
            for (String r : raw) {
                r = r == null ? "" : r.strip();
                if (r.isEmpty() || r.startsWith("data:") || r.startsWith("javascript:") || r.startsWith("mailto:")
                        || r.startsWith("#") || r.startsWith("blob:")) continue;
                String absolute;
                try {
                    absolute = new URL(base, r).toString();
                } catch (MalformedURLException e) {
                    continue;
                }
                if (!absolute.startsWith("http")) continue;
                String path = absolute.split("\\?", 2)[0].toLowerCase();
                boolean skip = false;
                for (String s : SKIP) if (path.endsWith(s)) skip = true;
                if (skip) continue;
                if (x.ui.scopeOnly() && !x.api.scope().isInScope(absolute)) continue;
                out.add(absolute);
                if (x.ui.fetchMaps() && (path.endsWith(".js") || path.endsWith(".mjs"))) {
                    out.add(absolute.split("\\?", 2)[0] + ".map");
                }
            }
        } catch (MalformedURLException | RuntimeException e) {
            x.log("[!] discover", e);
        }
        return out;
    }
}
