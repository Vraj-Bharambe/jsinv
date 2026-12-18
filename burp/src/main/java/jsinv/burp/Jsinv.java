package jsinv.burp;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.BurpSuiteEdition;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.scancheck.PassiveScanCheck;
import burp.api.montoya.scanner.scancheck.ScanCheckType;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;

import java.awt.Component;
import java.io.IOException;
import java.net.MalformedURLException;
import java.net.URL;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.swing.JMenuItem;

import jsinv.engine.Core;
import jsinv.engine.Detect;
import jsinv.engine.Finding;
import jsinv.engine.Json;
import jsinv.engine.Report;
import jsinv.engine.RetireDB;
import jsinv.engine.Row;
import jsinv.engine.Rules;
import jsinv.engine.SelfTest;
import jsinv.engine.VulnStore;

/**
 * jsinv for Burp Suite, on the Montoya API.
 *
 * Passive: every script, page, stylesheet and JSON response Burp sees is
 * fingerprinted for the inventory tab. Issues: a passive scan check (Professional),
 * so they go through Burp's scanner, its scheduling and its de-duplication.
 * Import: the same for Proxy history or the Site map. Active (Professional only):
 * re-walks a host with the live session and hunts manifests, service workers,
 * source maps and lazy chunks (GET only, logout and delete links skipped).
 *
 * The proxy handler never analyses anything itself: it checks the response, copies
 * it to a temp file and queues it. Analysis runs on worker threads.
 */
public final class Jsinv implements BurpExtension, HttpHandler, ContextMenuItemsProvider, PassiveScanCheck {
    static final String NAME = "Vulnerable JS Library Scanner";
    static final String[] INTERESTING = {".js", ".mjs", ".cjs", ".map", ".css", ".json", ".html", ".htm"};
    static final String[] SKIP = {".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2",
            ".ttf", ".eot", ".mp4", ".webm", ".pdf", ".zip"};
    private static final int QUEUE = 200, WORKERS = 2;

    MontoyaApi api;
    final Inventory inv = new Inventory();
    final VulnStore store = new VulnStore();
    MainTab ui;
    Fetcher fetcher;
    ActiveScan active;
    Databases dbs;
    private SyncServer sync;
    private final BlockingQueue<Object[]> queue = new ArrayBlockingQueue<>(QUEUE);
    private final AtomicInteger dropped = new AtomicInteger();
    private final List<String[]> redirects = Collections.synchronizedList(new ArrayList<>());
    private final List<String> oversized = Collections.synchronizedList(new ArrayList<>());
    private volatile boolean unloaded, mapScopeHint;
    /** Every long-lived thread, interrupted on unload. */
    private final List<Thread> workers = Collections.synchronizedList(new ArrayList<>());
    /** Community has no scanner issues and active scanning belongs to Professional. */
    boolean community;

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName(NAME);
        community = edition(api) == BurpSuiteEdition.COMMUNITY_EDITION;
        fetcher = new Fetcher(this);
        active = new ActiveScan(this);
        dbs = new Databases(this);
        ui = new MainTab(this);
        for (int i = 0; i < WORKERS; i++) {
            Thread t = thread("jsinv-worker-" + i, this::workLoop);
            workers.add(t);
        }
        api.http().registerHttpHandler(this);
        if (!community) api.scanner().registerPassiveScanCheck(this, ScanCheckType.PER_REQUEST);
        api.userInterface().registerContextMenuItemsProvider(this);
        api.userInterface().registerSuiteTab("JS Components", ui.panel);
        api.extension().registerUnloadingHandler(this::unload);
        if ("1".equals(pref("sync_on"))) setSync(true);
        // Off Burp's thread: the OSV archive takes seconds to read, and a new install downloads both.
        thread("jsinv-db-load", dbs::autoload);

        log(String.format("[*] jsinv %s loaded (Montoya, core %s, %d signatures, %d markers)",
                Rules.CORE_VERSION, Rules.CORE_VERSION, Rules.SIGNATURES.size(), Rules.MARKERS.size()));
        log("    Passive fingerprinting is ON for all proxied traffic.");
        log("    Import > Proxy history analyses what Burp already captured.");
        if (community) {
            log("    Burp Suite Community: issues and active scan need Professional; the inventory works as usual.");
        } else {
            log("    Vulnerable libraries are reported by Burp's passive scanner (Dashboard / Issues).");
            log("    'Active scan' re-walks a host with your live session and hunts");
            log("    manifests, service workers, source maps and lazy chunks (GET only).");
        }
        log("    Tools > Self-test proves this extension detects exactly what the CLI does.");
    }

    static BurpSuiteEdition edition(MontoyaApi api) {
        try {
            return api.burpSuite().version().edition();
        } catch (RuntimeException e) {
            return BurpSuiteEdition.PROFESSIONAL;   // unknown: offer everything, Burp refuses what it lacks
        }
    }

    static Thread thread(String name, Runnable r) {
        Thread t = new Thread(r, name);
        t.setDaemon(true);
        t.start();
        return t;
    }

    String pref(String key) {
        try {
            return api.persistence().preferences().getString(key);
        } catch (RuntimeException e) {
            return null;
        }
    }

    void setPref(String key, String value) {
        try {
            api.persistence().preferences().setString(key, value);
        } catch (RuntimeException ignored) {
            // preferences are a convenience: a failure only means the default next time
        }
    }

    // ------------------------------------------------------------------ logging
    void log(String msg) {
        String line = new SimpleDateFormat("HH:mm:ss").format(new Date()) + "  " + msg;
        try {
            api.logging().logToOutput(line);
        } catch (RuntimeException ignored) {
            // the Log tab below still shows it
        }
        if (ui != null) ui.appendLog(line);
    }

    /** An unexpected failure: shown like any line, with its stack trace in Burp's error log. */
    void log(String msg, Throwable e) {
        log(msg + ": " + e);
        try {
            api.logging().logToError(msg, e);
        } catch (RuntimeException ignored) {
            // the line above is still shown
        }
    }

    void debug(String msg) {
        if (ui != null && ui.debug()) log(msg);
    }

    void noteRedirect(String from, String how, String to) {
        redirects.add(new String[]{from, how, to});
    }

    // ------------------------------------------------------------------ passive capture
    @Override
    public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent request) {
        return RequestToBeSentAction.continueWith(request);
    }

    @Override
    public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived response) {
        // Requests this extension makes come back through every handler too; they
        // are analysed where they are made.
        try {
            if (ui.passive() && !response.toolSource().isFromTool(ToolType.EXTENSIONS)) {
                String url = response.initiatingRequest().url();
                if (!ui.scopeOnly() || api.scope().isInScope(url)) {
                    fetcher.rememberSession(response.initiatingRequest());
                    enqueue(url, HttpRequestResponse.httpRequestResponse(response.initiatingRequest(), response),
                            "passive", false);
                }
            }
        } catch (RuntimeException e) {
            log("[!] passive", e);
        }
        return ResponseReceivedAction.continueWith(response);
    }

    static boolean interesting(String url, String mime) {
        String path = (url == null ? "" : url).split("\\?", 2)[0].toLowerCase();
        for (String s : SKIP) if (path.endsWith(s)) return false;
        for (String s : INTERESTING) if (path.endsWith(s)) return true;
        for (String t : new String[]{"script", "javascript", "html", "json", "css"}) if (mime.contains(t)) return true;
        return false;
    }

    /**
     * Queue a response for analysis: "queued", "seen", "ignored" (not a script,
     * page, stylesheet or JSON) or "no-body". The proxy (wait=false) never blocks:
     * when the queue is full the oldest waiting response is dropped and counted.
     * Imports (wait=true) wait for room in short steps and give up on unload.
     */
    String enqueue(String url, HttpRequestResponse message, String origin, boolean wait) {
        String key = url.split("#", 2)[0];
        try {
            HttpResponse resp = message.response();
            if (resp == null) return "no-body";
            int status = resp.statusCode();
            // Only a real body marks a URL as done: a 304 or a redirect used to hide the file for good.
            if (status < 200 || status >= 300 || resp.body().length() == 0) return "no-body";
            String mime = Fetcher.mime(resp);
            if (!interesting(key, mime)) return "ignored";
            synchronized (inv.lock) {
                if (!inv.seenUrls.add(key)) return "seen";
            }
            Object[] job = {key, mime, message.copyToTempFile(), origin, inv.gen};
            if (wait) {
                while (!queue.offer(job, 250, TimeUnit.MILLISECONDS)) {
                    if (unloaded || Thread.currentThread().isInterrupted()) return "no-body";
                }
            } else {
                while (!queue.offer(job)) {
                    if (queue.poll() != null) dropped.incrementAndGet();
                }
            }
            return "queued";
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return "no-body";
        } catch (RuntimeException e) {
            log("[!] enqueue " + url, e);
            return "no-body";
        }
    }

    private void workLoop() {
        while (!unloaded) {
            try {
                Object[] job = queue.take();
                if ((Integer) job[4] != inv.gen) continue;   // queued before a Clear
                HttpRequestResponse rr = (HttpRequestResponse) job[2];
                analyze((String) job[0], fetcher.bodyText(rr.response()), (String) job[1], rr, (String) job[3], (Integer) job[4]);
            } catch (InterruptedException e) {
                return;
            } catch (RuntimeException | OutOfMemoryError e) {
                log("[!] worker", e);
            }
        }
    }

    /** A thread that unload interrupts; it leaves the list when it ends. */
    private void tracked(String name, Runnable r) {
        synchronized (workers) {   // held until added, so the thread cannot remove itself first
            workers.add(thread(name, () -> {
                try {
                    r.run();
                } finally {
                    workers.remove(Thread.currentThread());
                }
            }));
        }
    }

    void importHistory(boolean history) {
        tracked("jsinv-import", () -> {
            try {
                String label = history ? "proxy history" : "site map";
                boolean scopeOnly = ui.scopeOnly();
                int[] skipped = new int[2];   // out of scope, not a script/page/style/JSON
                ui.setStatus("reading " + label + "...");
                // Burp's filters drop what cannot be analysed before a list is built, so only
                // candidates are held, and they are read one at a time below.
                List<?> items;
                if (history) {
                    items = api.proxy().history(p -> {
                        try {
                            String url = p.finalRequest().url();
                            if (scopeOnly && !api.scope().isInScope(url)) { skipped[0]++; return false; }
                            if (p.response() == null) return false;
                            if (!interesting(url, Fetcher.mime(p.response()))) { skipped[1]++; return false; }
                            return true;
                        } catch (RuntimeException e) {
                            return false;
                        }
                    });
                } else {
                    items = api.siteMap().requestResponses(node -> {
                        try {
                            String url = node.url();
                            if (scopeOnly && !api.scope().isInScope(url)) { skipped[0]++; return false; }
                            return true;
                        } catch (RuntimeException e) {
                            return false;
                        }
                    });
                }
                log("[*] importing " + items.size() + " candidate items from " + label + " ...");
                ui.setStatus("importing " + items.size() + " items...");
                int queued = 0, noResp = 0, dupes = 0, ignored = skipped[1];
                for (int i = 0; i < items.size() && !unloaded; i++) {
                    try {
                        Object it = items.get(i);
                        HttpRequestResponse msg = it instanceof ProxyHttpRequestResponse
                                ? HttpRequestResponse.httpRequestResponse(((ProxyHttpRequestResponse) it).finalRequest(),
                                        ((ProxyHttpRequestResponse) it).response())
                                : (HttpRequestResponse) it;
                        fetcher.rememberSession(msg.request());
                        switch (enqueue(msg.request().url(), msg, "import", true)) {
                            case "queued": queued++; break;
                            case "seen": dupes++; break;
                            case "ignored": ignored++; break;
                            default: noResp++;
                        }
                    } catch (RuntimeException ignoredItem) {
                        // one unreadable item does not stop the import
                    }
                }
                if (unloaded) return;
                int scope = skipped[0];
                log(String.format("[*] import: %d queued, %d already analysed, %d out of scope, %d not "
                        + "scripts/pages/styles/JSON, %d without a usable response (none, 304, redirect or error)",
                        queued, dupes, scope, ignored, noResp));
                if (queued == 0) {
                    if (scope > 0) log("[!] everything was discarded by the scope filter. Untick 'In-scope only', or set Target > Scope.");
                    else if (items.isEmpty() && ignored == 0) log("[!] " + label + " has nothing usable in this Burp session - browse the target through this Burp first.");
                    else if (dupes > 0) log("[*] nothing new; these were already analysed. Press Clear first to re-analyse.");
                    else log("[!] nothing usable: no stored script, page, stylesheet or JSON responses.");
                }
                ui.refreshHosts();
                ui.setStatus(null);
            } catch (RuntimeException e) {
                log("[!] import failed", e);
            }
        });
    }

    // ------------------------------------------------------------------ analysis
    void analyze(String url, String body, String mime, HttpRequestResponse rr, String origin, int gen) {
        if (body == null || body.isEmpty() || !interesting(url, mime) || gen != inv.gen) return;
        if (body.length() > Core.DEFAULT_SCAN_LIMIT) {
            oversized.add(url);
            log(String.format("[!] %s is %d B: only the first %d B were scanned",
                    url.length() > 90 ? url.substring(0, 90) : url, body.length(), Core.DEFAULT_SCAN_LIMIT));
        }
        String path = url.split("\\?", 2)[0];
        boolean isMap = isMap(path, body);
        List<Finding> findings = detectAll(url, body, mime);
        if (ui.debug()) {
            Set<String> names = new TreeSet<>();
            for (Finding f : findings) names.add(f.component + " " + f.version);
            List<String> first = new ArrayList<>(names).subList(0, Math.min(8, names.size()));
            log(String.format("[d] %s | %s | %d B | %d findings: %s", url.length() > 100 ? url.substring(0, 100) : url,
                    mime.strip(), body.length(), findings.size(), first.isEmpty() ? "-" : String.join(", ", first)));
        }
        record(findings, rr, origin, gen);
        inv.markAnalysed(url);
        fetchMap(url, path, body, isMap, origin, gen);
    }

    private static boolean isMap(String path, String body) {
        String head = body.stripLeading();
        return path.endsWith(".map") || head.substring(0, Math.min(14, head.length())).startsWith("{\"version\":3");
    }

    /** Every finding in one response: the shared core of the workers and the passive scan check. */
    List<Finding> detectAll(String url, String body, String mime) {
        List<Finding> findings = new ArrayList<>(Detect.detectPath(url));
        String path = url.split("\\?", 2)[0];
        RetireDB retire = store.retire();
        if (isMap(path, body)) {
            Detect.MapResult mr = Detect.detectSourcemap(body, url);
            findings.addAll(mr.findings);
            for (String[] src : mr.sources) {
                String label = url + " -> " + src[0];
                findings.addAll(Detect.detect(src[1], label, false));
                if (retire != null) findings.addAll(retire.scan(label, src[1]));
            }
        } else {
            findings.addAll(Detect.detect(body, url, true));
            if (retire != null) findings.addAll(retire.scan(url, body));
            if (mime.contains("html") || path.endsWith(".html") || path.endsWith("/")) {
                findings.addAll(Detect.detectHtmlExtras(body, url));
            }
        }
        return findings;
    }

    /** Passive capture also fetches the bundle's source map, from in-scope hosts only. */
    private void fetchMap(String url, String path, String body, boolean isMap, String origin, int gen) {
        if ((origin.equals("passive") || origin.equals("import")) && ui.fetchMaps() && !isMap
                && (path.endsWith(".js") || path.endsWith(".mjs"))) {
            String target;
            String declared = Detect.sourcemapUrl(body);
            try {
                target = declared != null ? new URL(new URL(url), declared).toString() : path + ".map";
            } catch (MalformedURLException e) {
                target = null;
            }
            if (target != null && !api.scope().isInScope(target)) {
                if (!mapScopeHint) {
                    mapScopeHint = true;
                    log("[*] .map files are fetched only from hosts in Burp's Target > Scope. Add the target to scope to fetch them.");
                }
                target = null;
            }
            if (target != null) {
                synchronized (inv.lock) {
                    if (!inv.seenUrls.add(target)) target = null;
                }
            }
            if (target != null) {
                Fetcher.Result res = fetcher.fetch(target);
                if (res != null && res.status == 200 && res.body.strip().startsWith("{")) {
                    log("[+] sourcemap: " + target);
                    analyze(target, res.body, "json", res.rr, origin, gen);
                }
            }
        }
    }

    void record(List<Finding> findings, Object rr, String origin, int gen) {
        if (findings.isEmpty()) return;
        inv.record(findings, rr, origin, gen, store);
        ui.refreshLater();
    }

    void rescoreAll(String label) {
        int n = 0;
        synchronized (inv.lock) {
            for (Row r : inv.rows) {
                if (r.version.isEmpty()) continue;
                r.vulns = store.vulnsFor(r.component, r.version);
                r.touch();
                if (!r.vulns.isEmpty()) n++;
            }
        }
        log(String.format("[*] %s: re-scored %d components, %d have advisories", label, inv.rows.size(), n));
        ui.refreshLater();
    }

    // ------------------------------------------------------------------ issues
    private static String h(Object value) {
        String v = value == null ? "" : value.toString();
        return v.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
    }

    private static AuditIssueSeverity burpSeverity(String sev) {
        switch (sev) {
            case "critical":
            case "high": return AuditIssueSeverity.HIGH;   // Burp has no Critical tier
            case "medium": return AuditIssueSeverity.MEDIUM;
            case "info": return AuditIssueSeverity.INFORMATION;
            default: return AuditIssueSeverity.LOW;
        }
    }

    // ------------------------------------------------------------------ passive scan check
    @Override
    public String checkName() {
        return "Vulnerable JavaScript library";
    }

    /**
     * Burp's scanner hands over each response it audits; the issues for vulnerable
     * components in it come back as the result. A response the workers already
     * analysed is answered from the inventory; any other is analysed here.
     */
    @Override
    public AuditResult doCheck(HttpRequestResponse rr) {
        List<AuditIssue> issues = new ArrayList<>();
        try {
            if (!autoIssues() || rr == null || rr.response() == null) return AuditResult.auditResult(issues);
            String url = rr.request().url().split("#", 2)[0];
            HttpResponse resp = rr.response();
            String mime = Fetcher.mime(resp);
            if (resp.statusCode() < 200 || resp.statusCode() >= 300 || !interesting(url, mime)) return AuditResult.auditResult(issues);
            if (!inv.isAnalysed(url)) {
                int gen = inv.gen;
                String body = fetcher.bodyText(resp);
                if (body == null || body.isEmpty()) return AuditResult.auditResult(issues);
                synchronized (inv.lock) {
                    inv.seenUrls.add(url);
                }
                record(detectAll(url, body, mime), rr, "passive", gen);
                inv.markAnalysed(url);
            }
            for (Row r : inv.vulnerableAt(url)) issues.add(buildIssue(r, rr));
        } catch (RuntimeException e) {
            log("[!] passive scan check", e);
        }
        return AuditResult.auditResult(issues);
    }

    @Override
    public ConsolidationAction consolidateIssues(AuditIssue existing, AuditIssue fresh) {
        return existing.name().equals(fresh.name()) && existing.baseUrl().equals(fresh.baseUrl())
                ? ConsolidationAction.KEEP_EXISTING : ConsolidationAction.KEEP_BOTH;
    }

    boolean autoIssues() {
        return !community && ui.autoIssues();
    }

    /** Export > Send to Burp Issues: an explicit, one-off copy of what the table holds. */
    void raiseIssue(Row r, Object rrObj) {
        HttpRequestResponse rr = (HttpRequestResponse) (rrObj != null ? rrObj : r.reqResp);
        if (rr == null || !inv.claimIssue(r)) return;
        try {
            api.siteMap().add(buildIssue(r, rr));
            log("[!] issue raised: " + r.component + " " + r.version);
        } catch (RuntimeException e) {
            inv.releaseIssue(r);
            log("[!] addScanIssue", e);
        }
    }

    AuditIssue buildIssue(Row r, HttpRequestResponse rr) {
        List<Map<String, Object>> vulns;
        List<Map<String, Object>> locations;
        String confidence, methods;
        synchronized (inv.lock) {
            vulns = new ArrayList<>(r.vulns);
            locations = new ArrayList<>(r.locations.subList(0, Math.min(5, r.locations.size())));
            confidence = r.confidence;
            methods = String.join(", ", r.methods);
        }
        {
            String top = Core.maxSeverity(vulns);
            StringBuilder d = new StringBuilder();
            d.append("<p>Detected <b>").append(h(r.component)).append(' ').append(h(r.version)).append("</b> (confidence: ")
                    .append(h(confidence)).append(", detected via: ").append(h(methods)).append(").</p><ul>");
            TreeSet<String> fixes = new TreeSet<>(Core::compareVersions);
            for (Map<String, Object> v : vulns) {
                String id = Json.truthy(v.get("cve")) ? Json.str(v.get("cve")) : Json.truthy(v.get("id")) ? Json.str(v.get("id")) : "no CVE";
                d.append("<li><b>").append(h(Core.severityLabel(v.get("severity")))).append("</b> ").append(h(id))
                        .append(" &ndash; ").append(h(v.get("summary")));
                if (Json.truthy(v.get("below"))) {
                    d.append(" (fixed in ").append(h(v.get("below"))).append(')');
                    fixes.add(Json.str(v.get("below")));
                }
                if (Json.truthy(v.get("source"))) d.append(" [source: ").append(h(v.get("source"))).append(']');
                d.append("</li>");
            }
            d.append("</ul><p>Evidence:</p><ul>");
            for (Map<String, Object> loc : locations) {
                d.append("<li><code>").append(h(Core.shortLocation(loc, true))).append("</code> &ndash; ")
                        .append(h(loc.get("method"))).append("</li>");
            }
            d.append("</ul>");
            String remediation = fixes.isEmpty() ? "No fixed version is published; consider replacing this component."
                    : "Upgrade " + h(r.component) + " to " + h(fixes.last()) + " or later.";
            return AuditIssue.auditIssue(
                    "Vulnerable JavaScript library: " + r.component + " " + r.version + " [" + Core.severityLabel(top) + "]",
                    d.toString(), remediation, rr.request().url(), burpSeverity(top),
                    "high".equals(confidence) ? AuditIssueConfidence.FIRM : AuditIssueConfidence.TENTATIVE,
                    "A client-side library with publicly known vulnerabilities is loaded by the application. Version "
                            + "identification is based on content signatures, license banners, embedded package metadata, "
                            + "runtime version registries or source map contents.",
                    "Upgrade the component to a fixed release. Where the project is unmaintained and no fixed release "
                            + "exists, plan replacement.",
                    burpSeverity(top), rr);
        }
    }

    void pushIssues() {
        List<Row> rows = sortedRows();
        HttpRequestResponse anchor = null;
        for (Row r : rows) {
            if (r.reqResp != null) {
                anchor = (HttpRequestResponse) r.reqResp;
                break;
            }
        }
        if (anchor == null) {
            log("[!] nothing to send yet");
            return;
        }
        try {
            StringBuilder d = new StringBuilder("<p>" + rows.size() + " components identified.</p><table><tr><th>Component</th>"
                    + "<th>Version</th><th>Confidence</th><th>Detected via</th><th>Location</th></tr>");
            for (Row r : rows) {
                d.append("<tr><td>").append(h(r.component)).append("</td><td>").append(h(r.version.isEmpty() ? "-" : r.version))
                        .append("</td><td>").append(h(r.confidence)).append("</td><td>").append(h(String.join(", ", r.methods)))
                        .append("</td><td>").append(h(Core.shortLocation(r.locations.get(0), true))).append("</td></tr>");
            }
            d.append("</table>");
            api.siteMap().add(AuditIssue.auditIssue("Client-side component inventory", d.toString(), null,
                    anchor.request().url(), AuditIssueSeverity.INFORMATION, AuditIssueConfidence.CERTAIN,
                    "Inventory of JavaScript libraries and frameworks identified in responses from this host, with the "
                            + "evidence used for each.",
                    "Maintain an inventory of third-party client-side components and track it against published advisories.",
                    AuditIssueSeverity.INFORMATION, anchor));
            int n = 0;
            for (Row r : rows) {
                if (!r.vulns.isEmpty()) {
                    raiseIssue(r, r.reqResp);
                    n++;
                }
            }
            log("[*] inventory issue raised (" + rows.size() + " components, " + n + " vulnerable)");
        } catch (RuntimeException e) {
            log("[!] push issues", e);
        }
    }

    // ------------------------------------------------------------------ context menu
    @Override
    public List<Component> provideMenuItems(ContextMenuEvent event) {
        List<HttpRequestResponse> selected = new ArrayList<>(event.selectedRequestResponses());
        if (selected.isEmpty() && event.messageEditorRequestResponse().isPresent()) {
            selected.add(event.messageEditorRequestResponse().get().requestResponse());
        }
        if (selected.isEmpty()) return List.of();
        JMenuItem scan = new JMenuItem("Scan selected for JS components");
        scan.addActionListener(e -> thread("jsinv-selected", () -> scanSelected(selected)));
        JMenuItem act = new JMenuItem("Active scan this host for JS components");
        act.addActionListener(e -> {
            HttpRequestResponse first = selected.get(0);
            String base = first.httpService().secure() ? "https://" : "http://";
            int port = first.httpService().port();
            base += first.httpService().host() + (port == 80 || port == 443 ? "" : ":" + port);
            fetcher.rememberSession(first.request());
            ui.selectHost(base);
            active.start(base);
        });
        return community ? List.of(scan) : List.of(scan, act);
    }

    private void scanSelected(List<HttpRequestResponse> selected) {
        int n = 0, seen = 0, ignored = 0;
        for (HttpRequestResponse msg : selected) {
            if (msg.response() == null) continue;
            fetcher.rememberSession(msg.request());
            switch (enqueue(msg.request().url(), msg, "manual", true)) {
                case "queued": n++; break;
                case "seen": seen++; break;
                case "ignored": ignored++; break;
                default: break;
            }
        }
        log("[*] queued " + n + " selected response(s)"
                + (seen > 0 ? ", " + seen + " already analysed (Clear results to analyse again)" : "")
                + (ignored > 0 ? ", " + ignored + " skipped (not a script, page, stylesheet or JSON)" : ""));
    }

    // ------------------------------------------------------------------ browser sync
    Map<String, Object> syncPayload() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("tool", "jsinv-burp");
        m.put("core", Rules.CORE_VERSION);
        m.put("generated", new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss").format(new Date()));
        synchronized (inv.lock) {
            m.put("rows", Json.parse(Json.write(Report.rowsToJson(inv.scopedRows()))));
        }
        m.put("scope", burpScope());
        return m;
    }

    /** Target > Scope as Burp exports it, for the browser's In-scope only; null if unreadable. */
    Object burpScope() {
        try {
            Object cfg = Json.parse(api.burpSuite().exportProjectOptionsAsJson("target.scope"));
            return Json.obj(Json.obj(cfg).get("target")).get("scope");
        } catch (RuntimeException e) {
            return null;
        }
    }

    synchronized void setSync(boolean on) {
        if (sync != null) {
            sync.stop();
            sync = null;
        }
        if (on) {
            String token = pref("sync_token");
            if (token == null || token.isEmpty()) token = SyncServer.newToken();
            setPref("sync_token", token);
            try {
                sync = new SyncServer(token, this::syncPayload, SyncServer.PORT).start();
                log("[*] browser sync on: 127.0.0.1:" + SyncServer.PORT + " (Tools > Copy browser pairing code, paste it in the extension settings)");
            } catch (IOException e) {
                log("[!] browser sync could not listen on 127.0.0.1:" + SyncServer.PORT, e);
                on = false;
            }
        } else {
            log("[*] browser sync off");
        }
        setPref("sync_on", on ? "1" : "0");
        ui.setSyncChecked(on);
        ui.setStatus(null);
    }

    synchronized String pairingCode() {
        if (sync == null) setSync(true);
        return sync == null ? null : sync.pairingCode();
    }

    boolean syncOn() {
        return sync != null;
    }

    // ------------------------------------------------------------------ export and tools
    List<Row> sortedRows() {
        List<Row> rows = inv.scopedSnapshot();
        rows.sort(Report.ORDER);
        return rows;
    }

    String exportName(String ext) {
        Map<String, Integer> hosts = new TreeMap<>();
        for (Row r : inv.scopedSnapshot()) {
            if (r.locations.isEmpty()) continue;
            java.util.regex.Matcher m = java.util.regex.Pattern.compile("https?://([^/:?#]+)").matcher(Json.str(r.locations.get(0).get("file")));
            if (m.lookingAt()) hosts.merge(m.group(1), 1, Integer::sum);
        }
        String host = hosts.isEmpty() ? "burp" : Collections.max(hosts.entrySet(), Map.Entry.comparingByValue()).getKey();
        return "jsinv-" + host.replaceAll("[^\\w.-]", "_") + "-" + new SimpleDateFormat("yyyyMMdd-HHmm").format(new Date()) + "." + ext;
    }

    String markdown(List<Row> rows) {
        List<String[]> meta = new ArrayList<>();
        meta.add(new String[]{"Source", "Burp Suite extension (Montoya)"});
        meta.add(new String[]{"Generated", new SimpleDateFormat("yyyy-MM-dd HH:mm:ss").format(new Date())});
        meta.add(new String[]{"Responses analysed", String.valueOf(inv.seenUrls.size())});
        meta.add(new String[]{"Active requests sent", String.valueOf(active.done.get())});
        meta.add(new String[]{"Vulnerability data", Report.describeDatabases(store)});
        if (inv.scope != null) meta.add(new String[]{"Scope", "Burp Target > Scope only"});
        return Report.renderMarkdown(rows, meta);
    }

    void selfTest() {
        thread("jsinv-selftest", () -> {
            log("--- detection self-test (same suite as jsinv.py --selftest) ---");
            SelfTest t = SelfTest.run();
            for (String line : t.lines) log("  " + line);
            if (t.failed > 0) log("=> " + t.failed + " REGRESSIONS - this extension will under-report.");
            else log("=> all " + t.passed + " checks pass; detection matches the CLI exactly.");
        });
    }

    void diagnostics() {
        thread("jsinv-diagnostics", () -> {
            try {
                log("--- diagnostics ---");
                // Counted inside Burp's filters, which keep nothing: no copy of either list is built.
                int[] c = new int[5];   // history, in scope, with a response, JS-like, site map
                List<String> sample = new ArrayList<>();
                api.proxy().history(p -> {
                    c[0]++;
                    try {
                        String url = p.finalRequest().url();
                        if (api.scope().isInScope(url)) c[1]++;
                        if (p.response() != null) {
                            c[2]++;
                            String mime = Fetcher.mime(p.response());
                            if (interesting(url, mime)) {
                                c[3]++;
                                if (sample.size() < 5) sample.add(url.substring(0, Math.min(100, url.length())) + " [" + mime.strip() + "]");
                            }
                        }
                    } catch (RuntimeException ignored) {
                        // count what can be read
                    }
                    return false;
                });
                api.siteMap().requestResponses(node -> {
                    c[4]++;
                    return false;
                });
                int inScope = c[1], withResp = c[2], jsLike = c[3];
                log("proxy history items : " + c[0]);
                log("site map items      : " + c[4]);
                log("in Burp scope       : " + inScope);
                log("with a response     : " + withResp);
                log("JS/HTML/CSS/JSON    : " + jsLike);
                log("already analysed    : " + inv.seenUrls.size() + " urls");
                log("components found    : " + inv.rows.size());
                log("analysis queue      : " + queue.size() + " waiting, " + dropped.get() + " dropped while full");
                log("core engine         : " + Rules.CORE_VERSION + ", " + Rules.SIGNATURES.size() + " signatures, "
                        + Rules.MARKERS.size() + " markers (Java)");
                log("redirect hops seen  : " + redirects.size());
                synchronized (redirects) {
                    for (String[] r : redirects.subList(0, Math.min(8, redirects.size()))) {
                        log(String.format("  %-6s %s -> %s", r[1], cut(r[0], 70), cut(r[2], 70)));
                    }
                }
                log("vulnerability DBs   : " + (store.size() > 0 ? String.join(", ", store.labels())
                        : "NONE LOADED - no severities will be shown"));
                Map<String, Integer> sev = new LinkedHashMap<>();
                synchronized (inv.lock) {
                    for (Row r : inv.rows) if (!r.vulns.isEmpty()) sev.merge(Core.severityLabel(r.maxSeverity()), 1, Integer::sum);
                }
                List<String> parts = new ArrayList<>();
                for (String k : new String[]{"Critical", "High", "Medium", "Low"}) if (sev.containsKey(k)) parts.add(k + "=" + sev.get(k));
                if (!parts.isEmpty()) log("by severity         : " + String.join(", ", parts));
                log("scope filter        : " + (ui.scopeOnly() ? "ON" : "off"));
                if (!oversized.isEmpty()) log("cut at scan limit   : " + oversized.size() + " file(s)");
                for (String s : sample) log("  sample: " + s);
                if (c[0] == 0) log("=> PROBLEM: proxy history is empty. Browse the target through this Burp instance first.");
                else if (inScope == 0 && ui.scopeOnly()) log("=> PROBLEM: nothing is in Burp's scope and the scope filter is ON. Untick 'In-scope only'.");
                else if (jsLike == 0) log("=> PROBLEM: no JS/HTML responses in history.");
                else log("=> history looks usable - use Import > Proxy history.");
                log("--- end ---");
            } catch (RuntimeException e) {
                log("[!] diagnostics", e);
            }
        });
    }

    private static String cut(String s, int n) {
        return s.length() > n ? s.substring(0, n) : s;
    }

    void clear() {
        if (active.running) {
            active.stop.set(true);
            log("[*] stopping the active scan");
        }
        queue.clear();
        inv.clear();
        redirects.clear();
        oversized.clear();
        active.resetCounts();
        ui.refreshLater();
        log("[*] cleared");
    }

    private void unload() {
        unloaded = true;
        active.stop.set(true);
        dbs.stop();
        synchronized (workers) {
            for (Thread t : workers) t.interrupt();
        }
        if (sync != null) sync.stop();
        sync = null;
    }

    Set<String> hostsFromHistory() {
        Set<String> hosts = new LinkedHashSet<>();
        try {
            // The filter sees each item once and keeps none, so no copy of the history is built.
            // Re-adding moves a host to the end: the set ends in most-recently-seen order.
            api.proxy().history(p -> {
                try {
                    var svc = p.httpService();
                    String h = (svc.secure() ? "https://" : "http://") + svc.host()
                            + (svc.port() == 80 || svc.port() == 443 ? "" : ":" + svc.port());
                    hosts.remove(h);
                    hosts.add(h);
                } catch (RuntimeException ignored) {
                    // skip an unreadable item
                }
                return false;
            });
        } catch (RuntimeException e) {
            log("[!] host refresh", e);
        }
        return hosts;
    }

    int dropped() {
        return dropped.get();
    }
}
