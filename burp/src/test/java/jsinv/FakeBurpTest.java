package jsinv;

import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetSocketAddress;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import javax.swing.SwingUtilities;

import com.sun.net.httpserver.HttpServer;

import burp.api.montoya.core.BurpSuiteEdition;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.responses.HttpResponse;

/**
 * Runs the real extension against FakeBurp: passive capture, filtering, issues,
 * re-scoring, scope, the active scan's logout guard, sync and unload.
 *
 *   gradle fakeBurpTest     (headless; no Burp, no display)
 */
public final class FakeBurpTest {
    private static int passed, failed;

    private static void check(String name, boolean ok) {
        System.out.println((ok ? "  ok    " : "  FAIL  ") + name);
        if (ok) passed++;
        else failed++;
    }

    private static boolean waitFor(BooleanSupplier cond) throws InterruptedException {
        for (int i = 0; i < 100; i++) {
            if (cond.getAsBoolean()) return true;
            Thread.sleep(50);
        }
        return cond.getAsBoolean();
    }

    private static boolean logged(FakeBurp burp, String text) {
        return new ArrayList<>(burp.log).stream().anyMatch(l -> l.contains(text));
    }

    private static boolean has(jsinv.burp.Probe p, String comp, String ver) {
        return p.components().contains(comp + " " + ver);
    }

    public static void main(String[] args) throws Exception {
        FakeBurp burp = new FakeBurp();
        burp.prefs.put("auto_db", "0");          // no downloads from a test
        File home = Files.createTempDirectory("jsinv-home").toFile();
        System.setProperty("user.home", home.getAbsolutePath());
        jsinv.burp.Jsinv ext = new jsinv.burp.Jsinv();
        ext.initialize(burp.api());
        jsinv.burp.Probe probe = new jsinv.burp.Probe(ext);

        check("registers a handler, a passive scan check, a tab, a context menu and an unload handler",
                burp.handler != null && burp.passiveCheck != null && burp.tab != null && burp.menus != null && burp.unloading != null);

        // offline, with downloads off, the retire.js copy inside the jar still loads
        check("the bundled retire.js DB loads with no download",
                waitFor(() -> probe.hasDb("retire") && new ArrayList<>(burp.log).stream().anyMatch(l -> l.contains("bundled with this release"))));
        check("the bundled OSV snapshot loads with no download",
                waitFor(() -> probe.hasDb("osv") && new ArrayList<>(burp.log).stream().anyMatch(l -> l.contains("snapshot bundled"))));
        probe.dropDb("retire");             // the checks below start from an empty store
        probe.dropDb("osv");

        // passive: a vulnerable jQuery arrives through the proxy
        burp.handler.handleHttpResponseReceived(FakeBurp.received("https://app.test/js/jquery.min.js",
                FakeBurp.response(200, "script", "/*! jQuery v1.12.4 | (c) jQuery Foundation */ var x=1;", Map.of()),
                ToolType.PROXY));
        check("passive capture finds jQuery 1.12.4", waitFor(() -> has(probe, "jQuery", "1.12.4")));

        // an image is dropped before it is decoded or queued
        burp.handler.handleHttpResponseReceived(FakeBurp.received("https://app.test/img/logo.png",
                FakeBurp.response(200, "png", "\u0089PNG....", Map.of()), ToolType.PROXY));
        check("images are not analysed", !probe.seen("https://app.test/img/logo.png"));

        // the extension's own traffic is not counted twice
        burp.handler.handleHttpResponseReceived(FakeBurp.received("https://app.test/js/own.js",
                FakeBurp.response(200, "script", "/*! Backbone.js 1.1.0 */ Backbone.VERSION=\"1.1.0\";", Map.of()),
                ToolType.EXTENSIONS));
        Thread.sleep(300);
        check("responses from extensions are skipped", !has(probe, "Backbone.js", "1.1.0"));

        // Scanner and Intruder traffic is left to the passive scan check
        burp.handler.handleHttpResponseReceived(FakeBurp.received("https://app.test/js/fuzz.js?q=1",
                FakeBurp.response(200, "script", "/*! Backbone.js 1.1.0 */", Map.of()), ToolType.INTRUDER));
        Thread.sleep(300);
        check("Intruder responses are not queued", !probe.seen("https://app.test/js/fuzz.js?q=1"));

        // a page-chosen name must never be drawn as HTML: Swing would fetch its <img> outside Burp
        String hostile = "<html><img src=http://evil.test/p.png>";
        check("the table draws a hostile component name as plain text", !probe.rendersHtml(hostile));

        // a 304 does not mark the URL as done
        burp.handler.handleHttpResponseReceived(FakeBurp.received("https://app.test/js/later.js",
                FakeBurp.response(304, "script", "", Map.of()), ToolType.PROXY));
        check("a 304 leaves the URL open for the real file", !probe.seen("https://app.test/js/later.js"));

        // a second copy at a URL carrying markup: it must reach the issue escaped
        burp.handler.handleHttpResponseReceived(FakeBurp.received("https://app.test/js/jq.js?x=<script>alert(1)</script>",
                FakeBurp.response(200, "script", "/*! jQuery v1.12.4 */", Map.of()), ToolType.PROXY));
        waitFor(() -> probe.seen("https://app.test/js/jq.js?x=<script>alert(1)</script>"));
        Thread.sleep(200);

        // a database load re-scores what was found and raises a Burp issue
        File osv = new File(home, "osv.json");
        Files.writeString(osv.toPath(), "{\"id\":\"GHSA-gxr4-xjj5-5px2\",\"aliases\":[\"CVE-2020-11022\"],"
                + "\"summary\":\"XSS in jQuery htmlPrefilter\",\"database_specific\":{\"severity\":\"MODERATE\"},"
                + "\"affected\":[{\"package\":{\"name\":\"jquery\",\"ecosystem\":\"npm\"},\"ranges\":[{\"type\":\"SEMVER\","
                + "\"events\":[{\"introduced\":\"1.2\"},{\"fixed\":\"3.5.0\"}]}]}]}", StandardCharsets.UTF_8);
        probe.loadDb("osv", osv.getPath());
        check("loading OSV re-scores jQuery as Medium", waitFor(() -> "medium".equals(probe.severity("jQuery", "1.12.4"))));
        probe.rescore();
        Thread.sleep(200);
        check("nothing is written to the site map behind the scanner's back", burp.issues.isEmpty());
        HttpRequestResponse jq = FakeBurp.rr(FakeBurp.request("https://app.test/js/jquery.min.js", List.of()),
                FakeBurp.response(200, "script", "/*! jQuery v1.12.4 | (c) jQuery Foundation */ var x=1;", Map.of()));
        var found = burp.passiveCheck.doCheck(jq).auditIssues();
        check("the passive scan check reports jQuery 1.12.4 as Medium", found.size() == 1
                && found.get(0).name().contains("jQuery 1.12.4 [Medium]"));
        check("Burp keeps one copy of a repeated issue",
                burp.passiveCheck.consolidateIssues(found.get(0), burp.passiveCheck.doCheck(jq).auditIssues().get(0))
                        == ConsolidationAction.KEEP_EXISTING);
        String detailHtml = found.get(0).detail();
        check("issue detail escapes markup from the target", detailHtml.contains("&lt;script&gt;") && !detailHtml.contains("<script"));
        HttpRequestResponse fresh = FakeBurp.rr(FakeBurp.request("https://app.test/old/jquery.js", List.of()),
                FakeBurp.response(200, "script", "/*! jQuery v1.12.4 */", Map.of()));
        check("the scan check analyses a response the proxy never saw", burp.passiveCheck.doCheck(fresh).auditIssues().size() == 1
                && probe.seen("https://app.test/old/jquery.js"));
        HttpRequestResponse png = FakeBurp.rr(FakeBurp.request("https://app.test/a.png", List.of()),
                FakeBurp.response(200, "png", "x", Map.of()));
        check("the scan check ignores images", burp.passiveCheck.doCheck(png).auditIssues().isEmpty());

        // the Evidence pane is Burp's own editor
        SwingUtilities.invokeAndWait(() -> probe.showDetail("jQuery", "1.12.4"));
        check("the Evidence editor shows the advisory", burp.editorText.contains("CVE-2020-11022"));

        // import reads only candidates from proxy history
        burp.history.add(FakeBurp.rr(FakeBurp.request("https://app.test/vendor/moment.js", List.of()),
                FakeBurp.response(200, "script", "//! moment.js\n//! version : 2.18.1\n", Map.of())));
        burp.history.add(FakeBurp.rr(FakeBurp.request("https://app.test/pic.png", List.of()),
                FakeBurp.response(200, "png", "x", Map.of())));
        probe.importHistory();
        check("Import > Proxy history analyses a stored script", waitFor(() -> probe.seen("https://app.test/vendor/moment.js")));
        check("import skips images before reading them", !probe.seen("https://app.test/pic.png")
                && waitFor(() -> new ArrayList<>(burp.log).stream().anyMatch(l -> l.contains(", 1 queued,"))));

        // a full queue drops the oldest response, and a later import still analyses it
        CountDownLatch busy = new CountDownLatch(2), release = new CountDownLatch(1);
        for (int i = 0; i < 2; i++) {
            HttpResponse plain = FakeBurp.response(200, "script", "var x;", Map.of());
            HttpResponse slow = FakeBurp.proxy(HttpResponse.class, (p, m, a) -> {
                if (Thread.currentThread().getName().startsWith("jsinv-worker")) {
                    busy.countDown();
                    release.await();
                }
                return m.invoke(plain, a);
            });
            burp.handler.handleHttpResponseReceived(FakeBurp.received("https://app.test/slow" + i + ".js", slow, ToolType.PROXY));
        }
        boolean stuck = busy.await(5, TimeUnit.SECONDS);
        HttpResponse backbone = FakeBurp.response(200, "script", "/*! Backbone.js 1.1.0 */", Map.of());
        for (int i = 0; i < 201; i++) {     // one more than the queue holds
            burp.handler.handleHttpResponseReceived(FakeBurp.received("https://app.test/q/" + i + ".js",
                    i == 0 ? backbone : FakeBurp.response(200, "script", "var x;", Map.of()), ToolType.PROXY));
        }
        check("a response dropped from the full queue is not marked as seen", stuck
                && !probe.seen("https://app.test/q/0.js") && probe.seen("https://app.test/q/1.js"));
        release.countDown();
        burp.history.add(FakeBurp.rr(FakeBurp.request("https://app.test/q/0.js", List.of()), backbone));
        probe.importHistory();
        check("a later import analyses the dropped response", waitFor(() -> has(probe, "Backbone.js", "1.1.0")));

        // In-scope only hides rows outside Burp's scope, and they come back
        burp.scope = u -> !u.contains("app.test");
        probe.setScopeOnly(true);
        check("In-scope only hides out-of-scope rows", waitFor(() -> probe.scopedCount() == 0) && probe.totalCount() >= 1);
        burp.scope = u -> true;
        probe.setScopeOnly(false);
        check("rows return when In-scope only is off", waitFor(() -> probe.scopedCount() >= 1));

        // active scan: follows a script, never a logout link or a redirect into logout
        burp.page("https://shop.test/", 200, "html",
                "<html><script src=/static/app.js></script><a href=\"/account/logout\">Sign out</a>"
                        + "<a href=\"/go\">Go</a></html>", null);
        burp.page("https://shop.test/static/app.js", 200, "script", "/*! lodash 4.17.15 */ var _={};_.VERSION=\"4.17.15\";", null);
        burp.page("https://shop.test/go", 302, "html", "", "https://shop.test/users/sign_out.json");
        burp.page("https://shop.test/account/logout", 200, "html", "logged out", null);
        probe.activeScan("https://shop.test");
        check("active scan finishes", waitFor(() -> !probe.activeRunning()));
        check("active scan finds Lodash 4.17.15 in a linked script", has(probe, "Lodash", "4.17.15"));
        check("logout link is never requested", !burp.requested.contains("https://shop.test/account/logout"));
        check("redirect into sign_out.json is not followed", burp.requested.contains("https://shop.test/go")
                && !burp.requested.contains("https://shop.test/users/sign_out.json"));

        // context menu
        HttpRequestResponse sel = FakeBurp.rr(FakeBurp.request("https://app.test/x.js", List.of()),
                FakeBurp.response(200, "script", "/*! Vue.js v2.6.14 */", Map.of()));
        var items = burp.menus.provideMenuItems(FakeBurp.menuEvent(List.of(sel)));
        check("context menu offers scan and active scan", items.size() == 2);

        // browser sync: token-gated, loopback, read-only
        String code = probe.pairingCode();
        String token = code.substring(code.indexOf('#') + 1);
        HttpURLConnection c = (HttpURLConnection) new URL("http://127.0.0.1:27850/v1/findings").openConnection();
        c.setRequestProperty("X-Jsinv-Token", token);
        String body = new String(c.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        check("sync serves the findings to a paired browser", c.getResponseCode() == 200 && body.contains("CVE-2020-11022"));
        check("sync carries Burp's Target > Scope for the browser", body.contains("\"scope\":{")
                && body.contains("\"prefix\":\"https://app.test/\""));
        HttpURLConnection bad = (HttpURLConnection) new URL("http://127.0.0.1:27850/v1/findings").openConnection();
        check("sync refuses a request without the token", bad.getResponseCode() == 401);

        // exports
        String csv = probe.csv();
        check("CSV export has a header and the jQuery row", csv.startsWith("component,version") && csv.contains("jQuery,1.12.4"));
        String sbom = probe.sbom();
        check("SBOM export has the jQuery package, its advisory and the host", sbom.contains("pkg:npm/jquery@1.12.4")
                && sbom.contains("\"id\":\"CVE-2020-11022\"") && sbom.contains("\"name\":\"app.test\""));
        check("Markdown export lists the advisory", probe.markdown().contains("CVE-2020-11022"));

        // clear, then unload
        probe.clear();
        check("Clear empties the inventory", waitFor(() -> probe.totalCount() == 0));
        burp.unloading.run();
        boolean closed;
        try {
            HttpURLConnection after = (HttpURLConnection) new URL("http://127.0.0.1:27850/v1/findings").openConnection();
            after.setConnectTimeout(1000);
            after.getResponseCode();
            closed = false;
        } catch (java.io.IOException e) {
            closed = true;
        }
        check("unload closes the sync port", closed);

        List<String> errors = new ArrayList<>();
        for (String line : burp.log) if (line.contains("[!] worker") || line.contains("Exception")) errors.add(line);
        check("no worker errors in the log", errors.isEmpty());
        for (String e : errors) System.out.println("      " + e);

        // a download that arrives but cannot be read must not cost the OSV data already in use
        HttpServer files = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        files.setExecutor(Executors.newCachedThreadPool());
        files.createContext("/broken.zip", e -> {
            e.sendResponseHeaders(200, 9);
            e.getResponseBody().write("not a zip".getBytes(StandardCharsets.UTF_8));
            e.close();
        });
        files.createContext("/endless.zip", e -> {
            e.sendResponseHeaders(200, 0);
            try (OutputStream out = e.getResponseBody()) {
                while (true) {
                    out.write(new byte[65536]);
                    Thread.sleep(5);
                }
            } catch (InterruptedException | IOException stopped) {
                // the client hung up: what this test waits for
            }
        });
        files.start();
        String at = "http://127.0.0.1:" + files.getAddress().getPort();
        FakeBurp db = new FakeBurp();
        db.prefs.put("auto_db", "0");
        jsinv.burp.Jsinv dbExt = new jsinv.burp.Jsinv();
        dbExt.initialize(db.api());
        jsinv.burp.Probe dbProbe = new jsinv.burp.Probe(dbExt);
        waitFor(() -> dbProbe.hasDb("osv"));
        dbProbe.updateOsvFrom(at + "/broken.zip");
        check("a broken OSV download falls back to the bundled snapshot", waitFor(() -> !dbProbe.updating())
                && logged(db, "osv load failed") && dbProbe.hasDb("osv"));

        // unloading the extension stops a running download and leaves no partial file
        File part = new File(home, ".jsinv/osv-npm.download.zip");
        dbProbe.updateOsvFrom(at + "/endless.zip");
        boolean running = waitFor(() -> part.length() > 0);
        db.unloading.run();
        check("unload stops a running database download", running && waitFor(() -> !dbProbe.updating())
                && logged(db, "download stopped") && !part.exists());
        files.stop(0);

        // Community: Professional only, so nothing is registered and the output says why
        FakeBurp ce = new FakeBurp();
        ce.prefs.put("auto_db", "0");
        ce.edition = BurpSuiteEdition.COMMUNITY_EDITION;
        new jsinv.burp.Jsinv().initialize(ce.api());
        check("Community: nothing is registered", ce.passiveCheck == null && ce.handler == null
                && ce.tab == null && ce.menus == null);
        check("Community: the output says Professional is required",
                new ArrayList<>(ce.log).stream().anyMatch(l -> l.contains("requires Burp Suite Professional")));

        System.out.println(passed + " passed, " + failed + " failed");
        System.exit(failed == 0 ? 0 : 1);
    }
}
