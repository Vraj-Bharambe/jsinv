package jsinv.burp;

import burp.api.montoya.http.RequestOptions;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import jsinv.engine.Json;
import jsinv.engine.OsvDB;
import jsinv.engine.RetireDB;
import jsinv.engine.Rules;
import jsinv.engine.SnykDB;
import jsinv.engine.VulnSource;

/**
 * The vulnerability databases: auto-load from disk, one-click update, manual load.
 * A failed download or an unreadable file always leaves the copy in use alone.
 */
final class Databases {
    static final String[][] SOURCES = {
        {"retire", "retire.js", "https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository-v2.json", "jsrepository-v2.json"},
        {"osv", "OSV", "https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip", "osv-npm.zip"},
    };
    private static final String[] RETIRE_NAMES = {"jsrepository-v2.json", "jsrepository.json", "jsrepository-v3.json"};
    private static final String[] OSV_NAMES = {"osv-npm", "osv_npm", "osv"};
    private static final String[] SNYK_NAMES = {"snyk.json", "snyk-export.json", "snyk-db.json"};
    private static final Map<String, String> LABEL = Map.of("retire", "retire.js DB", "osv", "OSV data", "snyk", "Snyk data");

    /** A retire.js copy inside the jar, refreshed at each release, so a machine with no internet still gets CVEs. */
    static final String BUNDLED_RETIRE = "/jsinv/jsrepository-v2.json";
    /** Every npm security advisory from OSV/GHSA, cut at build time (OsvSnapshot). */
    static final String BUNDLED_OSV = "/jsinv/osv-npm-snapshot.json";

    private final Jsinv x;
    volatile String job;    // "Downloading OSV 40%" while an update runs
    private volatile boolean stopped;
    /** Kinds now served from the copy in the jar: still downloaded when online. */
    private final Set<String> bundled = java.util.concurrent.ConcurrentHashMap.newKeySet();

    Databases(Jsinv x) {
        this.x = x;
    }

    /** Extension unloaded: stop any download or update between chunks and records. */
    void stop() {
        stopped = true;
    }

    static File dir() {
        return new File(System.getProperty("user.home"), ".jsinv");
    }

    /** Load what is on disk, then download whichever free database is still missing. */
    void autoload() {
        try {
            autoloadUnchecked();
        } catch (RuntimeException e) {
            x.log("[!] database auto-load failed; use Databases > Update or Load", e);
            x.ui.setStatus(null);
        }
    }

    private void autoloadUnchecked() {
        Set<File> dirs = new LinkedHashSet<>();
        dirs.add(dir());
        try {
            File jar = new File(x.api.extension().filename());
            if (jar.getParentFile() != null) dirs.add(jar.getParentFile());
        } catch (RuntimeException ignored) {
            // no file name (loaded from the BApp store cache): skip that folder
        }
        dirs.add(new File(System.getProperty("user.dir")));
        dirs.add(new File(System.getProperty("user.home")));
        dirs.removeIf(d -> !d.isDirectory());

        Object[][] kinds = {{"retire", RETIRE_NAMES, false}, {"osv", OSV_NAMES, true}, {"snyk", SNYK_NAMES, false}};
        for (Object[] k : kinds) {
            String path = first(dirs, (String[]) k[1], (Boolean) k[2]);
            if (path != null) load((String) k[0], path, "auto-loaded");
        }
        if (!x.store.labels().contains("retire")) loadBundledRetire();
        if (!x.store.labels().contains("osv")) loadBundledOsv();
        if (!x.inv.rows.isEmpty()) x.rescoreAll("databases");
        List<String> missing = new ArrayList<>(), names = new ArrayList<>();
        for (String[] s : SOURCES) {
            if (!x.store.labels().contains(s[0]) || bundled.contains(s[0])) {
                missing.add(s[0]);
                names.add(s[1]);
            }
        }
        if (stopped) return;
        if (!missing.isEmpty() && x.ui.autoDownload()) {
            x.log("[*] downloading the latest " + String.join(" and ", names) + " data now "
                    + "(Databases > Update databases does this any time)");
            update(missing, true);
        } else if (!missing.isEmpty()) {
            x.log("[*] automatic download is off, so " + String.join(" and ", names) + " was not downloaded. "
                    + "Databases > Update databases fetches it, or Load... takes a file.");
        }
        x.ui.setStatus(null);
    }

    /** The retire.js copy shipped in the jar, used until a newer one is downloaded or loaded. */
    void loadBundledRetire() {
        try (InputStream in = Databases.class.getResourceAsStream(BUNDLED_RETIRE)) {
            if (in == null) return;
            RetireDB db = new RetireDB(Json.obj(Json.parse(new String(in.readAllBytes(), StandardCharsets.UTF_8))),
                    "bundled:" + BUNDLED_RETIRE);
            if (db.count() == 0) return;
            x.store.replace("retire", db);
            bundled.add("retire");
            x.log(String.format("[*] %s: using the copy bundled with this release (%d records). "
                    + "Databases > Update databases fetches the latest.", LABEL.get("retire"), db.count()));
        } catch (IOException | RuntimeException e) {
            x.log("[!] bundled retire.js DB", e);
        }
    }

    /** The OSV snapshot shipped in the jar, used until a newer archive is downloaded or loaded. */
    void loadBundledOsv() {
        try (InputStream in = Databases.class.getResourceAsStream(BUNDLED_OSV)) {
            if (in == null) return;
            OsvDB db = new OsvDB();
            if (db.loadText(new String(in.readAllBytes(), StandardCharsets.UTF_8), "bundled:" + BUNDLED_OSV) == 0) return;
            x.store.replace("osv", db);
            bundled.add("osv");
            x.log(String.format("[*] %s: using the snapshot bundled with this release (%d records). "
                    + "Databases > Update databases fetches the latest.", LABEL.get("osv"), db.count()));
        } catch (IOException | RuntimeException e) {
            x.log("[!] bundled OSV snapshot", e);
        }
    }

    private static String first(Set<File> dirs, String[] names, boolean foldersToo) {
        for (File d : dirs) {
            for (String n : names) {
                File p = new File(d, n);
                if (p.isFile() || (foldersToo && p.isDirectory())) return p.getPath();
                if (foldersToo && new File(d, n + ".zip").isFile()) return p.getPath() + ".zip";
            }
        }
        return null;
    }

    /** Load one database and swap it in. Returns its record count, or 0 (logged). */
    int load(String kind, String path, String how) {
        long start = System.currentTimeMillis();
        try {
            VulnSource db;
            switch (kind) {
                case "retire": db = new RetireDB(path); break;
                case "osv": db = new OsvDB(path); break;
                default: db = new SnykDB(path);
            }
            if (db.count() == 0) {
                x.log("[!] " + kind + ": no usable records in " + path);
                return 0;
            }
            x.store.replace(kind, db);
            bundled.remove(kind);
            x.log(String.format("[*] %s %s: %s (%d records, %.1fs)", LABEL.get(kind), how, path, db.count(),
                    (System.currentTimeMillis() - start) / 1000.0));
            return db.count();
        } catch (IOException | RuntimeException | OutOfMemoryError e) {
            x.log("[!] " + kind + " load failed (" + path + ")", e);
            return 0;
        }
    }

    void loadInBackground(String kind, String path, String label) {
        Jsinv.thread("jsinv-db-load", () -> {
            if (load(kind, path, "loaded") > 0) x.rescoreAll(label);
        });
    }

    void update(List<String> kinds, boolean onlyMissing) {
        if (job != null) {
            x.log("[*] a database update is already running");
            return;
        }
        job = "Updating databases";
        x.ui.setStatus(null);
        Jsinv.thread("jsinv-db-update", () -> runUpdate(kinds, onlyMissing));
    }

    private void runUpdate(List<String> kinds, boolean onlyMissing) {
        List<String> done = new ArrayList<>();
        try {
            File folder = dir();
            if (!folder.isDirectory() && !folder.mkdirs()) throw new IOException("cannot create " + folder);
            for (String[] s : SOURCES) {
                String kind = s[0], label = s[1], url = s[2];
                if (!kinds.contains(kind)) continue;
                if (stopped) break;
                File dest = new File(folder, s[3]);
                File part = partial(dest);
                try {
                    x.log("[*] " + label + ": downloading " + url);
                    if (kind.equals("osv")) stream(url, part, label);
                    else viaBurp(url, part);
                    if (stopped) {
                        Files.deleteIfExists(part.toPath());
                        break;
                    }
                    if (onlyMissing && x.store.labels().contains(kind) && !bundled.contains(kind)) {
                        Files.deleteIfExists(part.toPath());
                        x.log("[*] " + label + ": loaded by hand meanwhile, keeping that");
                        continue;
                    }
                    job = "Loading " + label;
                    x.ui.setStatus(null);
                    // Over 230,000 records: free the old copy first rather than hold two.
                    if (kind.equals("osv")) x.store.replace(kind, null);
                    if (load(kind, part.getPath(), "downloaded") == 0) {
                        Files.deleteIfExists(part.toPath());
                        if (!x.store.labels().contains(kind) && dest.isFile()) load(kind, dest.getPath(), "kept (previous copy)");
                        // OSV was cleared above to save memory: with no previous copy, fall back to the jar's.
                        if (!x.store.labels().contains(kind) && kind.equals("osv")) loadBundledOsv();
                        continue;
                    }
                    Files.move(part.toPath(), dest.toPath(), StandardCopyOption.REPLACE_EXISTING);
                    x.log("[*] " + label + " saved to " + dest);
                    done.add(label);
                } catch (IOException | RuntimeException e) {
                    x.log("[!] " + label + " update failed: " + e + ". Offline? Download " + url
                            + " by hand and use Databases > Load.");
                    try {
                        Files.deleteIfExists(part.toPath());
                    } catch (IOException ignored) {
                        // nothing left to clean
                    }
                }
            }
        } catch (IOException e) {
            x.log("[!] database update", e);
        } finally {
            job = null;
            if (!done.isEmpty()) x.rescoreAll(String.join(" + ", done));
            x.ui.setStatus(null);
        }
    }

    /** jsrepository-v2.download.json: keeps the extension the loader goes by. */
    static File partial(File dest) {
        String n = dest.getName();
        int dot = n.lastIndexOf('.');
        return new File(dest.getParentFile(), dot < 0 ? n + ".download" : n.substring(0, dot) + ".download" + n.substring(dot));
    }

    /** Small files go through Burp, so its upstream proxy settings apply; the server's certificate is verified. */
    private void viaBurp(String url, File part) throws IOException {
        HttpRequestResponse rr = x.api.http().sendRequest(HttpRequest.httpRequestFromUrl(url)
                .withHeader("User-Agent", "jsinv/" + Rules.CORE_VERSION), RequestOptions.requestOptions()
                        .withUpstreamTLSVerification().withResponseTimeout(60000));
        if (rr.response() == null) throw new IOException("no response from " + url);
        if (rr.response().statusCode() != 200) throw new IOException("HTTP " + rr.response().statusCode() + " from " + url);
        Files.write(part.toPath(), rr.response().body().getBytes());
    }

    /**
     * The 220 MB OSV archive streams to disk through java.net (default JVM certificate
     * checks), not sendRequest(): sendRequest() returns only once the whole body is in
     * memory, so it could neither show progress, nor stop mid-download on unload, nor
     * avoid holding 220 MB (twice, as ByteArray and byte[]) in Burp's heap.
     */
    private void stream(String url, File part, String label) throws IOException {
        HttpURLConnection conn = (HttpURLConnection) new URL(url).openConnection();
        conn.setConnectTimeout(20000);
        conn.setReadTimeout(60000);
        conn.setRequestProperty("User-Agent", "jsinv/" + Rules.CORE_VERSION);
        int code = conn.getResponseCode();
        if (code != 200) throw new IOException("HTTP " + code + " from " + url);
        long total = conn.getContentLengthLong(), got = 0;
        int step = -1;
        try (InputStream in = conn.getInputStream(); OutputStream out = new FileOutputStream(part)) {
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) > 0) {
                if (stopped) throw new IOException("extension unloaded, download stopped");
                out.write(buf, 0, n);
                got += n;
                int now = total > 0 ? (int) (got * 20 / total) : (int) (got / 10_000_000);
                if (now != step) {
                    step = now;
                    job = total > 0 ? "Downloading " + label + " " + (got * 100 / total) + "%"
                            : "Downloading " + label + " " + (got / 1_000_000) + " MB";
                    x.ui.setStatus(null);
                }
            }
        } finally {
            conn.disconnect();
        }
        if (total > 0 && got != total) throw new IOException("download cut short (" + got + " of " + total + " bytes)");
    }
}
