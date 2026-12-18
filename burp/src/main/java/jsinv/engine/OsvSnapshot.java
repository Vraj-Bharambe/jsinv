package jsinv.engine;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * Build-time tool: OSV's npm archive (about 220 MB) is over 95% malicious-package
 * reports (MAL-*), which name no library a site serves. Without them, and cut to the
 * fields matching uses, every npm security advisory (GHSA/CVE) fits in a few MB, so
 * the jar carries the whole set as its offline baseline.
 *
 *   java jsinv.engine.OsvSnapshot OUT.json
 *
 * Not used at runtime. The live archive is still downloaded when Burp is online.
 */
public final class OsvSnapshot {
    static final String URL = "https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip";

    /** Every compacted advisory in the archive except malicious-package reports. */
    static List<Object> filter(InputStream zip) throws IOException {
        List<Object> out = new ArrayList<>();
        try (ZipInputStream in = new ZipInputStream(zip)) {
            ZipEntry e;
            while ((e = in.getNextEntry()) != null) {
                String name = e.getName();
                if (!name.toLowerCase().endsWith(".json") || name.startsWith("MAL-")) continue;
                try {
                    Map<String, Object> rec = OsvDB.compact(Json.parse(new String(in.readAllBytes(), StandardCharsets.UTF_8)));
                    if (rec != null && !Json.str(rec.get("id")).startsWith("MAL-")) out.add(rec);
                } catch (RuntimeException bad) {
                    // one unreadable advisory must not stop the rest
                }
            }
        }
        return out;
    }

    public static void main(String[] args) throws IOException {
        File dest = new File(args[0]);
        HttpURLConnection conn = (HttpURLConnection) new URL(URL).openConnection();
        conn.setConnectTimeout(20000);
        conn.setReadTimeout(60000);
        conn.setRequestProperty("User-Agent", "jsinv-build/" + Rules.CORE_VERSION);
        if (conn.getResponseCode() != 200) throw new IOException("HTTP " + conn.getResponseCode() + " from " + URL);
        List<Object> recs;
        try (InputStream in = conn.getInputStream()) {
            recs = filter(in);
        } finally {
            conn.disconnect();
        }
        if (recs.size() < 1000) throw new IOException("only " + recs.size() + " advisories: not a usable snapshot");
        dest.getParentFile().mkdirs();
        Files.writeString(dest.toPath(), Json.write(recs), StandardCharsets.UTF_8);
        System.out.println("OSV snapshot: " + recs.size() + " npm advisories -> " + dest);
    }
}
