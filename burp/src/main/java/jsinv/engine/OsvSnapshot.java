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
import java.util.Set;
import java.util.TreeSet;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * Build-time tool: cuts OSV's npm archive (about 220 MB) down to the packages this
 * engine can name, so the jar carries an offline CVE baseline next to retire.js.
 *
 *   java jsinv.engine.OsvSnapshot OUT.json [jsrepository-v2.json]
 *
 * Not used at runtime. The full archive is still downloaded when Burp is online.
 */
public final class OsvSnapshot {
    static final String URL = "https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip";

    /** npm names for every component a signature, marker or the retire.js DB can report. */
    static Set<String> packages(Map<String, Object> retire) {
        Set<String> out = new TreeSet<>();
        List<Rules.Rule> rules = new ArrayList<>(Rules.SIGNATURES);
        rules.addAll(Rules.MARKERS);
        rules.addAll(Rules.PRESENCE);
        for (Rules.Rule r : rules) out.add(Core.npmName(Core.canon(r.name)).toLowerCase());
        for (String v : Rules.NPM_NAMES.values()) out.add(v.toLowerCase());
        if (retire != null) {
            for (String k : retire.keySet()) {
                out.add(Core.npmName(k).toLowerCase());
                out.add(Core.npmName(Core.canon(k)).toLowerCase());
            }
        }
        return out;
    }

    /** The compacted records from the archive that name one of these packages. */
    static List<Object> filter(InputStream zip, Set<String> keep) throws IOException {
        List<Object> out = new ArrayList<>();
        try (ZipInputStream in = new ZipInputStream(zip)) {
            ZipEntry e;
            while ((e = in.getNextEntry()) != null) {
                if (!e.getName().toLowerCase().endsWith(".json")) continue;
                Map<String, Object> rec;
                try {
                    rec = OsvDB.compact(Json.parse(new String(in.readAllBytes(), StandardCharsets.UTF_8)));
                } catch (RuntimeException bad) {
                    continue;
                }
                if (rec == null) continue;
                for (Object a : Json.arr(rec.get("affected"))) {
                    String name = Json.str(Json.obj(Json.obj(a).get("package")).get("name")).toLowerCase();
                    if (keep.contains(name)) {
                        out.add(rec);
                        break;
                    }
                }
            }
        }
        return out;
    }

    public static void main(String[] args) throws IOException {
        File dest = new File(args[0]);
        Map<String, Object> retire = null;
        if (args.length > 1 && new File(args[1]).isFile()) {
            retire = Json.obj(Json.parse(Files.readString(new File(args[1]).toPath(), StandardCharsets.UTF_8)));
        }
        Set<String> keep = packages(retire);
        HttpURLConnection conn = (HttpURLConnection) new URL(URL).openConnection();
        conn.setConnectTimeout(20000);
        conn.setReadTimeout(60000);
        conn.setRequestProperty("User-Agent", "jsinv-build/" + Rules.CORE_VERSION);
        if (conn.getResponseCode() != 200) throw new IOException("HTTP " + conn.getResponseCode() + " from " + URL);
        List<Object> recs;
        try (InputStream in = conn.getInputStream()) {
            recs = filter(in, keep);
        } finally {
            conn.disconnect();
        }
        if (recs.size() < 100) throw new IOException("only " + recs.size() + " records: not a usable snapshot");
        dest.getParentFile().mkdirs();
        Files.writeString(dest.toPath(), Json.write(recs), StandardCharsets.UTF_8);
        System.out.println("OSV snapshot: " + recs.size() + " advisories for " + keep.size() + " packages -> " + dest);
    }
}
