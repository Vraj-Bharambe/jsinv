package jsinv.engine;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Test hook for the cross-engine parity tests: reads one JSON request on stdin,
 * answers on stdout. Never used by the extension itself.
 *
 *   {"op":"detect","cases":[{"mode":"text|html|url","input":"...","path":"..."}]}
 *   {"op":"osv","records":[...],"queries":[["lodash","4.17.20"],...]}
 *   {"op":"versions","pairs":[["1.0","1"],...]}   -> compare results
 *   {"op":"unsafe","urls":[...]}
 *   {"op":"retire","db":{...jsrepository...},"queries":[["Prototype.js","1.7.3"],...]}
 *   {"op":"sbom","target":"...","rows":[...rows_to_json...]}
 */
public final class ParityCli {
    public static void main(String[] args) throws IOException {
        Map<String, Object> req = Json.obj(Json.parse(new String(System.in.readAllBytes(), StandardCharsets.UTF_8)));
        Map<String, Object> out = new LinkedHashMap<>();
        switch (Json.str(req.get("op"))) {
            case "detect": {
                List<Object> res = new ArrayList<>();
                for (Object o : Json.arr(req.get("cases"))) {
                    Map<String, Object> c = Json.obj(o);
                    String mode = Json.str(c.get("mode")), input = Json.str(c.get("input")), path = Json.str(c.get("path"));
                    List<Finding> found = mode.equals("html") ? Detect.detectHtmlExtras(input, path)
                            : mode.equals("url") ? Detect.detectPath(input) : Detect.detect(input, path, true);
                    List<Object> fs = new ArrayList<>();
                    for (Finding f : found) fs.add(f.toMap());
                    res.add(fs);
                }
                out.put("found", res);
                break;
            }
            case "osv": {
                OsvDB db = new OsvDB();
                List<Object> compact = new ArrayList<>();
                for (Object r : Json.arr(req.get("records"))) {
                    compact.add(OsvDB.compact(r));
                    db.addRecord(r);
                }
                List<Object> found = new ArrayList<>();
                for (Object q : Json.arr(req.get("queries"))) {
                    List<Object> p = Json.arr(q);
                    found.add(db.vulnsFor(Json.str(p.get(0)), Json.str(p.get(1))));
                }
                out.put("compact", compact);
                out.put("found", found);
                break;
            }
            case "versions": {
                List<Object> res = new ArrayList<>();
                for (Object q : Json.arr(req.get("pairs"))) {
                    List<Object> p = Json.arr(q);
                    res.add(Core.compareVersions(Json.str(p.get(0)), Json.str(p.get(1))));
                }
                out.put("cmp", res);
                break;
            }
            case "retire": {
                RetireDB db = new RetireDB(Json.obj(req.get("db")), null);
                List<Object> res = new ArrayList<>();
                for (Object q : Json.arr(req.get("queries"))) {
                    List<Object> p = Json.arr(q);
                    res.add(db.vulnsFor(Json.str(p.get(0)), Json.str(p.get(1))));
                }
                out.put("found", res);
                List<Object> scanned = new ArrayList<>();
                for (Object q : Json.arr(req.get("scans"))) {
                    List<Object> p = Json.arr(q);
                    List<Object> fs = new ArrayList<>();
                    for (Finding f : db.scan(Json.str(p.get(0)), Json.str(p.get(1)))) fs.add(f.toMap());
                    scanned.add(fs);
                }
                out.put("scanned", scanned);
                break;
            }
            case "sbom": {
                List<Row> rows = new ArrayList<>();
                for (Object o : Json.arr(req.get("rows"))) {
                    Map<String, Object> m = Json.obj(o);
                    Row r = new Row(Json.str(m.get("component")), Json.str(m.get("version")), Json.str(m.get("confidence")));
                    for (Object x : Json.arr(m.get("methods"))) r.methods.add(Json.str(x));
                    for (Object x : Json.arr(m.get("locations"))) r.locations.add(Json.obj(x));
                    for (Object x : Json.arr(m.get("vulns"))) r.vulns.add(Json.obj(x));
                    rows.add(r);
                }
                out.put("sbom", Report.cyclonedx(rows, Json.str(req.get("target"))));
                break;
            }
            case "unsafe": {
                List<Object> res = new ArrayList<>();
                for (Object u : Json.arr(req.get("urls"))) res.add(Core.isUnsafeUrl(Json.str(u)));
                out.put("unsafe", res);
                break;
            }
            default:
                out.put("error", "unknown op");
        }
        System.out.write(Json.write(out).getBytes(StandardCharsets.UTF_8));
        System.out.flush();
    }
}
