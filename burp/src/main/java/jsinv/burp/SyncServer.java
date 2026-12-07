package jsinv.burp;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Supplier;

import jsinv.engine.Json;
import jsinv.engine.Report;
import jsinv.engine.Row;

/**
 * GET /v1/findings with header X-Jsinv-Token gives {"rows": [...]} to the browser
 * extension. Read-only, loopback-only, token-gated: any web page can send a
 * request to 127.0.0.1, but with no CORS headers it cannot read the reply, and it
 * cannot present the token. Same protocol as the 2.3 Jython extension.
 */
final class SyncServer {
    static final int PORT = 27850;
    private final String token;
    private final Supplier<Map<String, Object>> payload;
    final int port;
    private HttpServer server;
    private ExecutorService pool;

    SyncServer(String token, Supplier<Map<String, Object>> payload, int port) {
        this.token = token;
        this.payload = payload;
        this.port = port;
    }

    static String newToken() {
        byte[] b = new byte[18];
        new SecureRandom().nextBytes(b);
        StringBuilder s = new StringBuilder();
        for (byte x : b) s.append(String.format("%02x", x & 0xff));
        return s.toString();
    }

    String pairingCode() {
        return "http://127.0.0.1:" + port + "#" + token;
    }

    SyncServer start() throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), port), 16);
        pool = Executors.newFixedThreadPool(2, r -> {
            Thread t = new Thread(r, "jsinv-sync");
            t.setDaemon(true);
            return t;
        });
        server.setExecutor(pool);
        server.createContext("/", this::handle);
        server.start();
        return this;
    }

    void stop() {
        if (server != null) server.stop(0);
        if (pool != null) pool.shutdownNow();
        server = null;
    }

    private void handle(HttpExchange ex) throws IOException {
        try {
            if (!"GET".equals(ex.getRequestMethod())) {
                send(ex, 405, Map.of("error", "read-only"));
                return;
            }
            // The Host check defeats DNS rebinding: a hostile name resolved to
            // 127.0.0.1 still arrives with its own Host header.
            String host = ex.getRequestHeaders().getFirst("Host");
            host = host == null ? "" : host;
            int colon = host.lastIndexOf(':');
            if (colon > host.lastIndexOf(']')) host = host.substring(0, colon);
            host = host.replace("[", "").replace("]", "").strip();
            if (!host.equals("127.0.0.1") && !host.equals("localhost")) {
                send(ex, 403, Map.of("error", "bad host"));
                return;
            }
            String given = ex.getRequestHeaders().getFirst("X-Jsinv-Token");
            if (!MessageDigest.isEqual(token.getBytes(StandardCharsets.UTF_8),
                    (given == null ? "" : given).getBytes(StandardCharsets.UTF_8))) {
                send(ex, 401, Map.of("error", "bad token"));
                return;
            }
            if (!ex.getRequestURI().getPath().equals("/v1/findings")) {
                send(ex, 404, Map.of("error", "not found"));
                return;
            }
            send(ex, 200, payload.get());
        } catch (RuntimeException e) {
            send(ex, 500, Map.of("error", String.valueOf(e.getMessage())));
        }
    }

    private static void send(HttpExchange ex, int code, Object obj) throws IOException {
        byte[] body = Json.write(obj).getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "application/json");
        ex.getResponseHeaders().set("Cache-Control", "no-store");
        ex.sendResponseHeaders(code, body.length);
        try (OutputStream out = ex.getResponseBody()) {
            out.write(body);
        }
    }

    /** Test hook for tests/sync_server_test.py: java -cp jar jsinv.burp.SyncServer TOKEN PORT. */
    public static void main(String[] args) throws IOException {
        Row row = new Row("Lodash", "4.17.15", "high");
        row.methods.add("signature");
        row.origins.add("passive");
        Map<String, Object> loc = new LinkedHashMap<>();
        loc.put("file", "https://app.tld/static/main.js");
        loc.put("line", 1);
        loc.put("col", 1);
        loc.put("evidence", "x");
        loc.put("method", "signature");
        row.locations.add(loc);
        row.vulns = List.of(jsinv.engine.Core.makeVuln("high", "CVE-2020-8203", "Prototype pollution",
                "4.17.19", "", "", "", "", null, ""));
        SyncServer s = new SyncServer(args[0], () -> Map.of("rows", Report.rowsToJson(List.of(row))),
                Integer.parseInt(args[1])).start();
        System.out.println("ready " + s.pairingCode());
        System.out.flush();
        while (System.in.read() >= 0) {
            // run until the test closes stdin
        }
        s.stop();
    }
}
