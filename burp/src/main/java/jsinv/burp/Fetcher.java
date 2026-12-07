package jsinv.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.RedirectionMode;
import burp.api.montoya.http.RequestOptions;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.GZIPInputStream;
import java.util.zip.InflaterInputStream;

import jsinv.engine.Core;

/** GETs with the tester's live session, through Burp's own HTTP stack. */
final class Fetcher {
    static final int MAX_REDIRECTS = 10;
    private static final String[] KEEP = {"cookie:", "authorization:", "user-agent:", "accept-language:", "x-",
            "referer:", "origin:", "authentication:", "auth-token:", "csrf"};

    static final class Result {
        final int status;
        final String mime, body;
        final HttpRequestResponse rr;

        Result(int status, String mime, String body, HttpRequestResponse rr) {
            this.status = status;
            this.mime = mime;
            this.body = body;
            this.rr = rr;
        }
    }

    private final Jsinv x;
    private final MontoyaApi api;
    private final Map<String, List<String[]>> sessionHeaders = new HashMap<>();

    Fetcher(Jsinv x) {
        this.x = x;
        this.api = x.api;
    }

    /** Keep the freshest request headers per host, so the active scan inherits the session. */
    void rememberSession(HttpRequest req) {
        try {
            if (req == null) return;
            List<String[]> keep = new ArrayList<>();
            for (HttpHeader h : req.headers()) {
                String line = (h.name() + ":").toLowerCase();
                for (String k : KEEP) {
                    if (line.startsWith(k)) {
                        keep.add(new String[]{h.name(), h.value()});
                        break;
                    }
                }
            }
            if (!keep.isEmpty()) {
                synchronized (sessionHeaders) {
                    sessionHeaders.put(req.httpService().host(), keep);
                }
            }
        } catch (RuntimeException ignored) {
            // a request Burp cannot parse has no session worth keeping
        }
    }

    boolean hasSession(String host) {
        synchronized (sessionHeaders) {
            return sessionHeaders.containsKey(host);
        }
    }

    void clear() {
        synchronized (sessionHeaders) {
            sessionHeaders.clear();
        }
    }

    private String cookieJarHeader(String host) {
        try {
            List<String> pairs = new ArrayList<>();
            api.http().cookieJar().cookies().forEach(c -> {
                String dom = c.domain() == null ? "" : c.domain().replaceAll("^\\.+", "");
                if (!dom.isEmpty() && (host.equals(dom) || host.endsWith("." + dom))) pairs.add(c.name() + "=" + c.value());
            });
            return pairs.isEmpty() ? null : String.join("; ", pairs);
        } catch (RuntimeException e) {
            return null;
        }
    }

    HttpRequest buildRequest(URL u) {
        String host = u.getHost();
        String path = u.getPath() == null || u.getPath().isEmpty() ? "/" : u.getPath();
        if (u.getQuery() != null) path += "?" + u.getQuery();
        boolean secure = "https".equalsIgnoreCase(u.getProtocol());
        int port = u.getPort() != -1 ? u.getPort() : (secure ? 443 : 80);
        StringBuilder raw = new StringBuilder("GET ").append(path).append(" HTTP/1.1\r\n");
        raw.append("Host: ").append(host).append(u.getPort() == -1 || u.getPort() == 80 || u.getPort() == 443 ? "" : ":" + u.getPort()).append("\r\n");
        List<String[]> stored;
        synchronized (sessionHeaders) {
            stored = new ArrayList<>(sessionHeaders.getOrDefault(host, List.of()));
        }
        boolean haveCookie = false;
        for (String[] h : stored) {
            raw.append(h[0]).append(": ").append(h[1]).append("\r\n");
            if (h[0].equalsIgnoreCase("cookie")) haveCookie = true;
        }
        if (!haveCookie) {
            String cj = cookieJarHeader(host);
            if (cj != null) raw.append("Cookie: ").append(cj).append("\r\n");
        }
        raw.append("Accept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n");
        return HttpRequest.httpRequest(HttpService.httpService(host, port, secure), raw.toString());
    }

    /** Response body as text, inflating gzip or deflate that Burp has not already. */
    String bodyText(HttpResponse resp) {
        byte[] raw = resp.body().getBytes();
        String enc = resp.headerValue("Content-Encoding");
        enc = enc == null ? "" : enc.toLowerCase();
        if (enc.contains("gzip") || enc.contains("deflate")) {
            try (InputStream in = enc.contains("gzip") ? new GZIPInputStream(new ByteArrayInputStream(raw))
                    : new InflaterInputStream(new ByteArrayInputStream(raw))) {
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                byte[] buf = new byte[16384];
                int n;
                while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
                raw = out.toByteArray();
            } catch (IOException e) {
                // Burp may already have unpacked it while the header stayed: use it as it is
            }
        } else if (enc.contains("br")) {
            x.debug("[!] brotli body cannot be decoded here");
        }
        // One char per byte, as Burp's own bytesToString: the patterns are ASCII.
        return new String(raw, StandardCharsets.ISO_8859_1);
    }

    static String mime(HttpResponse r) {
        return (r.statedMimeType().name() + " " + r.inferredMimeType().name()).toLowerCase();
    }

    Result fetch(String url) {
        return fetch(url, 0, new ArrayList<>());
    }

    /**
     * GET one URL, following redirects by hand. Each hop is analysed too: an SSO or
     * consent page loads its own scripts. A hop is followed only if it stays in
     * scope (when In-scope only is on) and does not look like logout or delete.
     */
    private Result fetch(String url, int depth, List<String> chain) {
        try {
            URL u = new URL(url);
            HttpRequestResponse rr = api.http().sendRequest(buildRequest(u),
                    RequestOptions.requestOptions().withRedirectionMode(RedirectionMode.NEVER));
            HttpResponse resp = rr.response();
            if (resp == null) return null;
            int status = resp.statusCode();
            String mime = mime(resp);
            String body = bodyText(resp);
            if (status >= 300 && status < 400 && depth < MAX_REDIRECTS) {
                String location = resp.headerValue("Location");
                if (location != null && !location.isBlank()) {
                    String target;
                    try {
                        target = new URL(u, location.strip()).toString();
                    } catch (IOException e) {
                        target = null;
                    }
                    if (target != null && x.ui.scopeOnly() && !api.scope().isInScope(target)) {
                        x.log("[*] redirect target out of scope, not followed: " + target);
                        target = null;
                    }
                    // A safe-looking link can redirect to /logout: the hop gets the same test as a link.
                    if (target != null && !x.ui.followUnsafe() && Core.isUnsafeUrl(target)) {
                        x.active.noteUnsafe(target);
                        x.log("[*] redirect to a logout/delete-looking URL, not followed: " + target);
                        target = null;
                    }
                    if (target != null && !chain.contains(target)) {
                        chain.add(url);
                        x.noteRedirect(url, String.valueOf(status), target);
                        HttpRequestResponse kept = rr.copyToTempFile();
                        if (!body.isBlank()) x.analyze(url, body, mime, kept, "redirect-hop", x.inv.gen);
                        x.debug("[>] " + status + " " + url + " -> " + target);
                        return fetch(target, depth + 1, chain);
                    }
                }
            }
            return new Result(status, mime, body, rr.copyToTempFile());
        } catch (IOException | RuntimeException e) {
            x.debug("[!] fetch " + url + ": " + e);
            return null;
        }
    }
}
