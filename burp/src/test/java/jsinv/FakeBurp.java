package jsinv;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Predicate;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.MimeType;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.internal.MontoyaObjectFactory;
import burp.api.montoya.internal.ObjectFactoryLocator;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;

/**
 * A stand-in for Burp, built from dynamic proxies, so the extension's real code
 * paths (proxy handler, queue, workers, issues, active scan, sync, unload) run in
 * CI without a Burp licence or a display. Only what jsinv calls is implemented.
 */
public final class FakeBurp {
    public final Map<String, String> prefs = new HashMap<>();
    public final List<String> log = Collections.synchronizedList(new ArrayList<>());
    public final List<Map<String, Object>> issues = Collections.synchronizedList(new ArrayList<>());
    public final List<String> requested = Collections.synchronizedList(new ArrayList<>());
    /** url -> {status, mime, body, location} served to sendRequest(). */
    public final Map<String, Object[]> site = new ConcurrentHashMap<>();
    public final List<HttpRequestResponse> history = new ArrayList<>();
    public Predicate<String> scope = u -> true;
    /** What Burp's exportProjectOptionsAsJson("target.scope") returns. */
    public String scopeJson = "{\"target\":{\"scope\":{\"advanced_mode\":false,\"exclude\":[],"
            + "\"include\":[{\"enabled\":true,\"prefix\":\"https://app.test/\"}]}}}";
    public HttpHandler handler;
    public ContextMenuItemsProvider menus;
    public Runnable unloading;
    public java.awt.Component tab;
    public burp.api.montoya.scanner.scancheck.PassiveScanCheck passiveCheck;
    public burp.api.montoya.core.BurpSuiteEdition edition = burp.api.montoya.core.BurpSuiteEdition.PROFESSIONAL;
    /** What the Evidence editor shows. */
    public volatile String editorText = "";

    @SuppressWarnings("unchecked")
    public static <T> T proxy(Class<T> type, InvocationHandler h) {
        return (T) Proxy.newProxyInstance(FakeBurp.class.getClassLoader(), new Class<?>[]{type}, h);
    }

    static Object dflt(Method m) {
        Class<?> r = m.getReturnType();
        if (r == boolean.class) return false;
        if (r == int.class || r == short.class || r == long.class) return 0;
        if (r == List.class) return new ArrayList<>();
        if (r == Optional.class) return Optional.empty();
        if (r == String.class) return "";
        return null;
    }

    // ------------------------------------------------------------------ messages
    public static ByteArray bytes(byte[] b) {
        return proxy(ByteArray.class, (p, m, a) -> {
            switch (m.getName()) {
                case "getBytes": return b;
                case "length": return b.length;
                case "toString": return new String(b, StandardCharsets.ISO_8859_1);
                default: return dflt(m);
            }
        });
    }

    public static HttpService service(String host, int port, boolean secure) {
        return proxy(HttpService.class, (p, m, a) -> {
            switch (m.getName()) {
                case "host": return host;
                case "port": return port;
                case "secure": return secure;
                case "toString": return (secure ? "https://" : "http://") + host + ":" + port;
                default: return dflt(m);
            }
        });
    }

    public static HttpHeader header(String name, String value) {
        return proxy(HttpHeader.class, (p, m, a) -> {
            switch (m.getName()) {
                case "name": return name;
                case "value": return value;
                case "toString": return name + ": " + value;
                default: return dflt(m);
            }
        });
    }

    public static HttpRequest request(String url, List<HttpHeader> headers) {
        java.net.URL u;
        try {
            u = new java.net.URL(url);
        } catch (java.net.MalformedURLException e) {
            throw new IllegalArgumentException(e);
        }
        boolean secure = u.getProtocol().equals("https");
        HttpService svc = service(u.getHost(), u.getPort() == -1 ? (secure ? 443 : 80) : u.getPort(), secure);
        return proxy(HttpRequest.class, (p, m, a) -> {
            switch (m.getName()) {
                case "url": return url;
                case "httpService": return svc;
                case "headers": return headers;
                case "path": return u.getFile();
                case "method": return "GET";
                case "toString": return "GET " + url;
                default: return dflt(m);
            }
        });
    }

    public static HttpResponse response(int status, String mime, String body, Map<String, String> headers) {
        byte[] b = body.getBytes(StandardCharsets.ISO_8859_1);
        MimeType mt = mime.contains("html") ? MimeType.HTML : mime.contains("json") ? MimeType.JSON
                : mime.contains("script") ? MimeType.SCRIPT : mime.contains("css") ? MimeType.CSS
                : mime.contains("png") ? MimeType.IMAGE_PNG : MimeType.UNRECOGNIZED;
        return proxy(HttpResponse.class, (p, m, a) -> {
            switch (m.getName()) {
                case "statusCode": return (short) status;
                case "body": return bytes(b);
                case "bodyToString": return body;
                case "statedMimeType": case "inferredMimeType": case "mimeType": return mt;
                case "headerValue": return headers.get(((String) a[0]).toLowerCase());
                default: return dflt(m);
            }
        });
    }

    public static HttpRequestResponse rr(HttpRequest req, HttpResponse resp) {
        return proxy(HttpRequestResponse.class, new InvocationHandler() {
            public Object invoke(Object p, Method m, Object[] a) {
                switch (m.getName()) {
                    case "request": return req;
                    case "response": return resp;
                    case "hasResponse": return resp != null;
                    case "httpService": return req.httpService();
                    case "url": return req.url();
                    case "copyToTempFile": return p;
                    case "statusCode": return resp == null ? (short) 0 : resp.statusCode();
                    default: return dflt(m);
                }
            }
        });
    }

    /** A response arriving through the proxy, as Burp hands it to an HttpHandler. */
    public static HttpResponseReceived received(String url, HttpResponse resp, ToolType tool) {
        HttpRequest req = request(url, List.of(header("Cookie", "session=abc"), header("User-Agent", "test")));
        return proxy(HttpResponseReceived.class, (p, m, a) -> {
            switch (m.getName()) {
                case "initiatingRequest": return req;
                case "toolSource": return proxy(burp.api.montoya.core.ToolSource.class, (p2, m2, a2) -> {
                    if (m2.getName().equals("isFromTool")) {
                        for (Object t : (Object[]) a2[0]) if (t == tool) return true;
                        return false;
                    }
                    if (m2.getName().equals("toolType")) return tool;
                    return dflt(m2);
                });
                default: return HttpResponse.class.getMethod(m.getName(), m.getParameterTypes()).invoke(resp, a);
            }
        });
    }

    // ------------------------------------------------------------------ the API
    public MontoyaApi api() {
        installFactory();
        FakeBurp self = this;
        Object extension = proxy(burp.api.montoya.extension.Extension.class, (p, m, a) -> {
            if (m.getName().equals("registerUnloadingHandler")) {
                unloading = ((burp.api.montoya.extension.ExtensionUnloadingHandler) a[0])::extensionUnloaded;
                return null;
            }
            if (m.getName().equals("filename")) return "/nonexistent/jsinv-montoya.jar";
            return dflt(m);
        });
        Object http = proxy(burp.api.montoya.http.Http.class, (p, m, a) -> {
            switch (m.getName()) {
                case "registerHttpHandler": handler = (HttpHandler) a[0]; return null;
                case "sendRequest": return self.serve((HttpRequest) a[0]);
                case "cookieJar": return proxy(burp.api.montoya.http.sessions.CookieJar.class, (p2, m2, a2) -> dflt(m2));
                default: return dflt(m);
            }
        });
        Object ui = proxy(burp.api.montoya.ui.UserInterface.class, (p, m, a) -> {
            switch (m.getName()) {
                case "registerSuiteTab": tab = (java.awt.Component) a[1]; return null;
                case "registerContextMenuItemsProvider": menus = (ContextMenuItemsProvider) a[0]; return null;
                case "createRawEditor": {
                    // A read-only text area stands in for Burp's editor, so a render shows the text.
                    javax.swing.JTextArea area = new javax.swing.JTextArea();
                    area.setEditable(false);
                    area.setFont(new java.awt.Font(java.awt.Font.MONOSPACED, java.awt.Font.PLAIN, 13));
                    area.setBorder(javax.swing.BorderFactory.createEmptyBorder(8, 12, 8, 12));
                    java.awt.Component c = new javax.swing.JScrollPane(area);
                    return proxy(burp.api.montoya.ui.editor.RawEditor.class, (p2, m2, a2) -> {
                        switch (m2.getName()) {
                            case "uiComponent": return c;
                            case "setContents":
                                editorText = new String(((ByteArray) a2[0]).getBytes(), StandardCharsets.UTF_8);
                                area.setText(editorText);
                                return null;
                            case "setCaretPosition": area.setCaretPosition((Integer) a2[0]); return null;
                            default: return dflt(m2);
                        }
                    });
                }
                default: return dflt(m);
            }
        });
        Object prefsObj = proxy(burp.api.montoya.persistence.Preferences.class, (p, m, a) -> {
            if (m.getName().equals("getString")) return prefs.get(a[0]);
            if (m.getName().equals("setString")) prefs.put((String) a[0], (String) a[1]);
            return dflt(m);
        });
        Object persistence = proxy(burp.api.montoya.persistence.Persistence.class,
                (p, m, a) -> m.getName().equals("preferences") ? prefsObj : dflt(m));
        Object logging = proxy(burp.api.montoya.logging.Logging.class, (p, m, a) -> {
            if (m.getName().startsWith("logTo")) log.add(String.valueOf(a[0]));
            return null;
        });
        Object scopeObj = proxy(burp.api.montoya.scope.Scope.class,
                (p, m, a) -> m.getName().equals("isInScope") ? scope.test((String) a[0]) : dflt(m));
        Object siteMap = proxy(burp.api.montoya.sitemap.SiteMap.class, (p, m, a) -> {
            if (m.getName().equals("add") && a[0] instanceof AuditIssue) {
                AuditIssue i = (AuditIssue) a[0];
                issues.add(Map.of("name", i.name(), "severity", i.severity().name(), "detail", i.detail(),
                        "url", i.baseUrl()));
                return null;
            }
            if (m.getName().equals("requestResponses")) {
                List<HttpRequestResponse> out = new ArrayList<>();
                for (HttpRequestResponse h : history) {
                    Object node = proxy(burp.api.montoya.sitemap.SiteMapNode.class,
                            (p2, m2, a2) -> m2.getName().equals("url") ? h.request().url()
                                    : m2.getName().equals("requestResponse") ? h : dflt(m2));
                    if (a == null || ((burp.api.montoya.sitemap.SiteMapFilter) a[0]).matches((burp.api.montoya.sitemap.SiteMapNode) node)) out.add(h);
                }
                return out;
            }
            return dflt(m);
        });
        Object proxyTool = proxy(burp.api.montoya.proxy.Proxy.class, (p, m, a) -> {
            if (m.getName().equals("history")) {
                List<Object> out = new ArrayList<>();
                for (HttpRequestResponse h : history) {
                    var item = proxy(burp.api.montoya.proxy.ProxyHttpRequestResponse.class, (p2, m2, a2) -> {
                        switch (m2.getName()) {
                            case "finalRequest": case "request": return h.request();
                            case "response": case "originalResponse": return h.response();
                            case "httpService": return h.httpService();
                            case "url": return h.request().url();
                            default: return dflt(m2);
                        }
                    });
                    if (a == null || ((burp.api.montoya.proxy.ProxyHistoryFilter) a[0]).matches(item)) out.add(item);
                }
                return out;
            }
            return dflt(m);
        });
        Object version = proxy(burp.api.montoya.core.Version.class,
                (p, m, a) -> m.getName().equals("edition") ? edition : dflt(m));
        Object suite = proxy(burp.api.montoya.burpsuite.BurpSuite.class, (p, m, a) ->
                m.getName().equals("exportProjectOptionsAsJson") ? scopeJson
                        : m.getName().equals("version") ? version : dflt(m));
        Object scanner = proxy(burp.api.montoya.scanner.Scanner.class, (p, m, a) -> {
            if (m.getName().equals("registerPassiveScanCheck")) passiveCheck = (burp.api.montoya.scanner.scancheck.PassiveScanCheck) a[0];
            return dflt(m);
        });
        return proxy(MontoyaApi.class, (p, m, a) -> {
            switch (m.getName()) {
                case "burpSuite": return suite;
                case "extension": return extension;
                case "http": return http;
                case "userInterface": return ui;
                case "persistence": return persistence;
                case "logging": return logging;
                case "scope": return scopeObj;
                case "siteMap": return siteMap;
                case "proxy": return proxyTool;
                case "scanner": return scanner;
                default: return dflt(m);
            }
        });
    }

    public static burp.api.montoya.ui.contextmenu.ContextMenuEvent menuEvent(List<HttpRequestResponse> selected) {
        return proxy(burp.api.montoya.ui.contextmenu.ContextMenuEvent.class, (p, m, a) -> {
            if (m.getName().equals("selectedRequestResponses")) return selected;
            return dflt(m);
        });
    }

    public void page(String url, int status, String mime, String body, String location) {
        site.put(url, new Object[]{status, mime, body, location});
    }

    HttpRequestResponse serve(HttpRequest req) {
        String url = req.url();
        requested.add(url);
        Object[] s = site.get(url);
        if (s == null) return rr(req, response(404, "html", "not found", Map.of()));
        Map<String, String> h = new HashMap<>();
        if (s[3] != null) h.put("location", (String) s[3]);
        return rr(req, response((Integer) s[0], (String) s[1], (String) s[2], h));
    }

    /** The static factories (HttpRequest.httpRequest(...), AuditIssue.auditIssue(...)) Burp wires up. */
    @SuppressWarnings("unchecked")
    private static void installFactory() {
        ObjectFactoryLocator.FACTORY = proxy(MontoyaObjectFactory.class, (p, m, a) -> {
            switch (m.getName()) {
                case "httpService": return service((String) a[0], (Integer) a[1], (Boolean) a[2]);
                case "httpRequest": {
                    HttpService svc = (HttpService) a[0];
                    String raw = (String) a[1];
                    String first = raw.split("\r\n", 2)[0];
                    String path = first.split(" ")[1];
                    List<HttpHeader> headers = new ArrayList<>();
                    for (String line : raw.split("\r\n")) {
                        int c = line.indexOf(": ");
                        if (c > 0) headers.add(header(line.substring(0, c), line.substring(c + 2)));
                    }
                    boolean std = (svc.secure() && svc.port() == 443) || (!svc.secure() && svc.port() == 80);
                    return request((svc.secure() ? "https://" : "http://") + svc.host() + (std ? "" : ":" + svc.port()) + path, headers);
                }
                case "httpRequestFromUrl": return request((String) a[0], List.of());
                case "httpRequestResponse": return rr((HttpRequest) a[0], (HttpResponse) a[1]);
                case "byteArray": return a[0] instanceof byte[] ? bytes((byte[]) a[0])
                        : bytes(String.valueOf(a[0]).getBytes(StandardCharsets.ISO_8859_1));
                case "auditResult": {
                    List<AuditIssue> list = a[0] instanceof List ? (List<AuditIssue>) a[0] : List.of((AuditIssue[]) a[0]);
                    return proxy(burp.api.montoya.scanner.AuditResult.class, (p2, m2, a2) ->
                            m2.getName().equals("auditIssues") ? list : dflt(m2));
                }
                case "requestOptions": return proxy(burp.api.montoya.http.RequestOptions.class, (p2, m2, a2) -> p2);
                case "auditIssue": {
                    Object[] args = a;
                    return proxy(AuditIssue.class, (p2, m2, a2) -> {
                        switch (m2.getName()) {
                            case "name": return args[0];
                            case "detail": return args[1];
                            case "baseUrl": return args[3];
                            case "severity": return args[4];
                            case "confidence": return args[5];
                            default: return dflt(m2);
                        }
                    });
                }
                case "responseResult":
                case "continueWith":
                    return null;
                default:
                    if (m.getName().startsWith("response") || m.getName().startsWith("request")) return null;
                    throw new UnsupportedOperationException("FakeBurp factory: " + m.getName());
            }
        });
    }
}
