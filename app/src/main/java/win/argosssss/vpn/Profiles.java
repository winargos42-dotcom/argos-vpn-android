package win.argosssss.vpn;

import org.json.JSONArray;
import org.json.JSONObject;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Only ARGOS-issued VMess TCP+TLS profiles. Never load a supplied core configuration. */
public final class Profiles {
    private static final String SCHEME = "vmess://";
    private static final String[] HOSTS = {
        "162.35.34.118", "vpn-blr1.argosssss.win", "vpn-lc1.argosssss.win",
        "vpn-is1.argosssss.win"
    };
    private static final String[] LABELS = {"VPS2", "BLR1", "LC1", "IS1"};
    private static final Pattern LINK = Pattern.compile(
        "(?<!\\S)`?(vmess://[a-zA-Z0-9+/]{20,2048}={0,2})`?(?!\\S)");
    private static final Pattern UUID4 = Pattern.compile(
        "[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}");
    // Labels can contain Unicode. Never use input labels for routing. Do not rely on
    // JSONTokener's permissive treatment of comments, duplicate names or suffixes.
    private static final Pattern FIELD = Pattern.compile(
        "\\s*\"(v|ps|add|port|id|aid|scy|net|type|host|path|tls|sni|alpn|fp)\"\\s*:\\s*"
        + "(?:\"((?:[^\"\\\\\\p{Cntrl}]|\\\\u[0-9a-fA-F]{4}){0,96})\"|(0|2|24443|10443))\\s*([,}])");
    private final int node;
    private final boolean guest;
    private final String id;

    private Profiles(int node, String id, boolean guest) {
        this.guest = guest;
        this.node = node;
        this.id = id;
    }

    private static IllegalArgumentException invalid() {
        return new IllegalArgumentException("Нужны действующие ключи VMess от ARGOS VPN.");
    }

    public static String[] parse(String text) throws Exception {
        if (text == null || text.length() > 16384) throw invalid();
        if (text.startsWith("\uFEFF")) text=text.substring(1);
        text=text.replace('\u00a0',' ').replace('\u202f',' ');
        Map<Integer, String> nodes = new LinkedHashMap<>();
        Matcher matches = LINK.matcher(text);
        int start = 0;
        boolean guest = false;
        while (matches.find()) {
            if (guest || text.indexOf(SCHEME, start) != matches.start(1) || nodes.size() >= HOSTS.length)
                throw invalid();
            String uri = matches.group(1);
            Profiles p = decode(uri);
            guest = p.guest;
            if (guest && !nodes.isEmpty()) throw invalid();
            if (nodes.put(p.node, uri) != null) throw invalid();
            start = matches.end();
        }
        if (nodes.isEmpty() || text.indexOf(SCHEME, start) >= 0) throw invalid();
        return nodes.values().toArray(new String[0]);
    }

    private static Profiles decode(String uri) {
        if (uri == null || !uri.startsWith(SCHEME) || uri.length() > 2060) throw invalid();
        String encoded = uri.substring(SCHEME.length());
        byte[] raw;
        try {
            raw = Base64.getDecoder().decode(encoded);
        } catch (IllegalArgumentException ex) {
            throw invalid();
        }
        String padded = Base64.getEncoder().encodeToString(raw);
        if (!padded.equals(encoded) && !padded.replace("=", "").equals(encoded)) throw invalid();
        String json = new String(raw, StandardCharsets.UTF_8);
        if (json.indexOf('\uFFFD') >= 0) throw invalid();
        if (!json.startsWith("{") || !json.endsWith("}")) throw invalid();
        Map<String, String> fields = new HashMap<>();
        Matcher item = FIELD.matcher(json);
        int pos = 1;
        while (true) {
            if (!item.region(pos, json.length()).lookingAt()) throw invalid();
            String key = item.group(1);
            String value = item.group(2);
            if (value == null) {
                if (!("aid".equals(key) || "v".equals(key) || "port".equals(key))) throw invalid();
                value = item.group(3);
            }
            if ("id".equals(key)) value=value.toLowerCase(java.util.Locale.ROOT);
            if (fields.put(key, value) != null) throw invalid();
            pos = item.end();
            if ("}".equals(item.group(4))) break;
        }
        int node = -1;
        for (int i = 0; i < HOSTS.length; i++) {
            if (HOSTS[i].equals(fields.get("add"))) node = i;
        }
        boolean guest = node == 0 && "10443".equals(fields.get("port"));
        if (pos != json.length() || node < 0 || !HOSTS[node].equals(fields.get("sni"))
                || !"2".equals(fields.get("v")) || (!guest && !"24443".equals(fields.get("port")))
                || !"0".equals(fields.get("aid")) || !"tcp".equals(fields.get("net"))
                || !"tls".equals(fields.get("tls"))
                || !("aes-128-gcm".equals(fields.get("scy")) || (guest && "auto".equals(fields.get("scy"))))
                || !"none".equals(fields.getOrDefault("type", "none"))
                || !UUID4.matcher(fields.getOrDefault("id", "")).matches()) throw invalid();
        for (String key : new String[] {"host", "path", "alpn", "fp"}) {
            if (!fields.getOrDefault(key, "").isEmpty()) throw invalid();
        }
        return new Profiles(node, fields.get("id"), guest);
    }

    public static String name(String uri) throws Exception {
        Profiles p = decode(uri);
        return p.guest ? "VPS2 Гость" : LABELS[p.node];
    }

    static String serverHost(String uri) { return HOSTS[decode(uri).node]; }
    static int serverPort(String uri) { return decode(uri).guest ? 10443 : 24443; }

    // Xray 26.12.22 requires a flat VMess outbound. Never copy raw settings
    // from an import. TLS certificate verification remains enabled by default.
    private static String build(String uri, JSONObject inbound) throws Exception {
        Profiles p = decode(uri);
        String host = HOSTS[p.node];
        JSONObject tls = new JSONObject().put("serverName", host);
        JSONObject stream = new JSONObject().put("network", "tcp").put("security", "tls")
            .put("tlsSettings", tls);
        JSONObject settings = new JSONObject().put("address", host).put("port", p.guest ? 10443 : 24443)
            .put("id", p.id).put("security", "aes-128-gcm");
        JSONObject vmess = new JSONObject().put("protocol", "vmess").put("tag", "argos")
            .put("settings", settings).put("streamSettings", stream);
        JSONObject log = new JSONObject().put("access", "none").put("error", "none")
            .put("logLevel", "none");
        return new JSONObject().put("inbounds", new JSONArray().put(inbound))
            .put("outbounds", new JSONArray().put(vmess)).put("log", log).toString();
    }

    /** The Android VpnService supplies the TUN descriptor and manages all routes. */
    public static String config(String uri) throws Exception {
        JSONObject tun = new JSONObject().put("name", "argos0").put("mtu", 1400);
        return build(uri, new JSONObject().put("protocol", "tun").put("settings", tun));
    }

    /** Short-lived credentialed listener for the preflight probe only. */
    public static String probeConfig(String uri, int port, String username, String password)
            throws Exception {
        if (port < 1024 || port > 65535 || username == null || password == null
                || !username.matches("[!-~]{1,255}") || !password.matches("[!-~]{1,255}"))
            throw new IllegalArgumentException("Некорректные параметры проверки.");
        JSONObject user = new JSONObject().put("user", username).put("pass", password);
        JSONObject settings = new JSONObject().put("auth", "password").put("udp", false)
            .put("accounts", new JSONArray().put(user));
        return build(uri, new JSONObject().put("protocol", "socks").put("listen", "127.0.0.1")
            .put("port", port).put("settings", settings));
    }
}
