package win.argosssss.vpn;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.Base64;
import org.json.JSONObject;

/** JVM host checks. Only synthetic key material is used. */
public final class TestProfiles {
    private static final String ID = "01234567-89ab-4cde-8fed-0123456789ab";
    private static int checked;
    private static void check(boolean yes) {
        checked++;
        if (!yes) throw new AssertionError("Profile assertion " + checked);
    }
    private static String raw(String host) {
        return "{\"v\":\"2\",\"ps\":\"ARGOS VPS2 24h\",\"add\":\"" + host +
            "\",\"port\":\"24443\",\"id\":\"" + ID + "\",\"aid\":\"0\",\"scy\":\"aes-128-gcm\"," +
            "\"net\":\"tcp\",\"type\":\"none\",\"host\":\"\",\"path\":\"\",\"tls\":\"tls\"," +
            "\"sni\":\"" + host + "\",\"alpn\":\"\",\"fp\":\"\"}";
    }
    private static String wrap(String json) {
        return "vmess://" + Base64.getEncoder().encodeToString(json.getBytes(StandardCharsets.UTF_8));
    }
    private interface Call { void run() throws Exception; }
    private static void reject(Call test) throws Exception {
        try {
            test.run();
            throw new AssertionError("Invalid profile accepted, check " + (checked + 1));
        } catch (IllegalArgumentException ex) {
            String message = ex.getMessage();
            check(!message.contains(ID) && !message.contains("vmess://") && ex.getCause() == null);
        }
    }
    private static void checkConfig(String uri, String host, int port, String dir, String name) throws Exception {
        checkConfig(uri, host, port, dir, name, null);
    }
    private static void checkConfig(String uri, String host, int port, String dir, String name,
                                    String alpn) throws Exception {
        check(host.equals(Profiles.serverHost(uri)));
        check(port == Profiles.serverPort(uri));
        String tunJson = Profiles.config(uri);
        String socksJson = Profiles.probeConfig(uri, 30597, "tester", "probe-pass");
        JSONObject tun = new JSONObject(tunJson);
        JSONObject socks = new JSONObject(socksJson);
        check(tun.getJSONArray("inbounds").length() == 1);
        JSONObject in = tun.getJSONArray("inbounds").getJSONObject(0);
        check(in.getString("protocol").equals("tun"));
        check(in.getJSONObject("settings").getInt("mtu") == 1400);
        check(!in.getJSONObject("settings").has("autoSystemRoutingTable"));
        check(tun.getJSONArray("outbounds").length() == 1);
        check(socks.getJSONArray("outbounds").toString().equals(tun.getJSONArray("outbounds").toString()));
        JSONObject out = tun.getJSONArray("outbounds").getJSONObject(0);
        check("vmess".equals(out.getString("protocol")));
        JSONObject vmess = out.getJSONObject("settings");
        check(host.equals(vmess.getString("address")));
        check(vmess.getInt("port") == port);
        check(vmess.getString("id").equals(ID));
        check(vmess.getString("security").equals("aes-128-gcm"));
        JSONObject stream = out.getJSONObject("streamSettings");
        check((alpn == null ? "tcp" : "xhttp").equals(stream.getString("network")));
        check("tls".equals(stream.getString("security")));
        JSONObject tls = stream.getJSONObject("tlsSettings");
        check(!tls.optBoolean("allowInsecure"));
        check(host.equals(tls.getString("serverName")));
        if (alpn == null) {
            check(!tls.has("alpn") && !stream.has("xhttpSettings"));
        } else {
            check("1.3".equals(tls.getString("minVersion")));
            check(tls.getJSONArray("alpn").length() == 1);
            check(alpn.equals(tls.getJSONArray("alpn").getString(0)));
        }
        check("none".equals(tun.getJSONObject("log").getString("logLevel")));
        check(socks.getJSONArray("inbounds").length() == 1);
        JSONObject local = socks.getJSONArray("inbounds").getJSONObject(0);
        check("127.0.0.1".equals(local.getString("listen")) && local.getInt("port") == 30597);
        check("socks".equals(local.getString("protocol")));
        JSONObject opts = local.getJSONObject("settings");
        check(!opts.getBoolean("udp") && "password".equals(opts.getString("auth")));
        check("tester".equals(opts.getJSONArray("accounts").getJSONObject(0).getString("user")));
        check("probe-pass".equals(opts.getJSONArray("accounts").getJSONObject(0).getString("pass")));
        if (dir != null) {
            Files.write(Paths.get(dir, name + "-tun.json"), tunJson.getBytes(StandardCharsets.UTF_8));
            Files.write(Paths.get(dir, name + "-probe.json"), socksJson.getBytes(StandardCharsets.UTF_8));
        }
    }

    private static void guest(String[] hosts, String[] links, String dir) throws Exception {
        String guest = raw(hosts[0]).replace("24443", "10443").replace("ARGOS VPS2 24h", "АРГОС Гость");
        String gcm = wrap(guest);
        String capital = wrap(guest.replace(ID, ID.toUpperCase(java.util.Locale.ROOT)));
        String[] copied = Profiles.parse("\uFEFFГостевой доступ\u00A0" + capital + "\u202F");
        check(copied.length == 1 && Profiles.name(copied[0]).equals("VPS2 Гость"));
        checkConfig(copied[0], hosts[0], 10443, null, "uppercase");

        String auto = wrap(guest.replace("aes-128-gcm", "auto"));
        for (String uri : new String[] {gcm, auto, wrap(guest.replace("\"10443\"", "10443"))}) {
            String[] imported = Profiles.parse("Гостевой ключ\n" + uri);
            check(imported.length == 1 && imported[0].equals(uri));
            check("VPS2 Гость".equals(Profiles.name(imported[0])));
            // Both guest inputs must produce an explicit AES-GCM outbound on the guest port.
            checkConfig(imported[0], hosts[0], 10443, uri.equals(auto) ? dir : null, "VPS2-guest");
        }
        for (String bad : new String[] {
                raw(hosts[1]).replace("24443", "10443"),
                raw(hosts[2]).replace("24443", "10443"),
                raw(hosts[0]).replace("aes-128-gcm", "auto"),
                guest.replace("10443", "10444"), guest.replace("10443", "443"),
                guest.replace("aes-128-gcm", "none"), guest.replace("tcp", "ws"),
                guest.replace("\"sni\":\"" + hosts[0], "\"sni\":\"" + hosts[1]),
                guest.replace("\"tls\":\"tls\"", "\"tls\":\"\""),
                guest.replace(ID, ID.replace("-4cde-", "-1cde-")),
                guest.replace("{", "{\"allowInsecure\":true,"),
                guest.replace("{", "{\"port\":24443,")
        }) reject(() -> Profiles.parse(wrap(bad)));
        reject(() -> Profiles.parse(auto + "\n" + gcm));
        for (String link : links) {
            reject(() -> Profiles.parse(link + "\n" + gcm));
            reject(() -> Profiles.parse(auto + "\n" + link));
        }
    }

    private static String xhttp(String host, String alpn) {
        return raw(host).replace("\"24443\"", "\"443\"").replace("\"tcp\"", "\"xhttp\"")
            .replace("\"alpn\":\"\"", "\"alpn\":\"" + alpn + "\"");
    }

    private static void transports(String[] hosts, String[] labels, String dir) throws Exception {
        String[] all = new String[12];
        int count = 0;
        for (int i = 0; i < hosts.length; i++) {
            String tcp = wrap(raw(hosts[i]));
            check(labels[i].equals(Profiles.name(tcp)));
            checkConfig(tcp, hosts[i], 24443, i == 3 ? dir : null, labels[i]);
            all[count++] = tcp;
            for (String alpn : new String[] {"h2", "h3"}) {
                String json = xhttp(hosts[i], alpn);
                String quoted = wrap(json);
                String numeric = wrap(json.replace("\"443\"", "443"));
                all[count++] = quoted;
                for (String uri : new String[] {quoted, numeric}) {
                    check(Arrays.equals(new String[] {uri}, Profiles.parse(uri)));
                    String label = labels[i] + ("h2".equals(alpn) ? " · H2" : " · H3");
                    check(label.equals(Profiles.name(uri)));
                    check(Profiles.usesQuic(uri) == "h3".equals(alpn));
                    checkConfig(uri, hosts[i], 443, uri.equals(quoted) ? dir : null,
                                labels[i] + "-" + alpn, alpn);
                }
                // Duplicates are defined by node and transport, not URI encoding or UUID.
                String otherId = wrap(json.replace(ID, "abcdef01-89ab-4cde-8fed-0123456789ab"));
                reject(() -> Profiles.parse(quoted + "\n" + numeric));
                reject(() -> Profiles.parse(quoted + "\n" + otherId));
            }
        }
        check(count == 12);
        for (int n = 1; n <= all.length; n++) {
            String[] subset = Arrays.copyOf(all, n);
            check(Arrays.equals(subset, Profiles.parse(String.join("\n", subset))));
        }
        String[] mixed = {all[11], all[7], all[0], all[6], all[4], all[10]};
        check(Arrays.equals(mixed, Profiles.parse(String.join(" ", mixed))));
        reject(() -> Profiles.parse(String.join("\n", all) + "\n" + all[9]));
        String guest = wrap(raw(hosts[0]).replace("24443", "10443"));
        for (String uri : all) {
            reject(() -> Profiles.parse(guest + "\n" + uri));
            reject(() -> Profiles.parse(uri + "\n" + guest));
        }

        String good = xhttp(hosts[2], "h2");
        for (String bad : new String[] {
                good.replace("xhttp", "tcp"), good.replace("xhttp", "ws"),
                good.replace("\"443\"", "24443"), good.replace("\"443\"", "\"8443\""),
                xhttp(hosts[0], "h3").replace("\"443\"", "\"10443\""),
                raw(hosts[0]).replace("24443", "10443").replace("\"alpn\":\"\"", "\"alpn\":\"h3\""),
                good.replace("\"h2\"", "\"\""), good.replace("\"alpn\":\"h2\",", ""),
                good.replace("h2", "h2,h3"), good.replace("h2", "http/1.1"),
                good.replace("h2", "H2"), good.replace("\"h2\"", "[\"h2\"]"),
                good.replace("\"tls\":\"tls\"", "\"tls\":\"\""),
                good.replace("aes-128-gcm", "auto"), good.replace("none", "http"),
                good.replace("\"aid\":\"0\"", "\"aid\":\"2\""),
                good.replace(ID, ID.replace("-4cde-", "-1cde-")),
                good.replace(ID, ID.replace("-8fed-", "-7fed-")),
                good.replace(hosts[2], hosts[2] + ".example.org"),
                good.replace("\"sni\":\"" + hosts[2], "\"sni\":\"" + hosts[3]),
                good.replace("\"host\":\"\"", "\"host\":\"elsewhere\""),
                good.replace("\"path\":\"\"", "\"path\":\"/override\""),
                good.replace("\"fp\":\"\"", "\"fp\":\"random\""),
                good.replace("{", "{\"allowInsecure\":true,"),
                good.replace("{", "{\"alpn\":\"h3\","),
                good.replace("{", "{\"xhttpSettings\":{},")
        }) {
            String uri = wrap(bad);
            reject(() -> Profiles.parse(uri));
            reject(() -> Profiles.config(uri));
            reject(() -> Profiles.probeConfig(uri, 30597, "tester", "probe-pass"));
        }
    }

    public static void main(String[] args) throws Exception {
        String dir = args.length == 1 ? args[0] : null;
        String[] hosts = {"162.35.34.118", "vpn-blr1.argosssss.win", "vpn-lc1.argosssss.win",
                          "vpn-is1.argosssss.win"};
        String[] labels = {"VPS2", "BLR1", "LC1", "IS1"};
        String[] links = {wrap(raw(hosts[0])), wrap(raw(hosts[1])), wrap(raw(hosts[2]))};
        String text = "ARGOS VPN — тест\r\nVPS2:\r\n" + links[0] +
            "\n\nBLR1: `" + links[1] + "`\nLC1:\n" + links[2] + "\n";
        String[] parsed = Profiles.parse(text);
        check(parsed.length == 3);
        for (int i = 0; i < 3; i++) {
            String uri = parsed[i];
            check(links[i].equals(uri));
            check(labels[i].equals(Profiles.name(uri)));
            check(Profiles.parse(uri.replace("=", "")).length == 1);
            checkConfig(uri, hosts[i], 24443, dir, labels[i]);
        }
        check(Profiles.parse(links[1] + " " + links[0]).length == 2);
        guest(hosts, links, dir);
        transports(hosts, labels, dir);
        String good = raw(hosts[1]);
        check(Profiles.parse(wrap(good.replace("\"24443\"", "24443"))).length == 1);
        for (String bad : new String[] {
                good.replace("24443","443"), good.replace("aes-128-gcm","auto"),
                good.replace("tcp","ws"), good.replace("\"tls\":\"tls\"", "\"tls\":\"\""),
                good.replace("\"aid\":\"0\"", "\"aid\":\"2\""), good.replace(ID, "secret"),
                good.replace("\"v\":\"2\"", "\"v\":\"3\""), good.replace("none","http"),
                good.replace(hosts[1], "vpn-blr1.argosssss.win.example.org"),
                good.replace("\"sni\":\"" + hosts[1], "\"sni\":\"" + hosts[0]),
                good.replace("\"host\":\"\"", "\"host\":\"elsewhere\""),
                good.replace("\"fp\":\"\"", "\"fp\":\"random\""),
                good.replace("\"alpn\":\"\"", "\"alpn\":\"h2\""),
                good.replace("\"path\":\"\"", "\"path\":\"abc\""),
                good.replace("{","{\"allowInsecure\":true,"), good.replace("{","{\"v\":\"2\","),
                good.replace("}",",}"), good + "{}", "{\"a\": []}", "null", ""
        }) reject(() -> Profiles.parse(wrap(bad)));
        for (String bad : new String[] {null, "", "vmess://!!!", "just text", "broken" + links[0],
                links[0] + "#arg", links[0] + "\n" + links[0], "vmess://!\n" + links[0],
                links[0] + " vmess://!", text + links[1], new String(new char[16385])}) {
            reject(() -> Profiles.parse(bad));
        }
        reject(() -> Profiles.config(wrap(good + "{}")));
        reject(() -> Profiles.name("vmess://abc!"));
        reject(() -> Profiles.probeConfig(links[0], 0, "test", "secret"));
        reject(() -> Profiles.probeConfig(links[0], 65536, "test", "secret"));
        reject(() -> Profiles.probeConfig(links[0], 30597, "", "secret"));
        reject(() -> Profiles.probeConfig(links[0], 30597, "test", null));
        System.out.println("PASS: " + checked + " profile assertions");
    }
}
