package win.argosssss.vpn;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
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
        check("tcp".equals(stream.getString("network")));
        check("tls".equals(stream.getString("security")));
        check(!stream.getJSONObject("tlsSettings").optBoolean("allowInsecure"));
        check(host.equals(stream.getJSONObject("tlsSettings").getString("serverName")));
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

    public static void main(String[] args) throws Exception {
        String dir = args.length == 1 ? args[0] : null;
        String[] hosts = {"162.35.34.118", "vpn-blr1.argosssss.win", "vpn-lc1.argosssss.win"};
        String[] labels = {"VPS2", "BLR1", "LC1"};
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
