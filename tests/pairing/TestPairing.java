package win.argosssss.vpn;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.net.SocketTimeoutException;
import javax.net.ssl.SSLHandshakeException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import org.json.JSONArray;
import org.json.JSONObject;

/** JVM end of the offline test. Only use the private pipes opened by test_pairing.py. */
public final class TestPairing {
    private static void require(boolean valid, String reason) {
        if (!valid) throw new AssertionError(reason);
    }

    // Exercise the shipped validation code without changing its visibility or creating an Activity.
    private static Method method(String name, Class<?>... types) throws Exception {
        Method m = Pairing.class.getDeclaredMethod(name, types);
        m.setAccessible(true);
        return m;
    }

    private static void reject(Method parser, JSONObject body, long now) throws Exception {
        try {
            parser.invoke(null, body, now);
            throw new AssertionError("Invalid pairing response accepted");
        } catch (InvocationTargetException e) {
            Throwable cause = e.getCause();
            if (!(cause instanceof IOException || cause instanceof IllegalArgumentException)) throw e;
        }
    }

    // Derive additional cases from the synthetic TCP profiles supplied by test_pairing.py.
    private static String variant(String link, String host, String alpn) throws Exception {
        byte[] decoded = Base64.getDecoder().decode(link.substring("vmess://".length()));
        JSONObject key = new JSONObject(new String(decoded, StandardCharsets.UTF_8));
        if (host != null) key.put("add", host).put("sni", host).put("ps", "ARGOS IS1 24h");
        if (alpn != null) key.put("net", "xhttp").put("port", "443").put("alpn", alpn);
        return "vmess://" + Base64.getEncoder().encodeToString(key.toString().getBytes(StandardCharsets.UTF_8));
    }

    private static JSONArray array(String... keys) {
        JSONArray result = new JSONArray();
        for (String key : keys) result.put(key);
        return result;
    }

    private static void expect(Method parser, JSONObject body, long now, String[] base,
                               String... transports) throws Exception {
        String[] expected = Arrays.copyOf(base, base.length + transports.length);
        System.arraycopy(transports, 0, expected, base.length, transports.length);
        String[] result = (String[]) parser.invoke(null, body, now);
        require(Arrays.equals(expected, result), "Pairing profile order or content changed");
        require(Arrays.equals(result, Profiles.parse(String.join("\n", result))), "Extended vault payload changed");
    }

    private static void extended(Method parser, JSONObject response, long now, String[] links) throws Exception {
        String is1 = variant(links[2], "vpn-is1.argosssss.win", null);
        String[] four = {links[0], links[1], links[2], is1};
        String[] h2 = new String[4], h3 = new String[4];
        for (int i = 0; i < four.length; i++) {
            h2[i] = variant(four[i], null, "h2");
            h3[i] = variant(four[i], null, "h3");
        }
        // Intentionally interleave nodes and ALPN values. The server chooses their order.
        String[] six = {h3[2], h2[1], h2[0], h3[1], h2[2], h3[0]};
        String[] eight = {h2[3], h3[2], h2[1], h3[3], h2[0], h3[1], h2[2], h3[0]};
        JSONObject threeNodes = new JSONObject(response.toString());
        expect(parser, threeNodes.put("transport_keys", array()), now, links);
        expect(parser, threeNodes.put("transport_keys", array(h2[2])), now, links, h2[2]);
        expect(parser, threeNodes.put("transport_keys", array(six)), now, links, six);
        JSONObject fourNodes = new JSONObject(response.toString()).put("extra_keys", array(is1));
        expect(parser, fourNodes, now, four);
        expect(parser, fourNodes.put("transport_keys", array()), now, four);
        expect(parser, fourNodes.put("transport_keys", array(eight)), now, four, eight);

        reject(parser, threeNodes.put("transport_keys", array(h2[3])), now);
        reject(parser, threeNodes.put("transport_keys", array(h3[0], h2[2], h3[0])), now);
        reject(parser, threeNodes.put("transport_keys", array(is1)), now);
        reject(parser, threeNodes.put("transport_keys", array(six).put(h3[3])), now);
        reject(parser, fourNodes.put("transport_keys", array(eight).put(h2[0])), now);
        reject(parser, fourNodes.put("transport_keys", array(h3[1], links[2])), now);
        reject(parser, fourNodes.put("transport_keys", array().put(123)), now);
        reject(parser, fourNodes.put("transport_keys", array(h3[0] + "\n" + h2[0])), now);
        reject(parser, new JSONObject(response.toString()).put("extra_keys", array(h2[3])), now);
        reject(parser, new JSONObject(response.toString()).put("extra_keys", array(is1, is1)), now);
        reject(parser, new JSONObject(response.toString()).put("keys", array(links[0], h3[1], links[2])), now);
        reject(parser, new JSONObject(response.toString()).put("keys", array(four)), now);
    }

    public static void main(String[] args) throws Exception {
        boolean full = args.length == 1 && "--extended".equals(args[0]);
        require(full || args.length == 0, "Unexpected pairing test argument");
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        Method encode = method("base64", byte[].class);
        Method validLink = method("validLink", String.class, String.class);
        Method parser = method("profiles", JSONObject.class, long.class);
        Method draft = method("confirmationUri", String.class, String.class, String.class);
        Method statusRetry = method("retryableExchangeStatus", int.class);
        Method errorRetry = method("transientExchangeError", Exception.class);
        for (int retry : new int[]{202, 429, 502, 503, 504})
            require((boolean) statusRetry.invoke(null, retry), "Transient condition must keep pairing");
        for (int stop : new int[]{200, 400, 401, 403, 404, 409, 410})
            require(!(boolean) statusRetry.invoke(null, stop), "Terminal status retried");
        require((boolean) errorRetry.invoke(null, new SocketTimeoutException()), "Socket timeout not retried");
        require(!(boolean) errorRetry.invoke(null, new SSLHandshakeException("fixture")), "TLS error retried");
        require(!(boolean) errorRetry.invoke(null, new IOException("invalid response")), "Malformed response retried");
        byte[] random = new byte[32];
        new SecureRandom().nextBytes(random);
        String verifier = (String) encode.invoke(null, random);
        byte[] hash = MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII));
        System.out.println(new JSONObject().put("challenge", encode.invoke(null, hash)));

        JSONObject ticket = new JSONObject(in.readLine());
        String id = ticket.getString("id");
        String url = ticket.getString("url");
        require((boolean) validLink.invoke(null, id, url), "Telegram link rejected");
        require(!(boolean) validLink.invoke(null, id, url + "x"), "Mismatched Telegram ticket accepted");
        require(ticket.get("code") instanceof String && ticket.getString("code").matches("[0-9]{8}"),
                "Eight ASCII digits required");
        String bot = url.substring("https://t.me/".length(), url.indexOf('?'));
        require(draft.invoke(null, id, url, "00123456").equals(
                "tg://resolve?domain=" + bot + "&text=%2Fconfirm%2000123456"),
                "Native draft must preserve leading zeroes and fixed destination");
        for (String bad : new String[]{"1234567", "12345678&x=y"}) {
            try {
                draft.invoke(null, id, url, bad);
                throw new AssertionError("Invalid confirmation accepted");
            } catch (InvocationTargetException e) {
                require(e.getCause() instanceof IOException, "Unexpected exception");
            }
        }
        for (String bad : new String[]{url+"x", url.replace("https://t.me/", "https://example.test/")}) {
            try {
                draft.invoke(null, id, bad, "12345678");
                throw new AssertionError("Untrusted confirmation destination accepted");
            } catch (InvocationTargetException e) {
                require(e.getCause() instanceof IOException, "Unexpected exception");
            }
        }
        Method launch = method("startUri", String.class, String.class);
        System.out.println(new JSONObject().put("launch", launch.invoke(null, id, url))
                .put("draft", draft.invoke(null, id, url, ticket.getString("code"))));
        int ttl = ticket.getInt("expires_in");
        require(ttl > 0 && ttl <= 300, "Unsupported ticket lifetime");
        System.out.println(new JSONObject().put("id", id).put("verifier", verifier));

        JSONObject response = new JSONObject(in.readLine());
        long now = System.currentTimeMillis() / 1000;
        String[] links = (String[]) parser.invoke(null, response, now);
        String[] names = {"VPS2", "BLR1", "LC1", "IS1"};
        require(links.length == (full ? 12 : 3), "Incomplete pairing response");
        if (full) {
            require(response.getJSONArray("extra_keys").length() == 1, "Wrong IS1 count");
            require(response.getJSONArray("transport_keys").length() == 8, "Wrong XHTTP count");
        }
        // The same newline round trip is used by Vault.save and Vault.read.
        require(Arrays.equals(links, Profiles.parse(String.join("\n", links))), "Vault payload changed");
        for (int i = 0; i < links.length; i++) {
            boolean transport = i >= names.length;
            String alpn = i % 2 == 0 ? "h2" : "h3";
            String expected = transport ? names[(i - names.length) / 2] + (i % 2 == 0 ? " · H2" : " · H3")
                                        : names[i];
            require(expected.equals(Profiles.name(links[i])), "Wrong node or transport order");
            String field = i < 3 ? "keys" : transport ? "transport_keys" : "extra_keys";
            int index = i < 3 ? i : transport ? i - names.length : 0;
            require(links[i].equals(response.getJSONArray(field).getString(index)), "Key changed");
            JSONObject out = new JSONObject(Profiles.config(links[i])).getJSONArray("outbounds").getJSONObject(0);
            require("vmess".equals(out.getString("protocol")), "Unexpected tunnel protocol");
            JSONObject stream = out.getJSONObject("streamSettings");
            require("tls".equals(stream.getString("security")), "TLS required");
            require((transport ? "xhttp" : "tcp").equals(stream.getString("network")), "Wrong network");
            require(out.getJSONObject("settings").getInt("port") == (transport ? 443 : 24443), "Wrong port");
            if (transport) {
                JSONArray protocols = stream.getJSONObject("tlsSettings").getJSONArray("alpn");
                require(protocols.length() == 1 && alpn.equals(protocols.getString(0)), "Wrong ALPN");
            }
        }
        if (!full) extended(parser, response, now, links);
        reject(parser, response, response.getLong("expires_at"));
        reject(parser, response.put("keys", new JSONArray().put(links[0]).put(links[1])), now);
        reject(parser, response.put("keys", new JSONArray().put(links[0]).put(links[0]).put(links[2])), now);
        reject(parser, response.put("keys", new JSONArray().put(links[1]).put(links[0]).put(links[2])), now);
    }
}
