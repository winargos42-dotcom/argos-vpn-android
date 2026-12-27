package win.argosssss.vpn;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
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

    public static void main(String[] args) throws Exception {
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        Method encode = method("base64", byte[].class);
        Method validLink = method("validLink", String.class, String.class);
        Method parser = method("profiles", JSONObject.class, long.class);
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
        int ttl = ticket.getInt("expires_in");
        require(ttl > 0 && ttl <= 300, "Unsupported ticket lifetime");
        System.out.println(new JSONObject().put("id", id).put("verifier", verifier));

        JSONObject response = new JSONObject(in.readLine());
        long now = System.currentTimeMillis() / 1000;
        String[] links = (String[]) parser.invoke(null, response, now);
        String[] names = {"VPS2", "BLR1", "LC1"};
        require(links.length == names.length, "Incomplete pairing response");
        // The same newline round trip is used by Vault.save and Vault.read.
        require(Arrays.equals(links, Profiles.parse(String.join("\n", links))), "Vault payload changed");
        for (int i = 0; i < links.length; i++) {
            require(names[i].equals(Profiles.name(links[i])), "Wrong node");
            require(links[i].equals(response.getJSONArray("keys").getString(i)), "Key changed");
            JSONObject out = new JSONObject(Profiles.config(links[i])).getJSONArray("outbounds").getJSONObject(0);
            require("vmess".equals(out.getString("protocol")), "Unexpected tunnel protocol");
            require("tls".equals(out.getJSONObject("streamSettings").getString("security")), "TLS required");
        }
        reject(parser, response, response.getLong("expires_at"));
        reject(parser, response.put("keys", new JSONArray().put(links[0]).put(links[1])), now);
        reject(parser, response.put("keys", new JSONArray().put(links[0]).put(links[0]).put(links[2])), now);
        reject(parser, response.put("keys", new JSONArray().put(links[1]).put(links[0]).put(links[2])), now);
    }
}
