package win.argosssss.vpn;

import java.io.EOFException;
import java.io.IOException;
import java.net.ConnectException;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLHandshakeException;

/** Exercise the production decision logic with scripted responses and no sockets. */
public final class TestConnectionProbe {
    private static int passed;

    private static void require(boolean condition, String reason) {
        if (!condition) throw new AssertionError(reason);
    }

    private static void scenario(String name, boolean expectSuccess, IOException... responses) {
        int[] calls = {0};
        IOException failure = null;
        try {
            ConnectionProbe.run((host, path, status, timeout) -> {
                int i = calls[0]++;
                require(i < responses.length, name + " unexpected attempt " + (i + 1));
                if (i == 0) {
                    require("vpn-app.argosssss.win".equals(host) && "/health".equals(path)
                        && status == 200 && timeout == 6000, name + " primary request");
                } else {
                    require(i == 1 && "www.google.com".equals(host) && "/generate_204".equals(path)
                        && status == 204 && timeout == 12000, name + " fallback request");
                }
                if (responses[i] != null) throw responses[i];
            });
        } catch (IOException e) {
            failure = e;
        }
        require(calls[0] == responses.length, name + " expected " + responses.length
            + " attempts, got " + calls[0]);
        require((failure == null) == expectSuccess, name + " unexpected result");
        // Tunnel must still distinguish the local startup race from a TLS error.
        if (responses[0] instanceof ConnectException)
            require(failure instanceof ConnectException, name + " lost local connection error");
        if (responses[0] instanceof SSLException)
            require(failure instanceof SSLException, name + " lost TLS error");
        passed++;
    }

    public static void main(String[] args) {
        scenario("healthy", true, (IOException) null);
        scenario("HTTP 503", true, new IOException("unexpected HTTP 503"), null);
        scenario("slow primary", true, new SocketTimeoutException(), null);
        scenario("DNS failure", true, new UnknownHostException(), null);
        scenario("truncated response", true, new EOFException(), null);
        scenario("SOCKS not listening", false, new ConnectException());
        scenario("TLS failure", false, new SSLException("TLS"));
        scenario("certificate rejected", false, new SSLHandshakeException("certificate"));
        scenario("both timed out", false, new SocketTimeoutException(), new SocketTimeoutException());
        scenario("wrong HTTP statuses", false, new IOException("HTTP 403"), new IOException("HTTP 200"));
        scenario("fallback TLS failed", false, new EOFException(), new SSLHandshakeException("TLS"));
        scenario("SOCKS stopped", false, new IOException("HTTP 503"), new ConnectException());
        Thread.currentThread().interrupt();
        try {
            scenario("cancelled before fallback", false, new SocketTimeoutException());
        } finally {
            Thread.interrupted();
        }
        System.out.println("PASS ConnectionProbe " + passed + " offline cases");
    }
}
