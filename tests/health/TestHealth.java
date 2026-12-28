package win.argosssss.vpn;

import java.io.IOException;
import java.net.ConnectException;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import javax.net.ssl.SSLHandshakeException;

public final class TestHealth {
    private static void require(boolean value) {
        if (!value) throw new AssertionError();
    }
    private static void scenario(IOException first,IOException second,boolean cancel) throws Exception {
        List<String> calls = new ArrayList<>();
        Throwable observed = null;
        try {
            HealthProbe.check((host, path) -> {
                calls.add(host + path);
                if (cancel) Thread.currentThread().interrupt();
                IOException next = calls.size()==1 ? first : second;
                if (next != null) throw next;
            });
        } catch (IOException | InterruptedException error) {
            observed = error;
        } finally {
            Thread.interrupted();
        }
        boolean retry = first != null && !(first instanceof ConnectException) && !cancel;
        require(calls.size() == (retry ? 2 : 1));
        require(calls.get(0).equals("vpn-app.argosssss.win/health"));
        if (retry) require(calls.get(1).equals("www.cloudflare.com/cdn-cgi/trace"));
        if (cancel) require(observed instanceof InterruptedException);
        else require(observed == (retry ? second : first));
    }
    public static void main(String[] args) throws Exception {
        if (args.length == 0) {
            scenario(null,null,false);
            scenario(new ConnectException(),null,false);
            scenario(new SocketTimeoutException(),null,false);
            scenario(new SSLHandshakeException("primary"),null,false);
            scenario(new IOException(),new IOException(),false);
            scenario(new IOException(),null,true);
            System.out.println("PASS 6 health selection cases");
            return;
        }
        boolean success = false;
        try {
            HealthProbe.check(Integer.parseInt(args[0]),"testuser".getBytes(StandardCharsets.US_ASCII),
                            "testpass".getBytes(StandardCharsets.US_ASCII));
            success = true;
        } catch (IOException expected) {
            if ("ok".equals(args[1])) throw expected;
        }
        require(success == "ok".equals(args[1]));
    }
}
