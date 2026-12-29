package win.argosssss.vpn;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.net.ConnectException;
import javax.net.ssl.SSLException;

/** Both HTTPS checks run inside the same authenticated Xray session. */
final class ConnectionProbe {
    interface Attempt {
        void get(String host,String path,int status,int timeout) throws IOException;
    }
    private ConnectionProbe() {}
    static void run(Attempt test) throws IOException {
        try {
            test.get("vpn-app.argosssss.win","/health",200,6000);
        } catch (ConnectException | SSLException failed) {
            // Let the worker retry local startup. Never ignore a TLS failure.
            throw failed;
        } catch (IOException first) {
            if (Thread.currentThread().isInterrupted()) throw new InterruptedIOException();
            try {
                test.get("www.google.com","/generate_204",204,12000);
            } catch (IOException second) {
                second.addSuppressed(first);
                throw second;
            }
        }
    }
}
