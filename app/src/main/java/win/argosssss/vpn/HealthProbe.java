package win.argosssss.vpn;

import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import javax.net.ssl.*;

/** Each attempt opens an authenticated stream on the same local Xray instance.
 * The remote hostname travels inside SOCKS5. Neither URL is opened directly. */
final class HealthProbe {
    private static final String PRIMARY="vpn-app.argosssss.win";
    private static final String BACKUP="www.cloudflare.com";

    interface Attempt {
        void get(String host,String path) throws IOException;
    }
    static void check(Attempt attempt) throws IOException,InterruptedException {
        try {
            attempt.get(PRIMARY,"/health");
        } catch (ConnectException starting) {
            // Tunnel retries the local listener while Xray starts.
            throw starting;
        } catch (IOException primaryFailed) {
            if(Thread.currentThread().isInterrupted())throw new InterruptedException();
            attempt.get(BACKUP,"/cdn-cgi/trace");
        }
    }
    static void check(int port,byte[] user,byte[] password) throws IOException,InterruptedException {
        check((host,path)->get(port,user,password,host,path));
    }
    private static void require(boolean ok) throws IOException{if(!ok)throw new IOException();}
    private static void get(int port,byte[] user,byte[] password,String host,String path) throws IOException {
        try(Socket s=new Socket(Proxy.NO_PROXY)){
            s.connect(new InetSocketAddress("127.0.0.1",port),700);
            s.setSoTimeout(5500);
            DataInputStream in=new DataInputStream(s.getInputStream());
            DataOutputStream out=new DataOutputStream(s.getOutputStream());
            out.write(new byte[]{5,1,2});
            require(in.readUnsignedShort()==0x0502);
            out.writeByte(1);out.writeByte(user.length);out.write(user);
            out.writeByte(password.length);out.write(password);
            require(in.readUnsignedShort()==0x0100);
            out.write(new byte[]{5,1,0,3});out.writeByte(host.length());out.writeBytes(host);out.writeShort(443);
            require(in.readUnsignedShort()==0x0500 && in.readUnsignedByte()==0);
            int kind=in.readUnsignedByte();
            int len=kind==1?4:kind==4?16:kind==3?in.readUnsignedByte():0;
            require(len>0);in.readFully(new byte[len+2]);
            SSLSocketFactory factory=(SSLSocketFactory)SSLSocketFactory.getDefault();
            try(SSLSocket tls=(SSLSocket)factory.createSocket(s,host,443,true)){
                SSLParameters params=tls.getSSLParameters();
                params.setEndpointIdentificationAlgorithm("HTTPS");
                tls.setSSLParameters(params);tls.setSoTimeout(6000);tls.startHandshake();
                tls.getOutputStream().write(("GET "+path+" HTTP/1.1\r\nHost: "+host+
                    "\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
                byte[] status=new byte[13];new DataInputStream(tls.getInputStream()).readFully(status);
                require(new String(status,StandardCharsets.US_ASCII).matches("HTTP/1[.][01] 200 "));
            }
        }
    }
}
