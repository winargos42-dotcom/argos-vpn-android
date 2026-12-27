package win.argosssss.vpn;

import org.json.JSONObject;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import javax.net.ssl.*;

/** Owned by the tunnel worker. The SOCKS listener is strictly local, random and authenticated. */
final class Core implements AutoCloseable {
    static { System.loadLibrary("bridge"); }
    private static native int launch(String path,int tun,byte[] config);
    private static native boolean alive(int pid);
    private static native void stop(int pid);
    private static final String HEALTH="vpn-app.argosssss.win";
    private final int port;
    private final byte[] user,password;
    private int pid;
    private static byte[] random(){
        byte[] raw=new byte[24];
        new SecureRandom().nextBytes(raw);
        return Base64.getUrlEncoder().withoutPadding().encode(raw);
    }
    Core(String path,int tun,String uri) throws Exception {
        user=random();password=random();
        try(ServerSocket s=new ServerSocket(0,1,InetAddress.getByName("127.0.0.1"))){
            port=s.getLocalPort();
        }
        JSONObject config=new JSONObject(Profiles.config(uri));
        JSONObject check=new JSONObject(Profiles.probeConfig(uri,port,
            new String(user,StandardCharsets.US_ASCII),new String(password,StandardCharsets.US_ASCII)));
        config.getJSONArray("inbounds").put(check.getJSONArray("inbounds").getJSONObject(0));
        pid=launch(path,tun,config.toString().getBytes(StandardCharsets.UTF_8));
        if(pid<=0)throw new IOException();
    }
    boolean running(){
        if(pid>0 && alive(pid))return true;
        pid=0;return false;
    }
    public void close(){if(pid>0){stop(pid);pid=0;}}
    private static void require(boolean ok) throws IOException{if(!ok)throw new IOException();}
    // The health check must traverse this exact Xray outbound, never a direct fallback.
    void check() throws Exception {
        try(Socket s=new Socket()){
            s.connect(new InetSocketAddress("127.0.0.1",port),700);
            s.setSoTimeout(5500);
            DataInputStream in=new DataInputStream(s.getInputStream());
            DataOutputStream out=new DataOutputStream(s.getOutputStream());
            out.write(new byte[]{5,1,2});
            require(in.readUnsignedShort()==0x0502);
            out.writeByte(1);out.writeByte(user.length);out.write(user);
            out.writeByte(password.length);out.write(password);
            require(in.readUnsignedShort()==0x0100);
            out.write(new byte[]{5,1,0,3});out.writeByte(HEALTH.length());out.writeBytes(HEALTH);out.writeShort(443);
            require(in.readUnsignedShort()==0x0500 && in.readUnsignedByte()==0);
            int kind=in.readUnsignedByte();
            int len=kind==1?4:kind==4?16:kind==3?in.readUnsignedByte():0;
            require(len>0);in.readFully(new byte[len+2]);
            SSLSocketFactory factory=(SSLSocketFactory)SSLSocketFactory.getDefault();
            try(SSLSocket tls=(SSLSocket)factory.createSocket(s,HEALTH,443,true)){
                SSLParameters params=tls.getSSLParameters();
                params.setEndpointIdentificationAlgorithm("HTTPS");
                tls.setSSLParameters(params);tls.setSoTimeout(6000);tls.startHandshake();
                tls.getOutputStream().write(("GET /health HTTP/1.1\r\nHost: "+HEALTH+
                    "\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
                byte[] status=new byte[12];new DataInputStream(tls.getInputStream()).readFully(status);
                require(new String(status,StandardCharsets.US_ASCII).matches("HTTP/1[.]([01]) [1-5][0-9]{2}"));
            }
        }
    }
}
