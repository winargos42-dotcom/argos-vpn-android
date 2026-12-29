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
        ConnectionProbe.run(this::get);
    }
    private void get(String host,String path,int expected,int timeout) throws IOException {
        try(Socket s=new Socket()){
            s.connect(new InetSocketAddress("127.0.0.1",port),700);
            s.setSoTimeout(timeout==6000?5500:timeout);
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
                tls.setSSLParameters(params);tls.setSoTimeout(timeout);tls.startHandshake();
                tls.getOutputStream().write(("GET "+path+" HTTP/1.1\r\nHost: "+host+
                    "\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
                byte[] status=new byte[13];new DataInputStream(tls.getInputStream()).readFully(status);
                require(new String(status,0,12,StandardCharsets.US_ASCII).matches("HTTP/1[.][01] "+expected)
                        && (status[12]==' ' || status[12]=='\r'));
            }
        }
    }
}
