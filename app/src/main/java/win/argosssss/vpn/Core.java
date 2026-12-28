package win.argosssss.vpn;

import org.json.JSONObject;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;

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
    void check() throws Exception {
        HealthProbe.check(port,user,password);
    }
}
