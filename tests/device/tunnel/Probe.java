package win.argosssss.tunprobe;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.net.ConnectivityManager;
import android.net.NetworkCapabilities;
import android.net.Uri;
import android.os.Binder;
import android.os.Bundle;
import java.io.DataInputStream;
import java.net.Proxy;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import javax.net.ssl.HttpsURLConnection;

/** Disposable companion APK with a separate UID. No default route or URL supplied by caller. */
public final class Probe extends ContentProvider {
    public boolean onCreate(){ return true; }
    @Override public Bundle call(String method, String nonce, Bundle extras) {
        if (!"win.argosssss.vpn".equals(getCallingPackage()) || !"probe".equals(method)
                || nonce == null || !nonce.matches("[0-9a-f]{32}")) throw new SecurityException();
        int uid=android.os.Process.myUid();
        if(uid==Binder.getCallingUid())throw new AssertionError("UIDs must differ");
        long id=Binder.clearCallingIdentity();
        try {
            Context c=getContext();
            ConnectivityManager cm=c.getSystemService(ConnectivityManager.class);
            NetworkCapabilities caps=cm.getNetworkCapabilities(cm.getActiveNetwork());
            if(caps==null || !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN))
                throw new IllegalStateException("Companion has no default VPN");
            URL endpoint=new URL("https://192.0.2.1/probe/"+nonce);
            HttpsURLConnection conn=(HttpsURLConnection)endpoint.openConnection(Proxy.NO_PROXY);
            conn.setConnectTimeout(6000);
            conn.setReadTimeout(6000);
            conn.setInstanceFollowRedirects(false);
            conn.setUseCaches(false);
            try {
                if (conn.getResponseCode()!=200)throw new IllegalStateException("HTTPS request failed");
                byte[] expected=("ARGOS/"+nonce).getBytes(StandardCharsets.US_ASCII);
                byte[] response=new byte[expected.length];
                try(DataInputStream stream=new DataInputStream(conn.getInputStream())){
                    stream.readFully(response);
                    if(stream.read()!=-1 || !Arrays.equals(response,expected))
                        throw new IllegalStateException("Different payload");
                }
                Bundle result=new Bundle();
                result.putInt("uid",uid);
                result.putString("reply",new String(response,StandardCharsets.US_ASCII));
                return result;
            } finally { conn.disconnect(); }
        } catch(Exception e) { throw new IllegalStateException("Test HTTPS request failed",e); }
        finally { Binder.restoreCallingIdentity(id); }
    }
    public Cursor query(Uri a,String[] b,String c,String[] d,String e){ throw new UnsupportedOperationException(); }
    public String getType(Uri a){ return null; }
    public Uri insert(Uri a,ContentValues b){ throw new UnsupportedOperationException(); }
    public int delete(Uri a,String b,String[] c){ throw new UnsupportedOperationException(); }
    public int update(Uri a,ContentValues b,String c,String[] d){ throw new UnsupportedOperationException(); }
}
