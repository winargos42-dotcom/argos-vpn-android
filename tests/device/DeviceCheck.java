package win.argosssss.vpn;

import android.app.*;
import android.content.*;
import android.net.VpnService;
import android.os.*;
import android.view.accessibility.AccessibilityNodeInfo;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;

/** Only compiled into the temporary, self-instrumenting emulator build. */
public final class DeviceCheck extends Instrumentation {
    public void onCreate(Bundle b){super.onCreate(b);start();}
    private static void ensure(boolean ok,String name){if(!ok)throw new AssertionError(name);}
    private void approveTestVpn() throws Exception{
        UiAutomation ui=getUiAutomation();
        for(int i=0;i<60;i++){
            Thread.sleep(250);
            AccessibilityNodeInfo root=ui.getRootInActiveWindow();
            if(root==null || !"com.android.vpndialogs".contentEquals(root.getPackageName()))continue;
            List<AccessibilityNodeInfo> controls=root.findAccessibilityNodeInfosByViewId("android:id/button1");
            if(controls.size()==1 && controls.get(0).isEnabled()
                    && controls.get(0).performAction(AccessibilityNodeInfo.ACTION_CLICK))return;
        }
        throw new AssertionError("Android VPN approval dialog not available");
    }
    public void onStart(){
        Bundle out=new Bundle();
        int result=Activity.RESULT_CANCELED;
        Context c=getTargetContext();
        Vault vault=new Vault(c);
        try(ServerSocket peer=new ServerSocket(24443,1,InetAddress.getByName("127.0.0.1"))){
            ensure(Build.FINGERPRINT.contains("generic") || Build.MODEL.contains("sdk_gphone")
                    || Build.PRODUCT.startsWith("sdk_"),"Disposable emulator required");
            String data="{\"v\":\"2\",\"add\":\"127.0.0.1\",\"sni\":\"127.0.0.1\",\"port\":\"24443\","
                +"\"id\":\"01234567-89ab-4cde-8fed-0123456789ab\",\"aid\":\"0\",\"net\":\"tcp\",\"tls\":\"tls\",\"scy\":\"aes-128-gcm\"}";
            String link="vmess://"+Base64.getEncoder().encodeToString(data.getBytes(StandardCharsets.US_ASCII));
            vault.save(Profiles.parse(link));
            ensure(link.equals(vault.read()[0]),"Keystore round trip failed");
            out.putString("keystore","PASS");
            Intent open=new Intent(c,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            MainActivity a=(MainActivity)startActivitySync(open);
            waitForIdleSync();
            runOnMainSync(a::toggle);
            if(VpnService.prepare(c)!=null)approveTestVpn();
            peer.setSoTimeout(24000);
            try(Socket client=peer.accept()){
                client.setSoTimeout(5000);
                DataInputStream in=new DataInputStream(client.getInputStream());
                ensure(in.readUnsignedByte()==22 && in.readUnsignedByte()==3,"Missing Xray TLS handshake");
                out.putString("xray","TLS_CLIENT_HELLO");
                boolean found=false;
                for(NetworkInterface iface:java.util.Collections.list(NetworkInterface.getNetworkInterfaces())){
                    if(!iface.getName().startsWith("tun"))continue;
                    for(InetAddress addr:java.util.Collections.list(iface.getInetAddresses()))
                        if("172.19.0.1".equals(addr.getHostAddress()))found=true;
                }
                ensure(found,"TUN address missing");
                out.putString("tun","PASS");
                ensure(!Tunnel.state.connected,"False success before TLS authentication");
            }
            // Two attempts can each use a 6 s primary and a 12 s fallback probe.
            for(int i=0;i<225&&!Tunnel.state.idle();i++)Thread.sleep(200);
            ensure(Tunnel.state.idle() && !Tunnel.state.title.isEmpty(),"Missing failure state");
            out.putString("negative","PASS");
            result=Activity.RESULT_OK;
        }catch(Throwable failure){
            out.putString("failure",failure.toString()+" / "+Tunnel.state.title+" "+Tunnel.state.detail);
        }finally{
            c.stopService(new Intent(c,Tunnel.class));
            try{vault.clear();}catch(Exception ignored){}
            finish(result,out);
        }
    }
}
