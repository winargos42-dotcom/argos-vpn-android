package win.argosssss.vpn;
import android.app.*;
import android.content.*;
import android.net.*;
import android.os.*;
import android.view.accessibility.AccessibilityNodeInfo;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.UUID;

/** Test-only. Installed alongside the independently sandboxed HTTPS requester. */
public final class PositiveCheck extends Instrumentation {
    private String stage="init";
    @Override public void onCreate(Bundle b){super.onCreate(b);start();}
    private static void require(boolean ok){if(!ok)throw new AssertionError();}
    private void approve() throws Exception {
        UiAutomation ui=getUiAutomation();
        for(int i=0;i<65;i++){
            Thread.sleep(250);
            AccessibilityNodeInfo root=ui.getRootInActiveWindow();
            if(root==null||!"com.android.vpndialogs".contentEquals(root.getPackageName()))continue;
            List<AccessibilityNodeInfo> controls=root.findAccessibilityNodeInfosByViewId("android:id/button1");
            if(controls.size()==1 && controls.get(0).isEnabled()
                    && controls.get(0).performAction(AccessibilityNodeInfo.ACTION_CLICK))return;
        }
        throw new AssertionError();
    }
    private static boolean tun() throws IOException{
        for(NetworkInterface nic:Collections.list(NetworkInterface.getNetworkInterfaces())){
            if(!nic.getName().startsWith("tun"))continue;
            for(InetAddress addr:Collections.list(nic.getInetAddresses()))
                if("172.19.0.1".equals(addr.getHostAddress()))return true;
        }
        return false;
    }
    @Override public void onStart(){
        Context c=getTargetContext();
        Vault vault=new Vault(c);
        int status=Activity.RESULT_CANCELED;
        Bundle report=new Bundle();
        java.lang.Process peer=null;
        try{
            require(Build.VERSION.SDK_INT==35 && (Build.FINGERPRINT.contains("generic")
                    || Build.MODEL.contains("sdk_gphone") || Build.PRODUCT.startsWith("sdk_")));
            require(!tun() && Tunnel.state.idle());
            stage="local-vmess";
            String binary=c.getApplicationInfo().nativeLibraryDir+"/libxray.so";
            ProcessBuilder builder=new ProcessBuilder(binary,"run","-format","json","-c","stdin:");
            builder.environment().remove("XRAY_TUN_FD");
            builder.redirectOutput(new File("/dev/null"));
            builder.redirectError(new File("/dev/null"));
            peer=builder.start();
            try(InputStream source=c.getResources().openRawResource(R.raw.peer);
                    OutputStream sink=peer.getOutputStream()){
                byte[] buf=new byte[4096];int count;
                while((count=source.read(buf))!=-1)sink.write(buf,0,count);
            }
            for(int i=0;i<65;i++){
                require(peer.isAlive());
                try(Socket s=new Socket()){
                    s.connect(new InetSocketAddress("127.0.0.1",10443),300);break;
                }catch(IOException ex){if(i==64)throw ex;Thread.sleep(100);}
            }
            stage="guest";
            String raw="{\"v\":\"2\",\"ps\":\"Гость\",\"add\":\"127.0.0.1\",\"sni\":\"127.0.0.1\",\"port\":\"10443\","
                +"\"id\":\"@UUID@\",\"aid\":\"0\",\"net\":\"tcp\",\"tls\":\"tls\",\"scy\":\"auto\"}";
            String link="vmess://"+Base64.getEncoder().encodeToString(raw.getBytes(StandardCharsets.UTF_8));
            vault.save(Profiles.parse(link));
            require("VPS2 Гость".equals(Profiles.name(vault.read()[0])));
            stage="android-consent";
            Intent open=new Intent(c,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            MainActivity a=(MainActivity)startActivitySync(open);
            waitForIdleSync();
            for(int cycle=1;cycle<=2;cycle++){
                stage="start-cycle-"+cycle;
                runOnMainSync(a::toggle);
                if(VpnService.prepare(c)!=null)approve();
                stage="health";
                for(int i=0;i<130&&!Tunnel.state.connected;i++)Thread.sleep(150);
                require(Tunnel.state.connected && peer.isAlive() && tun());
                stage="second-uid";
                String nonce=UUID.randomUUID().toString().replace("-","");
                Bundle res=c.getContentResolver().call(Uri.parse("content://win.argosssss.tunprobe"),"probe",nonce,null);
                require(res!=null && ("ARGOS/"+nonce).equals(res.getString("reply")));
                int uid=res.getInt("uid",-1);
                require(uid>0 && uid!=android.os.Process.myUid() && Tunnel.state.connected && tun());
                report.putString("roundtrip","SECOND_UID_HTTPS_OK");
                stage="disconnect-button";
                runOnMainSync(a::toggle);
                for(int i=0;i<50&&(!Tunnel.state.idle()||tun());i++)Thread.sleep(150);
                stage="return-to-idle";
                require(Tunnel.state.idle());
                stage="release-tun";
                require(!tun());
                report.putString("cycle"+cycle,"HTTPS_AND_DISCONNECT_PASS");
                waitForIdleSync();
            }
            report.putString("payload","SECOND_UID_GUEST_HTTPS_PASS");
            status=Activity.RESULT_OK;
        }catch(Throwable t){report.putString("failure",stage+" "+t.getClass().getSimpleName());}
        finally{
            if(!Tunnel.state.idle())c.startService(new Intent(c,Tunnel.class).setAction(Tunnel.STOP));
            if(peer!=null)peer.destroyForcibly();
            try{vault.clear();}catch(Exception ignored){}
            finish(status,report);
        }
    }
}
