package win.argosssss.vpn;
import android.app.*;
import android.content.*;
import android.net.*;
import android.os.*;
import android.view.View;
import android.view.ViewGroup;
import android.view.accessibility.AccessibilityNodeInfo;
import org.json.JSONArray;
import org.json.JSONObject;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

/** Test-only. Installed alongside the independently sandboxed HTTPS requester. */
public final class PositiveCheck extends Instrumentation {
    private String stage="init";
    @Override public void onCreate(Bundle b){super.onCreate(b);start();}
    private static void require(boolean ok){if(!ok)throw new AssertionError();}
    // Remap only after the real parser and config builder have run. Keep
    // the original guest port. No test traffic may leave loopback.
    private static volatile int downPort;
    static void localPorts(JSONObject config) throws Exception {
        JSONArray out=config.getJSONArray("outbounds");
        require(out.length()==1);
        JSONObject vmess=out.getJSONObject(0);
        JSONObject settings=vmess.getJSONObject("settings");
        JSONObject stream=vmess.getJSONObject("streamSettings");
        require("127.0.0.1".equals(settings.getString("address")));
        int port=settings.getInt("port");
        if("tcp".equals(stream.getString("network"))){
            require(port==10443 || port==24443);
            settings.put("port",10443);
            return;
        }
        require(port==443 && "xhttp".equals(stream.getString("network")));
        JSONArray alpn=stream.getJSONObject("tlsSettings").getJSONArray("alpn");
        require(alpn.length()==1);
        String protocol=alpn.getString(0);
        require("h2".equals(protocol) || "h3".equals(protocol));
        int h2Port=downPort;
        settings.put("port","h3".equals(protocol) ? 12443 : (h2Port==0 ? 11443 : h2Port));
    }
    private static String profile(String transport) throws Exception {
        boolean tcp="tcp".equals(transport);
        String id=tcp ? "@UUID_TCP@" : "h2".equals(transport) ? "@UUID_H2@" : "@UUID_H3@";
        JSONObject raw=new JSONObject().put("v","2").put("add","127.0.0.1").put("sni","127.0.0.1")
            .put("port",tcp?"24443":"443").put("id",id).put("aid","0").put("scy","aes-128-gcm")
            .put("tls","tls").put("net",tcp?"tcp":"xhttp");
        if(!tcp)raw.put("alpn",transport);
        return "vmess://"+Base64.getEncoder().encodeToString(raw.toString().getBytes(StandardCharsets.UTF_8));
    }
    private void checkTransport(MainActivity a,Vault vault,String name) throws Exception {
        stage=name+"-import";
        boolean fallback="fallback".equals(name);
        String links=fallback ? profile("h2")+"\n"+profile("tcp") : profile(name);
        vault.save(Profiles.parse(links));
        require(vault.read().length==(fallback ? 2 : 1));
        stage=name+"-start";
        if(fallback){
            // Accept and immediately drop one actual H2 connection, then
            // leave that port closed. Do not synthesize a health result.
            try(ServerSocket down=new ServerSocket(0,1,InetAddress.getByName("127.0.0.1"))){
                down.setSoTimeout(12000);
                downPort=down.getLocalPort();
                runOnMainSync(a::toggle);
                stage="fallback-h2-attempt";
                down.accept().close();
            }
        }else runOnMainSync(a::toggle);
        stage=name+"-health";
        for(int i=0;i<230&&!Tunnel.state.connected;i++)Thread.sleep(150);
        require(Tunnel.state.connected && !Tunnel.state.busy && tun());
        String expected=Profiles.name(profile(fallback ? "tcp" : name));
        require(Tunnel.state.detail.startsWith(expected+"  ·"));
        stage=name+"-second-uid";
        secondUid(a);
        stage=name+"-disconnect";
        runOnMainSync(a::toggle);
        stopped();
        downPort=0;
    }
    // Only the disposable copy of Core.check calls this gate. A successful
    // check must always go through the actual VMess and HTTPS fixture.
    private static volatile boolean gated;
    private static final Semaphore entered=new Semaphore(0),resumeCheck=new Semaphore(0),interrupted=new Semaphore(0);
    static void beforeCheck() throws Exception {
        if(!gated)return;
        entered.release();
        try{
            if(!resumeCheck.tryAcquire(20,TimeUnit.SECONDS))throw new IOException("test timeout");
        }catch(InterruptedException e){interrupted.release();throw e;}
        if(gated)throw new IOException("test outage");
    }
    private static boolean clickCancel(View v){
        if(v.isShown() && v.isEnabled() && v.isClickable() && "Отменить".equals(v.getContentDescription()))
            return v.performClick();
        if(v instanceof ViewGroup){
            ViewGroup group=(ViewGroup)v;
            for(int i=0;i<group.getChildCount();i++)if(clickCancel(group.getChildAt(i)))return true;
        }
        return false;
    }
    private void busy(String title) throws Exception {
        stage="state-"+title;
        for(int i=0;i<80 && !title.equals(Tunnel.state.title);i++)Thread.sleep(100);
        Tunnel.State s=Tunnel.state;
        require(title.equals(s.title) && s.busy && !s.connected && !s.idle() && tun());
    }
    private void stopped() throws Exception {
        for(int i=0;i<50&&(!Tunnel.state.idle()||tun());i++)Thread.sleep(150);
        require(Tunnel.state.idle() && Tunnel.state.title.isEmpty() && !tun());
        waitForIdleSync();
    }
    private void cancelStart(MainActivity a) throws Exception {
        stage="start-pending";
        gated=true;
        runOnMainSync(a::toggle);
        require(entered.tryAcquire(10,TimeUnit.SECONDS));
        busy("Подключаемся");
        stage="cancel-button";
        boolean[] clicked={false};
        for(int i=0;i<50 && !clicked[0];i++){
            runOnMainSync(()->clicked[0]=clickCancel(a.getWindow().getDecorView()));
            if(!clicked[0])Thread.sleep(100);
        }
        require(clicked[0] && interrupted.tryAcquire(5,TimeUnit.SECONDS));
        stopped();
        gated=false;
    }
    private void outage(MainActivity a) throws Exception {
        stage="start-before-outage";
        runOnMainSync(a::toggle);
        for(int i=0;i<130&&!Tunnel.state.connected;i++)Thread.sleep(150);
        require(Tunnel.state.connected && !Tunnel.state.busy && tun());
        stage="first-failure";
        gated=true;
        require(entered.tryAcquire(15,TimeUnit.SECONDS));
        resumeCheck.release();
        stage="second-failure";
        require(entered.tryAcquire(10,TimeUnit.SECONDS));
        busy("Проверяем связь");
        resumeCheck.release();
        busy("Нет связи");
        stage="retry-check";
        require(entered.tryAcquire(20,TimeUnit.SECONDS));
        busy("Восстановление связи");
        gated=false;
        resumeCheck.release();
        stage="recovered";
        for(int i=0;i<130&&!Tunnel.state.connected;i++)Thread.sleep(150);
        require(Tunnel.state.connected && !Tunnel.state.busy && tun());
    }
    private void secondUid(Context c) throws Exception {
        String nonce=UUID.randomUUID().toString().replace("-","");
        Bundle res=c.getContentResolver().call(Uri.parse("content://win.argosssss.tunprobe"),"probe",nonce,null);
        require(res!=null && ("ARGOS/"+nonce).equals(res.getString("reply")));
        int uid=res.getInt("uid",-1);
        require(uid>0 && uid!=android.os.Process.myUid() && Tunnel.state.connected && tun());
    }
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
                +"\"id\":\"@UUID_TCP@\",\"aid\":\"0\",\"net\":\"tcp\",\"tls\":\"tls\",\"scy\":\"auto\"}";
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
                secondUid(c);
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
            cancelStart(a);
            report.putString("cancel","BUTTON_INTERRUPTED_CHECK_AND_RELEASED_TUN");
            outage(a);
            stage="second-uid-after-recovery";
            secondUid(c);
            stage="disconnect-after-recovery";
            runOnMainSync(a::toggle);
            stopped();
            report.putString("recovery","BUSY_TUN_AND_SECOND_UID_HTTPS_PASS");
            report.putString("payload","SECOND_UID_GUEST_HTTPS_PASS");
            for(String alpn:new String[]{"h2","h3"}){
                checkTransport(a,vault,alpn);
                report.putString(alpn,"XHTTP_SECOND_UID_HTTPS_AND_DISCONNECT_PASS");
            }
            checkTransport(a,vault,"fallback");
            report.putString("fallback","H2_DOWN_TO_TCP_SECOND_UID_HTTPS_PASS");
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
