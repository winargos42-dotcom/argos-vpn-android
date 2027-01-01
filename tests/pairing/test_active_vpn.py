#!/usr/bin/env python3
"""JVM harness for the actual activity callbacks. No Android account or sockets."""
from pathlib import Path
import subprocess, sys, tempfile
ROOT=Path(__file__).resolve().parents[2]
JAVA=ROOT/'app/src/main/java/win/argosssss/vpn'
activity=(JAVA/'MainActivity.java').read_text()
screen=(JAVA/'VpnScreen.java').read_text()
pair=(JAVA/'Pairing.java').read_text()
tunnel=(JAVA/'Tunnel.java').read_text()
assert "telegram.setOnClickListener(v -> this.actions.activate())" in screen
assert 'cabinet.setOnClickListener(v -> this.actions.cabinet())' in screen
assert 'telegram.setEnabled(!busy)' not in screen
assert 'openTelegram("tg://resolve?domain=Argosvon_bot&start=vpn", null)' in pair
assert 'onKeys.receive(result, p.end, expiresAt);' in pair
assert 'out.putBoolean("pairingInterrupted"' in activity and 'putString(' not in activity
def section(txt,start,end):
 return txt[txt.index(start):txt.index(end,txt.index(start)+1)]
stubs=r"""
public class Controller {
 static class SystemClock {static long uptime; static long elapsedRealtime(){return uptime;}}
 static class Handler {
    Runnable exp;
    void removeCallbacks(Runnable r){ if(exp==r)exp=null;}
    void postDelayed(Runnable r,long ms){exp=r;}
 }
 static class Pairing {
    int starts,opens;
    void start(){starts++;}
    void cabinet(){opens++;}
    Object retain(){return null;}
 }
 static class Vault {
    int writes; String[] saved={}; boolean readFailed;
    void save(String[] links){saved=links.clone();writes++;}
    String[] read()throws Exception {if(readFailed)throw new Exception();return saved.clone();}
    void clear(){saved=new String[0];}
 }
 static class WindowManager {static class LayoutParams{static final int FLAG_SECURE=1;}}
 static class Window { void addFlags(int flag){check(flag==1);}}
 static class TextUtils {static String join(String joiner,String[] names){return String.join(joiner,names);}}
 static class Profiles { static String name(String x) {if("malformed".equals(x))throw new IllegalArgumentException();return x;}}
 static class AlertDialog {
    interface Click {void onClick(Object w,int i);}
    interface Cancel {void onCancel(Object w);}
    static class Builder {
        final AlertDialog d=new AlertDialog();
        Builder(Object o){}
        Builder setTitle(String s){return this;} Builder setMessage(String s){return this;}
        Builder setPositiveButton(String s,Click c){d.yes=c;return this;}
        Builder setNegativeButton(String s,Click c){d.no=c;return this;}
        Builder setOnCancelListener(Cancel c){d.cancel=c;return this;}
        AlertDialog create(){return d;}
    }
    boolean open; Click yes,no; Cancel cancel;
    void show(){open=true;} void dismiss(){open=false;} Window getWindow(){return new Window();}
 }
 static class Tunnel {
   @STATE@
   static State state;
   static void clearError(){check(state.idle());}
 }
 Handler ui=new Handler(); Vault vault=new Vault(); Pairing pairing=new Pairing();
 String[] nodes={}; boolean closing,dead; String notice="";
 void toast(String s){notice=s;} void draw(){}
 void reload(){ nodes=vault.readFailed||vault.saved.length==0?new String[0]:new String[vault.saved.length+1]; }
 boolean isFinishing(){return closing;} boolean isDestroyed(){return dead;}
 static void check(boolean test){if(!test)throw new AssertionError();}
 static void pass(String name){System.out.println("PASS "+name);}
 void state(boolean up,boolean busy){Tunnel.state=new Tunnel.State("","",up,busy);}
 void result(String[] data){confirmed(data,SystemClock.uptime+50000,System.currentTimeMillis()/1000+500);}
"""
cases=r"""
 void test(){
    String[] old={"VPS2","LC1"}, issued={"VPS2","BLR1","LC1","IS1"};
    nodes=new String[]{"Автовыбор","VPS2","LC1"};vault.saved=old.clone();foreground=true;
    state(false,false);activate();cabinet();check(pairing.starts==1 && pairing.opens==1);
    pass("off opens pairing and public menu");
    state(true,false);activate();cabinet();check(pairing.starts==2 && pairing.opens==2 && Tunnel.state.connected);
    pass("active opens pairing and public menu");
    state(false,true);activate();cabinet();check(pairing.starts==3 && pairing.opens==3 && Tunnel.state.busy);
    pass("reconnecting opens pairing and public menu");
    state(true,false);result(old);
    check(review==null && vault.writes==0 && notice.contains("уже сохранены") && Tunnel.state.connected);
    pass("existing profiles keep selected server");
    result(issued);check(review!=null && replacement==null && vault.writes==0 && Tunnel.state.connected);
    Object retained=onRetainNonConfigurationInstance();check(retained==review);
    state(false,true);checkReview();check(review!=null && replacement==null && vault.writes==0);
    state(false,false);foreground=false;checkReview();check(replacement==null && vault.writes==0);
    foreground=true;checkReview();check(replacement!=null && replacement.open);
    replacement.no.onClick(null,0);
    check(review==null && replacement==null && vault.writes==0 && java.util.Arrays.equals(old,vault.saved));
    pass("active to reconnect to idle waits for foreground then explicit decline");
    result(issued);AlertDialog first=replacement;
    state(true,false);first.yes.onClick(null,0);
    check(review!=null && vault.writes==0 && Tunnel.state.connected);
    state(false,false);checkReview();check(replacement!=null && replacement!=first);
    replacement.yes.onClick(null,0);
    check(vault.writes==1 && java.util.Arrays.equals(issued,vault.saved) && review==null);
    pass("VPN started while confirmation visible requires fresh consent");
    state(true,false);result(old);check(review!=null);
    SystemClock.uptime+=50000;ui.exp.run();check(review==null && vault.writes==1);
    state(false,false);checkReview();check(replacement==null);
    pass("monotonic deadline drops deferred result");
    confirmed(old,SystemClock.uptime+60000,System.currentTimeMillis()/1000);
    check(vault.writes==1 && review==null);pass("expired grant never writes");
    result(old);AlertDialog stale=replacement;check(stale.open);
    SystemClock.uptime+=50000;checkReview();check(replacement==null && !stale.open);
    stale.yes.onClick(null,0);check(vault.writes==1);
    pass("stale confirmation cannot replace profiles");
    state(true,false);result(old);activate();check(review==null);state(false,false);checkReview();
    check(vault.writes==1 && replacement==null);pass("new pairing discards prior deferred result");
    vault.readFailed=true;result(old);check(review==null&&vault.writes==1);vault.readFailed=false;
    pass("storage failure leaves previous profiles intact");
    result(new String[]{"malformed"});check(vault.writes==1 && review==null);
    pass("invalid profile display name rejected");
    dead=true;result(old);activate();check(review==null&&vault.writes==1&&pairing.starts==4);
    pass("destroyed activity ignores late delivery");
    dead=false;
    vault.readFailed=true;reload();check(nodes.length==0);vault.readFailed=false;
    result(old);check(replacement!=null && vault.writes==1);
    replacement.no.onClick(null,0);check(java.util.Arrays.equals(vault.saved,issued) && nodes.length==5);
    pass("transient Keystore failure at startup cannot cause silent replacement");
    nodes=new String[0];state(true,false);result(old);check(review!=null && replacement==null && nodes.length==5);
    state(false,false);checkReview();check(replacement!=null && vault.writes==1);
    replacement.cancel.onCancel(null);
    pass("storage recovers after active login still requires consent");
    state(true,false);result(old);Review held=(Review)onRetainNonConfigurationInstance();
    Controller next=new Controller();next.vault=vault;vault.readFailed=true;
    next.reload();next.hold(held);next.foreground=true;next.state(false,false);next.checkReview();
    check(next.replacement!=null && vault.writes==1);next.replacement.no.onClick(null,0);
    check(java.util.Arrays.equals(vault.saved,issued));endReview(null);
    pass("rotation with unreadable storage does not overwrite profiles");
    nodes=new String[0];vault.readFailed=false;result(issued);check(nodes.length==5 && review==null && vault.writes==1);
    pass("restores labels when existing profiles match after a read error");
    vault.readFailed=true;reload();accept(old,null);
    check(vault.writes==1);vault.readFailed=false;
    pass("manual recovery cannot write without explicit replacement");
    nodes=new String[0];vault.saved=new String[0];result(issued);
    check(vault.writes==2 && review==null);pass("idle first login saves four profiles");
 }
 public static void main(String[] arg){new Controller().test();}
}
"""
src=stubs.replace('@STATE@',section(tunnel,'static final class State','private static final State IDLE'))
src+=section(activity,'private static final class Review','private String[] nodes')
src+=section(activity,'public Object onRetainNonConfigurationInstance()', 'protected void onSaveInstanceState')
src+=section(activity,'public void cabinet()','public void importKeys()')
assert all(k not in src for k in ('startService(', 'startForegroundService(','.STOP','requestConnection()'))
with tempfile.TemporaryDirectory() as tmp:
 d=Path(tmp)
 (d/'Controller.java').write_text(src+cases)
 subprocess.run(['java','com.sun.tools.javac.Main','-encoding','UTF-8','Controller.java'],cwd=d,timeout=60,check=True)
 subprocess.run(['java','-ea','-cp',tmp,'Controller'],cwd=d,timeout=25,check=True)
