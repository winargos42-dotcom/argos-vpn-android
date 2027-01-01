#!/usr/bin/env python3
"""Exercise normal Android Intent dispatch with local, in-memory activity stubs."""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[2]
source = (root / "app/src/main/java/win/argosssss/vpn/Pairing.java").read_text()


def section(start, end):
    begin = source.index(start)
    return source[begin:source.index(end, begin + 1)]


java = r"""
import java.io.IOException;
import java.util.*;
public class IntentDispatch {
    static class Uri {
        String value;
        static Uri parse(String s){Uri u=new Uri();u.value=s;return u;}
    }
    static class Intent {
        static final String ACTION_VIEW="view", CATEGORY_BROWSABLE="browsable";
        String uri,pkg; boolean publicLink;
        Intent(String action,Uri u){assert action.equals(ACTION_VIEW);uri=u.value;}
        Intent setPackage(String p){pkg=p;return this;}
        Intent addCategory(String c){assert c.equals(CATEGORY_BROWSABLE);publicLink=true;return this;}
    }
    static class Host {
        Set<String> installed=new HashSet<>();
        List<Intent> attempts=new ArrayList<>();
        Intent seen;
        boolean finishing,destroyed;
        boolean isFinishing(){return finishing;}
        boolean isDestroyed(){return destroyed;}
        void startActivity(Intent i){
            attempts.add(i);
            if(!installed.contains(i.pkg))throw new IllegalStateException();
            seen=i;
        }
    }
    static class Toast {
        static int LENGTH_LONG=1, notices;
        static Toast makeText(Host h,String s,int n){assert !s.isEmpty();return new Toast();}
        void show(){notices++;}
    }
    Host host=new Host();
    boolean closed;
    static void pass(String s){System.out.println("PASS "+s);}
"""
java += section("private static final String CABINET", "private static final String MANUAL")
java += section("private void open(String url)", "public Object retain()")
java += section("private static boolean validLink", "private static String base64")
java += r"""
    public static void main(String[] args) throws Exception{
        String store="org.telegram.messenger", direct="org.telegram.messenger.web";
        String menu="tg://resolve?domain=Argosvon_bot&start=vpn";
        String id="T".repeat(32);
        String request=startUri(id,"https://t.me/ExampleBot?start=av2_"+id);
        assert request.equals("tg://resolve?domain=ExampleBot&start=av2_"+id);
        for(String pkg:new String[]{store,direct}){
            IntentDispatch d=new IntentDispatch();
            d.host.installed.add(pkg);
            d.cabinet();
            assert d.host.seen.pkg.equals(pkg) && d.host.seen.uri.equals(menu);
            assert !d.host.seen.publicLink;
            pass("menu opens "+pkg);
            assert pkg.equals(d.openTelegram(request,null));
            assert d.host.seen.uri.equals(request) && d.host.seen.pkg.equals(pkg);
            assert !d.host.seen.publicLink;
            int before=d.host.attempts.size();
            d.host.installed.add(store);
            assert pkg.equals(d.openTelegram(request,pkg));
            assert d.host.seen.uri.equals(request) && d.host.seen.pkg.equals(pkg);
            assert d.host.attempts.size()==before+1;
            pass("repeat reopens same request and package "+pkg);
        }
        IntentDispatch web=new IntentDispatch();
        web.host.installed.add(null);
        assert web.openTelegram(request,null)==null;
        assert web.host.seen==null && web.host.attempts.size()==2;
        for(Intent i:web.host.attempts)assert i.pkg!=null && !i.publicLink;
        pass("browser alone cannot receive a private request");
        web.cabinet();
        assert web.host.seen.publicLink && web.host.seen.pkg==null;
        assert web.host.seen.uri.equals("https://t.me/Argosvon_bot?start=vpn");
        pass("HTTPS fallback is only the public bot menu");
        IntentDispatch none=new IntentDispatch();
        none.cabinet();
        assert none.host.seen==null && Toast.notices==1;
        pass("no handler gives feedback");
        IntentDispatch ended=new IntentDispatch();
        ended.closed=true;ended.cabinet();
        ended.closed=false;ended.host.finishing=true;ended.cabinet();
        ended.host.finishing=false;ended.host.destroyed=true;ended.cabinet();
        assert ended.host.attempts.isEmpty();
        pass("no launch from a closed or destroyed host");
    }
}
"""
with tempfile.TemporaryDirectory() as tmp:
    wd = Path(tmp)
    (wd / "IntentDispatch.java").write_text(java)
    subprocess.run(["java", "com.sun.tools.javac.Main", "-encoding", "UTF-8",
                    "IntentDispatch.java"], cwd=wd, check=True, timeout=60)
    subprocess.run(["java", "-ea", "-cp", tmp, "IntentDispatch"], cwd=wd, check=True, timeout=25)
