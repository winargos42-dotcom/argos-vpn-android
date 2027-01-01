package win.argosssss.vpn;

import android.app.*;
import android.content.*;
import android.content.pm.PackageManager;
import android.net.VpnService;
import android.os.*;
import android.text.*;
import android.view.*;
import android.widget.*;

public final class MainActivity extends Activity implements VpnScreen.Actions {
    private VpnScreen screen;
    private Vault vault;
    private Pairing pairing;
    // A verified result can wait in memory only until the original deadlines.
    // No links are written to savedInstanceState or to the currently running tunnel.
    private static final class Review {
        final String[] links;
        final long end, expires;
        Review(String[] links,long end,long expires){
            this.links=links;this.end=end;this.expires=expires;
        }
        boolean valid(){
            return SystemClock.elapsedRealtime()<end && System.currentTimeMillis()/1000<expires;
        }
    }
    private Review review;
    private AlertDialog replacement;
    private boolean foreground;
    private final Runnable expireReview=()->{
        if(review!=null && !review.valid())endReview("Срок заявки истёк. Сохранённые профили не изменились.");
    };
    private String[] nodes=new String[0];
    private int choice;
    private final Handler ui=new Handler(Looper.getMainLooper());
    private Tunnel.State last;
    private final Runnable refresh=new Runnable(){
        public void run(){
            if(last!=Tunnel.state)draw();
            checkReview();
            ui.postDelayed(this,450);
        }
    };
    public void onCreate(Bundle b){
        super.onCreate(b);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        screen=new VpnScreen(this,this);
        setContentView(screen.view());
        vault=new Vault(this);
        pairing=new Pairing(this,this::confirmed);
        reload();
        Object retained=getLastNonConfigurationInstance();
        if(retained instanceof Review)hold((Review)retained);
        else pairing.restore(retained, b!=null && b.getBoolean("pairingInterrupted"));
    }
    public Object onRetainNonConfigurationInstance(){return review!=null?review:pairing.retain();}
    protected void onSaveInstanceState(Bundle out){
        super.onSaveInstanceState(out);
        out.putBoolean("pairingInterrupted",review!=null || pairing.inProgress());
    }
    protected void onResume(){super.onResume();foreground=true;pairing.foreground(true);checkReview();}
    protected void onPause(){foreground=false;pairing.foreground(false);super.onPause();}
    protected void onStart(){super.onStart();ui.post(refresh);}
    protected void onStop(){ui.removeCallbacks(refresh);super.onStop();}
    protected void onDestroy(){
        ui.removeCallbacks(expireReview);
        if(replacement!=null)replacement.dismiss();
        review=null;
        pairing.close();super.onDestroy();
    }
    private void toast(String msg){Toast.makeText(this,msg,Toast.LENGTH_LONG).show();}
    private void reload(){
        try{
            String[] uris=vault.read();
            String[] labels=new String[uris.length==0 ? 0 : uris.length+1];
            if(uris.length>0) labels[0]="Автовыбор";
            for(int i=0;i<uris.length;i++) labels[i+1]=Profiles.name(uris[i]);
            nodes=labels;
            choice=vault.choice(uris.length);
        }catch(Exception e){
            nodes=new String[0];choice=0;
            toast("Не удалось открыть хранилище. Импортируйте ключи заново.");
        }
        draw();
    }
    private void draw(){
        Tunnel.State s=Tunnel.state;last=s;
        String detail=s.detail;
        if(detail.isEmpty())detail=nodes.length==0 ? "Получите доступ через Telegram или импортируйте гостевой ключ." :
            nodes.length==2 && choice==0 ? "Сохранён сервер "+nodes[1]+"." :
            choice==0 ? "Выберем доступный сервер при подключении." : "Выбран сервер "+nodes[choice]+".";
        if(review!=null && !s.idle())
            detail+="\nВход подтверждён. Новые профили можно сохранить после отключения VPN, пока действует заявка.";
        screen.render(s.title,detail,s.connected,s.busy,nodes,choice);
    }
    public void selectNode(int index){
        if(!Tunnel.state.idle() || index<0 || index>=nodes.length)return;
        vault.select(index);choice=index;Tunnel.clearError();draw();
    }
    public void connectAuto(){
        // A queued second tap must never toggle off a newly started VPN.
        Tunnel.State s=Tunnel.state;
        if(s!=last || !s.idle() || !"Нет подключения".equals(s.title)
                || choice<=0 || nodes.length<=2 || isFinishing() || isDestroyed())return;
        selectNode(0);
        if(choice==0 && Tunnel.state.idle())requestConnection();
    }
    public void forget(){
        if(!Tunnel.state.idle())return;
        endReview(null);
        try{vault.clear();Tunnel.clearError();reload();}catch(Exception e){toast("Не удалось удалить ключи.");}
    }
    public void cabinet(){
        if(foreground)pairing.cabinet();
    }
    public void activate(){
        if(!foreground || isFinishing() || isDestroyed())return;
        endReview(null);
        pairing.start();
    }
    private void confirmed(String[] links,long end,long expires){
        if(isFinishing() || isDestroyed())return;
        Review next=new Review(links,end,expires);
        if(!next.valid()){toast("Срок заявки истёк. Повторите вход.");return;}
        try{
            String[] current=vault.read();
            if(nodes.length==0 && current.length>0)reload();
            if(java.util.Arrays.equals(current,links)){
                toast("Вход подтверждён. Эти профили уже сохранены.");
                return;
            }
        }catch(Exception e){
            toast("Не удалось проверить сохранённые профили. Ключи не изменены.");
            return;
        }
        hold(next);
        if(foreground && !Tunnel.state.idle())toast("Вход подтверждён. VPN продолжает работать с прежними ключами.");
        checkReview();
    }
    private void hold(Review next){
        review=next;
        ui.removeCallbacks(expireReview);
        long left=Math.min(next.end-SystemClock.elapsedRealtime(),
                Math.max(0,Math.min(300,next.expires-System.currentTimeMillis()/1000))*1000);
        ui.postDelayed(expireReview,Math.max(0,left));
        draw();
    }
    private void endReview(String notice){
        if(review==null)return;
        review=null;
        ui.removeCallbacks(expireReview);
        if(replacement!=null){replacement.dismiss();replacement=null;}
        if(!isFinishing() && !isDestroyed()){
            draw();
            if(notice!=null && foreground)toast(notice);
        }
    }
    private void checkReview(){
        if(review==null || !foreground || isFinishing() || isDestroyed())return;
        if(!review.valid()){expireReview.run();return;}
        if(Tunnel.state.idle() && replacement==null)accept(review.links,review);
    }
    private void accept(String[] links,Review approved){
        if(!Tunnel.state.idle() || !foreground || isFinishing() || isDestroyed())return;
        // Only canonical display names may reach a dialog or a toast.
        String[] labels=new String[links.length];
        try{for(int i=0;i<links.length;i++)labels[i]=Profiles.name(links[i]);}
        catch(Exception e){endReview(null);toast("Не удалось проверить полученные профили.");return;}
        String names=TextUtils.join(", ",labels);
        int previous=nodes.length-1;
        // A transient Keystore error also clears the labels. Never assume an empty Vault.
        if(nodes.length==0){
            try{previous=vault.read().length;}
            catch(Exception unreadable){previous=-1;} // Require explicit replacement.
        }
        if(previous==0){save(links,names,approved);return;}
        String message=links.length==1 && previous>1
            ? "Останется только "+names+". Сейчас сохранено профилей — "+previous+"."
            : "Сохраним "+names+".";
        AlertDialog confirm=new AlertDialog.Builder(this).setTitle("Заменить сохранённые ключи?")
            .setMessage(message+"\n\nПрежние ключи будут удалены с этого устройства.")
            .setPositiveButton("Заменить",(d,w)->{
                replacement=null;
                save(links,names,approved);
            }).setNegativeButton("Отмена",(d,w)->endReview(null))
            .setOnCancelListener(d->endReview(null)).create();
        if(approved!=null)replacement=confirm;
        if(confirm.getWindow()!=null)confirm.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        confirm.show();
    }
    private void save(String[] links,String names,Review approved){
        if(!foreground || isFinishing() || isDestroyed())return;
        if(approved!=null && (approved!=review || !approved.valid())){expireReview.run();return;}
        if(!Tunnel.state.idle()){toast("VPN работает. Сохранённые профили не изменены.");return;}
        endReview(null);
        try{vault.save(links);Tunnel.clearError();reload();toast("Сохранено профилей — "+links.length+"\n"+names);}
        catch(Exception e){toast("Не удалось сохранить доступ в Android Keystore.");}
    }
    public void importKeys(){
        if(!Tunnel.state.idle())return;
        endReview(null);
        EditText field=new EditText(this);
        field.setHint("vmess://…");
        field.setFilters(new InputFilter[]{new InputFilter.LengthFilter(16385)});
        field.setInputType(InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_FLAG_MULTI_LINE|InputType.TYPE_TEXT_VARIATION_PASSWORD|InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        field.setMinLines(2);field.setMaxLines(5);
        field.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        field.setSaveEnabled(false);
        field.setImeOptions(android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
        AlertDialog dialog=new AlertDialog.Builder(this).setTitle("Ключи ARGOS")
            .setMessage("Вставьте профили из кабинета. Для HTTP/2 и HTTP/3 нужны отдельные ключи. Гостевой ключ VPS2 импортируйте отдельно.")
            .setView(field).setPositiveButton("Импортировать",null).setNegativeButton("Отмена",null).create();
        dialog.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        dialog.setOnDismissListener(d->field.getText().clear());
        dialog.show();
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->{
            try{
                String[] links=Profiles.parse(field.getText().toString());
                dialog.dismiss();accept(links,null);
            }catch(Exception e){field.setError("Нужна полная ссылка VMess. Гостевой ключ на порту 10443 импортируйте отдельно.");}
        });
    }
    public void cancel(){
        // A delayed tap on Cancel must not restart a just-finished session.
        if(Tunnel.state.idle()){draw();return;}
        // Android can keep an active VpnService bound after stopService().
        startService(new Intent(this,Tunnel.class).setAction(Tunnel.STOP));
    }
    public void toggle(){
        if(!Tunnel.state.idle()){cancel();return;}
        if(nodes.length==0){importKeys();return;}
        requestConnection();
    }
    private void requestConnection(){
        if(Build.VERSION.SDK_INT>=33 && checkSelfPermission("android.permission.POST_NOTIFICATIONS")!=PackageManager.PERMISSION_GRANTED
            && !getPreferences(MODE_PRIVATE).getBoolean("asked",false)){
            getPreferences(MODE_PRIVATE).edit().putBoolean("asked",true).apply();
            requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"},7);return;
        }
        consent();
    }
    public void onRequestPermissionsResult(int code,String[] p,int[] grants){
        super.onRequestPermissionsResult(code,p,grants);
        if(code==7)consent();
    }
    private void consent(){
        try{
            Intent i=VpnService.prepare(this);
            if(i!=null)startActivityForResult(i,42);else connect();
        }catch(Exception e){toast("Система не разрешила запуск VPN.");}
    }
    protected void onActivityResult(int request,int result,Intent data){
        super.onActivityResult(request,result,data);
        if(request==42){if(result==RESULT_OK)connect();else toast("Разрешение на VPN не получено.");}
    }
    private void connect(){
        if(!Tunnel.state.idle() || nodes.length==0)return;
        try{startForegroundService(new Intent(this,Tunnel.class).setAction(Tunnel.START));}
        catch(Exception e){toast("Android не разрешил запуск службы VPN.");}
    }
}
