package win.argosssss.vpn;

import android.app.*;
import android.content.Intent;
import android.net.VpnService;
import android.os.*;
import java.io.IOException;
import java.net.ConnectException;

public final class Tunnel extends VpnService {
    static final String START="win.argosssss.vpn.START";
    static final String STOP="win.argosssss.vpn.STOP";
    private static final String CHANNEL="argos.vpn";
    private static final int HEALTH_INTERVAL=30, RETRY_INTERVAL=5;
    static final class State {
        final String title,detail;
        // connected requires a successful probe. busy still owns the session,
        // even while Xray is being replaced and the TUN is holding traffic.
        final boolean connected,busy;
        State(String t,String d,boolean c,boolean b){title=t;detail=d;connected=c;busy=b;}
        boolean idle(){return !connected&&!busy;}
    }
    private static final State IDLE=new State("","",false,false);
    static volatile State state=IDLE;
    static void clearError(){if(state.idle())state=IDLE;}
    private final Handler main=new Handler(Looper.getMainLooper());
    private Thread worker;
    private volatile boolean cancelled;
    private volatile ParcelFileDescriptor tun;
    private volatile Core core;
    private Notification notice(String text){
        PendingIntent open=PendingIntent.getActivity(this,0,new Intent(this,MainActivity.class),
            PendingIntent.FLAG_IMMUTABLE|PendingIntent.FLAG_UPDATE_CURRENT);
        PendingIntent end=PendingIntent.getService(this,1,new Intent(this,Tunnel.class).setAction(STOP),
            PendingIntent.FLAG_IMMUTABLE|PendingIntent.FLAG_UPDATE_CURRENT);
        return new Notification.Builder(this,CHANNEL).setSmallIcon(R.drawable.notice)
            .setContentTitle("ARGOS VPN").setContentText(text).setOngoing(true)
            .setOnlyAlertOnce(true).setContentIntent(open).setCategory(Notification.CATEGORY_SERVICE)
            .addAction(new Notification.Action.Builder((android.graphics.drawable.Icon)null,"Отключить",end).build()).build();
    }
    public int onStartCommand(Intent intent,int flags,int id){
        if(intent==null || !START.equals(intent.getAction())){shutdown();return START_NOT_STICKY;}
        if(worker!=null)return START_NOT_STICKY;
        getSystemService(NotificationManager.class).createNotificationChannel(
            new NotificationChannel(CHANNEL,"Подключение",NotificationManager.IMPORTANCE_LOW));
        state=new State("Подключаемся","Запускаем VPN…",false,true);
        try{startForeground(11,notice(state.title));}catch(RuntimeException e){
            state=new State("Нет разрешения","Разрешите VPN в настройках Android.",false,false);
            stopSelf();return START_NOT_STICKY;
        }
        worker=new Thread(this::runTunnel,"argos-vpn");
        worker.start();
        return START_NOT_STICKY;
    }
    private void update(String title,String detail,boolean ready,boolean busy){
        main.post(()->{
            if(cancelled)return;
            state=new State(title,detail,ready,busy);
            getSystemService(NotificationManager.class).notify(11,notice(title+" · "+detail));
        });
    }
    private void running() throws InterruptedException {
        if(cancelled || Thread.currentThread().isInterrupted())throw new InterruptedException();
    }
    private synchronized void establish() throws Exception{
        running();
        if(prepare(this)!=null)throw new SecurityException();
        Builder b=new Builder().setSession("ARGOS VPN").setMtu(1400)
            .addAddress("172.19.0.1",30).addAddress("fdfe:dcba:9876::1",126)
            .addRoute("0.0.0.0",0).addRoute("::",0)
            .addDnsServer("1.1.1.1").addDnsServer("1.0.0.1")
            .addDisallowedApplication(getPackageName());
        tun=b.establish();
        if(tun==null)throw new IOException();
    }
    private synchronized void launchCore(String link) throws Exception{
        running();
        core=new Core(getApplicationInfo().nativeLibraryDir+"/libxray.so",tun.getFd(),link);
    }
    private synchronized boolean alive(){return core!=null && core.running();}
    private synchronized void dropCore(){if(core!=null)core.close();core=null;}
    private synchronized void release(){
        dropCore();
        if(tun!=null)try{tun.close();}catch(IOException ignored){}
        tun=null;
    }
    private void runTunnel(){
        String failure="Не удалось запустить VPN. Проверьте разрешение и ключи.";
        try{
            Vault vault=new Vault(this);
            String[] links=vault.read();
            if(links.length==0)throw new IOException();
            int choice=vault.choice(links.length);
            int count=choice==0?links.length:1;
            int first=choice==0?0:choice-1;
            establish();
            boolean everUp=false,started=false;
            int failed=0;
            for(int next=0;!cancelled;next=(next+1)%count){
                running();
                String link=links[(first+next)%links.length];
                String label=Profiles.name(link);
                update(everUp?"Восстановление связи":"Подключаемся","Проверяем "+label,false,true);
                try{
                    launchCore(link);
                    Core session=core;
                    boolean retriedStart=false;
                    for(int i=0;;i++){
                        Thread.sleep(150);running();
                        if(!alive())throw new IOException();
                        try{session.check();break;}
                        catch(ConnectException e){if(i>=18)throw e;}
                        catch(IOException e){
                            // A manual selection has no next node. Allow one fresh HTTPS
                            // probe through this same core, retaining the VPN and its routes.
                            if(everUp || count!=1 || retriedStart || !alive()
                                    || e instanceof javax.net.ssl.SSLException)throw e;
                            running();
                            retriedStart=true;
                            update("Повторяем подключение",label+" не ответил. Ещё одна попытка…",false,true);
                            Thread.sleep(1500);
                            running();
                        }
                        finally{if(alive() && i>=2)started=true;}
                    }
                    running();
                    if(!alive())throw new IOException();
                    everUp=true;failed=0;
                    update("Подключено",label+"  ·  VMess + TLS",true,false);
                    boolean retry=false;
                    int remaining=HEALTH_INTERVAL;
                    for(;;){
                        Thread.sleep(1000);running();
                        if(!alive())throw new IOException();
                        if(--remaining>0)continue;
                        try{
                            session.check();
                            running();
                            if(!alive())throw new IOException();
                            if(retry)update("Подключено",label+"  ·  VMess + TLS",true,false);
                            retry=false;
                            remaining=HEALTH_INTERVAL;
                        }catch(IOException e){
                            if(retry || !alive())throw e;
                            retry=true;
                            remaining=RETRY_INTERVAL;
                            update("Проверяем связь",label+" временно не отвечает",false,true);
                        }
                    }
                }catch(InterruptedException e){throw e;}
                catch(Exception e){started|=alive();failed++;}
                finally{dropCore();}
                running();
                if(failed>=count){
                    if(!everUp){
                        failure=!started?"Не удалось запустить ядро Xray на этом устройстве.":
                            count==1 && links.length>1?label+" не ответил. Выберите другой сервер или «Автовыбор».":
                            "Сервер не ответил. Проверьте сеть и срок действия ключей.";
                        break;
                    }
                    update("Нет связи","Трафик приостановлен. Повтор через 10 с.",false,true);
                    Thread.sleep(10000);failed=0;
                }
            }
        }catch(InterruptedException ignored){Thread.currentThread().interrupt();}
        catch(UnsatisfiedLinkError e){failure="Эта сборка не поддерживает процессор устройства.";}
        catch(Exception ignored){}
        finally{
            release();
            String reason=failure;
            main.post(()->{
                if(!cancelled){
                    state=new State("Нет подключения",reason,false,false);
                    stopForeground(STOP_FOREGROUND_REMOVE);stopSelf();
                }
            });
        }
    }
    private void shutdown(){cancelled=true;if(worker!=null)worker.interrupt();release();state=IDLE;stopForeground(STOP_FOREGROUND_REMOVE);stopSelf();}
    public void onRevoke(){main.post(this::shutdown);}
    public void onDestroy(){
        cancelled=true;
        if(worker!=null)worker.interrupt();
        release();
        if(!state.idle())state=IDLE;
        super.onDestroy();
    }
}
