package win.argosssss.vpn;

import java.io.IOException;
import java.net.*;
import javax.net.ssl.*;

/**
 * An isolated manual-start diagnostic, only after both in-tunnel probes failed.
 * No VMess ID, client traffic or HTTP data is sent. Never proves VPN usability.
 */
final class EntryCheck {
    private EntryCheck(){}
    static String describe(String uri,String label,Exception problem){
        // HTTP/3 runs over UDP. A TCP handshake on the same port cannot diagnose it.
        if(Profiles.usesQuic(uri))
            return label+" · Не удалось проверить VPN через HTTP/3 (UDP). Попробуйте другой профиль.";
        String host=Profiles.serverHost(uri);
        int port=Profiles.serverPort(uri);
        boolean tcp=false;
        try(Socket s=new Socket()){
            InetSocketAddress addr=new InetSocketAddress(host,port);
            if(addr.isUnresolved())throw new UnknownHostException();
            if(Thread.currentThread().isInterrupted())return "";
            s.connect(addr,4000);
            tcp=true;
            s.setSoTimeout(5000);
            SSLSocketFactory factory=(SSLSocketFactory)SSLSocketFactory.getDefault();
            try(SSLSocket ssl=(SSLSocket)factory.createSocket(s,host,port,true)){
                SSLParameters params=ssl.getSSLParameters();
                params.setEndpointIdentificationAlgorithm("HTTPS");
                ssl.setSSLParameters(params);
                ssl.setSoTimeout(5000);
                ssl.startHandshake();
            }
            if(Profiles.isXhttp(uri))
                return label+" · TLS доступен. Не удалось проверить VPN через HTTP/2. Попробуйте другой профиль.";
            if(problem instanceof SSLException)
                return label+" · HTTPS. Проверьте дату и время на телефоне.";
            if(problem instanceof SocketTimeoutException)
                return label+" · Вход доступен. Истекло время ожидания внутри VPN.";
            return label+" · Вход доступен, но VPN не отвечает. Проверьте /status в боте и обновите доступ.";
        }catch(UnknownHostException e){
            return label+" · DNS. Сеть не нашла адрес сервера. Попробуйте другую сеть.";
        }catch(SSLHandshakeException | SSLPeerUnverifiedException e){
            return label+" · TLS. Не удалось подтвердить сертификат. Проверьте дату и время.";
        }catch(IOException | SecurityException e){
            return tcp ? label+" · TLS. Нет ответа при защищённом подключении. Попробуйте другой сервер."
                       : label+" · TCP. Нет связи с сервером на порту "+port+". Попробуйте другую сеть.";
        }
    }
}
