package win.argosssss.vpn;

import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.util.Base64;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

final class Vault {
    private static final String ALIAS = "argos.vpn.profiles.v1";
    private final SharedPreferences prefs;
    Vault(Context c) { prefs = c.getSharedPreferences("access", Context.MODE_PRIVATE); }
    private KeyStore store() throws Exception {
        KeyStore ks=KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        return ks;
    }
    private SecretKey key(boolean create) throws Exception {
        SecretKey existing=(SecretKey)store().getKey(ALIAS,null);
        if(existing!=null) return existing;
        if(!create) throw new IllegalStateException();
        KeyGenerator g=KeyGenerator.getInstance("AES","AndroidKeyStore");
        g.init(new KeyGenParameterSpec.Builder(ALIAS,KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setKeySize(256)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build());
        return g.generateKey();
    }
    void save(String[] links) throws Exception {
        String payload=String.join("\n",Profiles.parse(String.join("\n",links)));
        Cipher c=Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE,key(true));
        Base64.Encoder enc=Base64.getEncoder();
        String data=enc.encodeToString(c.getIV())+"."+enc.encodeToString(c.doFinal(payload.getBytes(StandardCharsets.UTF_8)));
        if(!prefs.edit().putString("profiles",data).putInt("choice",0).commit()) throw new java.io.IOException();
    }
    String[] read() throws Exception {
        String data=prefs.getString("profiles",null);
        if(data==null) return new String[0];
        String[] parts=data.split("\\.",-1);
        if(parts.length!=2) throw new IllegalStateException();
        Cipher c=Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE,key(false),new GCMParameterSpec(128,Base64.getDecoder().decode(parts[0])));
        byte[] plain=c.doFinal(Base64.getDecoder().decode(parts[1]));
        try { return Profiles.parse(new String(plain,StandardCharsets.UTF_8)); }
        finally { Arrays.fill(plain,(byte)0); }
    }
    int choice(int count) {
        int n=prefs.getInt("choice",0);
        return n>=0 && n<=count ? n : 0;
    }
    void select(int n) { prefs.edit().putInt("choice",n).apply(); }
    void clear() throws Exception {
        store().deleteEntry(ALIAS);
        if(!prefs.edit().clear().commit()) throw new java.io.IOException();
    }
}
