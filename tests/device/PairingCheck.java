package win.argosssss.vpn;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.Instrumentation;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Build;
import android.os.Bundle;
import android.os.SystemClock;
import android.view.View;
import android.view.Window;
import android.view.WindowManager;
import android.widget.TextView;

import java.lang.reflect.Field;
import java.net.URL;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.concurrent.Callable;
import java.util.concurrent.FutureTask;
import java.util.regex.Pattern;

/** Disposable emulator only. The runner force-stops the app between phases. */
public final class PairingCheck extends Instrumentation {
    private static final Pattern COMMAND = Pattern.compile("/confirm [0-9]{8}(?![0-9])");
    private static final String[] NODES = {"VPS2", "BLR1", "LC1"};
    private String phase;
    private String stage = "setup";

    @Override public void onCreate(Bundle args) {
        super.onCreate(args);
        phase = args == null ? null : args.getString("phase");
        start();
    }

    private static void require(boolean ok) {
        if (!ok) throw new AssertionError();
    }

    private static Object field(Class<?> owner, Object instance, String name) throws Exception {
        Field f = owner.getDeclaredField(name);
        f.setAccessible(true);
        return f.get(instance);
    }

    private static java.lang.reflect.Method pairingMethod(String name, Class<?>... types) throws Exception {
        java.lang.reflect.Method method = Pairing.class.getDeclaredMethod(name, types);
        method.setAccessible(true);
        return method;
    }

    private static void checkDraftAndRetry() throws Exception {
        String id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        String url = "https://t.me/ExampleBot?start=av1_" + id;
        java.lang.reflect.Method draft = pairingMethod("confirmationUri", String.class, String.class, String.class);
        require(("tg://resolve?domain=ExampleBot&text=%2Fconfirm%2000123456")
                .equals(draft.invoke(null, id, url, "00123456")));
        for (String bad : new String[]{url + "x", url.replace("t.me", "example.test")}) {
            try {
                draft.invoke(null, id, bad, "00123456");
                throw new AssertionError();
            } catch (java.lang.reflect.InvocationTargetException expected) {
                require(expected.getCause() instanceof java.io.IOException);
            }
        }
        java.lang.reflect.Method status = pairingMethod("retryableExchangeStatus", int.class);
        for (int code : new int[]{202, 429, 502, 503, 504}) require((boolean) status.invoke(null, code));
        for (int code : new int[]{200, 400, 403, 409, 410}) require(!(boolean) status.invoke(null, code));
        java.lang.reflect.Method error = pairingMethod("transientExchangeError", Exception.class);
        require((boolean) error.invoke(null, new java.net.SocketTimeoutException()));
        require(!(boolean) error.invoke(null, new javax.net.ssl.SSLHandshakeException("fixture")));
    }

    private static void checkFixture() throws Exception {
        require(Build.FINGERPRINT.contains("generic") || Build.MODEL.contains("sdk_gphone")
                || Build.PRODUCT.startsWith("sdk_"));
        URL api = new URL((String) field(Pairing.class, null, "API"));
        require("https".equals(api.getProtocol()) && api.getUserInfo() == null
                && ("localhost".equals(api.getHost()) || "127.0.0.1".equals(api.getHost())
                    || "10.0.2.2".equals(api.getHost())));
    }

    private <T> T onUi(Callable<T> action) throws Exception {
        // Keep assertion failures on the instrumentation thread.
        FutureTask<T> task = new FutureTask<>(action);
        runOnMainSync(task);
        return task.get();
    }

    private void await(String name, Callable<Boolean> condition) throws Exception {
        stage = name;
        long end = SystemClock.elapsedRealtime() + 30000;
        do {
            if (onUi(condition)) return;
            SystemClock.sleep(120);
        } while (SystemClock.elapsedRealtime() < end);
        throw new AssertionError();
    }

    private static boolean secure(Window w) {
        return w != null && (w.getAttributes().flags & WindowManager.LayoutParams.FLAG_SECURE) != 0;
    }

    private static boolean selected(MainActivity activity, String label) {
        ArrayList<View> views = new ArrayList<>();
        String text = "Сервер. " + label;
        activity.getWindow().getDecorView().findViewsWithText(
                views, text, View.FIND_VIEWS_WITH_CONTENT_DESCRIPTION);
        for (View view : views) {
            if (view.isShown() && text.contentEquals(view.getContentDescription())) return true;
        }
        return false;
    }

    private static AlertDialog dialog(MainActivity activity) throws Exception {
        Object pairing = field(MainActivity.class, activity, "pairing");
        return (AlertDialog) field(Pairing.class, pairing, "dialog");
    }

    private void begin(MainActivity activity) throws Exception {
        stage = "activate";
        onUi(() -> {
            require(secure(activity.getWindow()) && Tunnel.state.idle());
            activity.activate();
            return null;
        });
        await("confirmation-dialog", () -> {
            AlertDialog d = dialog(activity);
            if (d == null || !d.isShowing()) return false;
            require(secure(d.getWindow()));
            TextView message = d.findViewById(android.R.id.message);
            if (message == null) return false;
            if (message.getText().toString().contains("Вводить команды вручную не нужно")) {
                require(!COMMAND.matcher(message.getText()).find());
                require(d.getButton(AlertDialog.BUTTON_POSITIVE) != null
                        && "Открыть Telegram".contentEquals(d.getButton(AlertDialog.BUTTON_POSITIVE).getText()));
                require(d.getButton(AlertDialog.BUTTON_NEUTRAL) != null
                        && "Подтвердить".contentEquals(d.getButton(AlertDialog.BUTTON_NEUTRAL).getText()));
                return true;
            }
            // A manual-import fallback is an immediate failure at this stage.
            require(d.getButton(AlertDialog.BUTTON_POSITIVE) == null
                    || !d.getButton(AlertDialog.BUTTON_POSITIVE).isShown());
            return false;
        });
    }

    private static String[] readThree(Vault vault, SharedPreferences prefs) throws Exception {
        String[] links = vault.read();
        require(links.length == NODES.length);
        for (int i = 0; i < links.length; i++) require(NODES[i].equals(Profiles.name(links[i])));
        String encrypted = prefs.getString("profiles", "");
        require(encrypted.contains(".") && !encrypted.contains("vmess://"));
        return links;
    }

    private void enroll(MainActivity activity, Vault vault, SharedPreferences prefs) throws Exception {
        stage = "clean-install";
        require(vault.read().length == 0 && !prefs.contains("profiles"));
        begin(activity);
        await("automatic-selection", () -> dialog(activity) == null && selected(activity, "Автовыбор"));
        stage = "enrolled-profiles";
        readThree(vault, prefs);
        require(vault.choice(3) == 0);
        onUi(() -> { activity.selectNode(2); return null; });
        await("select-blr1", () -> selected(activity, "BLR1"));
        // Wait for SharedPreferences.apply() before the runner kills this process.
        require(prefs.edit().commit() && vault.choice(3) == 2);
    }

    private void reopen(MainActivity activity, Vault vault, SharedPreferences prefs) throws Exception {
        stage = "restored-profiles";
        String[] original = readThree(vault, prefs);
        String encrypted = prefs.getString("profiles", "");
        require(vault.choice(3) == 2);
        await("restored-blr1", () -> selected(activity, "BLR1"));
        begin(activity);
        await("access-revoked", () -> {
            AlertDialog d = dialog(activity);
            if (d == null || !d.isShowing()) return false;
            require(secure(d.getWindow()));
            TextView message = d.findViewById(android.R.id.message);
            if (message == null || !message.getText().toString().startsWith("Доступ к узлам не подтверждён."))
                return false;
            d.cancel();
            return true;
        });
        stage = "profiles-preserved";
        require(Arrays.equals(original, readThree(vault, prefs)));
        require(encrypted.equals(prefs.getString("profiles", "")) && vault.choice(3) == 2);
        require(onUi(() -> selected(activity, "BLR1")));
        stage = "cleanup";
        onUi(() -> { activity.forget(); return null; });
        require(vault.read().length == 0 && prefs.getAll().isEmpty());
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        require(!store.containsAlias((String) field(Vault.class, null, "ALIAS")));
    }

    private void extended(MainActivity activity, Vault vault, SharedPreferences prefs) throws Exception {
        stage = "clean-extended-install";
        require(vault.read().length == 0);
        begin(activity);
        await("extended-selection", () -> dialog(activity) == null && selected(activity, "Автовыбор"));
        stage = "check-extended-profiles";
        String[] links = vault.read();
        String[] nodes = {"VPS2", "BLR1", "LC1", "IS1"};
        require(links.length == 12 && vault.choice(12) == 0);
        for (int i = 0; i < 4; i++) {
            require(nodes[i].equals(Profiles.name(links[i])));
            require((nodes[i] + " · H2").equals(Profiles.name(links[4 + 2*i])));
            require((nodes[i] + " · H3").equals(Profiles.name(links[5 + 2*i])));
        }
        onUi(() -> { activity.selectNode(12); return null; });
        await("select-is1-h3", () -> selected(activity, "IS1 · H3"));
        String encrypted = prefs.getString("profiles", "");
        require(encrypted.contains(".") && !encrypted.contains("vmess://") && vault.choice(12) == 12);
        onUi(() -> { activity.forget(); return null; });
        require(vault.read().length == 0 && prefs.getAll().isEmpty());
    }

    @Override public void onStart() {
        Bundle report = new Bundle();
        int result = Activity.RESULT_CANCELED;
        try {
            require("enroll".equals(phase) || "reopen".equals(phase) || "extended".equals(phase));
            checkFixture();
            checkDraftAndRetry();
            Context context = getTargetContext();
            Vault vault = new Vault(context);
            SharedPreferences prefs = context.getSharedPreferences("access", Context.MODE_PRIVATE);
            stage = "launch";
            MainActivity activity = (MainActivity) startActivitySync(
                    new Intent(context, MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
            waitForIdleSync();
            if ("enroll".equals(phase)) enroll(activity, vault, prefs);
            else if ("reopen".equals(phase)) reopen(activity, vault, prefs);
            else extended(activity, vault, prefs);
            stage = "idle";
            require(Tunnel.state.idle());
            runOnMainSync(activity::finish);
            report.putString("pairing", phase.toUpperCase(java.util.Locale.ROOT) + "_PASS");
            result = Activity.RESULT_OK;
        } catch (Throwable failure) {
            // Do not emit exception text, URLs, dialog contents or profiles.
            report.putString("failure", stage + " " + failure.getClass().getSimpleName());
        } finally {
            finish(result, report);
        }
    }
}
