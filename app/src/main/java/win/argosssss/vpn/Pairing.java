package win.argosssss.vpn;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.net.Uri;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.view.WindowManager;
import android.widget.Toast;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URL;
import java.net.SocketTimeoutException;
import java.net.ConnectException;
import java.net.NoRouteToHostException;
import java.net.UnknownHostException;
import java.net.SocketException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.function.Consumer;
import javax.net.ssl.HttpsURLConnection;

/** One transient pairing per activity. start() and close() run on the UI thread. */
public final class Pairing {
    private static final String SITE = "https://vpn-app.argosssss.win/";
    private static final String API = SITE + "api/android/";
    private static final String MANUAL =
            "Войдите в кабинет через Telegram и скопируйте ключи. "
            + "Затем вернитесь в ARGOS VPN и выберите «Импорт ключей».";
    private final Activity host;
    private final Consumer<String[]> onKeys;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private Thread worker;
    private AlertDialog dialog;
    private boolean closed;
    private int generation;

    public Pairing(Activity activity, Consumer<String[]> onKeys) {
        this.host = activity;
        this.onKeys = onKeys;
    }

    private boolean valid(int run) {
        return !closed && generation == run && !host.isFinishing() && !host.isDestroyed();
    }

    private void cancel() {
        generation++;
        ui.removeCallbacksAndMessages(null);
        if (worker != null) worker.interrupt();
        worker = null;
        if (dialog != null) dialog.dismiss();
        dialog = null;
    }

    public void close() {
        closed = true;
        cancel();
    }

    private AlertDialog.Builder builder(String title, String body) {
        return new AlertDialog.Builder(host, android.R.style.Theme_Material_Dialog_Alert)
                .setTitle(title).setMessage(body)
                .setNegativeButton("Отмена", (d, b) -> cancel())
                .setOnCancelListener(d -> cancel());
    }

    private void show(AlertDialog.Builder builder) {
        if (dialog != null) dialog.dismiss();
        dialog = builder.create();
        if (dialog.getWindow() != null)
            dialog.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        dialog.show();
    }

    private void open(String url) {
        try {
            host.startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url))
                    .addCategory(Intent.CATEGORY_BROWSABLE));
        } catch (RuntimeException ignored) {
            Toast.makeText(host, "Установите браузер или Telegram.", Toast.LENGTH_LONG).show();
        }
    }

    // Both steps must use the same official client. A successful intent launch
    // says nothing about the draft or authorization. Only exchange can finish.
    private String openTelegram(String uri, String selected) {
        for (String pkg : new String[]{"org.telegram.messenger", "org.telegram.messenger.web"}) {
            if (selected != null && !selected.equals(pkg)) continue;
            try {
                host.startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(uri)).setPackage(pkg));
                return pkg;
            } catch (RuntimeException unavailable) {
                // Never expose the proof to a browser, clipboard or implicit handler.
            }
        }
        return null;
    }

    private static String startUri(String id, String url) throws IOException {
        if (!validLink(id, url)) throw new IOException();
        return "tg://resolve?domain=" + url.substring("https://t.me/".length())
                .replace("?start=", "&start=");
    }

    private void prompt(int run, long end, String bot, String launch, String draft,
                        String pkg, boolean retry) {
        if (!valid(run)) return;
        if (SystemClock.elapsedRealtime() >= end) {
            manual("Срок заявки истёк. Начните вход заново.");
            return;
        }
        String title, body, action;
        if (pkg == null) {
            title = "Запустите бота";
            body = "Откройте @" + bot + " и нажмите «Запустить», если Telegram предложит. "
                    + "На этом шаге отправлять ничего не нужно. Дождитесь ответа бота. "
                    + "Выйдите из чата стрелкой назад к списку чатов и вернитесь в ARGOS VPN.";
            action = "Открыть Telegram";
        } else if (!retry) {
            title = "Подтвердите вход";
            body = "Сначала выйдите из чата бота к списку чатов Telegram. "
                    + "Нажмите «Подтвердить» здесь. Отправьте готовое сообщение только @"
                    + bot + " с того же аккаунта и вернитесь в ARGOS VPN. Если поле пустое, "
                    + "выйдите к списку чатов и вернитесь сюда.";
            action = "Подтвердить";
        } else {
            title = "Ждём подтверждения";
            body = "Если сообщение отправлено, дождитесь загрузки профилей.\n\n"
                    + "Нет сообщения или кнопки отправки? В Telegram выйдите из чата @"
                    + bot + " к списку чатов. Вернитесь сюда и нажмите «Повторить». "
                    + "Отправьте готовое сообщение только этому боту. Если поле снова пустое, "
                    + "можно войти через кабинет.";
            action = "Повторить";
        }
        AlertDialog.Builder page = builder(title, body + "\n\nВводить команды вручную не нужно.")
                .setPositiveButton(action, null);
        if (retry) page.setNeutralButton("Кабинет", (d, b) -> manual("Вход через кабинет."));
        show(page);
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
            if (!valid(run)) return;
            if (SystemClock.elapsedRealtime() >= end) {
                manual("Срок заявки истёк. Начните вход заново.");
                return;
            }
            String target = openTelegram(pkg == null ? launch : draft, pkg);
            if (target == null) {
                manual("Не удалось открыть официальный Telegram на этом телефоне.");
                return;
            }
            prompt(run, end, bot, launch, draft, target, pkg != null);
        });
    }

    private static String confirmationUri(String id, String url, String code) throws IOException {
        if (!validLink(id, url) || !code.matches("[0-9]{8}")) throw new IOException();
        String bot = url.substring("https://t.me/".length(), url.indexOf('?'));
        // Both values are validated ASCII. The fixed prefix is percent-encoded.
        return "tg://resolve?domain=" + bot + "&text=%2Fconfirm%20" + code;
    }

    private static boolean retryableExchangeStatus(int status) {
        return status == 202 || status == 429 || status == 502 || status == 503 || status == 504;
    }

    private static boolean transientExchangeError(Exception error) {
        return error instanceof SocketTimeoutException || error instanceof ConnectException
                || error instanceof NoRouteToHostException || error instanceof UnknownHostException
                || error instanceof SocketException;
    }

    private void manual(String reason) {
        cancel();
        show(builder("Доступ через Telegram", reason + "\n\n" + MANUAL)
                .setPositiveButton("Открыть кабинет", (d, b) -> {
                    cancel();
                    open(SITE);
                }));
    }

    public void start() {
        if (closed || host.isFinishing() || host.isDestroyed()) return;
        cancel();
        int run = generation;
        show(builder("Доступ через Telegram", "Проверяем доступность привязки телефона…"));
        worker = new Thread(() -> {
            try {
                byte[] random = new byte[32];
                new SecureRandom().nextBytes(random);
                String verifier = base64(random);
                Arrays.fill(random, (byte) 0);
                String challenge = base64(MessageDigest.getInstance("SHA-256")
                        .digest(verifier.getBytes(StandardCharsets.US_ASCII)));
                long start = SystemClock.elapsedRealtime();
                Response response = post("start", new JSONObject().put("challenge", challenge));
                if (response.status != 200) {
                    failure(run, response.status, true);
                    return;
                }
                JSONObject body = response.body;
                String id = string(body, "id");
                String code = string(body, "code");
                String url = string(body, "url");
                int ttl = body.getInt("expires_in");
                if (!validLink(id, url) || !code.matches("[0-9]{8}") || ttl < 1 || ttl > 300)
                    throw new IOException();
                long end = start + ttl * 1000L;
                String launch = startUri(id, url);
                String draft = confirmationUri(id, url, code);
                String bot = url.substring("https://t.me/".length(), url.indexOf('?'));
                ui.post(() -> {
                    if (!valid(run)) return;
                    prompt(run, end, bot, launch, draft, null, false);
                    schedule(run, end, id, verifier, 3000);
                });
            } catch (Exception ignored) {
                failure(run, 0, true);
            }
        }, "argos-pair-start");
        worker.start();
    }

    private void schedule(int run, long end, String id, String verifier, long delay) {
        if (!valid(run)) return;
        ui.postDelayed(() -> {
            if (!valid(run)) return;
            if (SystemClock.elapsedRealtime() >= end) {
                manual("Срок привязки истёк. Начните вход заново или скопируйте ключи вручную.");
                return;
            }
            // Avoid consuming a one-time response in the background.
            if (dialog == null || dialog.getWindow() == null
                    || !dialog.getWindow().getDecorView().hasWindowFocus()) {
                schedule(run, end, id, verifier, 1000);
                return;
            }
            worker = new Thread(() -> {
                try {
                    Response response = post("exchange",
                            new JSONObject().put("id", id).put("verifier", verifier));
                    if (retryableExchangeStatus(response.status)) {
                        ui.post(() -> schedule(run, end, id, verifier, response.delay));
                    } else if (response.status == 200) {
                        String[] result = profiles(response.body, System.currentTimeMillis() / 1000);
                        ui.post(() -> {
                            if (!valid(run)) return;
                            cancel();
                            onKeys.accept(result);
                        });
                    } else {
                        failure(run, response.status, false);
                    }
                } catch (Exception error) {
                    // Keep the same one-time request after a transient transport failure.
                    // A consumed response still terminates on 410, never issuing twice.
                    if (transientExchangeError(error) && !Thread.currentThread().isInterrupted())
                        ui.post(() -> schedule(run, end, id, verifier, 5000));
                    else failure(run, 0, false);
                }
            }, "argos-pair-exchange");
            worker.start();
        }, delay);
    }

    private void failure(int run, int status, boolean starting) {
        ui.post(() -> {
            if (!valid(run)) return;
            if (status == 403 && !starting) {
                manual("Доступ к узлам не подтверждён. Проверьте свой доступ в кабинете или через меню бота. "
                        + "После активации заново выберите «Доступ через Telegram».");
            } else if (status == 410) {
                manual("Срок запроса истёк или код уже использован.");
            } else if (status == 429) {
                manual("Слишком много запросов. Повторите вход позже.");
            } else if (status == 404 || status == 503 || status == 403) {
                manual("Автоматическая привязка сейчас недоступна.");
            } else {
                manual("Не удалось подтвердить привязку. Проверьте подключение к интернету.");
            }
        });
    }

    private static boolean validLink(String id, String url) {
        return id.matches("[a-zA-Z0-9_-]{32}")
                && url.matches("https://t[.]me/[A-Za-z0-9_]{2,29}[Bb][Oo][Tt][?]start=av1_" + id);
    }

    private static String base64(byte[] value) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(value);
    }

    private static String string(JSONObject object, String key) throws Exception {
        Object value = object.get(key);
        if (!(value instanceof String)) throw new IOException();
        return (String) value;
    }

    private static String[] profiles(JSONObject response, long now) throws Exception {
        if (response.getLong("expires_at") <= now) throw new IOException();
        // Keep the original three entries intact for legacy Android releases.
        JSONArray keys = response.getJSONArray("keys");
        if (keys.length() != 3) throw new IOException();
        JSONArray extra = response.has("extra_keys") ? response.getJSONArray("extra_keys") : new JSONArray();
        if (extra.length() > 1) throw new IOException();
        // Only append issued alternatives. Never derive a new endpoint from a TCP key.
        int baseCount = keys.length() + extra.length();
        JSONArray transports = response.has("transport_keys")
                ? response.getJSONArray("transport_keys") : new JSONArray();
        if (transports.length() > 2 * baseCount) throw new IOException();
        String[] supplied = new String[baseCount + transports.length()];
        for (int i = 0; i < supplied.length; i++) {
            Object value = i < keys.length() ? keys.get(i)
                    : i < baseCount ? extra.get(i - keys.length()) : transports.get(i - baseCount);
            if (!(value instanceof String)) throw new IOException();
            supplied[i] = (String) value;
        }
        String[] result = Profiles.parse(String.join("\n", supplied));
        if (!Arrays.equals(result, supplied)) throw new IOException();
        String[] nodes = {"VPS2", "BLR1", "LC1", "IS1"};
        for (int i = 0; i < baseCount; i++) {
            if (!nodes[i].equals(Profiles.name(result[i]))) throw new IOException();
        }
        for (int i = baseCount; i < result.length; i++) {
            if (!Profiles.isTransportFor(result[i], baseCount)) throw new IOException();
        }
        return result;
    }

    private static final class Response {
        final int status;
        final JSONObject body;
        final long delay;

        Response(int status, JSONObject body, long delay) {
            this.status = status;
            this.body = body;
            this.delay = delay;
        }
    }

    private static Response post(String operation, JSONObject json) throws Exception {
        if (Thread.currentThread().isInterrupted()) throw new IOException();
        HttpsURLConnection http = (HttpsURLConnection) new URL(API + operation).openConnection();
        byte[] raw = json.toString().getBytes(StandardCharsets.UTF_8);
        try {
            http.setInstanceFollowRedirects(false);
            http.setUseCaches(false);
            http.setRequestMethod("POST");
            http.setConnectTimeout(7000);
            http.setReadTimeout(7000);
            http.setDoOutput(true);
            http.setRequestProperty("Content-Type", "application/json");
            http.setRequestProperty("Accept", "application/json");
            if ("exchange".equals(operation)) {
                http.setRequestProperty("X-Argos-Extra-Node", "is1");
                http.setRequestProperty("X-Argos-Transports", "xhttp-v1");
            }
            http.setFixedLengthStreamingMode(raw.length);
            try (OutputStream stream = http.getOutputStream()) {
                stream.write(raw);
            }
            int status = http.getResponseCode();
            if (status >= 300 && status < 400) throw new IOException();
            long delay = Math.max(3, Math.min(300, http.getHeaderFieldInt("Retry-After", 3))) * 1000L;
            if (status != 200) return new Response(status, null, delay);
            String mime = http.getContentType();
            if (mime == null || !"application/json".equalsIgnoreCase(mime.split(";", 2)[0].trim()))
                throw new IOException();
            try (InputStream input = http.getInputStream()) {
                ByteArrayOutputStream output = new ByteArrayOutputStream();
                byte[] buffer = new byte[1024];
                int n;
                while ((n = input.read(buffer)) != -1) {
                    if (Thread.currentThread().isInterrupted() || output.size() + n > 16384)
                        throw new IOException();
                    output.write(buffer, 0, n);
                }
                return new Response(status, new JSONObject(output.toString("UTF-8")), delay);
            }
        } finally {
            Arrays.fill(raw, (byte) 0);
            http.disconnect();
        }
    }
}
