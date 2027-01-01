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

/** UI-thread owner. Only a non-persisted Pending can survive activity recreation. */
public final class Pairing {
    private static final String SITE = "https://vpn-app.argosssss.win/";
    private static final String API = SITE + "api/android/";
    private static final String CABINET = "https://t.me/Argosvon_bot?start=vpn";
    private static final String MANUAL =
            "Откройте бота и нажмите «Открыть ARGOS VPN», чтобы проверить подписку.";
    private final Activity host;
    public interface Verified {
        void receive(String[] links, long requestEnds, long expiresAt);
    }
    private final Verified onKeys;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private Thread worker;
    private AlertDialog dialog;
    private boolean closed;
    private int generation;
    private Pending pending;
    private Runnable tick;
    private boolean foreground;
    private boolean checking;

    private static final class Pending {
        final String id, verifier, code, bot, launch, number;
        final long end;
        String pkg;
        String phase = "";
        long retryAt;
        Pending(String id, String verifier, String code, String url, String label, long end)
                throws IOException {
            if (!code.matches("[0-9]{8}") || !label.matches("[0-9]{6}")) throw new IOException();
            this.launch = startUri(id, url);
            this.id = id;
            this.verifier = verifier;
            this.code = code;
            this.bot = url.substring("https://t.me/".length(), url.indexOf('?'));
            this.number = label.substring(0, 3) + " " + label.substring(3);
            this.end = end;
        }
    }

    public Pairing(Activity activity, Consumer<String[]> onKeys) {
        this(activity, (links, end, expiresAt) -> onKeys.accept(links));
    }

    public Pairing(Activity activity, Verified onKeys) {
        this.host = activity;
        this.onKeys = onKeys;
    }

    private boolean valid(int run) {
        return !closed && generation == run && !host.isFinishing() && !host.isDestroyed();
    }

    private void cancel() {
        generation++;
        pending = null;
        checking = false;
        tick = null;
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

    // A native bot start opens the same request from any chat state. The
    // device verifier and proof never leave the HTTPS pairing protocol.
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

    // Only the public bot menu may fall back to an HTTPS handler. It has no ticket.
    public void cabinet() {
        if (closed || host.isFinishing() || host.isDestroyed()) return;
        if (openTelegram("tg://resolve?domain=Argosvon_bot&start=vpn", null) == null)
            open(CABINET);
    }

    private static String startUri(String id, String url) throws IOException {
        if (!validLink(id, url)) throw new IOException();
        return "tg://resolve?domain=" + url.substring("https://t.me/".length())
                .replace("?start=", "&start=");
    }

    public Object retain() { return pending; }

    public boolean inProgress() { return pending != null || worker != null && dialog != null; }

    public void restore(Object state, boolean interrupted) {
        if (state instanceof Pending) {
            pending = (Pending) state;
            if (SystemClock.elapsedRealtime() >= pending.end) {
                restart("Срок заявки истёк.");
                return;
            }
            prompt(generation, pending);
        } else if (interrupted) {
            restart("Android закрыл приложение во время входа. Запросите новый номер.");
        }
    }

    public void foreground(boolean visible) {
        foreground = visible;
        if (visible && pending != null && !checking)
            schedule(generation, pending, 150);
    }

    private void restart(String reason) {
        cancel();
        show(builder("Вход через Telegram", reason + "\n\nСохранённые профили не изменились.")
                .setPositiveButton("Начать заново", (d, b) -> start()));
    }

    private void prompt(int run, Pending p) {
        if (!valid(run) || p != pending) return;
        String title = "Заявка " + p.number;
        String info;
        if (p.pkg == null) {
            info = "Откройте @" + p.bot + ". Если Telegram предложит, нажмите «Запустить». "
                    + "Сверьте номер в сообщении бота и нажмите «Подтвердить вход» под ним. "
                    + "Вернитесь в ARGOS VPN. Набирать или отправлять сообщения не нужно.";
        } else if ("waiting_bot".equals(p.phase)) {
            info = "Бот пока не получил заявку. Если Telegram показывает «Соединение…», "
                    + "дождитесь связи. Затем нажмите «Снова открыть бота» и, если нужно, «Запустить». "
                    + "При неактивном доступе проверьте подписку в кабинете.";
        } else if ("waiting_approval".equals(p.phase)) {
            info = "Бот получил заявку. В последнем сообщении @" + p.bot
                    + " сверьте номер " + p.number + " и нажмите «Подтвердить вход». "
                    + "После подтверждения вернитесь в ARGOS VPN.";
        } else if ("network".equals(p.phase)) {
            info = "Сейчас нет ответа от сервера. Проверка повторится автоматически. "
                    + "Если вы уже подтвердили вход, открывать Telegram снова не нужно.";
        } else {
            info = "Проверяем подтверждение. После нажатия кнопки в сообщении бота "
                    + "профили загрузятся автоматически.";
        }
        AlertDialog.Builder page = builder(title, info + "\n\nЗаявка действует до 5 минут.")
                .setPositiveButton(p.pkg == null ? "Открыть Telegram" : "Снова открыть бота", null);
        if ("waiting_bot".equals(p.phase))
            page.setNeutralButton("Кабинет", (d, b) -> { cancel(); cabinet(); });
        show(page);
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
            if (!valid(run) || pending != p) return;
            if (SystemClock.elapsedRealtime() >= p.end) {
                restart("Срок заявки истёк.");
                return;
            }
            String pkg = openTelegram(p.launch, p.pkg);
            if (pkg == null) {
                manual("Не удалось открыть официальный Telegram на этом телефоне.");
                return;
            }
            p.pkg = pkg;
            p.phase = "";
            prompt(run, p);
        });
    }

    private void status(int run, Pending p, String phase) {
        if (valid(run) && pending == p && p.pkg != null && !phase.equals(p.phase)) {
            p.phase = phase;
            prompt(run, p);
        }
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
                .setPositiveButton("Открыть бота", (d, b) -> {
                    cancel();
                    cabinet();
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
                Response response = post("start", new JSONObject().put("challenge", challenge).put("approval", "button"));
                if (response.status != 200) {
                    failure(run, response.status, true);
                    return;
                }
                JSONObject body = response.body;
                String id = string(body, "id");
                String code = string(body, "code");
                String url = string(body, "url");
                int ttl = body.getInt("expires_in");
                if (!"button".equals(string(body, "approval")) || ttl < 1 || ttl > 300)
                    throw new IOException();
                Pending p = new Pending(id, verifier, code, url, string(body, "label"), start + ttl * 1000L);
                ui.post(() -> {
                    if (!valid(run)) return;
                    worker = null;
                    if (SystemClock.elapsedRealtime() >= p.end) {
                        restart("Срок заявки истёк.");
                        return;
                    }
                    pending = p;
                    prompt(run, p);
                    schedule(run, p, 3000);
                });
            } catch (Exception ignored) {
                failure(run, 0, true);
            }
        }, "argos-pair-start");
        worker.start();
    }

    private void schedule(int run, Pending p, long delay) {
        if (!valid(run) || p != pending || checking || !foreground) return;
        if (tick != null) ui.removeCallbacks(tick);
        long now = SystemClock.elapsedRealtime();
        long wait = Math.min(p.end - now, Math.max(delay, p.retryAt - now));
        tick = () -> {
            if (!valid(run) || p != pending || !foreground || checking) return;
            if (SystemClock.elapsedRealtime() >= p.end) {
                restart("Срок заявки истёк.");
                return;
            }
            if (dialog == null || dialog.getWindow() == null
                    || !dialog.getWindow().getDecorView().hasWindowFocus()) {
                schedule(run, p, 500);
                return;
            }
            checking = true;
            worker = new Thread(() -> {
                try {
                    Response response = post("exchange", new JSONObject().put("id", p.id)
                            .put("verifier", p.verifier).put("code", p.code));
                    if (retryableExchangeStatus(response.status)) {
                        String phase = response.status == 202
                                ? string(response.body, "status") : "network";
                        ui.post(() -> retry(run, p, phase, response.delay));
                    } else if (response.status == 200) {
                        String[] result = profiles(response.body, System.currentTimeMillis() / 1000);
                        long expiresAt = response.body.getLong("expires_at");
                        ui.post(() -> {
                            if (!valid(run) || pending != p) return;
                            if (SystemClock.elapsedRealtime() >= p.end) {
                                restart("Срок заявки истёк.");
                                return;
                            }
                            cancel();
                            onKeys.receive(result, p.end, expiresAt);
                        });
                    } else {
                        failure(run, response.status, false);
                    }
                } catch (Exception error) {
                    if (transientExchangeError(error) && !Thread.currentThread().isInterrupted())
                        ui.post(() -> retry(run, p, "network", 5000));
                    else failure(run, 0, false);
                }
            }, "argos-pair-exchange");
            worker.start();
        };
        ui.postDelayed(tick, Math.max(0, wait));
    }

    private void retry(int run, Pending p, String phase, long delay) {
        if (!valid(run) || pending != p) return;
        worker = null;
        checking = false;
        p.retryAt = SystemClock.elapsedRealtime() + delay;
        status(run, p, phase);
        schedule(run, p, delay);
    }

    private void failure(int run, int status, boolean starting) {
        ui.post(() -> {
            if (!valid(run)) return;
            if (status == 403 && !starting) {
                manual("Доступ к узлам не подтверждён. Проверьте свой доступ в кабинете или через меню бота. "
                        + "После активации заново выберите «Доступ через Telegram».");
            } else if (status == 410) {
                if (!starting && pending != null && "network".equals(pending.phase))
                    restart("После сбоя сети получить профили не удалось. Заявка уже закрыта. Начните вход заново.");
                else
                    restart("Заявка отменена, уже использована или истекла.");
            } else if (status == 429) {
                manual("Слишком много запросов. Повторите вход позже.");
            } else if (starting && status == 400) {
                restart("Сервер пока не поддерживает кнопку входа. Повторите позже.");
            } else if (status == 404 || status == 503 || status == 403) {
                manual("Автоматическая привязка сейчас недоступна.");
            } else {
                manual("Не удалось подтвердить привязку. Проверьте подключение к интернету.");
            }
        });
    }

    private static boolean validLink(String id, String url) {
        return id.matches("[a-zA-Z0-9_-]{32}")
                && url.matches("https://t[.]me/[A-Za-z0-9_]{2,29}[Bb][Oo][Tt][?]start=av2_" + id);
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
            // A successful exchange consumes its one-time proof before the response
            // reaches Android. Allow a slow response without replaying the request.
            // The monotonic deadline and the profile expiry checks still apply.
            http.setReadTimeout("exchange".equals(operation) ? 20000 : 7000);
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
            if (status != 200 && status != 202) return new Response(status, null, delay);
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
