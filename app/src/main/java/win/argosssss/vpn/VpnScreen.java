package win.argosssss.vpn;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.res.ColorStateList;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.RadialGradient;
import android.graphics.Shader;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.accessibility.AccessibilityNodeInfo;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;
import java.util.Arrays;

/** Stateless with respect to secrets. The activity supplies display names and tunnel state. */
public final class VpnScreen {
    public interface Actions {
        void toggle();
        void connectAuto();
        void cancel();
        void importKeys();
        void activate();
        void cabinet();
        void selectNode(int index);
        void forget();
    }

    private static final int BG = 0xff0a101a, TILE = 0xff141e2e, WHITE = 0xfff3f7ff;
    private static final int SUB = 0xffaebed3, BLUE = 0xff84bbff, MINT = 0xff64e4c4;
    private static final int AMBER = 0xffffc46b;
    private static final int MATCH = ViewGroup.LayoutParams.MATCH_PARENT;
    private static final int WRAP = ViewGroup.LayoutParams.WRAP_CONTENT;
    private final Activity host;
    private final Actions actions;
    private final FrameLayout root;
    private final LinearLayout toggle, autoRetry, server, importer, remove;
    private final TextView statusLabel, detailLabel, toggleLabel, serverLabel;
    private final Dial dial;
    private final ProgressBar spinner;
    private String[] names = new String[0];
    private int choice = -1;
    private boolean running;
    private boolean holdRetrySpace;
    private AlertDialog popup;

    public VpnScreen(Activity activity, Actions actions) {
        this.host = activity;
        this.actions = actions;
        activity.getWindow().setStatusBarColor(BG);
        activity.getWindow().setNavigationBarColor(BG);
        activity.getWindow().getDecorView().setSystemUiVisibility(0);
        root = new FrameLayout(activity);
        root.setBackgroundColor(BG);
        root.setFitsSystemWindows(true);

        // A single, scrollable column also works in landscape and at large font scales.
        ScrollView scroll = new ScrollView(activity) {
            @Override protected void onMeasure(int width, int height) {
                int w = Math.min(MeasureSpec.getSize(width), dp(520));
                super.onMeasure(MeasureSpec.makeMeasureSpec(w, MeasureSpec.EXACTLY), height);
            }
        };
        scroll.setFillViewport(true);
        scroll.setVerticalScrollBarEnabled(false);
        root.addView(scroll, new FrameLayout.LayoutParams(MATCH, MATCH, Gravity.CENTER_HORIZONTAL));
        LinearLayout page = column();
        page.setPadding(dp(20), dp(12), dp(20), dp(22));
        scroll.addView(page, new ScrollView.LayoutParams(MATCH, WRAP));

        LinearLayout header = new LinearLayout(host);
        header.setGravity(Gravity.CENTER_VERTICAL);
        header.setMinimumHeight(dp(52));
        header.addView(new Symbol(Symbol.EYE, MINT), dp(38), dp(38));
        TextView wordmark = label("ARGOS VPN", 19, WHITE, true);
        wordmark.setLetterSpacing(0.065f);
        wordmark.setPadding(dp(10), 0, 0, 0);
        header.addView(wordmark, new LinearLayout.LayoutParams(0, WRAP, 1));
        remove = button(false, 0, 24);
        remove.setContentDescription("Удалить ключи");
        remove.addView(new Symbol(Symbol.TRASH, SUB), dp(23), dp(23));
        remove.setOnClickListener(v -> confirmForget());
        header.addView(remove, dp(48), dp(48));
        page.addView(header, MATCH, WRAP);

        space(page, 16, 1);
        statusLabel = label("", 25, WHITE, true);
        statusLabel.setGravity(Gravity.CENTER);
        statusLabel.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        page.addView(statusLabel, MATCH, WRAP);
        detailLabel = label("", 15, SUB, false);
        detailLabel.setGravity(Gravity.CENTER);
        detailLabel.setPadding(dp(6), dp(7), dp(6), 0);
        detailLabel.setLineSpacing(dp(2), 1f);
        page.addView(detailLabel, MATCH, WRAP);
        String retryText = "Подключить с автовыбором";
        autoRetry = button(false, TILE, 16);
        autoRetry.setMinimumHeight(dp(48));
        autoRetry.setPadding(dp(14), dp(10), dp(14), dp(10));
        autoRetry.setGravity(Gravity.CENTER);
        TextView retryLabel = label(retryText, 15, MINT, true);
        retryLabel.setGravity(Gravity.CENTER);
        autoRetry.addView(retryLabel, WRAP, WRAP);
        autoRetry.setContentDescription(retryText);
        autoRetry.setOnClickListener(v -> {
            if (holdRetrySpace || !v.isEnabled() || v.getVisibility() != View.VISIBLE) return;
            // Keep the main switch from moving under a quick second tap.
            holdRetrySpace = true;
            v.setEnabled(false);
            v.postDelayed(() -> {
                holdRetrySpace = false;
                if (v.getVisibility() == View.INVISIBLE) v.setVisibility(View.GONE);
                else if (v.getVisibility() == View.VISIBLE) v.setEnabled(true);
            }, 650);
            this.actions.connectAuto();
        });
        LinearLayout.LayoutParams retryParams = new LinearLayout.LayoutParams(WRAP, WRAP);
        retryParams.gravity = Gravity.CENTER_HORIZONTAL;
        retryParams.topMargin = dp(12);
        page.addView(autoRetry, retryParams);
        space(page, 10, 0.35f);

        toggle = button(true, 0, 100);
        FrameLayout face = new FrameLayout(host);
        dial = new Dial();
        face.addView(dial, new FrameLayout.LayoutParams(MATCH, MATCH));
        spinner = new ProgressBar(host);
        spinner.setIndeterminateTintList(ColorStateList.valueOf(AMBER));
        spinner.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        face.addView(spinner, new FrameLayout.LayoutParams(dp(54), dp(54), Gravity.CENTER));
        toggle.addView(face, MATCH, dp(214));
        toggleLabel = label("", 19, WHITE, true);
        toggleLabel.setGravity(Gravity.CENTER);
        toggleLabel.setPadding(dp(8), 0, dp(8), dp(12));
        toggle.addView(toggleLabel, MATCH, WRAP);
        toggle.setOnClickListener(v -> {
            if (holdRetrySpace) return;
            if (running) this.actions.cancel();
            else if (names.length == 0) this.actions.importKeys();
            else this.actions.toggle();
        });
        page.addView(toggle, MATCH, WRAP);
        space(page, 20, 1.15f);

        server = button(false, TILE, 20);
        server.setPadding(dp(18), dp(14), dp(16), dp(14));
        server.addView(new Symbol(Symbol.SERVER, BLUE), dp(26), dp(26));
        LinearLayout stack = column();
        stack.setPadding(dp(14), 0, dp(10), 0);
        stack.addView(label("Сервер", 13, SUB, false));
        serverLabel = label("", 17, WHITE, true);
        serverLabel.setPadding(0, dp(3), 0, 0);
        stack.addView(serverLabel);
        server.addView(stack, new LinearLayout.LayoutParams(0, WRAP, 1));
        server.addView(new Symbol(Symbol.CHEVRON, SUB), dp(20), dp(20));
        server.setOnClickListener(v -> chooseServer());
        LinearLayout.LayoutParams nodeParams = new LinearLayout.LayoutParams(MATCH, WRAP);
        nodeParams.bottomMargin = dp(12);
        page.addView(server, nodeParams);

        LinearLayout telegram = actionRow(Symbol.PLANE, "Доступ через Telegram", BLUE, TILE);
        telegram.setOnClickListener(v -> this.actions.activate());
        page.addView(telegram, MATCH, WRAP);
        LinearLayout cabinet = actionRow(Symbol.PLANE, "Бот и подписка", SUB, 0);
        cabinet.setOnClickListener(v -> this.actions.cabinet());
        page.addView(cabinet, MATCH, WRAP);
        importer = actionRow(Symbol.IMPORT, "Импорт ключей", SUB, 0);
        importer.setOnClickListener(v -> this.actions.importKeys());
        page.addView(importer, MATCH, WRAP);
        render("", "", false, false, new String[0], -1);
    }

    public View view() { return root; }

    /** Must be called on the UI thread. Index positions map exactly to the supplied list. */
    public void render(String status, String detail, boolean connected, boolean busy,
                       String[] nodes, int selected) {
        String[] next = nodes == null ? new String[0] : nodes.clone();
        if (popup != null && popup.isShowing()
                && (busy || connected || !Arrays.equals(names, next))) popup.dismiss();
        names = next;
        choice = selected >= 0 && selected < names.length ? selected : -1;
        running = connected || busy;
        boolean empty = names.length == 0;
        boolean mutable = !running;
        int accent = busy ? AMBER : connected ? MINT : BLUE;
        String fallback = busy ? "Подождите…" : connected ? "Подключено"
                : empty ? "Добавьте ключ" : "Не подключено";
        statusLabel.setText(blank(status) ? fallback : status);
        statusLabel.setTextColor(running ? accent : WHITE);
        detailLabel.setText(detail);
        detailLabel.setVisibility(blank(detail) ? View.GONE : View.VISIBLE);
        boolean canRetry = mutable && "Нет подключения".equals(status)
                && choice > 0 && names.length > 2;
        autoRetry.setEnabled(canRetry && !holdRetrySpace);
        autoRetry.setVisibility(canRetry ? View.VISIBLE : holdRetrySpace ? View.INVISIBLE : View.GONE);
        String action = busy ? "Отменить" : connected ? "Отключить"
                : empty ? "Импорт ключей" : "Подключить";
        toggleLabel.setText(action);
        toggleLabel.setTextColor(accent);
        toggle.setContentDescription(action);
        spinner.setVisibility(busy ? View.VISIBLE : View.GONE);
        dial.update(accent, empty && mutable, busy);

        remove.setVisibility(!empty && mutable ? View.VISIBLE : View.GONE);
        importer.setVisibility(!empty && mutable ? View.VISIBLE : View.GONE);
        server.setVisibility(empty ? View.GONE : View.VISIBLE);
        String node = choice >= 0 ? names[choice] : "Выбрать сервер";
        serverLabel.setText(node);
        boolean selectable = mutable && (names.length > 1 || choice < 0);
        server.setEnabled(selectable);
        server.setClickable(selectable);
        server.setFocusable(selectable);
        server.getChildAt(2).setVisibility(selectable ? View.VISIBLE : View.GONE);
        server.setContentDescription("Сервер. " + node);
        // Login and the public bot menu never modify a running tunnel.
    }

    private void chooseServer() {
        if (!server.isEnabled() || names.length == 0) return;
        popup = new AlertDialog.Builder(host, android.R.style.Theme_Material_Dialog_Alert)
                .setTitle("Выберите сервер")
                .setSingleChoiceItems(names, choice, (d, index) -> {
                    d.dismiss();
                    actions.selectNode(index);
                }).setNegativeButton("Отмена", null).show();
    }

    private void confirmForget() {
        popup = new AlertDialog.Builder(host, android.R.style.Theme_Material_Dialog_Alert)
                .setTitle("Удалить ключи с устройства?")
                .setMessage("Для подключения понадобится повторно импортировать ключи.")
                .setNegativeButton("Отмена", null)
                .setPositiveButton("Удалить", (d, which) -> actions.forget()).show();
    }

    private LinearLayout actionRow(int symbol, String text, int color, int fill) {
        LinearLayout row = button(false, fill, 17);
        row.setMinimumHeight(dp(56));
        row.setPadding(dp(12), dp(12), dp(12), dp(12));
        row.addView(new Symbol(symbol, color), dp(22), dp(22));
        TextView title = label(text, 16, color, true);
        title.setPadding(dp(10), 0, 0, 0);
        title.setGravity(Gravity.CENTER);
        row.addView(title, WRAP, WRAP);
        row.setContentDescription(text);
        return row;
    }

    private LinearLayout button(boolean vertical, int fill, int radius) {
        LinearLayout row = new LinearLayout(host) {
            @Override public void onInitializeAccessibilityNodeInfo(AccessibilityNodeInfo info) {
                super.onInitializeAccessibilityNodeInfo(info);
                if (isClickable()) info.setClassName(Button.class.getName());
            }
        };
        row.setOrientation(vertical ? LinearLayout.VERTICAL : LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER);
        row.setFocusable(true);
        GradientDrawable surface = new GradientDrawable();
        surface.setCornerRadius(dp(radius));
        surface.setColor(fill);
        GradientDrawable mask = new GradientDrawable();
        mask.setCornerRadius(dp(radius));
        mask.setColor(0xffffffff);
        row.setBackground(new RippleDrawable(ColorStateList.valueOf(0x2984bbff), surface, mask));
        return row;
    }

    private LinearLayout column() {
        LinearLayout l = new LinearLayout(host);
        l.setOrientation(LinearLayout.VERTICAL);
        return l;
    }

    private TextView label(String text, int size, int color, boolean medium) {
        TextView t = new TextView(host);
        t.setText(text);
        t.setTextColor(color);
        t.setTextSize(size);
        t.setIncludeFontPadding(false);
        t.setTypeface(Typeface.create(medium ? "sans-serif-medium" : "sans-serif", Typeface.NORMAL));
        return t;
    }

    private void space(LinearLayout layout, int minDp, float flex) {
        layout.addView(new View(host), new LinearLayout.LayoutParams(MATCH, dp(minDp), flex));
    }

    private static boolean blank(String s) { return s == null || s.trim().isEmpty(); }
    private int dp(int d) { return Math.round(d * host.getResources().getDisplayMetrics().density); }

    /** Status follows the service, never a local tap or a timer. */
    private final class Dial extends View {
        private final Paint p = new Paint(Paint.ANTI_ALIAS_FLAG);
        private int color;
        private boolean add, waiting;
        private RadialGradient halo;
        Dial() { super(host); }
        void update(int tint, boolean plus, boolean busy) {
            if (tint != color) {
                halo = new RadialGradient(0, 0, 106, (tint & 0x00ffffff) | 0x44000000,
                        tint & 0x00ffffff, Shader.TileMode.CLAMP);
            }
            color = tint;
            add = plus;
            waiting = busy;
            invalidate();
        }
        @Override protected void onDraw(Canvas c) {
            c.save();
            c.translate(getWidth() / 2f, getHeight() / 2f);
            float k = Math.min(getWidth(), getHeight()) / 214f;
            c.scale(k, k);
            p.setStyle(Paint.Style.FILL);
            p.setColor(0xffffffff);
            p.setShader(halo);
            c.drawCircle(0, 0, 106, p);
            p.setShader(null);
            p.setStyle(Paint.Style.STROKE);
            p.setStrokeCap(Paint.Cap.ROUND);
            p.setStrokeWidth(1);
            p.setColor(color);
            p.setAlpha(40);
            c.drawCircle(0, 0, 98, p);
            p.setAlpha(78);
            c.drawCircle(0, 0, 82, p);
            p.setStrokeWidth(2);
            p.setAlpha(170);
            c.drawArc(-82, -82, 82, 82, -70, 50, false, p);
            c.drawArc(-82, -82, 82, 82, 110, 50, false, p);
            p.setStyle(Paint.Style.FILL);
            p.setAlpha(28);
            c.drawCircle(0, 0, 68, p);
            p.setStyle(Paint.Style.STROKE);
            p.setAlpha(255);
            c.drawCircle(0, 0, 68, p);
            if (!waiting) {
                p.setStrokeWidth(5);
                if (add) {
                    c.drawLine(-20, 0, 20, 0, p);
                    c.drawLine(0, -20, 0, 20, p);
                } else {
                    c.drawArc(-23, -21, 23, 25, -54, 288, false, p);
                    c.drawLine(0, -26, 0, -2, p);
                }
            }
            c.restore();
        }
    }

    /** Original line icons on a 24-unit grid. */
    private final class Symbol extends View {
        static final int EYE = 0, TRASH = 1, SERVER = 2, CHEVRON = 3, PLANE = 4, IMPORT = 5;
        private final int type;
        private final Paint p = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Path path = new Path();
        Symbol(int type, int color) {
            super(host);
            this.type = type;
            p.setColor(color);
            p.setStrokeWidth(1.7f);
            p.setStyle(Paint.Style.STROKE);
            p.setStrokeCap(Paint.Cap.ROUND);
            p.setStrokeJoin(Paint.Join.ROUND);
            setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        }
        @Override protected void onDraw(Canvas c) {
            c.save();
            c.scale(getWidth() / 24f, getHeight() / 24f);
            path.rewind();
            switch (type) {
                case EYE:
                    path.moveTo(1, 12);
                    path.quadTo(12, -2, 23, 12);
                    path.quadTo(12, 26, 1, 12);
                    path.close();
                    c.drawPath(path, p);
                    c.drawCircle(12, 12, 3.9f, p);
                    c.drawCircle(12, 12, 0.55f, p);
                    break;
                case TRASH:
                    c.drawLine(4, 6, 20, 6, p);
                    c.drawLine(9, 3, 15, 3, p);
                    path.moveTo(6, 6); path.lineTo(7, 21); path.lineTo(17, 21); path.lineTo(18, 6);
                    c.drawPath(path, p);
                    c.drawLine(10, 10, 10, 17, p); c.drawLine(14, 10, 14, 17, p);
                    break;
                case SERVER:
                    c.drawRoundRect(2, 3, 22, 10, 2, 2, p);
                    c.drawRoundRect(2, 14, 22, 21, 2, 2, p);
                    c.drawPoint(6, 6.5f, p); c.drawPoint(6, 17.5f, p);
                    break;
                case CHEVRON:
                    path.moveTo(9, 6); path.lineTo(15, 12); path.lineTo(9, 18);
                    c.drawPath(path, p);
                    break;
                case PLANE:
                    path.moveTo(2, 11); path.lineTo(22, 3); path.lineTo(17.5f, 21);
                    path.lineTo(10, 15); path.lineTo(16, 9); path.lineTo(7, 13);
                    path.close(); c.drawPath(path, p);
                    break;
                case IMPORT:
                    path.moveTo(5, 14); path.lineTo(5, 20); path.lineTo(19, 20); path.lineTo(19, 14);
                    path.moveTo(8, 10); path.lineTo(12, 14); path.lineTo(16, 10);
                    c.drawPath(path, p);
                    c.drawLine(12, 3, 12, 13, p);
                    break;
            }
            c.restore();
        }
    }
}
