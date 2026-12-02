package io.github.dragon12367.bastion;

import android.app.Activity;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.EditText;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.os.Build;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.util.HashSet;
import java.util.Set;

/** One screen: a summary, the phone's health checks, and the apps worth a look. Nothing is ever changed without the user tapping. */
public class MainActivity extends Activity {
    static final int BG = 0xFF04080D, CARD = 0xC80A1E2C, LINE = 0xFF16506A, TEXT = 0xFFD8F3FF, DIM = 0xFF7F9BB0;
    static final int GOOD = 0xFF3FD8FF, WARN = 0xFFFFB547, BAD = 0xFFFF4D5E, ACCENT = 0xFF0D4A63;

    private LinearLayout list;
    private TextView headline, subline;
    private Button scanButton;
    private SharedPreferences prefs;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private TextView tele;
    private TextView chip;
    private Hud.Radar radar;
    private Hud.Graph gMem, gNet, gBat;
    private LinearLayout modules;
    private final TextView[] metric = new TextView[4];
    private long lastBytes = -1, lastAt;

    /** Real readings, every second while the screen is open: memory in use, network traffic and battery. */
    private final Runnable telemetry = new Runnable() {
        @Override
        public void run() {
            tele.setText(new java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.US).format(new java.util.Date()) + "\n"
                    + new java.text.SimpleDateFormat("EEE dd MMM", java.util.Locale.US).format(new java.util.Date()).toUpperCase(java.util.Locale.US));
            android.app.ActivityManager am = (android.app.ActivityManager) getSystemService(ACTIVITY_SERVICE);
            if (am != null) {
                android.app.ActivityManager.MemoryInfo mi = new android.app.ActivityManager.MemoryInfo();
                am.getMemoryInfo(mi);
                if (mi.totalMem > 0) {
                    float used = 1f - (float) mi.availMem / mi.totalMem;
                    gMem.push(used, Math.round(used * 100) + "%");
                }
            }
            long bytes = android.net.TrafficStats.getTotalRxBytes() + android.net.TrafficStats.getTotalTxBytes(), now = android.os.SystemClock.elapsedRealtime();
            if (bytes >= 0 && lastBytes >= 0 && now > lastAt) {
                double rate = (bytes - lastBytes) * 1000.0 / (now - lastAt);
                gNet.push((float) (Math.log10(1 + rate / 1024) / 5), rate >= 1048576 ? String.format(java.util.Locale.US, "%.2f MB/s", rate / 1048576) : Math.round(rate / 1024) + " KB/s");
            }
            lastBytes = bytes;
            lastAt = now;
            Intent bat = registerReceiver(null, new android.content.IntentFilter(Intent.ACTION_BATTERY_CHANGED));
            int lvl = bat == null ? -1 : bat.getIntExtra("level", -1), scale = bat == null ? 100 : bat.getIntExtra("scale", 100);
            if (lvl >= 0 && scale > 0) gBat.push(lvl / (float) scale, (lvl * 100 / scale) + "%");
            ui.postDelayed(this, 1000);
        }
    };

    @Override
    protected void onResume() {
        super.onResume();
        ui.post(telemetry);
        FirewallVpn.resume(this);
        ui.postDelayed(this::fillFirewall, 600);
        IntentFilter f = new IntentFilter(android.app.DownloadManager.ACTION_DOWNLOAD_COMPLETE);
        if (Build.VERSION.SDK_INT >= 33) registerReceiver(downloaded, f, Context.RECEIVER_EXPORTED); else registerReceiver(downloaded, f);
    }

    /** The update finished downloading while Bastion is open: hand it straight to Android's installer. */
    private final BroadcastReceiver downloaded = new BroadcastReceiver() {
        @Override public void onReceive(Context c, Intent i) {
            UpdateFile.install(c, i.getLongExtra(android.app.DownloadManager.EXTRA_DOWNLOAD_ID, 0));
        }
    };

    @Override
    protected void onPause() {
        try { unregisterReceiver(downloaded); } catch (Exception ignored) { }
        ui.removeCallbacks(telemetry);
        super.onPause();
    }
    private boolean scanning;
    private LinearLayout linkResult;
    private EditText linkBox;
    private PhishLists phish;
    private Reactor reactor;
    private TextView feed;

    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        prefs = getSharedPreferences("bastion", MODE_PRIVATE);
        try { UpdateFile.cleanup(this, getPackageManager().getPackageInfo(getPackageName(), 0).versionName); } catch (Exception ignored) { }
        getWindow().setStatusBarColor(BG);
        getWindow().setNavigationBarColor(BG);

        ScrollView scroll = new ScrollView(this);
        scroll.setBackground(new Hud.Backdrop(getResources().getDisplayMetrics().density));
        scroll.setFillViewport(true);
        LinearLayout root = column();
        // Tablets, Chromebooks and TVs: keep a readable column in the middle instead of stretching across the screen.
        int widthDp = getResources().getConfiguration().screenWidthDp, side = Math.max(18, (widthDp - 680) / 2);
        root.setPadding(dp(side), dp(28), dp(side), dp(28));
        scroll.addView(root);

        String build = "";
        try {
            build = getPackageManager().getPackageInfo(getPackageName(), 0).versionName;
        } catch (Exception ignored) {
        }
        LinearLayout head = new LinearLayout(this);
        head.setGravity(Gravity.CENTER_VERTICAL);
        head.setPadding(dp(4), 0, dp(4), dp(8));
        LinearLayout brand = column();
        TextView title = text("B A S T I O N", 22, TEXT, true);
        title.setTypeface(Typeface.create("sans-serif-condensed", Typeface.BOLD));
        brand.addView(title);
        TextView tag = text("AUTONOMOUS DEFENSE GRID // BUILD " + build, 9, 0xFF5F8AA0, true);
        tag.setLetterSpacing(0.15f);
        brand.addView(tag);
        head.addView(brand, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        LinearLayout right = column();
        right.setGravity(Gravity.END);
        chip = text("\u25CF STANDBY", 11, WARN, true);
        chip.setPadding(dp(10), dp(4), dp(10), dp(4));
        right.addView(chip);
        tele = text("", 11, 0xFF9FDCF0, false);
        tele.setTypeface(Typeface.MONOSPACE);
        tele.setGravity(Gravity.END);
        tele.setPadding(0, dp(4), 0, 0);
        right.addView(tele);
        head.addView(right);
        root.addView(head);
        setChip(WARN, "STANDBY");

        LinearLayout top = card();
        top.addView(label("CORE STATUS"));
        headline = text("Ready to check this phone", 20, TEXT, true);
        subline = text("Looks at installed apps and phone settings. Nothing about you is sent anywhere.", 14, DIM, false);
        scanButton = button("Check this phone", true, v -> scan());
        LinearLayout core = new LinearLayout(this);
        reactor = new Reactor(this);
        radar = new Hud.Radar(this);
        core.addView(reactor, new LinearLayout.LayoutParams(0, dp(180), 1));
        core.addView(radar, new LinearLayout.LayoutParams(0, dp(180), 1));
        top.addView(core);
        LinearLayout row = new LinearLayout(this);
        row.setPadding(0, dp(10), 0, 0);
        String[] names = {"APPS", "FLAGGED", "SETTINGS", "PHISH DB"};
        for (int i = 0; i < 4; i++) {
            LinearLayout m = column();
            metric[i] = text("--", 22, GOOD, false);
            metric[i].setTypeface(Typeface.create("sans-serif-light", Typeface.NORMAL));
            m.addView(metric[i]);
            TextView l = text(names[i], 9, 0xFF5F8AA0, true);
            l.setLetterSpacing(0.15f);
            m.addView(l);
            row.addView(m, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        }
        top.addView(space(6));
        top.addView(headline);
        top.addView(space(4));
        top.addView(subline);
        top.addView(row);
        top.addView(space(14));
        top.addView(scanButton);
        feed = text("", 12, 0xFFC9E7F2, false);
        feed.setTypeface(Typeface.MONOSPACE);
        feed.setPadding(dp(10), dp(8), dp(10), dp(8));
        GradientDrawable fb = new GradientDrawable();
        fb.setColor(0xE6040C14);
        fb.setCornerRadius(dp(6));
        fb.setStroke(dp(1), 0xFF1C5A77);
        feed.setBackground(fb);
        top.addView(space(12));
        top.addView(text("LIVE FEED", 11, 0xFF5F8AA0, true));
        top.addView(feed);
        root.addView(top);
        say("Bastion online. Checks run on this phone only.");

        LinearLayout tel = card();
        tel.addView(label("SYSTEM TELEMETRY"));
        LinearLayout graphs = new LinearLayout(this);
        gMem = new Hud.Graph(this, "MEMORY", 0xFF7CF0C8);
        gNet = new Hud.Graph(this, "NETWORK", 0xFFB48CFF);
        gBat = new Hud.Graph(this, "BATTERY", GOOD);
        for (Hud.Graph g : new Hud.Graph[]{gMem, gNet, gBat}) {
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, dp(64), 1);
            lp.setMargins(dp(4), dp(6), dp(4), 0);
            graphs.addView(g, lp);
        }
        tel.addView(graphs);
        root.addView(tel);

        LinearLayout mods = card();
        mods.addView(label("DEFENSE MODULES"));
        modules = column();
        mods.addView(modules);
        root.addView(mods);

        LinearLayout link = card();
        link.addView(text("Check a link", 17, TEXT, true));
        link.addView(text("Paste a link, or share one to Bastion from your browser or messages, before you open it.", 13, DIM, false));
        linkBox = new EditText(this);
        linkBox.setHint("https://…");
        linkBox.setTextColor(TEXT);
        linkBox.setHintTextColor(DIM);
        linkBox.setSingleLine(true);
        link.addView(linkBox);
        link.addView(button("Check link", false, v -> showLink(String.valueOf(linkBox.getText()))));
        linkResult = column();
        link.addView(linkResult);
        root.addView(link);

        list = column();
        root.addView(list);

        TextView foot = text("No app can see everything on Android: Bastion can't read other apps' data or remove anything by itself. Keep Google Play Protect on and your phone updated.", 12, DIM, false);
        foot.setPadding(dp(4), dp(18), dp(4), 0);
        root.addView(foot);
        setContentView(scroll);
        GuardJob.schedule(this);
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission("android.permission.POST_NOTIFICATIONS") != android.content.pm.PackageManager.PERMISSION_GRANTED)
            requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"}, 1);
        new Thread(() -> {
            String[] u = GuardJob.updateDue(this);
            if (u != null) ui.post(() -> showUpdate(u));
            PhishLists p = new PhishLists(this);
            p.refresh(false);
            ui.post(() -> { phish = p; say("Phishing lists ready: " + p.size() + " sites."); handleShare(getIntent()); });
        }, "lists").start();
        scan();
    }

    @Override
    protected void onNewIntent(Intent i) {
        super.onNewIntent(i);
        handleShare(i);
    }

    private void showUpdate(String[] u) {
        LinearLayout c = card();
        c.addView(text("Bastion " + u[0] + " is available", 17, GOOD, true));
        c.addView(text("Bastion downloads it and opens Android's installer, which only accepts it if it really comes from the same developer. "
                + "The download is deleted by itself once the new version is running.", 14, TEXT, false));
        c.addView(button(UpdateFile.ready(this) ? "Install update" : "Update now", true, v -> {
            if (UpdateFile.ready(this)) UpdateFile.install(this, prefs.getLong("updateDownload", 0));
            else if (UpdateFile.start(this, u[1], u[0])) ((Button) v).setText("Downloading... the installer opens when it is done");
            else open(new Intent(Intent.ACTION_VIEW, Uri.parse(u[1])));
        }));
        c.addView(button("What's new", false, v -> open(new Intent(Intent.ACTION_VIEW, Uri.parse(u[2])))));
        ((LinearLayout) list.getParent()).addView(c, 1);
    }

    private void handleShare(Intent i) {
        if (i != null && Intent.ACTION_SEND.equals(i.getAction())) {
            String shared = i.getStringExtra(Intent.EXTRA_TEXT);
            if (shared != null) {
                linkBox.setText(shared);
                showLink(shared);
            }
        }
    }

    private void showLink(String text) {
        Links.Result r = Links.check(text, phish);
        say("Link checked: " + r.headline);
        linkResult.removeAllViews();
        int colour = r.level == Links.DANGER ? BAD : r.level == Links.CAUTION ? WARN : GOOD;
        linkResult.addView(space(8));
        linkResult.addView(text(r.headline, 15, colour, true));
        for (String why : r.reasons) linkResult.addView(text("• " + why, 14, TEXT, false));
        if (phish == null || phish.size() == 0) linkResult.addView(text("The phishing lists are still downloading, so only warning signs were checked.", 12, DIM, false));
    }

    private void scan() {
        if (scanning) return;
        scanning = true;
        scanButton.setEnabled(false);
        scanButton.setText("Checking…");
        headline.setText("Checking this phone");
        subline.setText("Looking at installed apps and settings.");
        reactor.setState(GOOD, "SCANNING", true);
        say("Scanning installed apps and phone settings.");
        Set<String> trusted = new HashSet<>(prefs.getStringSet("trusted", new HashSet<>()));
        new Thread(() -> {
            Scanner.Report r;
            try {
                r = new Scanner(this).run(trusted);
            } catch (Exception e) {
                r = null;
            }
            Scanner.Report done = r;
            ui.post(() -> show(done));
        }, "scan").start();
    }

    private void show(Scanner.Report r) {
        scanning = false;
        scanButton.setEnabled(true);
        scanButton.setText("Check again");
        list.removeAllViews();
        if (r == null) {
            headline.setText("The check could not finish");
            reactor.setState(WARN, "STANDBY", false);
            say("Check failed. Tap to try again.");
            subline.setText("Please try again.");
            return;
        }
        int known = 0, check = 0, weak = 0;
        for (Scanner.AppResult a : r.apps) {
            if (a.verdict.level == Judge.KNOWN) known++;
            else if (a.verdict.level == Judge.CHECK) check++;
        }
        for (Scanner.Check c : r.checks) if (!c.ok) weak++;
        if (top() != null) top().setAccent(known > 0 ? BAD : check > 0 || weak > 0 ? WARN : GOOD);
        int state = known > 0 ? BAD : check > 0 || weak > 0 ? WARN : GOOD;
        setChip(state, known > 0 ? "ALERT" : check > 0 ? "CAUTION" : "SECURE");
        java.util.List<float[]> blips = new java.util.ArrayList<>();
        for (Scanner.AppResult a : r.apps) {
            if (a.verdict.level != Judge.KNOWN && a.verdict.level != Judge.CHECK) continue;
            float ang = ((a.facts.pkg.hashCode() % 360) + 360) % 360;
            blips.add(new float[]{ang, a.verdict.level == Judge.KNOWN ? 0.3f : 0.55f + 0.35f * ((a.facts.pkg.length() % 10) / 10f), a.verdict.level == Judge.KNOWN ? BAD : WARN});
        }
        radar.setBlips(blips.toArray(new float[0][]));
        int checks = r.checks.size();
        String[] vals = {String.valueOf(r.appsLooked), String.valueOf(known + check), (checks - weak) + "/" + checks, phish == null ? "--" : String.format(java.util.Locale.US, "%,d", phish.size())};
        for (int i = 0; i < 4; i++) metric[i].setText(vals[i]);
        metric[1].setTextColor(known > 0 ? BAD : check > 0 ? WARN : GOOD);
        modules.removeAllViews();
        java.util.List<String[]> tiles = new java.util.ArrayList<>();
        tiles.add(new String[]{"APP SCANNER", known > 0 ? "ALERT" : check > 0 ? "CAUTION" : "CLEAR", String.valueOf(state)});
        tiles.add(new String[]{"24/7 GUARD", "ONLINE", String.valueOf(GOOD)});
        tiles.add(new String[]{"PHISH SHIELD", phish == null || phish.size() == 0 ? "LOADING" : "ONLINE", String.valueOf(phish == null || phish.size() == 0 ? WARN : GOOD)});
        tiles.add(new String[]{"STALKERWARE DB", "ONLINE", String.valueOf(GOOD)});
        for (Scanner.Check c : r.checks) tiles.add(new String[]{c.title.toUpperCase(java.util.Locale.US), c.ok ? "OK" : "CHECK", String.valueOf(c.ok ? GOOD : WARN)});
        int per = getResources().getConfiguration().screenWidthDp >= 600 ? 4 : 2;
        LinearLayout line = null;
        for (int i = 0; i < tiles.size(); i++) {
            if (i % per == 0) {
                line = new LinearLayout(this);
                modules.addView(line);
            }
            line.addView(tile(tiles.get(i)[0], tiles.get(i)[1], Integer.parseInt(tiles.get(i)[2])));
        }
        for (int i = tiles.size() % per; i > 0 && i < per; i++) line.addView(new View(this), new LinearLayout.LayoutParams(0, 1, 1));
        reactor.setState(known > 0 ? BAD : check > 0 || weak > 0 ? WARN : GOOD, known > 0 ? "ALERT" : check > 0 ? "CAUTION" : "SECURE", false);
        say(r.appsLooked + " apps checked: " + known + " known bad, " + check + " to look at, " + weak + " weak setting" + (weak == 1 ? "." : "s."));
        if (known > 0) {
            headline.setText("Known stalkerware found");
            headline.setTextColor(BAD);
        } else if (check > 0) {
            headline.setText(check + (check == 1 ? " app" : " apps") + " to look at");
            headline.setTextColor(WARN);
        } else {
            headline.setText("Nothing known-bad found");
            headline.setTextColor(GOOD);
        }
        subline.setText("24/7 checks are on: Bastion re-checks your apps about every 30 minutes and notifies you. " + r.appsLooked + " apps checked. " + (weak == 0 ? "Phone settings look good." : weak + " setting" + (weak == 1 ? "" : "s") + " could be safer.")
                + "\n" + r.listNote);

        if (known > 0) list.addView(advice());

        list.addView(section("Firewall"));
        fwCard = card();
        fillFirewall();
        list.addView(fwCard);

        list.addView(section("Apps"));
        if (r.apps.isEmpty()) list.addView(note("No installed app has the mix of powerful access that spyware needs."));
        for (Scanner.AppResult a : r.apps) list.addView(appCard(a));

        list.addView(section("Phone settings"));
        for (Scanner.Check c : r.checks) list.addView(checkCard(c));
    }

    static final int VPN_OK = 71;
    private LinearLayout fwCard;

    /** The firewall card: on/off, what it blocked, and the opt-in to cut flagged apps off. */
    private void fillFirewall() {
        if (fwCard == null) return;
        fwCard.removeAllViews();
        boolean on = FirewallVpn.running;
        boolean cut = prefs.getBoolean("fw_cut_flagged", false);
        fwCard.addView(text(on ? "Firewall is on" : "Firewall is off", 16, on ? GOOD : DIM, true));
        fwCard.addView(space(6));
        fwCard.addView(text(on ? FirewallVpn.blocked.get() + " lookups blocked, " + FirewallVpn.passed.get() + " allowed since it started."
                : "Blocks known phishing and malware sites in every app, and can cut flagged apps off from their servers.", 14, TEXT, false));
        if (on) for (String r : FirewallVpn.recent()) fwCard.addView(text("✕ " + r, 12, WARN, false));
        fwCard.addView(space(8));
        fwCard.addView(button(on ? "Turn firewall off" : "Turn firewall on", !on, v -> setFirewall(!on)));
        fwCard.addView(space(6));
        fwCard.addView(button(cut ? "Cutting off flagged apps: ON" : "Cut off flagged apps too: OFF", false, v -> {
            if (!prefs.getBoolean("fw_cut_flagged", false)) {
                new android.app.AlertDialog.Builder(this).setTitle("Cut off flagged apps?")
                        .setMessage("Apps Bastion marks \"Check this app\" or \"Known stalkerware\" will no longer reach their servers (Android 10+).\n\nIf someone installed stalkerware on purpose, they may notice it stopped sending. If you could be in danger, talk to a support service first.")
                        .setPositiveButton("Cut them off", (d, w) -> { prefs.edit().putBoolean("fw_cut_flagged", true).apply(); fillFirewall(); })
                        .setNegativeButton("Cancel", null).show();
            } else {
                prefs.edit().putBoolean("fw_cut_flagged", false).apply();
                fillFirewall();
            }
        }));
        fwCard.addView(space(6));
        fwCard.addView(note("How it works: a VPN that stays on this phone and only sees name lookups. Nothing else is routed, read or sent anywhere. Allowed lookups go to Quad9 (Swiss non-profit, no IP logging), which also refuses malware sites. "
                + "It uses the phone's one VPN slot, so it can't run beside another VPN. If Private DNS is set to a provider, that provider answers instead."));
    }

    private void setFirewall(boolean on) {
        prefs.edit().putBoolean("fw_on", on).apply();
        if (!on) {
            startService(new Intent(this, FirewallVpn.class).setAction(FirewallVpn.STOP));
            ui.postDelayed(this::fillFirewall, 500);
            return;
        }
        Intent ask = android.net.VpnService.prepare(this);
        if (ask != null) {
            try {
                startActivityForResult(ask, VPN_OK);
            } catch (RuntimeException e) {
                say("This device does not allow VPN apps.");
            }
        } else {
            onActivityResult(VPN_OK, RESULT_OK, null);
        }
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request != VPN_OK) return;
        if (result == RESULT_OK) {
            startService(new Intent(this, FirewallVpn.class));
            say("Firewall on.");
        } else {
            prefs.edit().putBoolean("fw_on", false).apply();
            say("Firewall not turned on: Android's VPN permission was not given.");
        }
        ui.postDelayed(this::fillFirewall, 800);
    }

    private View advice() {
        LinearLayout c = card();
        c.addView(text("Before you remove it", 16, BAD, true));
        c.addView(space(6));
        c.addView(text("Stalkerware is usually installed by someone you know. Removing it can alert them. If you might be in danger, talk to a support service first, for example a domestic abuse helpline, and consider using a different phone to ask for help.", 14, TEXT, false));
        c.addView(space(10));
        c.addView(button("Learn more (Coalition Against Stalkerware)", false, v -> open(new Intent(Intent.ACTION_VIEW, Uri.parse("https://stopstalkerware.org/")))));
        return c;
    }

    private View appCard(Scanner.AppResult a) {
        LinearLayout c = card();
        int colour = a.verdict.level == Judge.KNOWN ? BAD : a.verdict.level == Judge.CHECK ? WARN : DIM;
        c.addView(text(a.facts.label, 17, TEXT, true));
        c.addView(text(a.facts.pkg, 12, DIM, false));
        c.addView(space(6));
        c.addView(text(a.verdict.headline, 14, colour, true));
        for (String why : a.verdict.reasons) c.addView(text("• " + why, 14, TEXT, false));
        c.addView(space(10));
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.VERTICAL);
        row.addView(button("Open app info", false, v -> open(new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:" + a.facts.pkg)))));
        if (a.facts.accessibilityOn) row.addView(button("Accessibility settings", false, v -> open(new Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))));
        if (a.facts.deviceAdminOn) row.addView(button("Device admin settings", false, v -> open(new Intent(Settings.ACTION_SECURITY_SETTINGS))));
        if (a.verdict.level != Judge.KNOWN) row.addView(button("I know this app, stop showing it", false, v -> trust(a.facts.pkg)));
        c.addView(row);
        return c;
    }

    private View checkCard(Scanner.Check k) {
        LinearLayout c = card();
        c.addView(text((k.ok ? "✓  " : "!  ") + k.title, 16, k.ok ? GOOD : WARN, true));
        c.addView(space(4));
        c.addView(text(k.detail, 14, TEXT, false));
        if (!k.ok) {
            c.addView(space(8));
            if (k.title.equals("Dangerous-site blocking"))
                c.addView(button("Copy dns.quad9.net", false, v -> {
                    ClipboardManager cb = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
                    if (cb != null) cb.setPrimaryClip(ClipData.newPlainText("Private DNS", "dns.quad9.net"));
                    android.widget.Toast.makeText(this, "Copied. Paste it into Private DNS provider hostname.", android.widget.Toast.LENGTH_LONG).show();
                }));
            c.addView(button("Open settings", false, v -> open(new Intent(k.settingsAction))));
        }
        return c;
    }

    private void trust(String pkg) {
        Set<String> t = new HashSet<>(prefs.getStringSet("trusted", new HashSet<>()));
        t.add(pkg);
        prefs.edit().putStringSet("trusted", t).apply();
        scan();
    }

    private void open(Intent i) {
        try {
            startActivity(i);
        } catch (Exception e) {
            try { startActivity(new Intent(Settings.ACTION_SETTINGS)); } catch (Exception ignored) { }
        }
    }

    // ------------------------------------------------------------------ small view helpers
    private int dp(int v) {
        return Math.round(TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v, getResources().getDisplayMetrics()));
    }

    private LinearLayout column() {
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.VERTICAL);
        return l;
    }

    /** A line in the live feed; keeps the last eight. Only real events are written here. */
    private void say(String line) {
        String stamp = new java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.US).format(new java.util.Date());
        String[] old = String.valueOf(feed.getText()).split("\n");
        StringBuilder b = new StringBuilder();
        for (int i = Math.max(0, old.length - 7); i < old.length; i++) if (!old[i].isEmpty()) b.append(old[i]).append('\n');
        feed.setText(b.append('[').append(stamp).append("] ").append(line));
    }

    private LinearLayout card() {
        LinearLayout l = column();
        l.setBackground(new Hud.Panel(getResources().getDisplayMetrics().density, GOOD));
        l.setPadding(dp(16), dp(14), dp(16), dp(14));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(10);
        l.setLayoutParams(lp);
        return l;
    }

    private TextView text(String s, int sp, int colour, boolean bold) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(TypedValue.COMPLEX_UNIT_SP, sp);
        t.setTextColor(colour);
        t.setLineSpacing(0, 1.15f);
        if (bold) t.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        return t;
    }

    private void setChip(int colour, String word) {
        chip.setText("\u25CF " + word);
        chip.setTextColor(colour);
        GradientDrawable g = new GradientDrawable();
        g.setColor(0xCC040E16);
        g.setStroke(dp(1), colour);
        g.setCornerRadius(dp(3));
        chip.setBackground(g);
    }

    private TextView label(String s) {
        TextView t = text(s, 10, GOOD, true);
        t.setLetterSpacing(0.2f);
        t.setPadding(dp(30), 0, 0, dp(6));
        return t;
    }

    private View tile(String name, String status, int colour) {
        LinearLayout t = column();
        t.setPadding(dp(10), dp(6), dp(8), dp(6));
        GradientDrawable g = new GradientDrawable();
        g.setColor(0x8C0A2232);
        g.setStroke(dp(1), 0xFF14465E);
        t.setBackground(new android.graphics.drawable.LayerDrawable(new android.graphics.drawable.Drawable[]{g, new android.graphics.drawable.ColorDrawable(colour)}));
        ((android.graphics.drawable.LayerDrawable) t.getBackground()).setLayerGravity(1, Gravity.START | Gravity.FILL_VERTICAL);
        ((android.graphics.drawable.LayerDrawable) t.getBackground()).setLayerWidth(1, dp(2));
        TextView n = text(name, 11, TEXT, true);
        n.setSingleLine(true);
        n.setEllipsize(android.text.TextUtils.TruncateAt.END);
        t.addView(n);
        TextView st = text("\u25CF " + status, 10, colour, false);
        st.setTypeface(Typeface.MONOSPACE);
        t.addView(st);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1);
        lp.setMargins(dp(3), dp(3), dp(3), dp(3));
        t.setLayoutParams(lp);
        return t;
    }

    private Hud.Panel top() {
        View card = (View) reactor.getParent().getParent();
        return card.getBackground() instanceof Hud.Panel ? (Hud.Panel) card.getBackground() : null;
    }

    private TextView section(String s) {
        TextView t = text("// " + s, 13, GOOD, true);
        t.setAllCaps(true);
        t.setLetterSpacing(0.08f);
        t.setPadding(dp(4), dp(22), 0, dp(2));
        return t;
    }

    private TextView note(String s) {
        TextView t = text(s, 14, DIM, false);
        t.setPadding(dp(4), dp(8), dp(4), 0);
        return t;
    }

    private View space(int h) {
        View v = new View(this);
        v.setLayoutParams(new LinearLayout.LayoutParams(1, dp(h)));
        return v;
    }

    private Button button(String s, boolean main, View.OnClickListener click) {
        Button b = new Button(this);
        b.setText(s);
        b.setAllCaps(false);
        b.setTextColor(main ? Color.WHITE : TEXT);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        b.setGravity(Gravity.CENTER);
        GradientDrawable g = new GradientDrawable();
        g.setColor(main ? ACCENT : 0xFF0B2231);
        g.setCornerRadius(dp(4));
        g.setStroke(dp(1), main ? GOOD : 0xFF1C5A77);
        b.setBackground(g);
        b.setOnClickListener(click);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(46));
        lp.topMargin = dp(6);
        b.setLayoutParams(lp);
        return b;
    }
}
