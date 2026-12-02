package io.github.dragon12367.bastion;

import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.ConnectivityManager;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;

import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Bastion's firewall: a VPN that stays on the phone. Only name lookups (DNS) are routed into it; all other traffic goes the
 * normal way, untouched and unread. Lookups of known phishing sites get "no such site". With the owner's opt-in, every lookup
 * by an app Bastion flagged is refused too, which cuts it off from its servers (Android 10+). Allowed lookups go to Quad9,
 * a non-profit that also refuses known malware sites and keeps no IP addresses.
 */
public class FirewallVpn extends VpnService {
    static final String STOP = "io.github.dragon12367.bastion.FIREWALL_STOP";
    static final String ME = "10.111.222.1", DNS = "10.111.222.2";
    static final String[] UPSTREAM = {"9.9.9.9", "149.112.112.112"};

    static volatile boolean running;
    static final AtomicInteger blocked = new AtomicInteger(), passed = new AtomicInteger();
    private static final ArrayDeque<String> recent = new ArrayDeque<>();

    private ParcelFileDescriptor tun;
    private FileOutputStream out;
    private Thread reader;
    private ThreadPoolExecutor pool;
    private PhishLists lists;
    private volatile Set<String> flagged = new HashSet<>();
    private volatile boolean cutFlagged;
    private long flaggedRead;

    static boolean wanted(Context c) {
        return c.getSharedPreferences("bastion", MODE_PRIVATE).getBoolean("fw_on", false);
    }

    /** Starts it if the owner turned it on and Android still has their VPN consent (used after a restart). */
    static void resume(Context c) {
        if (wanted(c) && !running && VpnService.prepare(c) == null) {
            try {
                c.startService(new Intent(c, FirewallVpn.class));
            } catch (RuntimeException ignored) { }
        }
    }

    static List<String> recent() {
        synchronized (recent) {
            return new ArrayList<>(recent);
        }
    }

    @Override
    public int onStartCommand(Intent i, int flags, int id) {
        if (i != null && STOP.equals(i.getAction())) {
            shutdown();
            stopSelf();
            return START_NOT_STICKY;
        }
        if (!running) start();
        return START_STICKY;
    }

    private synchronized void start() {
        Builder b = new Builder().setSession("Bastion firewall").addAddress(ME, 32).addDnsServer(DNS).addRoute(DNS, 32).setBlocking(true);
        try {
            b.addDisallowedApplication(getPackageName());       // Bastion's own downloads never loop through itself
        } catch (Exception ignored) { }
        if (Build.VERSION.SDK_INT >= 29) b.setMetered(false);
        try {
            tun = b.establish();
        } catch (RuntimeException e) {
            tun = null;
        }
        if (tun == null) {                                       // consent withdrawn, or another VPN won
            stopSelf();
            return;
        }
        lists = new PhishLists(this);
        out = new FileOutputStream(tun.getFileDescriptor());
        pool = new ThreadPoolExecutor(2, 8, 30, TimeUnit.SECONDS, new ArrayBlockingQueue<>(256), new ThreadPoolExecutor.DiscardPolicy());
        running = true;
        reader = new Thread(this::loop, "bastion-firewall");
        reader.start();
    }

    private void loop() {
        byte[] buf = new byte[32767];
        try (FileInputStream in = new FileInputStream(tun.getFileDescriptor())) {
            while (running) {
                int n = in.read(buf);
                if (n <= 0) continue;
                Dns.Query q = Dns.parse(buf, n);
                if (q == null) continue;                         // only DNS is routed here; anything else is dropped
                String why = q.name.isEmpty() ? null : Dns.blocked(q.name, lists);
                if (why == null && flaggedApp(q)) why = "app Bastion flagged";
                if (why != null) {
                    byte[] no = Dns.refuse(q.payload);
                    send(Dns.reply(q, no, no.length));
                    blocked.incrementAndGet();
                    synchronized (recent) {
                        recent.addFirst(q.name + "  (" + why + ")");
                        while (recent.size() > 20) recent.removeLast();
                    }
                } else {
                    pool.execute(() -> forward(q));
                }
            }
        } catch (IOException | RuntimeException ignored) {
            // the interface closed: shutdown() is on its way
        }
    }

    private boolean flaggedApp(Dns.Query q) {
        long now = System.currentTimeMillis();
        if (now - flaggedRead > 60_000) {
            flaggedRead = now;
            SharedPreferences p = getSharedPreferences("bastion", MODE_PRIVATE);
            cutFlagged = p.getBoolean("fw_cut_flagged", false);
            Set<String> f = new HashSet<>(p.getStringSet("flagged", new HashSet<>()));
            f.removeAll(p.getStringSet("trusted", new HashSet<>()));
            flagged = f;
        }
        if (!cutFlagged || flagged.isEmpty() || Build.VERSION.SDK_INT < 29) return false;
        try {
            ConnectivityManager cm = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
            int uid = cm.getConnectionOwnerUid(17, new InetSocketAddress(InetAddress.getByAddress(q.src), q.srcPort),
                    new InetSocketAddress(InetAddress.getByAddress(q.dst), q.dstPort));
            String[] pkgs = uid < 0 ? null : getPackageManager().getPackagesForUid(uid);
            if (pkgs != null) for (String p : pkgs) if (flagged.contains(p)) return true;
        } catch (Exception ignored) { }
        return false;
    }

    private void forward(Dns.Query q) {
        for (String server : UPSTREAM) {
            try (DatagramSocket s = new DatagramSocket()) {
                if (!protect(s)) return;
                s.setSoTimeout(4000);
                s.send(new DatagramPacket(q.payload, q.payload.length, InetAddress.getByName(server), 53));
                byte[] r = new byte[4096];
                DatagramPacket a = new DatagramPacket(r, r.length);
                s.receive(a);
                send(Dns.reply(q, r, a.getLength()));
                passed.incrementAndGet();
                return;
            } catch (IOException | RuntimeException ignored) {
                // try the second server
            }
        }
    }

    private void send(byte[] packet) {
        FileOutputStream o = out;
        if (o == null) return;
        synchronized (this) {
            try {
                o.write(packet);
            } catch (IOException ignored) { }
        }
    }

    private synchronized void shutdown() {
        running = false;
        if (pool != null) pool.shutdownNow();
        try {
            if (tun != null) tun.close();
        } catch (IOException ignored) { }
        tun = null;
        out = null;
    }

    @Override
    public void onRevoke() {                                     // the owner turned it off in Android settings, or another VPN took over
        getSharedPreferences("bastion", MODE_PRIVATE).edit().putBoolean("fw_on", false).apply();
        shutdown();
        stopSelf();
    }

    @Override
    public void onDestroy() {
        shutdown();
        super.onDestroy();
    }
}
