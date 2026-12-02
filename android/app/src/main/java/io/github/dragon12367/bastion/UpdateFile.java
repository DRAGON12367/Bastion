package io.github.dragon12367.bastion;

import android.app.DownloadManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.database.Cursor;
import android.net.Uri;
import android.os.Environment;

import java.io.File;

/** An update is downloaded into Bastion's own folder (no storage permission, removed with the app), handed to Android's installer,
 *  and deleted once the new version is running, so old installers never pile up in Downloads. */
final class UpdateFile {
    static final String APK = "application/vnd.android.package-archive";
    private UpdateFile() {}

    private static SharedPreferences prefs(Context c) {
        return c.getSharedPreferences("bastion", Context.MODE_PRIVATE);
    }

    /** Starts the download. False if this phone's download service refused (then the browser is used instead). */
    static boolean start(Context c, String url, String version) {
        try {
            if (!url.startsWith(Updates.DOWNLOADS)) return false;
            DownloadManager dm = (DownloadManager) c.getSystemService(Context.DOWNLOAD_SERVICE);
            DownloadManager.Request r = new DownloadManager.Request(Uri.parse(url))
                    .setTitle("Bastion " + version)
                    .setMimeType(APK)
                    .setNotificationVisibility(DownloadManager.Request.VISIBILITY_VISIBLE_NOTIFY_COMPLETED)
                    .setDestinationInExternalFilesDir(c, Environment.DIRECTORY_DOWNLOADS, "Bastion-Android-" + version + ".apk");
            long id = dm.enqueue(r);
            prefs(c).edit().putLong("updateDownload", id).putString("updateDownloadVersion", version).apply();
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    /** Opens Android's installer for a finished update download. Android itself checks it is signed by the same developer. */
    static void install(Context c, long id) {
        if (id == 0 || id != prefs(c).getLong("updateDownload", 0)) return;
        try {
            DownloadManager dm = (DownloadManager) c.getSystemService(Context.DOWNLOAD_SERVICE);
            Uri file = dm.getUriForDownloadedFile(id);
            if (file == null) return;
            c.startActivity(new Intent(Intent.ACTION_VIEW).setDataAndType(file, APK)
                    .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_ACTIVITY_NEW_TASK));
        } catch (Exception ignored) { }
    }

    /** True when the pending download has finished (so the installer can be offered again). */
    static boolean ready(Context c) {
        long id = prefs(c).getLong("updateDownload", 0);
        if (id == 0) return false;
        try (Cursor q = ((DownloadManager) c.getSystemService(Context.DOWNLOAD_SERVICE)).query(new DownloadManager.Query().setFilterById(id))) {
            return q != null && q.moveToFirst() && q.getInt(q.getColumnIndexOrThrow(DownloadManager.COLUMN_STATUS)) == DownloadManager.STATUS_SUCCESSFUL;
        } catch (Exception e) {
            return false;
        }
    }

    /** Deletes update files for versions already installed (or older), and any stray ones. Never raises. */
    static void cleanup(Context c, String installed) {
        SharedPreferences p = prefs(c);
        long id = p.getLong("updateDownload", 0);
        String v = p.getString("updateDownloadVersion", "");
        int[] mine = Updates.parse(installed), got = Updates.parse(v);
        boolean done = id != 0 && mine != null && got != null && Updates.compare(mine, got) >= 0;
        try {
            if (done) {
                ((DownloadManager) c.getSystemService(Context.DOWNLOAD_SERVICE)).remove(id);
                p.edit().remove("updateDownload").remove("updateDownloadVersion").apply();
            }
            File dir = c.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS);
            File[] files = dir == null ? null : dir.listFiles();
            if (files == null) return;
            String keep = done || id == 0 ? null : "Bastion-Android-" + v;     // the download manager may add "-1" to the name
            for (File f : files)
                if (f.getName().startsWith("Bastion-Android-") && (keep == null || !f.getName().startsWith(keep))) f.delete();
        } catch (Exception ignored) { }
    }
}
