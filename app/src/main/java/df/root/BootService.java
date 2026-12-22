package df.root;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.IBinder;
import android.provider.Settings;
import android.util.Log;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

/**
 * Runs the boot-time exploit inside a foreground service.
 *
 * <p>The receiver used to start a plain background thread and return. On MIUI/HyperOS the process
 * is cached immediately after onReceive() returns and can be killed while the thread is sleeping or
 * the exploit is mid-flight - the boot log then shows only "killinfo" for df.root and no run at
 * all. A foreground service keeps the process at perceptible importance for the whole run, and
 * also lets the run continue past the BroadcastReceiver 10-second limit while waiting for ksud to
 * bring su up.
 */
public class BootService extends Service implements IReporter {
    private static final String TAG = "dfroot";

    private static final String CHANNEL_RUN = "autorun_run";
    private static final int NOTIFY_ID_RUN = 0xdf02;

    /** Let the system settle after BOOT_COMPLETED; the service keeps us alive while waiting. */
    private static final long BOOT_DELAY_MS = 10_000L;

    private volatile boolean started;
    private final StringBuilder bootLog = new StringBuilder();

    static void start(Context context) {
        Intent i = new Intent(context, BootService.class);
        context.startForegroundService(i);
    }

    /** Posts the one failure notice autorun shows. Success is deliberately silent. */
    static void notifyFailure(Context context, int titleRes, String text) {
        try {
            NotificationManager nm = (NotificationManager)
                    context.getSystemService(Context.NOTIFICATION_SERVICE);
            if (nm == null) return;
            NotificationChannel ch = new NotificationChannel(BootReceiver.NOTIFY_CHANNEL,
                    context.getString(R.string.notify_channel_autorun),
                    NotificationManager.IMPORTANCE_DEFAULT);
            nm.createNotificationChannel(ch);

            Intent open = new Intent(context, MainActivity.class);
            open.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
            PendingIntent pi = PendingIntent.getActivity(context, 0, open,
                    PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);

            Notification n = new Notification.Builder(context, BootReceiver.NOTIFY_CHANNEL)
                    .setSmallIcon(R.drawable.ic_launcher_monochrome)
                    .setContentTitle(context.getString(titleRes))
                    .setContentText(text)
                    .setStyle(new Notification.BigTextStyle().bigText(text))
                    .setContentIntent(pi)
                    .setAutoCancel(true)
                    .build();
            nm.notify(BootReceiver.NOTIFY_ID, n);
        } catch (Exception e) {
            Log.e(TAG, "boot: notify failed", e);
        }
    }

    @Override
    public void onCreate() {
        super.onCreate();
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        if (nm != null) {
            NotificationChannel ch = new NotificationChannel(CHANNEL_RUN,
                    getString(R.string.notify_channel_autorun_run),
                    NotificationManager.IMPORTANCE_LOW);
            ch.setShowBadge(false);
            nm.createNotificationChannel(ch);
        }
        Notification n = new Notification.Builder(this, CHANNEL_RUN)
                .setSmallIcon(R.drawable.ic_launcher_monochrome)
                .setContentTitle(getString(R.string.notify_autorun_running_title))
                .setContentText(getString(R.string.notify_autorun_running_text))
                .setOngoing(true)
                .setCategory(Notification.CATEGORY_SERVICE)
                .build();
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIFY_ID_RUN, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(NOTIFY_ID_RUN, n);
        }
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (!started) {
            started = true;
            new Thread(this::runBoot, "dfroot-boot").start();
        }
        return START_NOT_STICKY;
    }

    @Override
    public void onDestroy() {
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    @Override
    public void report(String msg) {
        synchronized (bootLog) {
            bootLog.append(msg);
        }
        Log.i(TAG, msg.trim());
    }

    private void runBoot() {
        Context deCtx = createDeviceProtectedStorageContext();
        SharedPreferences bootSp = deCtx.getSharedPreferences("dfroot", MODE_PRIVATE);
        String boot = "SYSTEM\n";
        synchronized (bootLog) {
            bootLog.setLength(0);
            bootLog.append(boot);
        }
        boolean ok = false;
        boolean suUp = false;
        int rc = -1;
        try {
            try {
                Thread.sleep(BOOT_DELAY_MS);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
            }
            rc = ExploitRunner.run(deCtx, this);
            Log.i(TAG, "boot: exploit rc=" + rc);
            ok = rc == 0;
        } catch (Exception e) {
            Log.e(TAG, "boot: exploit exception", e);
            report("exception: " + e + "\n");
        }

        try {
            if (ok) armD2Vault(deCtx);
            suUp = ok && resolved();

            // Save the boot run so opening the app after a failed autorun shows what happened.
            String logText;
            synchronized (bootLog) {
                if (suUp) {
                    bootLog.append("EXPLOIT SUCCESS\n");
                } else {
                    bootLog.append("=== exploit failed: rc=").append(rc).append(" ===\n");
                }
                logText = bootLog.toString();
            }
            saveBootLog(deCtx, bootSp, logText, suUp);

            if (suUp) {
                BootReceiver.clearAttempts(bootSp);
                Log.i(TAG, "boot: attempt resolved - su present, crash counter cleared");
            } else {
                if (!ok) {
                    notifyFailure(this, R.string.notify_autorun_failed_title,
                            getString(R.string.notify_autorun_failed_text, rc));
                } else {
                    notifyFailure(this, R.string.notify_autorun_incomplete_title,
                            getString(R.string.notify_autorun_incomplete_text));
                }
            }
            if (!ok) {
                BootReceiver.clearAttempts(bootSp);
                getPackageManager().setComponentEnabledSetting(
                        new ComponentName(this, BootReceiver.class),
                        PackageManager.COMPONENT_ENABLED_STATE_DISABLED,
                        PackageManager.DONT_KILL_APP);
                Log.i(TAG, "boot: failed - disabling autorun interlock");
            }
        } catch (Exception e) {
            Log.e(TAG, "boot: finalize failed", e);
        } finally {
            started = false;
            stopForeground(STOP_FOREGROUND_REMOVE);
            stopSelf();
        }
    }

    private void saveBootLog(Context deCtx, SharedPreferences bootSp, String text, boolean success) {
        try (FileOutputStream out = new FileOutputStream(
                new File(deCtx.getFilesDir(), "last_run.log"))) {
            out.write(text.getBytes(StandardCharsets.UTF_8));
        } catch (IOException e) {
            Log.e(TAG, "boot: save log failed", e);
        }
        int bootCount = -1;
        try {
            bootCount = Settings.Global.getInt(getContentResolver(),
                    Settings.Global.BOOT_COUNT, -1);
        } catch (Exception ignored) {
        }
        bootSp.edit()
                .putBoolean("last_run_success", success)
                .putInt("log_boot_count", bootCount)
                .apply();
    }

    /**
     * The boot-time counterpart of BootReceiver.resolved(): wait for su to show up after ksud
     * late-load. The ksud command daemonizes and exits 0 immediately, so rc==0 only proves the
     * parent started; su presence is the only userspace evidence that the kernel module loaded.
     */
    private boolean resolved() {
        for (int i = 0; i < 15 && !D2Writer.suPresent(); i++) {
            try {
                Thread.sleep(1000L);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        return D2Writer.suPresent();
    }

    private void armD2Vault(Context ctx) {
        SharedPreferences sp = ctx.getSharedPreferences("dfroot", MODE_PRIVATE);
        if (!sp.getBoolean("d2_auto", false)) return;
        if (!D2Status.read(ctx).supported) {
            Log.i(TAG, "boot: d2 re-arm skipped - this firmware does not gate download mode");
            return;
        }
        try {
            for (int i = 0; i < 10 && !D2Writer.suPresent(); i++) Thread.sleep(3000L);
            D2Writer.Vault v = D2Writer.status(ctx);
            if (!v.ok) {
                Log.i(TAG, "boot: d2 re-arm skipped, vault unreadable: " + v.state);
                return;
            }
            if (v.atCommand == 1) {
                Log.i(TAG, "boot: d2 already authorised, nothing to write");
                return;
            }
            v = D2Writer.authorize(ctx);
            Log.i(TAG, "boot: d2 re-arm " + v.state
                    + (v.ok ? " at_command=" + v.atCommand : " - " + v.detail));
        } catch (Exception e) {
            Log.e(TAG, "boot: d2 re-arm threw", e);
        }
    }
}