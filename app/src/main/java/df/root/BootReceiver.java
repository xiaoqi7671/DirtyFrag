package df.root;

import android.content.BroadcastReceiver;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.util.Log;

/**
 * Auto-root on boot. Safety rules learned in the field:
 *  - A failed run disables the receiver; the user re-enables it in the app.
 *  - A run that dies mid-way leaves an attempt marker behind; three unresolved
 *    attempts inside five minutes pause autorun until the user resumes it from
 *    the Autorun card (#235). A boot that confirms su clears the marker, so
 *    healthy auto-soft-reboot cycles never trip the pause.
 *  - Soft reboot at boot only ever happens when the user explicitly opted in
 *    on the Autorun card (same as pre-3.2 behaviour).
 *
 * The actual run lives in BootService, a foreground service. Previously the
 * receiver spawned a bare background thread and returned; MIUI/HyperOS caches
 * (and can kill) the process right after onReceive returns, often before the
 * exploit even starts. The foreground service keeps the process alive through
 * the settle delay and the su wait.
 */
public class BootReceiver extends BroadcastReceiver {
    private static final String TAG = "dfroot";

    // Crash-loop pause (#235): PAUSE_AFTER unresolved attempts inside PAUSE_WINDOW_MS stop
    // autorun until the user resumes it from the Autorun card. A boot whose run ends with su
    // confirmed clears the counter, so only boots where the run died - or the device rebooted
    // out from under it - count.
    static final int PAUSE_AFTER = 3;
    private static final long PAUSE_WINDOW_MS = 5 * 60 * 1000L;
    private static final String PREF_AUTORUN_ATTEMPTS  = "autorun_attempts";
    private static final String PREF_AUTORUN_WINDOW    = "autorun_window_start";
    private static final String PREF_AUTORUN_PAUSED    = "autorun_paused";
    private static final String PREF_AUTORUN_PAUSED_AT = "autorun_paused_at";

    // Failure notice: silent on success, one notification when a boot run fails.
    static final String NOTIFY_CHANNEL = "autorun";
    static final int NOTIFY_ID = 0xdf01;

    @Override
    public void onReceive(Context context, Intent intent) {
        if (!Intent.ACTION_BOOT_COMPLETED.equals(intent.getAction())) {
            return;
        }
        // Nothing can take the shellcode's /dev/df mutex a second time (see RootState), so a run
        // started here would only hold a wakelock while it polls nodes that cannot move. Saying
        // "already hooked, skipping" hides the one case a user needs in logcat: a boot that was
        // hooked and never got a root.
        if (RootState.hooked()) {
            boolean hasSu = D2Writer.suPresent();
            Log.i(TAG, "boot: /dev/df present, "
                    + (hasSu ? "su present - already rooted this boot"
                             : "no su appeared - hooked this boot without root")
                    + "; skipping, the hook cannot run twice in one boot");
            if (!hasSu) {
                BootService.notifyFailure(context, R.string.notify_autorun_hooked_title,
                        context.getString(R.string.notify_autorun_hooked_text));
            }
            return;
        }
        Log.i(TAG, "boot: " + intent.getAction());
        final Context deCtx = context.createDeviceProtectedStorageContext();
        boolean expert = deCtx.getSharedPreferences("dfroot", Context.MODE_PRIVATE)
                .getBoolean("expert_mode", false);
        if (!expert) {
            Log.i(TAG, "boot: expert mode off - autorun skipped");
            return;
        }
        // The pause check has to sit ahead of the run: once the counter hits PAUSE_AFTER the
        // receiver is disabled below, but the pref is the authority - a boot that reaches here
        // with the pause set skips without running, whatever the component state says.
        final SharedPreferences bootSp = deCtx.getSharedPreferences("dfroot", Context.MODE_PRIVATE);
        if (bootSp.getBoolean(PREF_AUTORUN_PAUSED, false)) {
            Log.i(TAG, "boot: autorun paused after repeated crash reboots - skipping, "
                    + "resume from the Autorun card");
            return;
        }
        int attempts = recordAttempt(bootSp);
        if (attempts >= PAUSE_AFTER) {
            // Last-chance run: the component goes off so the next boot cannot start another.
            Log.i(TAG, "boot: pausing autorun - disabling the receiver until the user resumes");
            context.getPackageManager().setComponentEnabledSetting(
                    new ComponentName(context, BootReceiver.class),
                    PackageManager.COMPONENT_ENABLED_STATE_DISABLED,
                    PackageManager.DONT_KILL_APP);
        }
        boolean autoSoftReboot = bootSp.getBoolean("auto_soft_reboot", false);
        // auto_soft_reboot=true: on success, ksud triggers its OWN soft reboot
        // after late-load completes - so Zygisk/LSPosed modules (which need a
        // fresh Zygote with the module loaded) become active in the same power
        // session. With it off, the exploit still roots the device but nothing
        // reboots. bootstrap reads this from the pref, not from argv.
        deCtx.getSharedPreferences("dfroot", Context.MODE_PRIVATE)
                .edit().putBoolean("soft_reboot", autoSoftReboot).apply();
        Log.i(TAG, "boot: starting autorun foreground service");
        BootService.start(context);
    }

    /**
     * Records one autorun attempt before the run starts and arms the pause once the counter
     * reaches {@link #PAUSE_AFTER} unresolved attempts inside PAUSE_WINDOW_MS. The
     * marker is written before ExploitRunner.run so a boot that dies mid-run is counted; the
     * run thread clears it again once su is confirmed (see BootService.resolved()). Returns the
     * attempt count after recording.
     */
    private int recordAttempt(SharedPreferences sp) {
        long now = System.currentTimeMillis();
        int attempts = sp.getInt(PREF_AUTORUN_ATTEMPTS, 0);
        long windowStart = sp.getLong(PREF_AUTORUN_WINDOW, 0);
        if (attempts <= 0 || now - windowStart > PAUSE_WINDOW_MS) {
            attempts = 1;
            windowStart = now;
        } else {
            attempts++;
        }
        sp.edit()
                .putInt(PREF_AUTORUN_ATTEMPTS, attempts)
                .putLong(PREF_AUTORUN_WINDOW, windowStart)
                .apply();
        Log.i(TAG, "boot: autorun attempt " + attempts + "/" + PAUSE_AFTER + " recorded");
        if (attempts >= PAUSE_AFTER) {
            sp.edit()
                    .putBoolean(PREF_AUTORUN_PAUSED, true)
                    .putLong(PREF_AUTORUN_PAUSED_AT, now)
                    .apply();
            Log.i(TAG, "boot: " + attempts + " unresolved attempts inside the window - "
                    + "pausing autorun until the user resumes it");
        }
        return attempts;
    }

    /** Drops the attempt counter without touching the pause flag: lifting the pause is the
     *  user's gesture from the Autorun card, not something the boot path does on its own. */
    static void clearAttempts(SharedPreferences sp) {
        sp.edit()
                .putInt(PREF_AUTORUN_ATTEMPTS, 0)
                .putLong(PREF_AUTORUN_WINDOW, 0)
                .apply();
    }
}