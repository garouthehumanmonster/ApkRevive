package com.apkrevive.shim;

import android.app.Activity;
import android.app.Application;
import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.content.pm.ProviderInfo;
import android.database.Cursor;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.StrictMode;
import android.util.Log;
import android.view.Display;
import android.view.Window;
import android.view.WindowManager;
import java.io.File;
import java.io.FileWriter;
import java.io.PrintWriter;
import java.lang.reflect.Method;

public class ApkReviveInitProvider extends ContentProvider {

    private static final String TAG = "ApkRevive";
    private static final String META_60HZ = "apkrevive.enable_60hz_lock";
    private static final String META_CUTOUT = "apkrevive.enable_cutout";
    private static final String META_CRASH_LOG = "apkrevive.enable_crash_log";

    private volatile boolean enable60HzLock = false;
    private volatile boolean enableCutout = false;
    private volatile boolean enableCrashLog = true;
    private volatile boolean hooksInstalled = false;

    @Override
    public void attachInfo(Context context, ProviderInfo info) {
        super.attachInfo(context, info);
        if (context != null) {
            readMetadataFlags(context);
            installRuntimeHooks(context);
        }
    }

    @Override
    public boolean onCreate() {
        applyStrictModeAndHiddenApiHooks();
        Context ctx = getContext();
        if (ctx != null) {
            readMetadataFlags(ctx);
            installRuntimeHooks(ctx);
        }
        Log.i(TAG, "ApkReviveInitProvider initialized (60Hz=" + enable60HzLock
            + ", cutout=" + enableCutout + ", crashLog=" + enableCrashLog + ")");
        return true;
    }

    private void readMetadataFlags(Context context) {
        try {
            PackageManager pm = context.getPackageManager();
            ApplicationInfo appInfo = pm.getApplicationInfo(
                context.getPackageName(), PackageManager.GET_META_DATA
            );
            Bundle meta = appInfo != null ? appInfo.metaData : null;
            if (meta != null) {
                enable60HzLock = meta.getBoolean(META_60HZ, false);
                enableCutout = meta.getBoolean(META_CUTOUT, false);
                enableCrashLog = meta.getBoolean(META_CRASH_LOG, true);
            }
        } catch (Throwable t) {
            Log.w(TAG, "Unable to read shim metadata flags: " + t.getMessage());
        }
    }

    private void applyStrictModeAndHiddenApiHooks() {
        // Hook A: API 24+ StrictMode & FileUriExposed Bypass
        try {
            try {
                Method disableDeath = StrictMode.class.getMethod("disableDeathOnFileUriExposure");
                disableDeath.invoke(null);
            } catch (Throwable ignored) {
            }

            try {
                StrictMode.setThreadPolicy(new StrictMode.ThreadPolicy.Builder().permitAll().build());
            } catch (Throwable t) {
                try {
                    StrictMode.setThreadPolicy(StrictMode.ThreadPolicy.LAX);
                } catch (Throwable ignored) {
                }
            }

            try {
                StrictMode.setVmPolicy(new StrictMode.VmPolicy.Builder().build());
            } catch (Throwable t) {
                try {
                    StrictMode.setVmPolicy(StrictMode.VmPolicy.LAX);
                } catch (Throwable ignored) {
                }
            }
        } catch (Throwable ignored) {
        }

        // Hook B: Hidden API Reflection Unlock via meta-reflection
        try {
            Method forNameMethod = Class.class.getDeclaredMethod("forName", String.class);
            Method getDeclaredMethodMethod = Class.class.getDeclaredMethod(
                "getDeclaredMethod", String.class, Class[].class
            );

            Class<?> vmRuntimeClass = (Class<?>) forNameMethod.invoke(null, "dalvik.system.VMRuntime");
            Method getRuntimeMethod = (Method) getDeclaredMethodMethod.invoke(vmRuntimeClass, "getRuntime", null);
            Object vmRuntime = getRuntimeMethod.invoke(null);

            Method setHiddenApiExemptionsMethod = (Method) getDeclaredMethodMethod.invoke(
                vmRuntimeClass, "setHiddenApiExemptions", new Class<?>[]{String[].class}
            );
            setHiddenApiExemptionsMethod.invoke(vmRuntime, new Object[]{new String[]{"L"}});
        } catch (Throwable t) {
            Log.w(TAG, "Failed to apply hidden API exemptions: " + t.getMessage());
        }
    }

    private synchronized void installRuntimeHooks(Context context) {
        if (hooksInstalled) {
            return;
        }
        hooksInstalled = true;

        if (enableCrashLog) {
            installCrashTraceHandler(context.getApplicationContext() != null ? context.getApplicationContext() : context);
        }

        if (enable60HzLock || enableCutout) {
            Context appCtx = context.getApplicationContext();
            if (appCtx instanceof Application) {
                ((Application) appCtx).registerActivityLifecycleCallbacks(new Application.ActivityLifecycleCallbacks() {
                    @Override
                    public void onActivityCreated(Activity activity, Bundle savedInstanceState) {
                        applyWindowCompat(activity);
                    }

                    @Override
                    public void onActivityResumed(Activity activity) {
                        applyWindowCompat(activity);
                    }

                    @Override public void onActivityStarted(Activity activity) {}
                    @Override public void onActivityPaused(Activity activity) {}
                    @Override public void onActivityStopped(Activity activity) {}
                    @Override public void onActivitySaveInstanceState(Activity activity, Bundle outState) {}
                    @Override public void onActivityDestroyed(Activity activity) {}
                });
            }
        }
    }

    private void applyWindowCompat(Activity activity) {
        if (activity == null) {
            return;
        }
        Window window = activity.getWindow();
        if (window == null) {
            return;
        }
        WindowManager.LayoutParams lp = window.getAttributes();
        boolean changed = false;

        if (enableCutout && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && !activity.isInMultiWindowMode()) {
            try {
                if (lp.layoutInDisplayCutoutMode != WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_SHORT_EDGES) {
                    lp.layoutInDisplayCutoutMode = WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_SHORT_EDGES;
                    changed = true;
                }
            } catch (Throwable ignored) {
            }
        }

        if (enable60HzLock && Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            try {
                Display display = window.getWindowManager().getDefaultDisplay();
                if (display != null) {
                    Display.Mode current = display.getMode();
                    Display.Mode[] modes = display.getSupportedModes();
                    Display.Mode best = null;
                    for (Display.Mode m : modes) {
                        if (m.getPhysicalWidth() == current.getPhysicalWidth()
                            && m.getPhysicalHeight() == current.getPhysicalHeight()
                            && m.getRefreshRate() >= 59.0f && m.getRefreshRate() <= 61.0f) {
                            if (best == null || Math.abs(m.getRefreshRate() - 60.0f) < Math.abs(best.getRefreshRate() - 60.0f)) {
                                best = m;
                            }
                        }
                    }
                    if (best != null && lp.preferredDisplayModeId != best.getModeId()) {
                        lp.preferredDisplayModeId = best.getModeId();
                        changed = true;
                    }
                }
            } catch (Throwable ignored) {
            }
        }

        if (changed) {
            try {
                window.setAttributes(lp);
            } catch (Throwable ignored) {
            }
        }
    }

    private void installCrashTraceHandler(final Context context) {
        try {
            final Thread.UncaughtExceptionHandler previous = Thread.getDefaultUncaughtExceptionHandler();
            Thread.setDefaultUncaughtExceptionHandler(new Thread.UncaughtExceptionHandler() {
                @Override
                public void uncaughtException(Thread thread, Throwable throwable) {
                    try {
                        File dir = context.getExternalFilesDir(null);
                        if (dir == null) {
                            dir = context.getFilesDir();
                        }
                        if (dir != null) {
                            File logFile = new File(dir, "apkrevive_crash.log");
                            try (PrintWriter pw = new PrintWriter(new FileWriter(logFile, true))) {
                                pw.println("=== ApkRevive Crash [" + System.currentTimeMillis() + "] thread=" + thread.getName() + " ===");
                                throwable.printStackTrace(pw);
                                pw.println();
                            }
                        }
                    } catch (Throwable ignored) {
                    }
                    if (previous != null) {
                        previous.uncaughtException(thread, throwable);
                    }
                }
            });
        } catch (Throwable ignored) {
        }
    }

    @Override
    public Cursor query(Uri uri, String[] projection, String selection, String[] selectionArgs, String sortOrder) {
        return null;
    }

    @Override
    public String getType(Uri uri) {
        return null;
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        return null;
    }

    @Override
    public int delete(Uri uri, String selection, String[] selectionArgs) {
        return 0;
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection, String[] selectionArgs) {
        return 0;
    }
}
