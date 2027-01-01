package com.qhen.system;

import android.os.Handler;
import android.os.Looper;
import android.os.SystemProperties;
import android.util.Log;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** Accessors for Q-HEN control properties forwarded to qhen.ko via qhen.rc. */
public final class QHenProps {
  private static final String TAG = "QHenProps";

  public static final String LIGHTBAR = "persist.sys.qhen.lightbar";
  public static final String MIC_MUTED = "sys.qhen.mic_muted";
  public static final String QMASTER_FG = "sys.qhen.qmaster_fg";
  public static final String HUB_STATE = "sys.qhen.hub_state";
  public static final String USB_DEVICE_MODE = "sys.qhen.usb_device_mode";
  public static final String PERF_MODE = "sys.qhen.perf_mode";

  private static final ExecutorService WORKER =
      Executors.newSingleThreadExecutor(
          task -> {
            Thread thread = new Thread(task, "QHenPropsWorker");
            thread.setDaemon(true);
            return thread;
          });
  private static final Handler MAIN_HANDLER = new Handler(Looper.getMainLooper());

  private QHenProps() {}

  public static String get(String key, String fallback) {
    try {
      String value = SystemProperties.get(key, fallback);
      return value != null ? value : fallback;
    } catch (Throwable err) {
      Log.w(TAG, "Failed reading property " + key, err);
      return fallback;
    }
  }

  public static void set(String key, String value) {
    try {
      SystemProperties.set(key, value);
    } catch (Throwable err) {
      Log.w(TAG, "Failed setting property " + key, err);
    }
  }

  public static void setAsync(String key, String value) {
    WORKER.execute(() -> set(key, value));
  }

  public static void runAsync(Runnable task) {
    WORKER.execute(task);
  }

  public static void postMain(Runnable task) {
    MAIN_HANDLER.post(task);
  }
}
