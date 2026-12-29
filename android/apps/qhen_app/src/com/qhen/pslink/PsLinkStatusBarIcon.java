package com.qhen.pslink;

import android.app.StatusBarManager;
import android.content.Context;
import android.text.TextUtils;
import android.util.Log;
import com.qhen.R;
import com.qhen.pslink.PsLinkState.AdapterStatus;
import com.qhen.pslink.PsLinkState.DeviceSnapshot;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.Objects;

/**
 * Manages the system status bar icon displayed while a PlayStation Link device is connected.
 *
 * <p>Invokes the hidden StatusBarManager.setIcon and removeIcon methods (allowed via
 * qhen_sysconfig.xml and guarded by android.permission.STATUS_BAR). SystemUI maps
 * external slot "ps_link" to "ps_link__external", ordered immediately after "bluetooth" in
 * QHenFrameworksOverlay's config_statusBarIcons. All calls must run on QHenPsLinkThread.
 */
final class PsLinkStatusBarIcon {
  private static final String TAG = "PsLinkStatusBarIcon";
  private static final String SLOT_NAME = "ps_link";

  private final Context appContext;
  private final Method setIconMethod;
  private final Method removeIconMethod;

  private StatusBarManager statusBarManager;
  private boolean synced;
  private boolean visible;
  private String lastDescription;
  private boolean errorLogged;

  PsLinkStatusBarIcon(Context context) {
    this.appContext = context.getApplicationContext();
    this.setIconMethod = findMethod("setIcon", String.class, int.class, int.class, String.class);
    this.removeIconMethod = findMethod("removeIcon", String.class);
  }

  /**
   * Synchronizes the status bar slot with the given snapshot. The first call always writes to
   * StatusBarManagerService so a stale icon left across a process restart is cleared.
   */
  void sync(PsLinkState state, boolean force) {
    StatusBarManager manager = getStatusBarManager();
    if (manager == null || setIconMethod == null || removeIconMethod == null) {
      logFailureOnce("StatusBarManager icon API unavailable");
      return;
    }

    boolean shouldShow = state != null && state.status == AdapterStatus.CONNECTED;
    String description = shouldShow ? buildDescription(state.connectedDevice) : null;
    if (!force && synced && visible == shouldShow && Objects.equals(lastDescription, description)) {
      return;
    }

    try {
      if (shouldShow) {
        setIconMethod.invoke(manager, SLOT_NAME, R.drawable.stat_sys_ps_link, 0, description);
      } else {
        removeIconMethod.invoke(manager, SLOT_NAME);
      }
      synced = true;
      visible = shouldShow;
      lastDescription = description;
      errorLogged = false;
    } catch (Throwable err) {
      logFailureOnce("Failed updating PS Link status bar icon: " + unwrapMessage(err));
    }
  }

  private StatusBarManager getStatusBarManager() {
    if (statusBarManager == null) {
      Object service = appContext.getSystemService(Context.STATUS_BAR_SERVICE);
      if (service instanceof StatusBarManager) {
        statusBarManager = (StatusBarManager) service;
      }
    }
    return statusBarManager;
  }

  private String buildDescription(DeviceSnapshot device) {
    if (device != null && !TextUtils.isEmpty(device.name)) {
      return appContext.getString(R.string.pslink_toast_connected, device.name);
    }
    return appContext.getString(R.string.pslink_status_bar_connected);
  }

  private void logFailureOnce(String message) {
    if (!errorLogged) {
      Log.w(TAG, message);
      errorLogged = true;
    }
  }

  private static Method findMethod(String name, Class<?>... parameterTypes) {
    try {
      return StatusBarManager.class.getMethod(name, parameterTypes);
    } catch (NoSuchMethodException err) {
      return null;
    }
  }

  private static String unwrapMessage(Throwable err) {
    Throwable cause = err instanceof InvocationTargetException ? err.getCause() : err;
    if (cause == null) {
      cause = err;
    }
    String message = cause.getMessage();
    return message != null ? message : cause.getClass().getSimpleName();
  }
}
