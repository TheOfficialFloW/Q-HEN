package com.qhen;

import android.accessibilityservice.AccessibilityService;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.view.KeyEvent;
import android.view.accessibility.AccessibilityEvent;
import com.qhen.pslink.PsLinkOverlay;

/**
 * Hosts PlayStation Link floating status overlays via TYPE_ACCESSIBILITY_OVERLAY, routes short PS
 * button presses to Sony Quick Menu during Remote Play, and handles the hardware Mute button
 * outside Remote Play.
 */
public class QHenKeyService extends AccessibilityService {
  private static final String ACTION_PS_BUTTON_PRESS =
      "com.playstation.qlite.services.keyhandler.ACTION_PS_BUTTON_PRESS";
  private static final String SYSTEM_UI_PKG = "com.playstation.qlite.systemui";
  private static final long LONG_PRESS_MS = 500L;

  private final Handler handler = new Handler(Looper.getMainLooper());
  private boolean psDown;
  private boolean comboSeen;
  private boolean longTriggered;
  private long downTimestampMs;
  private Boolean hasSonySystemUi;

  private final Runnable longPressTimer = () -> {
    if (psDown) {
      longTriggered = true;
    }
  };

  @Override
  protected void onServiceConnected() {
    super.onServiceConnected();
    PsLinkOverlay overlay = getOverlay();
    if (overlay != null) {
      overlay.attach(this);
    }
  }

  @Override
  public boolean onUnbind(Intent intent) {
    resetPsState();
    PsLinkOverlay overlay = getOverlay();
    if (overlay != null) {
      overlay.detach(this);
    }
    return super.onUnbind(intent);
  }

  @Override
  public void onDestroy() {
    resetPsState();
    PsLinkOverlay overlay = getOverlay();
    if (overlay != null) {
      overlay.detach(this);
    }
    super.onDestroy();
  }

  @Override
  public void onAccessibilityEvent(AccessibilityEvent event) {}

  @Override
  public void onInterrupt() {}

  @Override
  protected boolean onKeyEvent(KeyEvent event) {
    if (event == null) {
      return false;
    }
    boolean qmasterForeground = QHenApplication.isQmasterForeground();
    if (event.getKeyCode() == KeyEvent.KEYCODE_MUTE) {
      if (qmasterForeground) {
        markPsComboIfDown(event);
        return false;
      }
      resetPsState();
      if (event.getAction() == KeyEvent.ACTION_DOWN && event.getRepeatCount() == 0) {
        QHenApplication.toggleHardwareMicMute();
      }
      return true;
    }
    if (!qmasterForeground || !isSystemUiInstalled()) {
      resetPsState();
      return false;
    }
    if (event.getKeyCode() != KeyEvent.KEYCODE_BUTTON_MODE) {
      markPsComboIfDown(event);
      return false;
    }

    int action = event.getAction();
    if (action == KeyEvent.ACTION_DOWN) {
      if (event.getRepeatCount() == 0) {
        psDown = true;
        comboSeen = false;
        longTriggered = false;
        downTimestampMs = SystemClock.uptimeMillis();
        handler.removeCallbacks(longPressTimer);
        handler.postDelayed(longPressTimer, LONG_PRESS_MS);
      }
      return false;
    }
    if (action != KeyEvent.ACTION_UP || !psDown) {
      return false;
    }

    boolean ignore = comboSeen
        || longTriggered
        || (SystemClock.uptimeMillis() - downTimestampMs) >= LONG_PRESS_MS
        || event.isCanceled();
    resetPsState();
    if (ignore) {
      return false;
    }

    dispatchShortPsPress(event.getEventTime());
    return true;
  }

  private void markPsComboIfDown(KeyEvent event) {
    if (psDown && event.getAction() == KeyEvent.ACTION_DOWN) {
      comboSeen = true;
      handler.removeCallbacks(longPressTimer);
    }
  }

  private void resetPsState() {
    handler.removeCallbacks(longPressTimer);
    psDown = false;
    comboSeen = false;
    longTriggered = false;
  }

  private void dispatchShortPsPress(long eventTimeMs) {
    Intent intent = new Intent(ACTION_PS_BUTTON_PRESS)
        .setPackage(SYSTEM_UI_PKG)
        .putExtra("timestamp", eventTimeMs)
        .addFlags(Intent.FLAG_RECEIVER_FOREGROUND);
    sendBroadcast(intent);
  }

  private boolean isSystemUiInstalled() {
    if (hasSonySystemUi != null) {
      return hasSonySystemUi;
    }
    try {
      getPackageManager().getPackageInfo(SYSTEM_UI_PKG, 0);
      hasSonySystemUi = Boolean.TRUE;
    } catch (PackageManager.NameNotFoundException ignored) {
      hasSonySystemUi = Boolean.FALSE;
    }
    return hasSonySystemUi;
  }

  private static PsLinkOverlay getOverlay() {
    QHenApplication app = QHenApplication.getInstance();
    return app != null ? app.getPsLinkOverlay() : null;
  }
}
