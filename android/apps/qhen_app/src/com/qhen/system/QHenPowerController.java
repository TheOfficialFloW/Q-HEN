package com.qhen.system;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.hardware.display.DisplayManager;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.Message;
import android.os.PowerManager;
import android.util.Log;
import android.view.Display;
import com.qhen.pslink.QHenPsLinkController;

/**
 * Coordinates screen-on/off transitions and delayed internal USB hub standby via
 * sys.qhen.hub_state.
 */
public final class QHenPowerController implements Handler.Callback, DisplayManager.DisplayListener {
  private static final String TAG = "QHenPowerController";
  private static final int MSG_SYNC_SCREEN = 1;
  private static final int MSG_HUB_SLEEP = 2;
  private static final int MSG_POWER_DISCONNECTED = 3;
  private static final long HUB_SLEEP_DELAY_MS = 800L;

  private final Context appContext;
  private final PowerManager powerManager;
  private final DisplayManager displayManager;
  private final QHenPsLinkController psLinkController;
  private final QHenExtension[] extensions;
  private final Handler workerHandler;
  private Boolean lastInteractive;

  public QHenPowerController(
      Context context, QHenPsLinkController psLinkController, QHenExtension[] extensions) {
    appContext = context.getApplicationContext();
    powerManager = (PowerManager) appContext.getSystemService(Context.POWER_SERVICE);
    displayManager = (DisplayManager) appContext.getSystemService(Context.DISPLAY_SERVICE);
    this.psLinkController = psLinkController;
    this.extensions = extensions != null ? extensions : new QHenExtension[0];

    HandlerThread thread = new HandlerThread("QHenPowerThread");
    thread.setDaemon(true);
    thread.start();
    workerHandler = new Handler(thread.getLooper(), this);
  }

  private static final class InteractiveReceiver extends BroadcastReceiver {
    private final QHenPowerController owner;

    InteractiveReceiver(QHenPowerController owner) {
      this.owner = owner;
    }

    @Override
    public void onReceive(Context context, Intent intent) {
      if (intent != null && Intent.ACTION_POWER_DISCONNECTED.equals(intent.getAction())) {
        owner.enqueuePowerDisconnected();
        return;
      }
      owner.enqueueSync();
    }
  }

  public void start() {
    if (displayManager != null) {
      displayManager.registerDisplayListener(this, workerHandler);
    }
    IntentFilter filter = new IntentFilter();
    filter.addAction(Intent.ACTION_SCREEN_ON);
    filter.addAction(Intent.ACTION_SCREEN_OFF);
    filter.addAction(Intent.ACTION_POWER_DISCONNECTED);
    try {
      appContext.registerReceiver(
          new InteractiveReceiver(this), filter, null, workerHandler, Context.RECEIVER_EXPORTED);
    } catch (Throwable t) {
      Log.w(TAG, "Failed registering screen receiver", t);
    }
    enqueueSync();
  }

  @Override
  public void onDisplayAdded(int displayId) {}

  @Override
  public void onDisplayRemoved(int displayId) {}

  @Override
  public void onDisplayChanged(int displayId) {
    if (displayId == Display.DEFAULT_DISPLAY) {
      enqueueSync();
    }
  }

  private void enqueueSync() {
    workerHandler.sendEmptyMessage(MSG_SYNC_SCREEN);
  }

  private void enqueuePowerDisconnected() {
    workerHandler.sendEmptyMessage(MSG_POWER_DISCONNECTED);
  }

  private void scheduleHubSleep() {
    workerHandler.removeMessages(MSG_HUB_SLEEP);
    QHenProps.set(QHenProps.HUB_STATE, "off");
    workerHandler.sendEmptyMessageDelayed(MSG_HUB_SLEEP, HUB_SLEEP_DELAY_MS);
  }

  private boolean isInteractive() {
    return powerManager == null || powerManager.isInteractive();
  }

  private void notifyScreenState(boolean interactive) {
    // Signal non-blocking platform extensions first so teardown overlaps PS Link's wait.
    for (QHenExtension extension : extensions) {
      extension.onScreenStateChanged(interactive);
    }
    if (psLinkController != null) {
      psLinkController.onScreenStateChanged(interactive);
    }
  }

  @Override
  public boolean handleMessage(Message msg) {
    if (msg.what == MSG_SYNC_SCREEN) {
      boolean interactive = isInteractive();
      if (lastInteractive != null && lastInteractive == interactive) {
        return true;
      }
      lastInteractive = interactive;
      if (interactive) {
        workerHandler.removeMessages(MSG_HUB_SLEEP);
        QHenProps.set(QHenProps.HUB_STATE, "on");
        notifyScreenState(true);
      } else {
        notifyScreenState(false);
        scheduleHubSleep();
      }
      return true;
    }
    if (msg.what == MSG_POWER_DISCONNECTED) {
      // Device-mode sleep keeps hubAllPowerCtrl=1 for the USB-C host link, and
      // unplugging leaves the screen off. Bounce hub_state through "off" with
      // the normal delay so init re-triggers hub sleep without coalescing.
      if (isInteractive()) {
        return true;
      }
      if (lastInteractive == null || lastInteractive) {
        notifyScreenState(false);
      }
      lastInteractive = false;
      scheduleHubSleep();
      return true;
    }
    if (msg.what == MSG_HUB_SLEEP) {
      if (!isInteractive()) {
        QHenProps.set(QHenProps.HUB_STATE, "sleep");
      }
      return true;
    }
    return false;
  }
}
