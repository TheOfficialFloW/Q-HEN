package com.qhen;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.view.KeyEvent;

/**
 * Receives KEYCODE_MUTE dispatched by PhoneWindowManager's GlobalKeyManager via global_keys.xml
 * and toggles Android mic mute and the DualSense mute LED without filtering all input events.
 */
public class QHenMuteKeyReceiver extends BroadcastReceiver {
  private static final String ACTION_GLOBAL_BUTTON = "android.intent.action.GLOBAL_BUTTON";

  @Override
  public void onReceive(Context context, Intent intent) {
    if (intent == null || !ACTION_GLOBAL_BUTTON.equals(intent.getAction())) {
      return;
    }
    KeyEvent event = intent.getParcelableExtra(Intent.EXTRA_KEY_EVENT, KeyEvent.class);
    if (event == null || event.getKeyCode() != KeyEvent.KEYCODE_MUTE) {
      return;
    }
    if (QHenApplication.isQmasterForeground()) {
      return;
    }
    if (event.getAction() == KeyEvent.ACTION_DOWN && event.getRepeatCount() == 0) {
      QHenApplication.toggleHardwareMicMute();
    }
  }
}
