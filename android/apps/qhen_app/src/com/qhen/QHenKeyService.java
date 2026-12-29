package com.qhen;

import android.accessibilityservice.AccessibilityService;
import android.content.Intent;
import android.view.accessibility.AccessibilityEvent;
import com.qhen.pslink.PsLinkOverlay;

/**
 * Hosts PlayStation Link floating status overlays via TYPE_ACCESSIBILITY_OVERLAY. Hardware mute
 * button presses are handled separately by QHenMuteKeyReceiver via global_keys.xml.
 */
public class QHenKeyService extends AccessibilityService {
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
    PsLinkOverlay overlay = getOverlay();
    if (overlay != null) {
      overlay.detach(this);
    }
    return super.onUnbind(intent);
  }

  @Override
  public void onDestroy() {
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

  private static PsLinkOverlay getOverlay() {
    QHenApplication app = QHenApplication.getInstance();
    return app != null ? app.getPsLinkOverlay() : null;
  }
}
