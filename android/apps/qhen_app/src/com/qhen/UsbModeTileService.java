package com.qhen;

import android.content.res.Configuration;
import android.graphics.drawable.Icon;
import android.service.quicksettings.Tile;
import android.service.quicksettings.TileService;
import com.qhen.system.QHenProps;

/**
 * Quick Settings tile toggling the internal USB hub between DualSense mode (built-in DualSense
 * and PS Link active) and USB-C mode (USB-C peripheral ADB/MTP active) on bengal.
 */
public class UsbModeTileService extends TileService {
  private static final String BENGAL_VENDOR_DEVICE = "bengal_515";

  private boolean listening;

  /** Returns true on platforms whose internal DualSense sits behind the USB-C mux hub. */
  public static boolean isSupported() {
    return BENGAL_VENDOR_DEVICE.equals(QHenProps.get("ro.product.vendor.device", ""));
  }

  /** Returns true when USB-C peripheral mode is active (sys.qhen.usb_device_mode=1). */
  public static boolean isDeviceMode() {
    return "1".equals(QHenProps.get(QHenProps.USB_DEVICE_MODE, "0"));
  }

  @Override
  public void onTileAdded() {
    super.onTileAdded();
    refreshTileState();
  }

  @Override
  public void onStartListening() {
    super.onStartListening();
    listening = true;
    refreshTileState();
  }

  @Override
  public void onStopListening() {
    listening = false;
    super.onStopListening();
  }

  @Override
  public void onConfigurationChanged(Configuration newConfig) {
    super.onConfigurationChanged(newConfig);
    if (listening) {
      refreshTileState();
    }
  }

  @Override
  public void onClick() {
    super.onClick();
    // Serialize toggles on QHenProps's worker so rapid taps advance in order.
    QHenProps.runAsync(() -> {
      boolean nextDeviceMode = !isDeviceMode();
      QHenProps.set(QHenProps.USB_DEVICE_MODE, nextDeviceMode ? "1" : "0");
      QHenProps.postMain(() -> renderTile(nextDeviceMode));
    });
  }

  private void refreshTileState() {
    renderTile(isDeviceMode());
  }

  private void renderTile(boolean deviceMode) {
    Tile tile = getQsTile();
    if (tile == null) {
      return;
    }
    String label = getString(R.string.tile_usb_label);
    String subtitle =
        getString(deviceMode ? R.string.tile_usb_usb_c : R.string.tile_usb_dualsense);
    tile.setLabel(label);
    tile.setSubtitle(subtitle);
    tile.setContentDescription(label);
    tile.setStateDescription(subtitle);
    tile.setIcon(Icon.createWithResource(this, R.drawable.ic_qs_usb));
    tile.setState(deviceMode ? Tile.STATE_INACTIVE : Tile.STATE_ACTIVE);
    tile.updateTile();
  }
}
