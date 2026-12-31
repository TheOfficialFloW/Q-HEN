package com.qhen;

import android.content.res.Configuration;
import android.graphics.drawable.Icon;
import android.service.quicksettings.Tile;
import android.service.quicksettings.TileService;
import com.qhen.system.QHenProps;

/**
 * Quick Settings tile toggling CPU/GPU clocks between stock balanced mode and maximum pinned
 * performance mode on bengal. Thermal protection remains active as a safety net.
 */
public class PerfModeTileService extends TileService {
  private static final String BENGAL_VENDOR_DEVICE = "bengal_515";

  private boolean listening;

  /** Returns true on platforms supporting Q-HEN CPU/GPU performance mode (bengal). */
  public static boolean isSupported() {
    return BENGAL_VENDOR_DEVICE.equals(QHenProps.get("ro.product.vendor.device", ""));
  }

  /** Returns true when performance mode is active (sys.qhen.perf_mode=1). */
  public static boolean isPerfOn() {
    return "1".equals(QHenProps.get(QHenProps.PERF_MODE, "0"));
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
      boolean next = !isPerfOn();
      QHenProps.set(QHenProps.PERF_MODE, next ? "1" : "0");
      QHenProps.postMain(() -> renderTile(next));
    });
  }

  private void refreshTileState() {
    renderTile(isPerfOn());
  }

  private void renderTile(boolean perfOn) {
    Tile tile = getQsTile();
    if (tile == null) {
      return;
    }
    String label = getString(R.string.tile_perf_label);
    String subtitle = getString(perfOn ? R.string.tile_perf_on : R.string.tile_perf_off);
    tile.setLabel(label);
    tile.setSubtitle(subtitle);
    tile.setContentDescription(label);
    tile.setStateDescription(subtitle);
    tile.setIcon(Icon.createWithResource(this, R.drawable.ic_qs_perf));
    tile.setState(perfOn ? Tile.STATE_ACTIVE : Tile.STATE_INACTIVE);
    tile.updateTile();
  }
}
