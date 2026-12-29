package com.qhen;

import android.content.res.Configuration;
import android.graphics.drawable.Icon;
import android.service.quicksettings.Tile;
import android.service.quicksettings.TileService;
import com.qhen.system.QHenProps;

/** Quick Settings tile cycling DualSense Light Bar presets via persist.sys.qhen.lightbar. */
public class LightBarTileService extends TileService {
  private static final int PORTAL_BLUE_B = 127;
  static final String DEFAULT_LIGHTBAR_RGB = "0,0,0";

  private static final class Preset {
    final int labelRes;
    final int red;
    final int green;
    final int blue;

    Preset(int labelRes, int red, int green, int blue) {
      this.labelRes = labelRes;
      this.red = red;
      this.green = green;
      this.blue = blue;
    }

    boolean isEnabled() {
      return red > 0 || green > 0 || blue > 0;
    }

    String formatRgb() {
      return red + "," + green + "," + blue;
    }
  }

  // Match and cycle color-sorted presets by exact RGB; resolve labelRes against the active
  // system locale.
  private static final Preset[] PRESETS = {
    new Preset(R.string.tile_lightbar_portal_blue, 0, 0, PORTAL_BLUE_B),
    new Preset(R.string.tile_lightbar_blue, 0, 0, 255),
    new Preset(R.string.tile_lightbar_azure, 0, 85, 255),
    new Preset(R.string.tile_lightbar_cyan, 0, 220, 220),
    new Preset(R.string.tile_lightbar_green, 0, 255, 0),
    new Preset(R.string.tile_lightbar_yellow, 220, 220, 0),
    new Preset(R.string.tile_lightbar_orange, 255, 75, 0),
    new Preset(R.string.tile_lightbar_red, 255, 0, 0),
    new Preset(R.string.tile_lightbar_purple, 128, 0, 128),
    new Preset(R.string.tile_lightbar_magenta, 220, 0, 220),
    new Preset(R.string.tile_lightbar_white, 255, 255, 255),
    new Preset(R.string.tile_lightbar_silver, 15, 15, 15),
    new Preset(R.string.tile_lightbar_off, 0, 0, 0),
  };

  private boolean listening;

  @Override
  public void onTileAdded() {
    super.onTileAdded();
    refreshFromProperty();
  }

  @Override
  public void onStartListening() {
    super.onStartListening();
    listening = true;
    refreshFromProperty();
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
      refreshFromProperty();
    }
  }

  @Override
  public void onClick() {
    super.onClick();
    // Run read-modify-write on the serialized property worker so rapid taps advance in order.
    QHenProps.runAsync(() -> {
      int[] current = parseRgb(QHenProps.get(QHenProps.LIGHTBAR, ""));
      int currentIndex = findPresetIndex(current[0], current[1], current[2]);
      Preset next = PRESETS[(currentIndex + 1) % PRESETS.length];
      QHenProps.set(QHenProps.LIGHTBAR, next.formatRgb());
      QHenProps.postMain(() -> renderTile(next.isEnabled(), next.labelRes));
    });
  }

  private void refreshFromProperty() {
    int[] rgb = parseRgb(QHenProps.get(QHenProps.LIGHTBAR, ""));
    boolean active = rgb[0] > 0 || rgb[1] > 0 || rgb[2] > 0;
    int presetIndex = findPresetIndex(rgb[0], rgb[1], rgb[2]);
    int labelRes = presetIndex >= 0 ? PRESETS[presetIndex].labelRes : R.string.tile_lightbar_custom;
    renderTile(active, labelRes);
  }

  private static int[] parseRgb(String raw) {
    String[] parts = raw.split(",", -1);
    if (parts.length < 3) {
      return new int[] {0, 0, 0};
    }
    try {
      return new int[] {
        clampByte(Integer.parseInt(parts[0].trim())),
        clampByte(Integer.parseInt(parts[1].trim())),
        clampByte(Integer.parseInt(parts[2].trim())),
      };
    } catch (NumberFormatException ignored) {
      return new int[] {0, 0, 0};
    }
  }

  private static int clampByte(int value) {
    return Math.max(0, Math.min(255, value));
  }

  private static int findPresetIndex(int red, int green, int blue) {
    for (int idx = 0; idx < PRESETS.length; idx++) {
      Preset preset = PRESETS[idx];
      if (preset.red == red && preset.green == green && preset.blue == blue) {
        return idx;
      }
    }
    return -1;
  }

  private void renderTile(boolean active, int labelRes) {
    Tile tile = getQsTile();
    if (tile == null) {
      return;
    }
    String label = getString(R.string.tile_lightbar_label);
    String subtitle = getString(labelRes);
    tile.setLabel(label);
    tile.setSubtitle(subtitle);
    tile.setContentDescription(label);
    tile.setStateDescription(subtitle);
    tile.setIcon(Icon.createWithResource(this, R.drawable.ic_qs_lightbar));
    tile.setState(active ? Tile.STATE_ACTIVE : Tile.STATE_INACTIVE);
    tile.updateTile();
  }
}
