package com.qhen;

import android.app.PendingIntent;
import android.content.Intent;
import android.content.res.Configuration;
import android.graphics.drawable.Icon;
import android.service.quicksettings.Tile;
import android.service.quicksettings.TileService;
import android.text.TextUtils;
import com.qhen.pslink.PsLinkState;
import com.qhen.pslink.PsLinkState.AdapterStatus;
import com.qhen.pslink.PsLinkState.DeviceSnapshot;
import com.qhen.pslink.PsLinkUiUtils;
import com.qhen.pslink.QHenPsLinkController;

/**
 * Quick Settings tile for PlayStation Link. Mirrors Android's Bluetooth tile state conventions and
 * opens {@link PsLinkActivity} on tap.
 */
public class PsLinkTileService extends TileService implements QHenPsLinkController.StateListener {
  private boolean listening;

  @Override
  public void onTileAdded() {
    super.onTileAdded();
    renderTile(currentState());
  }

  @Override
  public void onStartListening() {
    super.onStartListening();
    listening = true;
    QHenPsLinkController controller = getController();
    if (controller == null) {
      renderTile(PsLinkState.initial(QHenPsLinkController.DEFAULT_USER_ENABLED, false));
      return;
    }
    controller.addListener(this);
    controller.retryIfBlocked();
  }

  @Override
  public void onStopListening() {
    listening = false;
    QHenPsLinkController controller = getController();
    if (controller != null) {
      controller.removeListener(this);
    }
    super.onStopListening();
  }

  @Override
  public void onConfigurationChanged(Configuration newConfig) {
    super.onConfigurationChanged(newConfig);
    if (listening) {
      renderTile(currentState());
    }
  }

  @Override
  public void onClick() {
    super.onClick();
    Intent intent = new Intent(this, PsLinkActivity.class);
    intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
    PendingIntent pendingIntent =
        PendingIntent.getActivity(
            this, 0, intent, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
    startActivityAndCollapse(pendingIntent);
  }

  @Override
  public void onPsLinkStateChanged(PsLinkState state) {
    renderTile(state);
  }

  private void renderTile(PsLinkState state) {
    Tile tile = getQsTile();
    if (tile == null || state == null) {
      return;
    }
    int tileState;
    String title = getString(R.string.pslink_title);
    String label = title;
    String subtitle;
    String stateDescription = null;
    AdapterStatus status = state.status;
    if (status == AdapterStatus.CONNECTED) {
      tileState = Tile.STATE_ACTIVE;
      DeviceSnapshot device = state.connectedDevice;
      boolean hasDeviceName = device != null && !TextUtils.isEmpty(device.name);
      if (hasDeviceName) {
        label = device.name;
      }
      int percent = device != null ? device.getSummaryBatteryPercent() : -1;
      subtitle =
          percent >= 0
              ? getString(
                  R.string.pslink_tile_battery_level, PsLinkUiUtils.formatPercent(this, percent))
              : getString(R.string.pslink_connected);
      if (hasDeviceName) {
        stateDescription = getString(R.string.pslink_tile_state_connected, label, subtitle);
      }
    } else if (status == AdapterStatus.READY) {
      tileState = Tile.STATE_ACTIVE;
      if (state.nearbyDevice == null) {
        subtitle = getString(R.string.pslink_tile_on);
      } else if (state.nearbyDevice.firmwareNeedsUpdate) {
        subtitle = getString(R.string.pslink_tile_update_required);
      } else {
        subtitle = getString(R.string.pslink_tile_nearby, state.nearbyDevice.name);
      }
    } else if (status == AdapterStatus.DISABLED) {
      tileState = Tile.STATE_INACTIVE;
      subtitle = getString(R.string.pslink_tile_off);
    } else if (status == AdapterStatus.AIRPLANE_MODE) {
      tileState = Tile.STATE_INACTIVE;
      subtitle = getString(R.string.pslink_tile_airplane);
    } else if (status == AdapterStatus.MIC_PRIVACY_BLOCKED) {
      tileState = Tile.STATE_INACTIVE;
      subtitle = getString(R.string.pslink_tile_mic_blocked);
    } else if (status == AdapterStatus.ERROR) {
      tileState = Tile.STATE_INACTIVE;
      subtitle = getString(R.string.pslink_tile_error);
    } else if (status == AdapterStatus.UNAVAILABLE_OTG) {
      tileState = Tile.STATE_UNAVAILABLE;
      subtitle = getString(R.string.pslink_tile_otg);
    } else {
      tileState = Tile.STATE_UNAVAILABLE;
      subtitle = getString(R.string.pslink_tile_unavailable);
    }

    tile.setLabel(label);
    tile.setSubtitle(subtitle);
    tile.setContentDescription(title);
    tile.setStateDescription(stateDescription != null ? stateDescription : subtitle);
    tile.setIcon(Icon.createWithResource(this, R.drawable.ic_ps_link));
    tile.setState(tileState);
    tile.updateTile();
  }

  private static PsLinkState currentState() {
    QHenPsLinkController controller = getController();
    return controller != null
        ? controller.getState()
        : PsLinkState.initial(QHenPsLinkController.DEFAULT_USER_ENABLED, false);
  }

  private static QHenPsLinkController getController() {
    QHenApplication app = QHenApplication.getInstance();
    return app != null ? app.getPsLinkController() : null;
  }
}
