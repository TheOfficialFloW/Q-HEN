package com.qhen;

import android.app.Activity;
import android.content.ComponentName;
import android.content.Intent;
import android.os.Bundle;
import android.service.quicksettings.TileService;

/**
 * Windowless dispatcher for {@link TileService#ACTION_QS_TILE_PREFERENCES}.
 *
 * <p>SystemUI routes long-presses on every Quick Settings tile in a package to the same preferences
 * intent filter, identifying the pressed tile via {@link Intent#EXTRA_COMPONENT_NAME}. Only {@link
 * PsLinkTileService} has a settings screen; other tiles (such as {@link LightBarTileService}) exit
 * cleanly without flashing or hijacking {@link PsLinkActivity}.
 */
public class QsTilePreferencesActivity extends Activity {
  @Override
  protected void onCreate(Bundle savedInstanceState) {
    super.onCreate(savedInstanceState);
    if (shouldOpenPsLink(getIntent())) {
      Intent target = new Intent(this, PsLinkActivity.class);
      target.addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP);
      startActivity(target);
    }
    finish();
  }

  private boolean shouldOpenPsLink(Intent intent) {
    if (intent == null || !TileService.ACTION_QS_TILE_PREFERENCES.equals(intent.getAction())) {
      return false;
    }
    ComponentName component =
        intent.getParcelableExtra(Intent.EXTRA_COMPONENT_NAME, ComponentName.class);
    if (component == null) {
      return false;
    }
    return getPackageName().equals(component.getPackageName())
        && PsLinkTileService.class.getName().equals(component.getClassName());
  }
}
