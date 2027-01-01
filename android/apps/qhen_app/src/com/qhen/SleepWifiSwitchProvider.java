package com.qhen;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.database.Cursor;
import android.net.Uri;
import android.os.Bundle;
import com.qhen.system.QHenSleepWifiController;
import java.util.ArrayList;
import java.util.Collections;

/**
 * Injects the "Turn off Wi-Fi during sleep" switch into Settings > Battery via SettingsLib's
 * EntriesProvider contract, which renders it inline without a separate activity.
 */
public class SleepWifiSwitchProvider extends ContentProvider {
  private static final String SWITCH_URI = "content://com.qhen.settings.sleep_wifi";
  private static final String KEY_SLEEP_WIFI = "sleep_wifi";

  private static final String METHOD_GET_ENTRY_DATA = "getEntryData";
  private static final String METHOD_IS_CHECKED = "isChecked";
  private static final String METHOD_ON_CHECKED_CHANGED = "onCheckedChanged";
  private static final String EXTRA_ENTRY_DATA = "entry_data";
  private static final String EXTRA_CHECKED_STATE = "checked_state";
  private static final String EXTRA_SET_CHECKED_ERROR = "set_checked_error";
  private static final String META_DATA_KEYHINT = "com.android.settings.keyhint";

  // After Charge limit (10) and before the footer.
  private static final int ENTRY_ORDER = 11;

  @Override
  public boolean onCreate() {
    return true;
  }

  @Override
  public Bundle call(String method, String arg, Bundle extras) {
    QHenApplication app = QHenApplication.getInstance();
    QHenSleepWifiController controller = app != null ? app.getSleepWifiController() : null;
    Bundle result = new Bundle();
    switch (method) {
      case METHOD_GET_ENTRY_DATA:
        // Settings lists entries without a key and reloads a single entry by key.
        if (extras != null && extras.containsKey(META_DATA_KEYHINT)) {
          return buildEntry();
        }
        result.putParcelableArrayList(
            EXTRA_ENTRY_DATA, new ArrayList<>(Collections.singletonList(buildEntry())));
        return result;
      case METHOD_IS_CHECKED:
        result.putBoolean(EXTRA_CHECKED_STATE, controller != null && controller.isFeatureEnabled());
        return result;
      case METHOD_ON_CHECKED_CHANGED:
        if (controller != null && extras != null) {
          controller.setFeatureEnabled(extras.getBoolean(EXTRA_CHECKED_STATE));
        } else {
          result.putBoolean(EXTRA_SET_CHECKED_ERROR, true);
        }
        return result;
      default:
        return null;
    }
  }

  // Pass string resource ids so Settings resolves them in its current locale.
  private static Bundle buildEntry() {
    Bundle entry = new Bundle();
    entry.putString("com.android.settings.category", "com.android.settings.category.ia.battery");
    entry.putString(META_DATA_KEYHINT, KEY_SLEEP_WIFI);
    entry.putInt("com.android.settings.title", R.string.sleep_wifi_title);
    entry.putInt("com.android.settings.summary", R.string.sleep_wifi_summary);
    entry.putString("com.android.settings.switch_uri", SWITCH_URI);
    entry.putInt("com.android.settings.order", ENTRY_ORDER);
    return entry;
  }

  @Override
  public Cursor query(
      Uri uri, String[] projection, String selection, String[] selectionArgs, String sortOrder) {
    return null;
  }

  @Override
  public String getType(Uri uri) {
    return null;
  }

  @Override
  public Uri insert(Uri uri, ContentValues values) {
    return null;
  }

  @Override
  public int delete(Uri uri, String selection, String[] selectionArgs) {
    return 0;
  }

  @Override
  public int update(Uri uri, ContentValues values, String selection, String[] selectionArgs) {
    return 0;
  }
}
