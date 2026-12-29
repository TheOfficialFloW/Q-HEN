package com.qhen;

import android.content.ContentProvider;
import android.content.ContentResolver;
import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.net.Uri;
import android.os.Bundle;
import android.util.Log;

/**
 * Read-only ContentProvider serving the dynamic summary for the injected Settings > Battery >
 * Charge limit tile via SettingsLib's com.android.settings.summary_uri contract.
 */
public class ChargeLimitSummaryProvider extends ContentProvider {
  private static final String TAG = "ChargeLimitSummary";

  static final String AUTHORITY = "com.qhen.settings";
  static final String METHOD_GET_DYNAMIC_SUMMARY = "getDynamicSummary";
  static final String KEY_CHARGE_LIMIT = "charge_limit";
  private static final String META_DATA_PREFERENCE_SUMMARY = "com.android.settings.summary";
  private static final String META_DATA_PREFERENCE_KEYHINT = "com.android.settings.keyhint";

  static final Uri SUMMARY_URI =
      new Uri.Builder()
          .scheme(ContentResolver.SCHEME_CONTENT)
          .authority(AUTHORITY)
          .appendPath(METHOD_GET_DYNAMIC_SUMMARY)
          .appendPath(KEY_CHARGE_LIMIT)
          .build();

  static void notifyChanged(Context context) {
    try {
      context.getContentResolver().notifyChange(SUMMARY_URI, null);
    } catch (Throwable err) {
      Log.d(TAG, "notifyChange skipped: " + err.getMessage());
    }
  }

  @Override
  public boolean onCreate() {
    return true;
  }

  @Override
  public Bundle call(String method, String arg, Bundle extras) {
    if (!METHOD_GET_DYNAMIC_SUMMARY.equals(method)) {
      return null;
    }
    if (extras != null) {
      String keyHint = extras.getString(META_DATA_PREFERENCE_KEYHINT);
      if (keyHint != null && !KEY_CHARGE_LIMIT.equals(keyHint)) {
        return null;
      }
    }
    Context context = getContext();
    if (context == null) {
      return null;
    }
    Bundle result = new Bundle();
    result.putString(META_DATA_PREFERENCE_SUMMARY, ChargeLimitActivity.formatSummary(context));
    return result;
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
