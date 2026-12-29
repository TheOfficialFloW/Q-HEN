package com.qhen.pslink;

import android.content.Context;
import android.graphics.drawable.Drawable;
import android.os.LocaleList;
import android.text.SpannableStringBuilder;
import android.text.Spanned;
import android.text.TextUtils;
import android.text.style.DynamicDrawableSpan;
import android.text.style.ImageSpan;
import android.util.TypedValue;
import com.qhen.R;
import java.text.NumberFormat;
import java.util.Locale;

/** Shared UI helpers for PlayStation Link overlays, dialogs, and settings views. */
public final class PsLinkUiUtils {
  static final String ICON_TOKEN = "[iconid_psl]";

  private static final int[] DEFAULT_PRESET_NAME_RES = {
    R.string.pslink_eq_standard,
    R.string.pslink_eq_bass_boost,
    R.string.pslink_eq_shooter,
    R.string.pslink_eq_user_1,
    R.string.pslink_eq_user_2,
    R.string.pslink_eq_user_3,
  };

  private PsLinkUiUtils() {}

  /**
   * Replaces every [iconid_psl] placeholder in text with a vertically centered, tinted inline
   * ic_ps_link drawable span.
   */
  public static CharSequence formatWithPsLinkIcon(
      Context context, String text, int iconSizePx, int tintColor) {
    if (text == null || !text.contains(ICON_TOKEN)) {
      return text != null ? text : "";
    }
    SpannableStringBuilder builder = new SpannableStringBuilder(text);
    int searchFrom = 0;
    while (true) {
      int index = builder.toString().indexOf(ICON_TOKEN, searchFrom);
      if (index < 0) {
        break;
      }
      Drawable drawable = context.getDrawable(R.drawable.ic_ps_link);
      if (drawable == null) {
        builder.replace(
            index, index + ICON_TOKEN.length(), context.getString(R.string.pslink_title));
        searchFrom = index + 1;
        continue;
      }
      Drawable tinted = drawable.mutate();
      tinted.setTint(tintColor);
      tinted.setBounds(0, 0, iconSizePx, iconSizePx);
      ImageSpan span = new ImageSpan(tinted, DynamicDrawableSpan.ALIGN_CENTER);
      builder.setSpan(span, index, index + ICON_TOKEN.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
      searchFrom = index + ICON_TOKEN.length();
    }
    return builder;
  }

  public static int categoryIconRes(int category) {
    if (category == PsLinkReports.CATEGORY_EARBUDS) {
      return R.drawable.ic_pslink_earbuds;
    }
    if (category == PsLinkReports.CATEGORY_COUPLED_SPEAKERS) {
      return R.drawable.ic_pslink_speaker;
    }
    return R.drawable.ic_pslink_headset;
  }

  public static int batteryIconRes(int percent, boolean charging) {
    if (charging) {
      return R.drawable.ic_pslink_battery_charging;
    }
    int bars = PsLinkReports.batteryPercentToBars(percent);
    if (bars >= 3) {
      return R.drawable.ic_pslink_battery_3;
    }
    if (bars == 2) {
      return R.drawable.ic_pslink_battery_2;
    }
    if (bars == 1) {
      return R.drawable.ic_pslink_battery_1;
    }
    return R.drawable.ic_pslink_battery_0;
  }

  public static String presetDisplayName(Context context, int presetIndex, String customName) {
    int clamped = PsLinkReports.clampPreset(presetIndex);
    if (clamped >= PsLinkReports.EQ_USER_PRESET_FIRST && !TextUtils.isEmpty(customName)) {
      String trimmed = customName.trim();
      if (!trimmed.isEmpty()) {
        return trimmed;
      }
    }
    return context.getString(DEFAULT_PRESET_NAME_RES[clamped]);
  }

  /** Returns the primary locale from the context configuration, falling back to the JVM default. */
  public static Locale primaryLocale(Context context) {
    LocaleList locales = context.getResources().getConfiguration().getLocales();
    return !locales.isEmpty() ? locales.get(0) : Locale.getDefault();
  }

  /**
   * Formats an integer percentage (0..100) using the active locale's percent convention (for
   * example spacing before % in German, French, and Spanish), matching AOSP SettingsLib.
   */
  public static String formatPercent(Context context, int percent) {
    return NumberFormat.getPercentInstance(primaryLocale(context)).format(percent / 100.0);
  }

  public static int dpToPx(Context context, float dp) {
    return Math.round(
        TypedValue.applyDimension(
            TypedValue.COMPLEX_UNIT_DIP, dp, context.getResources().getDisplayMetrics()));
  }
}
