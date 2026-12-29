package com.qhen.ui;

import android.app.Activity;
import android.content.Context;
import android.graphics.Insets;
import android.util.TypedValue;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowInsets;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toolbar;
import com.qhen.R;

/**
 * Wires system-bar/cutout insets and SettingsLib-style collapsing toolbar behavior for activities
 * including include_settings_header.xml.
 */
public final class SettingsHeaderHelper {
  // SettingsLib collapsing toolbar metrics (settingslib_toolbar_layout_height = 179dp).
  private static final float EXPANDED_TITLE_MARGIN_BOTTOM_DP = 32f;
  private static final float SCRIM_VISIBLE_HEIGHT_TRIGGER_DP = 137f;
  private static final long SCRIM_ANIM_MS = 50L;
  private static final float EXPANDED_TITLE_FADE_END = 0.4f;
  private static final float COLLAPSED_TITLE_FADE_START = 0.45f;
  private static final float COLLAPSED_TITLE_FADE_SPAN = 0.4f;

  private final View header;
  private final View headerBg;
  private final View headerScrim;
  private final View headerSpacer;
  private final Toolbar toolbar;
  private final TextView expandedTitle;
  private final TextView collapsedTitle;
  private final int expandedMarginBottomPx;
  private final int scrimTriggerPx;
  private boolean scrimVisible;

  private SettingsHeaderHelper(
      Activity activity, View root, ScrollView scrollRoot, View headerSpacer, int titleResId) {
    this.header = root.findViewById(R.id.settings_header);
    this.headerBg = root.findViewById(R.id.settings_header_bg);
    this.headerScrim = root.findViewById(R.id.settings_header_scrim);
    this.headerSpacer = headerSpacer;
    this.toolbar = root.findViewById(R.id.settings_toolbar);
    this.expandedTitle = root.findViewById(R.id.settings_expanded_title);
    this.collapsedTitle = root.findViewById(R.id.settings_collapsed_title);
    this.expandedMarginBottomPx = dpToPx(activity, EXPANDED_TITLE_MARGIN_BOTTOM_DP);
    this.scrimTriggerPx = dpToPx(activity, SCRIM_VISIBLE_HEIGHT_TRIGGER_DP);

    expandedTitle.setText(titleResId);
    collapsedTitle.setText(titleResId);

    root.setOnApplyWindowInsetsListener((view, insets) -> {
      Insets bars =
          insets.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
      view.setPadding(bars.left, bars.top, bars.right, bars.bottom);
      return insets;
    });

    toolbar.setNavigationOnClickListener(view -> activity.finish());

    View.OnLayoutChangeListener relayoutListener =
        (view, left, top, right, bottom, oldLeft, oldTop, oldRight, oldBottom) -> {
          syncHeaderSpacerHeight();
          updateCollapsingHeader(scrollRoot.getScrollY());
        };
    header.addOnLayoutChangeListener(relayoutListener);
    expandedTitle.addOnLayoutChangeListener(relayoutListener);

    scrollRoot.setOnScrollChangeListener(
        (view, scrollX, scrollY, oldScrollX, oldScrollY) -> updateCollapsingHeader(scrollY));
  }

  public static SettingsHeaderHelper attach(
      Activity activity, View root, ScrollView scrollRoot, View headerSpacer, int titleResId) {
    return new SettingsHeaderHelper(activity, root, scrollRoot, headerSpacer, titleResId);
  }

  public void cancel() {
    headerScrim.animate().cancel();
  }

  private void syncHeaderSpacerHeight() {
    int headerHeight = header.getHeight();
    int toolbarHeight = toolbar.getHeight();
    if (headerHeight <= 0 || toolbarHeight <= 0) {
      return;
    }
    int desired = Math.max(0, headerHeight - toolbarHeight);
    ViewGroup.LayoutParams params = headerSpacer.getLayoutParams();
    if (params.height != desired) {
      params.height = desired;
      headerSpacer.post(headerSpacer::requestLayout);
    }
  }

  public void updateCollapsingHeader(int scrollY) {
    int headerHeight = header.getHeight();
    int toolbarHeight = toolbar.getHeight();
    int collapseRange = headerHeight - toolbarHeight;
    if (headerHeight <= 0 || collapseRange <= 0) {
      return;
    }

    int collapseOffset = Math.max(0, Math.min(scrollY, collapseRange));
    float fraction = collapseOffset / (float) collapseRange;

    headerBg.setTranslationY(-collapseOffset);
    headerScrim.setTranslationY(-collapseOffset);

    // Anchor the expanded title baseline 32dp above the bottom of the 179dp header to match
    // CollapsingToolbarLayout's expandedTitleMarginBottom.
    int baseline = expandedTitle.getBaseline();
    int titleAnchor = baseline > 0 ? baseline : expandedTitle.getHeight();
    float expandedTop = headerHeight - expandedMarginBottomPx - titleAnchor;
    expandedTitle.setTranslationY(expandedTop - collapseOffset);
    expandedTitle.setAlpha(clampUnit(1f - fraction / EXPANDED_TITLE_FADE_END));
    collapsedTitle.setAlpha(
        clampUnit((fraction - COLLAPSED_TITLE_FADE_START) / COLLAPSED_TITLE_FADE_SPAN));

    boolean showScrim = (headerHeight - collapseOffset) <= scrimTriggerPx;
    if (showScrim != scrimVisible) {
      scrimVisible = showScrim;
      headerScrim.animate().alpha(showScrim ? 1f : 0f).setDuration(SCRIM_ANIM_MS).start();
    }
  }

  private static float clampUnit(float value) {
    return Math.max(0f, Math.min(1f, value));
  }

  private static int dpToPx(Context context, float dp) {
    return Math.round(
        TypedValue.applyDimension(
            TypedValue.COMPLEX_UNIT_DIP, dp, context.getResources().getDisplayMetrics()));
  }
}
