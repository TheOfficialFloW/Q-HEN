package com.qhen.pslink;

import android.accessibilityservice.AccessibilityService;
import android.content.Context;
import android.content.Intent;
import android.content.res.ColorStateList;
import android.graphics.Insets;
import android.graphics.PixelFormat;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;
import android.view.ContextThemeWrapper;
import android.view.Gravity;
import android.view.LayoutInflater;
import android.view.View;
import android.view.WindowInsets;
import android.view.WindowManager;
import android.view.animation.AccelerateInterpolator;
import android.view.animation.DecelerateInterpolator;
import android.widget.Button;
import android.widget.ImageButton;
import android.widget.ImageView;
import android.widget.TextView;
import android.widget.Toast;
import com.qhen.PsLinkActivity;
import com.qhen.R;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Renders floating PlayStation Link heads-up nearby banners (top-center), persistent
 * firmware-update-required prompts (bottom-center), and status toasts (bottom-center) using
 * QHenKeyService's TYPE_ACCESSIBILITY_OVERLAY window token, falling back to standard Toast when the
 * accessibility service is not bound.
 */
public final class PsLinkOverlay {
  private static final String TAG = "PsLinkOverlay";

  private static final long NEARBY_AUTO_HIDE_MS = 10_000L;
  private static final long TOAST_AUTO_HIDE_MS = 3_000L;
  private static final long ENTER_ANIM_MS = 220L;
  private static final long EXIT_ANIM_MS = 180L;
  private static final float SLIDE_OFFSET_DP = 24f;
  // Matches SystemUI heads_up_status_bar_padding (8dp) and landscape toast_y_offset (24dp).
  private static final float BASE_TOP_PADDING_DP = 8f;
  private static final float BASE_BOTTOM_PADDING_DP = 24f;

  private final Context appContext;
  private final Handler mainHandler = new Handler(Looper.getMainLooper());

  private final AtomicInteger bannerGeneration = new AtomicInteger();

  private AccessibilityService hostService;
  private WindowManager windowManager;
  private View nearbyView;
  private View toastView;
  private boolean bannerAtTop = true;
  private int shownBannerGeneration;
  private volatile boolean nearbyVisible;

  private final Runnable hideNearbyRunnable =
      () -> dismissNearbyInternal(true, shownBannerGeneration);
  private final Runnable hideToastRunnable = () -> dismissToastInternal(true);

  public PsLinkOverlay(Context context) {
    this.appContext = context.getApplicationContext();
  }

  public void attach(AccessibilityService service) {
    runOnMain(() -> {
      if (hostService == service && windowManager != null) {
        return;
      }
      removeAllViewsImmediate();
      hostService = service;
      windowManager =
          service != null ? (WindowManager) service.getSystemService(Context.WINDOW_SERVICE) : null;
    });
  }

  public void detach(AccessibilityService service) {
    runOnMain(() -> {
      if (hostService != null && hostService != service) {
        return;
      }
      removeAllViewsImmediate();
      hostService = null;
      windowManager = null;
    });
  }

  boolean isNearbyVisible() {
    return nearbyVisible;
  }

  void showNearby(String deviceName) {
    int generation = bannerGeneration.incrementAndGet();
    nearbyVisible = true;
    runOnMain(() -> showBannerInternal(deviceName, false, generation));
  }

  /**
   * Shows a persistent bottom-center update-required banner with an OK button and no auto-hide
   * timer, matching stock Qmaster's N_psw_update_assist_panel snackbar.
   */
  void showFirmwareUpdateRequired(String deviceName) {
    int generation = bannerGeneration.incrementAndGet();
    nearbyVisible = true;
    runOnMain(() -> showBannerInternal(deviceName, true, generation));
  }

  void dismissNearby() {
    int generation = bannerGeneration.incrementAndGet();
    nearbyVisible = false;
    runOnMain(() -> dismissNearbyInternal(false, generation));
  }

  void showToast(int iconRes, String message) {
    runOnMain(() -> showToastInternal(iconRes, message));
  }

  private void showBannerInternal(String deviceName, boolean updateRequired, int generation) {
    if (!nearbyVisible || generation != bannerGeneration.get()) {
      return;
    }
    mainHandler.removeCallbacks(hideNearbyRunnable);
    removeViewSafely(windowManager, nearbyView);
    nearbyView = null;

    String title =
        appContext.getString(
            updateRequired ? R.string.pslink_update_title : R.string.pslink_nearby_title,
            deviceName);
    String rawSubtitle =
        appContext.getString(
            updateRequired ? R.string.pslink_update_body : R.string.pslink_nearby_subtitle);

    if (hostService == null || windowManager == null) {
      nearbyVisible = false;
      showFallbackBannerToast(title, rawSubtitle);
      return;
    }

    Context themed = createThemedContext();
    View root = LayoutInflater.from(themed).inflate(R.layout.overlay_pslink_nearby, null, false);
    View card = root.findViewById(R.id.pslink_nearby_card);
    ImageView iconView = root.findViewById(R.id.pslink_nearby_icon);
    TextView titleView = root.findViewById(R.id.pslink_nearby_title);
    TextView subtitleView = root.findViewById(R.id.pslink_nearby_subtitle);
    ImageButton closeButton = root.findViewById(R.id.pslink_nearby_close);
    Button okButton = root.findViewById(R.id.pslink_nearby_ok);

    titleView.setText(title);
    if (updateRequired) {
      iconView.setImageResource(R.drawable.ic_pslink_warning);
      iconView.setBackgroundTintList(
          ColorStateList.valueOf(themed.getColor(R.color.pslink_banner_bg_high)));
      iconView.setImageTintList(
          ColorStateList.valueOf(themed.getColor(R.color.pslink_banner_accent_high)));
      // Allow extra lines so longer localized update instructions never truncate.
      titleView.setMaxLines(2);
      subtitleView.setMaxLines(4);
      subtitleView.setText(rawSubtitle);
      closeButton.setVisibility(View.GONE);
      okButton.setVisibility(View.VISIBLE);
    } else {
      int iconSizePx = Math.round(subtitleView.getTextSize() * 1.25f);
      int subtitleColor = themed.getColor(R.color.pslink_on_surface_variant);
      subtitleView.setText(
          PsLinkUiUtils.formatWithPsLinkIcon(themed, rawSubtitle, iconSizePx, subtitleColor));
      closeButton.setVisibility(View.VISIBLE);
      okButton.setVisibility(View.GONE);
    }

    card.setOnClickListener(view -> {
      // Launch while the overlay window is still attached for background-launch checks.
      launchPsLinkActivity();
      dismissNearbyInternal(false, generation);
    });
    closeButton.setOnClickListener(view -> dismissNearbyInternal(true, generation));
    okButton.setOnClickListener(view -> dismissNearbyInternal(true, generation));

    boolean topEdge = !updateRequired;
    float slideOffsetDp = topEdge ? -SLIDE_OFFSET_DP : SLIDE_OFFSET_DP;
    int gravity = (topEdge ? Gravity.TOP : Gravity.BOTTOM) | Gravity.CENTER_HORIZONTAL;
    applyEdgeInsetPadding(root, topEdge);

    WindowManager.LayoutParams params = createOverlayParams(true, gravity);
    try {
      windowManager.addView(root, params);
      nearbyView = root;
      bannerAtTop = topEdge;
      shownBannerGeneration = generation;
      nearbyVisible = true;
      animateEnter(card, slideOffsetDp);
      if (!updateRequired) {
        mainHandler.postDelayed(hideNearbyRunnable, NEARBY_AUTO_HIDE_MS);
      }
    } catch (Throwable err) {
      Log.w(TAG, "Failed showing banner overlay: " + err.getMessage());
      nearbyVisible = false;
      showFallbackBannerToast(title, rawSubtitle);
    }
  }

  private void showFallbackBannerToast(String title, String rawSubtitle) {
    String plainSubtitle =
        rawSubtitle.replace(PsLinkUiUtils.ICON_TOKEN, appContext.getString(R.string.pslink_title));
    String message =
        appContext.getString(R.string.pslink_nearby_toast_fallback, title, plainSubtitle);
    Toast.makeText(appContext, message, Toast.LENGTH_LONG).show();
  }

  private void dismissNearbyInternal(boolean animate, int expectedGeneration) {
    if (expectedGeneration != bannerGeneration.get()) {
      return;
    }
    mainHandler.removeCallbacks(hideNearbyRunnable);
    nearbyVisible = false;
    View target = nearbyView;
    boolean wasAtTop = bannerAtTop;
    nearbyView = null;
    if (target == null) {
      return;
    }
    WindowManager activeWm = windowManager;
    View card = target.findViewById(R.id.pslink_nearby_card);
    if (!animate || card == null) {
      removeViewSafely(activeWm, target);
      return;
    }
    float slideOffsetDp = wasAtTop ? -SLIDE_OFFSET_DP : SLIDE_OFFSET_DP;
    animateExit(card, slideOffsetDp, () -> removeViewSafely(activeWm, target));
  }

  private void showToastInternal(int iconRes, String message) {
    mainHandler.removeCallbacks(hideToastRunnable);
    removeViewSafely(windowManager, toastView);
    toastView = null;

    if (hostService == null || windowManager == null) {
      Toast.makeText(appContext, message, Toast.LENGTH_SHORT).show();
      return;
    }

    Context themed = createThemedContext();
    View root = LayoutInflater.from(themed).inflate(R.layout.overlay_pslink_toast, null, false);
    View pill = root.findViewById(R.id.pslink_toast_pill);
    ImageView iconView = root.findViewById(R.id.pslink_toast_icon);
    TextView textView = root.findViewById(R.id.pslink_toast_text);

    iconView.setImageResource(iconRes);
    textView.setText(message);
    applyEdgeInsetPadding(root, false);

    WindowManager.LayoutParams params =
        createOverlayParams(false, Gravity.BOTTOM | Gravity.CENTER_HORIZONTAL);
    try {
      windowManager.addView(root, params);
      toastView = root;
      animateEnter(pill, 0f);
      mainHandler.postDelayed(hideToastRunnable, TOAST_AUTO_HIDE_MS);
    } catch (Throwable err) {
      Log.w(TAG, "Failed showing toast overlay: " + err.getMessage());
      Toast.makeText(appContext, message, Toast.LENGTH_SHORT).show();
    }
  }

  private void dismissToastInternal(boolean animate) {
    mainHandler.removeCallbacks(hideToastRunnable);
    View target = toastView;
    toastView = null;
    if (target == null) {
      return;
    }
    WindowManager activeWm = windowManager;
    View pill = target.findViewById(R.id.pslink_toast_pill);
    if (!animate || pill == null) {
      removeViewSafely(activeWm, target);
      return;
    }
    animateExit(pill, 0f, () -> removeViewSafely(activeWm, target));
  }

  private Context createThemedContext() {
    // Build a fresh theme wrapper on each display so light/dark and dynamic colors stay current
    // while keeping hostService as the underlying UI context for TYPE_ACCESSIBILITY_OVERLAY.
    return new ContextThemeWrapper(hostService, R.style.Theme_QHen_PsLink);
  }

  private void removeAllViewsImmediate() {
    mainHandler.removeCallbacks(hideNearbyRunnable);
    mainHandler.removeCallbacks(hideToastRunnable);
    nearbyVisible = false;
    removeViewSafely(windowManager, nearbyView);
    removeViewSafely(windowManager, toastView);
    nearbyView = null;
    toastView = null;
  }

  private static void removeViewSafely(WindowManager wm, View view) {
    if (view == null || wm == null) {
      return;
    }
    try {
      if (view.isAttachedToWindow()) {
        wm.removeViewImmediate(view);
      } else {
        wm.removeView(view);
      }
    } catch (Throwable ignored) {
      // View was already detached by the window manager.
    }
  }

  private WindowManager.LayoutParams createOverlayParams(boolean touchable, int gravity) {
    int flags =
        WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE
            | WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL;
    if (!touchable) {
      flags |= WindowManager.LayoutParams.FLAG_NOT_TOUCHABLE;
    }
    WindowManager.LayoutParams params =
        new WindowManager.LayoutParams(
            WindowManager.LayoutParams.WRAP_CONTENT,
            WindowManager.LayoutParams.WRAP_CONTENT,
            WindowManager.LayoutParams.TYPE_ACCESSIBILITY_OVERLAY,
            flags,
            PixelFormat.TRANSLUCENT);
    params.gravity = gravity;
    params.setTitle("QHenPsLinkOverlay");
    return params;
  }

  private void applyEdgeInsetPadding(View root, boolean topEdge) {
    int baseTop = PsLinkUiUtils.dpToPx(appContext, BASE_TOP_PADDING_DP);
    int baseBottom = PsLinkUiUtils.dpToPx(appContext, BASE_BOTTOM_PADDING_DP);
    int padStart = root.getPaddingStart();
    int padEnd = root.getPaddingEnd();
    int padTop = root.getPaddingTop();
    int padBottom = root.getPaddingBottom();
    root.setOnApplyWindowInsetsListener((view, insets) -> {
      if (topEdge) {
        Insets statusInsets = insets.getInsets(WindowInsets.Type.statusBars());
        view.setPaddingRelative(padStart, baseTop + statusInsets.top, padEnd, padBottom);
      } else {
        Insets navInsets = insets.getInsets(WindowInsets.Type.navigationBars());
        view.setPaddingRelative(padStart, padTop, padEnd, baseBottom + navInsets.bottom);
      }
      return insets;
    });
  }

  private void animateEnter(View content, float offsetDp) {
    float offsetPx = PsLinkUiUtils.dpToPx(appContext, offsetDp);
    content.setAlpha(0f);
    content.setTranslationY(offsetPx);
    content
        .animate()
        .alpha(1f)
        .translationY(0f)
        .setDuration(ENTER_ANIM_MS)
        .setInterpolator(new DecelerateInterpolator())
        .start();
  }

  private void animateExit(View content, float offsetDp, Runnable onEnd) {
    float offsetPx = PsLinkUiUtils.dpToPx(appContext, offsetDp);
    content
        .animate()
        .alpha(0f)
        .translationY(offsetPx)
        .setDuration(EXIT_ANIM_MS)
        .setInterpolator(new AccelerateInterpolator())
        .withEndAction(onEnd)
        .start();
  }

  private void launchPsLinkActivity() {
    Intent intent = new Intent(appContext, PsLinkActivity.class);
    intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
    try {
      appContext.startActivity(intent);
    } catch (Throwable err) {
      Log.w(TAG, "Failed launching PsLinkActivity: " + err.getMessage());
    }
  }

  private void runOnMain(Runnable task) {
    if (Looper.myLooper() == Looper.getMainLooper()) {
      task.run();
    } else {
      mainHandler.post(task);
    }
  }
}
