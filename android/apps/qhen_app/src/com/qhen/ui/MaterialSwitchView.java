package com.qhen.ui;

import android.animation.ArgbEvaluator;
import android.animation.ValueAnimator;
import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.RectF;
import android.util.AttributeSet;
import android.util.TypedValue;
import android.view.View;
import android.view.accessibility.AccessibilityNodeInfo;
import android.view.animation.PathInterpolator;
import android.widget.Checkable;
import android.widget.Switch;
import com.qhen.R;

/**
 * Material 3 switch matching SettingsLib's MaterialSwitch (52x32dp track, 2dp off outline, and an
 * animated thumb growing from 16dp to 24dp). Drawn directly because android.widget.Switch enforces
 * a minimum width of twice the thumb width, which prevents a 52dp track with a 32dp thumb box.
 */
public class MaterialSwitchView extends View implements Checkable {
  private static final float TRACK_WIDTH_DP = 52f;
  private static final float TRACK_HEIGHT_DP = 32f;
  private static final float STROKE_WIDTH_DP = 2f;
  private static final float THUMB_RADIUS_OFF_DP = 8f; // 16dp diameter (8dp inset in 32dp track).
  private static final float THUMB_RADIUS_ON_DP = 12f; // 24dp diameter (4dp inset in 32dp track).
  private static final long TOGGLE_ANIM_MS = 250L;

  // Material 3 standard easing curve (cubic-bezier(0.2, 0, 0, 1)).
  private static final PathInterpolator STANDARD_EASING = new PathInterpolator(0.2f, 0f, 0f, 1f);

  private final float trackWidthPx;
  private final float trackHeightPx;
  private final float strokeWidthPx;
  private final float thumbRadiusOffPx;
  private final float thumbRadiusOnPx;

  private final int trackOffColor;
  private final int trackOnColor;
  private final int outlineColor;
  private final int thumbOffColor;
  private final int thumbOnColor;
  private final float disabledAlpha;

  private final Paint fillPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
  private final Paint strokePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
  private final RectF trackRect = new RectF();
  private final RectF strokeRect = new RectF();
  private final ArgbEvaluator colorEvaluator = new ArgbEvaluator();

  private boolean checked;
  private float progress;
  private ValueAnimator animator;

  public MaterialSwitchView(Context context) {
    this(context, null);
  }

  public MaterialSwitchView(Context context, AttributeSet attrs) {
    this(context, attrs, 0);
  }

  public MaterialSwitchView(Context context, AttributeSet attrs, int defStyleAttr) {
    super(context, attrs, defStyleAttr);
    float density = context.getResources().getDisplayMetrics().density;
    trackWidthPx = TRACK_WIDTH_DP * density;
    trackHeightPx = TRACK_HEIGHT_DP * density;
    strokeWidthPx = STROKE_WIDTH_DP * density;
    thumbRadiusOffPx = THUMB_RADIUS_OFF_DP * density;
    thumbRadiusOnPx = THUMB_RADIUS_ON_DP * density;

    trackOffColor = context.getColor(R.color.pslink_switch_track_off);
    trackOnColor = context.getColor(R.color.pslink_primary);
    outlineColor = context.getColor(R.color.pslink_outline);
    thumbOffColor = outlineColor;
    thumbOnColor = context.getColor(R.color.pslink_on_primary);
    disabledAlpha = resolveDisabledAlpha(context);

    fillPaint.setStyle(Paint.Style.FILL);
    strokePaint.setStyle(Paint.Style.STROKE);
    strokePaint.setStrokeWidth(strokeWidthPx);
  }

  @Override
  public boolean isChecked() {
    return checked;
  }

  @Override
  public void setChecked(boolean nextChecked) {
    if (checked == nextChecked) {
      return;
    }
    checked = nextChecked;
    float target = checked ? 1f : 0f;
    cancelAnimator();
    // Snap immediately while hidden or before first layout so initial binding does not animate.
    if (!isAttachedToWindow() || !isLaidOut() || !isShown()) {
      progress = target;
      invalidate();
      return;
    }
    animator = ValueAnimator.ofFloat(progress, target);
    animator.setDuration(TOGGLE_ANIM_MS);
    animator.setInterpolator(STANDARD_EASING);
    animator.addUpdateListener(animation -> {
      progress = (Float) animation.getAnimatedValue();
      invalidate();
    });
    animator.start();
  }

  @Override
  public void toggle() {
    setChecked(!checked);
  }

  @Override
  public void setEnabled(boolean enabled) {
    if (isEnabled() != enabled) {
      super.setEnabled(enabled);
      invalidate();
    }
  }

  @Override
  protected void onDetachedFromWindow() {
    cancelAnimator();
    progress = checked ? 1f : 0f;
    super.onDetachedFromWindow();
  }

  @Override
  protected void onMeasure(int widthMeasureSpec, int heightMeasureSpec) {
    int desiredWidth = Math.round(trackWidthPx) + getPaddingLeft() + getPaddingRight();
    int desiredHeight = Math.round(trackHeightPx) + getPaddingTop() + getPaddingBottom();
    setMeasuredDimension(
        resolveSize(desiredWidth, widthMeasureSpec), resolveSize(desiredHeight, heightMeasureSpec));
  }

  @Override
  protected void onDraw(Canvas canvas) {
    super.onDraw(canvas);
    float availWidth = getWidth() - getPaddingLeft() - getPaddingRight();
    float availHeight = getHeight() - getPaddingTop() - getPaddingBottom();
    float left = getPaddingLeft() + (availWidth - trackWidthPx) / 2f;
    float top = getPaddingTop() + (availHeight - trackHeightPx) / 2f;
    float cornerRadius = trackHeightPx / 2f;

    trackRect.set(left, top, left + trackWidthPx, top + trackHeightPx);

    boolean enabled = isEnabled();
    int trackColor =
        enabled
            ? blendColor(trackOffColor, trackOnColor, progress)
            : applyAlpha(trackOffColor, disabledAlpha);
    fillPaint.setColor(trackColor);
    canvas.drawRoundRect(trackRect, cornerRadius, cornerRadius, fillPaint);

    // Inset the stroke by half its width so the outer edge stays inside the 52x32dp track bounds.
    if (!enabled || progress < 1f) {
      float halfStroke = strokeWidthPx / 2f;
      strokeRect.set(
          trackRect.left + halfStroke,
          trackRect.top + halfStroke,
          trackRect.right - halfStroke,
          trackRect.bottom - halfStroke);
      int strokeColor =
          enabled
              ? blendColor(outlineColor, trackOnColor, progress)
              : applyAlpha(outlineColor, disabledAlpha);
      strokePaint.setColor(strokeColor);
      canvas.drawRoundRect(
          strokeRect, cornerRadius - halfStroke, cornerRadius - halfStroke, strokePaint);
    }

    boolean isRtl = getLayoutDirection() == LAYOUT_DIRECTION_RTL;
    float visualProgress = isRtl ? 1f - progress : progress;
    float startCenterX = left + cornerRadius;
    float endCenterX = left + trackWidthPx - cornerRadius;
    float thumbCenterX = startCenterX + (endCenterX - startCenterX) * visualProgress;
    float thumbCenterY = top + cornerRadius;
    float thumbRadius = thumbRadiusOffPx + (thumbRadiusOnPx - thumbRadiusOffPx) * progress;

    int thumbColor =
        enabled
            ? blendColor(thumbOffColor, thumbOnColor, progress)
            : applyAlpha(thumbOffColor, disabledAlpha);
    fillPaint.setColor(thumbColor);
    canvas.drawCircle(thumbCenterX, thumbCenterY, thumbRadius, fillPaint);
  }

  @Override
  public void onInitializeAccessibilityNodeInfo(AccessibilityNodeInfo info) {
    super.onInitializeAccessibilityNodeInfo(info);
    info.setClassName(Switch.class.getName());
    info.setCheckable(true);
    info.setChecked(checked);
  }

  private void cancelAnimator() {
    if (animator != null) {
      animator.cancel();
      animator = null;
    }
  }

  private int blendColor(int startColor, int endColor, float fraction) {
    return (Integer) colorEvaluator.evaluate(fraction, startColor, endColor);
  }

  private static int applyAlpha(int color, float factor) {
    int alpha = Math.max(0, Math.min(255, Math.round(Color.alpha(color) * factor)));
    return Color.argb(alpha, Color.red(color), Color.green(color), Color.blue(color));
  }

  private static float resolveDisabledAlpha(Context context) {
    TypedValue value = new TypedValue();
    if (context.getTheme().resolveAttribute(android.R.attr.disabledAlpha, value, true)) {
      return value.getFloat();
    }
    return 0.5f;
  }
}
