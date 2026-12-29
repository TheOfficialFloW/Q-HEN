package com.qhen;

import android.app.Activity;
import android.content.Context;
import android.os.Bundle;
import android.util.Log;
import android.view.LayoutInflater;
import android.view.View;
import android.view.accessibility.AccessibilityNodeInfo;
import android.widget.LinearLayout;
import android.widget.RadioButton;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;
import com.qhen.pslink.PsLinkUiUtils;
import com.qhen.system.QHenProps;
import com.qhen.ui.SettingsHeaderHelper;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

/**
 * Settings activity for the battery charge limit, injected into Settings > Battery. Reads and
 * writes the stock charger's /sys/class/power_supply/battery/capacity_alert_max node directly; both
 * supported platforms persist that value in PMIC SDAM across reboots and off-mode charging.
 */
public class ChargeLimitActivity extends Activity {
  private static final String TAG = "ChargeLimitActivity";

  static final String CAPACITY_ALERT_MAX_PATH =
      "/sys/class/power_supply/battery/capacity_alert_max";
  static final int[] OPTIONS = {80, 90, 100};
  static final int DEFAULT_LIMIT = 80;
  static final int RECOMMENDED_LIMIT = 80;

  private static final int MIN_VALID_PERCENT = 1;
  private static final int MAX_VALID_PERCENT = 100;

  private final RadioButton[] optionRadios = new RadioButton[OPTIONS.length];
  private SettingsHeaderHelper headerHelper;
  private int selectedLimit = -1;
  // Monotonic token guarding async sysfs reads/writes so stale completions cannot overwrite a
  // newer selection.
  private int requestSeq;

  // Named static class avoids unnamed mandated MethodParameters on anonymous inner classes that
  // trigger an NPE in build-tools 34.0.0 d8 under newer javac.
  private static final class RadioRowAccessibilityDelegate extends View.AccessibilityDelegate {
    private final RadioButton radio;

    RadioRowAccessibilityDelegate(RadioButton radio) {
      this.radio = radio;
    }

    @Override
    public void onInitializeAccessibilityNodeInfo(View host, AccessibilityNodeInfo info) {
      super.onInitializeAccessibilityNodeInfo(host, info);
      info.setClassName(RadioButton.class.getName());
      info.setCheckable(true);
      info.setChecked(radio.isChecked());
    }
  }

  @Override
  protected void onCreate(Bundle savedInstanceState) {
    super.onCreate(savedInstanceState);
    setContentView(R.layout.activity_charge_limit);

    View root = findViewById(R.id.charge_limit_root);
    ScrollView scrollRoot = findViewById(R.id.charge_limit_scroll_root);
    View headerSpacer = findViewById(R.id.charge_limit_header_spacer);
    headerHelper =
        SettingsHeaderHelper.attach(
            this, root, scrollRoot, headerSpacer, R.string.charge_limit_title);

    LinearLayout optionsContainer = findViewById(R.id.charge_limit_options);
    LayoutInflater inflater = LayoutInflater.from(this);
    for (int idx = 0; idx < OPTIONS.length; idx++) {
      final int limit = OPTIONS[idx];
      View row = inflater.inflate(R.layout.item_charge_limit_option, optionsContainer, false);
      RadioButton radio = row.findViewById(R.id.charge_limit_option_radio);
      TextView title = row.findViewById(R.id.charge_limit_option_title);
      title.setText(formatOptionLabel(this, limit));
      row.setAccessibilityDelegate(new RadioRowAccessibilityDelegate(radio));
      row.setOnClickListener(view -> selectLimit(limit));
      optionRadios[idx] = radio;
      optionsContainer.addView(row);
    }
  }

  @Override
  protected void onResume() {
    super.onResume();
    // Read off the main thread because charger sysfs reads can wait on a firmware IPC round-trip.
    final int seq = ++requestSeq;
    QHenProps.runAsync(() -> {
      int current = readCurrentLimit();
      QHenProps.postMain(() -> {
        if (seq == requestSeq && !isFinishing() && !isDestroyed()) {
          applySelection(current);
        }
      });
    });
  }

  @Override
  protected void onDestroy() {
    if (headerHelper != null) {
      headerHelper.cancel();
    }
    super.onDestroy();
  }

  private void selectLimit(int limit) {
    if (limit == selectedLimit || !isSupportedOption(limit)) {
      return;
    }
    final int seq = ++requestSeq;
    applySelection(limit);
    final Context appContext = getApplicationContext();
    // QHenProps.runAsync uses a single-threaded worker so rapid taps apply in order. Read back
    // after writing because the charger driver can return 0 without updating firmware if its
    // transport link is temporarily down.
    QHenProps.runAsync(() -> {
      boolean written = writeLimit(limit);
      int actual = readCurrentLimit();
      boolean applied = written && actual == limit;
      if (written) {
        ChargeLimitSummaryProvider.notifyChanged(appContext);
      }
      QHenProps.postMain(() -> onWriteFinished(seq, applied, actual));
    });
  }

  private void onWriteFinished(int seq, boolean applied, int actual) {
    if (seq != requestSeq || isFinishing() || isDestroyed()) {
      return;
    }
    applySelection(actual);
    if (!applied) {
      Toast.makeText(this, R.string.charge_limit_update_failed, Toast.LENGTH_SHORT).show();
    }
  }

  private void applySelection(int limit) {
    selectedLimit = limit;
    for (int idx = 0; idx < OPTIONS.length; idx++) {
      optionRadios[idx].setChecked(OPTIONS[idx] == limit);
    }
  }

  static boolean isSupportedOption(int limit) {
    for (int option : OPTIONS) {
      if (option == limit) {
        return true;
      }
    }
    return false;
  }

  /**
   * Reads the active charge limit percentage from capacity_alert_max, falling back to DEFAULT_LIMIT
   * on I/O or parse errors. Must be called off the main thread.
   */
  static int readCurrentLimit() {
    byte[] buffer = new byte[32];
    try (FileInputStream stream = new FileInputStream(CAPACITY_ALERT_MAX_PATH)) {
      int count = stream.read(buffer);
      if (count <= 0) {
        return DEFAULT_LIMIT;
      }
      String raw = new String(buffer, 0, count, StandardCharsets.US_ASCII).trim();
      int parsed = Integer.parseInt(raw);
      if (parsed >= MIN_VALID_PERCENT && parsed <= MAX_VALID_PERCENT) {
        return parsed;
      }
      Log.w(TAG, "Ignoring out-of-range charge limit: " + raw);
    } catch (IOException | NumberFormatException | SecurityException err) {
      Log.w(TAG, "Failed reading " + CAPACITY_ALERT_MAX_PATH, err);
    }
    return DEFAULT_LIMIT;
  }

  /** Writes a supported charge limit percentage (80, 90, or 100) to capacity_alert_max. */
  static boolean writeLimit(int limit) {
    if (!isSupportedOption(limit)) {
      return false;
    }
    byte[] payload = (limit + "\n").getBytes(StandardCharsets.US_ASCII);
    try (FileOutputStream stream = new FileOutputStream(CAPACITY_ALERT_MAX_PATH)) {
      stream.write(payload);
      return true;
    } catch (IOException | SecurityException err) {
      Log.w(TAG, "Failed writing " + limit + " to " + CAPACITY_ALERT_MAX_PATH, err);
      return false;
    }
  }

  static String formatOptionLabel(Context context, int limit) {
    String percentText = PsLinkUiUtils.formatPercent(context, limit);
    if (limit == RECOMMENDED_LIMIT) {
      return context.getString(R.string.charge_limit_option_recommended, percentText);
    }
    return percentText;
  }

  static String formatSummary(Context context) {
    return formatOptionLabel(context, readCurrentLimit());
  }
}
