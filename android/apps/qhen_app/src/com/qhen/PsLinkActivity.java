package com.qhen;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Context;
import android.content.Intent;
import android.content.res.ColorStateList;
import android.os.Bundle;
import android.provider.Settings;
import android.text.InputFilter;
import android.text.InputType;
import android.text.TextUtils;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.RadioButton;
import android.widget.RadioGroup;
import android.widget.ScrollView;
import android.widget.SeekBar;
import android.widget.TextView;
import android.widget.Toast;
import com.qhen.pslink.PsLinkReports;
import com.qhen.pslink.PsLinkState;
import com.qhen.pslink.PsLinkState.AdapterStatus;
import com.qhen.pslink.PsLinkState.DeviceSnapshot;
import com.qhen.pslink.PsLinkState.NearbySnapshot;
import com.qhen.pslink.PsLinkUiUtils;
import com.qhen.pslink.QHenPsLinkController;
import com.qhen.ui.MaterialSwitchView;
import com.qhen.ui.SettingsHeaderHelper;

/**
 * Settings activity for PlayStation Link, injected into Settings > Connected devices and launched
 * from the PS Link Quick Settings tile or nearby banner.
 */
public class PsLinkActivity extends Activity implements QHenPsLinkController.StateListener {
  private static final int MAX_NAME_LENGTH = 25;
  private static final int EQ_SLIDER_OFFSET = 6; // Maps -6..+6 dB onto SeekBar 0..12.

  private static final int[] EQ_BAND_LABEL_RES = {
    R.string.pslink_eq_band_bass,
    R.string.pslink_eq_band_low,
    R.string.pslink_eq_band_mid,
    R.string.pslink_eq_band_high,
    R.string.pslink_eq_band_treble,
  };

  private QHenApplication app;
  private QHenPsLinkController controller;
  private PsLinkState currentState;

  private ScrollView scrollRoot;
  private View headerSpacer;
  private SettingsHeaderHelper headerHelper;

  private View masterBar;
  private TextView masterTitle;
  private MaterialSwitchView masterSwitch;

  private View statusBanner;
  private TextView statusTitle;
  private TextView statusBody;
  private Button statusPrivacyBtn;
  private Button statusRetryBtn;

  private View idleSection;
  private View idleNearbyContainer;
  private ImageView idleNearbyIcon;
  private TextView idleNearbyTitle;
  private TextView idleNearbySubtitle;

  private View connectedSection;
  private ImageView deviceIcon;
  private TextView deviceName;
  private LinearLayout batteryRow;
  private SeekBar volumeSeekBar;
  private View sidetoneContainer;
  private SeekBar sidetoneSeekBar;
  private MaterialSwitchView muteSwitch;
  private TextView eqSummary;
  private TextView renameSummary;

  private View detailsSection;
  private View rowDeviceFw;
  private TextView deviceFwValue;
  private View rowAdapterFw;
  private TextView adapterFwValue;
  private View rowUpdateAdapterFw;
  private TextView updateAdapterFwTitle;
  private TextView updateAdapterFwSummary;

  private View footerSection;
  private TextView footerText;

  private boolean trackingVolume;
  private boolean trackingSidetone;

  // Tracked dialogs dismissed in onDestroy to avoid leaked window exceptions.
  private AlertDialog activeDialog;
  private boolean activeDialogRequiresDevice;
  private AlertDialog adapterUpdateDialog;
  private ProgressBar adapterUpdateProgressBar;
  private TextView adapterUpdateProgressText;
  private AlertDialog eqDialog;
  private EqDialogHolder eqHolder;

  private static final class EqDialogHolder {
    final RadioButton[] presetButtons = new RadioButton[PsLinkReports.EQ_PRESET_COUNT];
    final SeekBar[] bandSliders = new SeekBar[PsLinkReports.EQ_BAND_COUNT];
    final TextView[] bandValues = new TextView[PsLinkReports.EQ_BAND_COUNT];
    View userActions;
    int selectedPreset;
    boolean updating;

    EqDialogHolder() {}
  }

  private static final class LevelSeekBarListener implements SeekBar.OnSeekBarChangeListener {
    private final PsLinkActivity owner;
    private final boolean isSidetone;

    LevelSeekBarListener(PsLinkActivity owner, boolean isSidetone) {
      this.owner = owner;
      this.isSidetone = isSidetone;
    }

    @Override
    public void onProgressChanged(SeekBar seekBar, int progress, boolean fromUser) {
      owner.onLevelChanged(isSidetone, progress, fromUser);
    }

    @Override
    public void onStartTrackingTouch(SeekBar seekBar) {
      owner.setLevelTracking(isSidetone, true);
    }

    @Override
    public void onStopTrackingTouch(SeekBar seekBar) {
      owner.setLevelTracking(isSidetone, false);
    }
  }

  @Override
  protected void onCreate(Bundle savedInstanceState) {
    super.onCreate(savedInstanceState);
    setContentView(R.layout.activity_pslink);

    app = QHenApplication.getInstance();
    controller = app != null ? app.getPsLinkController() : null;

    bindViews();
    headerHelper =
        SettingsHeaderHelper.attach(
            this, findViewById(R.id.pslink_root), scrollRoot, headerSpacer, R.string.pslink_title);
    wireListeners();
  }

  @Override
  protected void onResume() {
    super.onResume();
    if (controller != null) {
      controller.setVolumeUiSuppressed(true);
      controller.addListener(this);
      controller.retryIfBlocked();
    } else {
      renderState(PsLinkState.initial(QHenPsLinkController.DEFAULT_USER_ENABLED, false));
    }
  }

  @Override
  protected void onPause() {
    if (controller != null) {
      controller.setVolumeUiSuppressed(false);
      controller.removeListener(this);
    }
    super.onPause();
  }

  @Override
  protected void onDestroy() {
    if (headerHelper != null) {
      headerHelper.cancel();
    }
    dismissDialogSafely(activeDialog);
    activeDialog = null;
    dismissAdapterUpdateDialog();
    dismissEqDialog();
    super.onDestroy();
  }

  @Override
  public void onPsLinkStateChanged(PsLinkState state) {
    if (isFinishing() || isDestroyed()) {
      return;
    }
    renderState(state);
  }

  private void bindViews() {
    scrollRoot = findViewById(R.id.pslink_scroll_root);
    headerSpacer = findViewById(R.id.pslink_header_spacer);

    masterBar = findViewById(R.id.pslink_master_bar);
    masterTitle = findViewById(R.id.pslink_master_title);
    masterSwitch = findViewById(R.id.pslink_master_switch);

    statusBanner = findViewById(R.id.pslink_status_banner);
    statusTitle = findViewById(R.id.pslink_status_title);
    statusBody = findViewById(R.id.pslink_status_body);
    statusPrivacyBtn = findViewById(R.id.pslink_status_privacy_btn);
    statusRetryBtn = findViewById(R.id.pslink_status_retry_btn);

    idleSection = findViewById(R.id.pslink_idle_section);
    idleNearbyContainer = findViewById(R.id.pslink_idle_nearby_container);
    idleNearbyIcon = findViewById(R.id.pslink_idle_nearby_icon);
    idleNearbyTitle = findViewById(R.id.pslink_idle_nearby_title);
    idleNearbySubtitle = findViewById(R.id.pslink_idle_nearby_subtitle);

    connectedSection = findViewById(R.id.pslink_connected_section);
    deviceIcon = findViewById(R.id.pslink_device_icon);
    deviceName = findViewById(R.id.pslink_device_name);
    batteryRow = findViewById(R.id.pslink_battery_row);
    volumeSeekBar = findViewById(R.id.pslink_volume_seekbar);
    sidetoneContainer = findViewById(R.id.pslink_sidetone_container);
    sidetoneSeekBar = findViewById(R.id.pslink_sidetone_seekbar);
    muteSwitch = findViewById(R.id.pslink_mute_switch);
    eqSummary = findViewById(R.id.pslink_eq_summary);
    renameSummary = findViewById(R.id.pslink_rename_summary);

    detailsSection = findViewById(R.id.pslink_details_section);
    rowDeviceFw = findViewById(R.id.pslink_row_device_fw);
    deviceFwValue = findViewById(R.id.pslink_device_fw_value);
    rowAdapterFw = findViewById(R.id.pslink_row_adapter_fw);
    adapterFwValue = findViewById(R.id.pslink_adapter_fw_value);
    rowUpdateAdapterFw = findViewById(R.id.pslink_row_update_adapter_fw);
    updateAdapterFwTitle = findViewById(R.id.pslink_update_adapter_fw_title);
    updateAdapterFwSummary = findViewById(R.id.pslink_update_adapter_fw_summary);

    footerSection = findViewById(R.id.pslink_footer_section);
    footerText = findViewById(R.id.pslink_footer_text);
  }

  private void wireListeners() {
    masterBar.setOnClickListener(view -> {
      if (controller == null || !masterBar.isEnabled()) {
        return;
      }
      boolean next = !masterSwitch.isChecked();
      masterSwitch.setChecked(next);
      controller.setUserEnabled(next);
    });

    statusPrivacyBtn.setOnClickListener(view -> openPrivacySettings());
    statusRetryBtn.setOnClickListener(view -> {
      if (controller != null) {
        controller.retry();
      }
    });

    findViewById(R.id.pslink_row_how_to_connect)
        .setOnClickListener(view ->
            showInstructionDialog(
                R.string.pslink_how_to_connect, R.string.pslink_how_to_connect_body));
    findViewById(R.id.pslink_row_how_to_switch)
        .setOnClickListener(view ->
            showInstructionDialog(
                R.string.pslink_how_to_switch, R.string.pslink_how_to_switch_body));
    findViewById(R.id.pslink_row_idle_clear_pairings)
        .setOnClickListener(view -> showClearPairingsDialog());
    findViewById(R.id.pslink_row_connected_clear_pairings)
        .setOnClickListener(view -> showClearPairingsDialog());

    findViewById(R.id.pslink_disconnect_btn)
        .setOnClickListener(view -> {
          if (controller != null) {
            controller.disconnectDevice();
          }
        });

    volumeSeekBar.setOnSeekBarChangeListener(new LevelSeekBarListener(this, false));
    sidetoneSeekBar.setOnSeekBarChangeListener(new LevelSeekBarListener(this, true));

    findViewById(R.id.pslink_row_mute)
        .setOnClickListener(view -> {
          if (app == null) {
            return;
          }
          boolean next = !muteSwitch.isChecked();
          muteSwitch.setChecked(next);
          app.setMicMuted(next, false);
        });

    findViewById(R.id.pslink_row_eq).setOnClickListener(view -> showEqDialog());
    findViewById(R.id.pslink_row_rename).setOnClickListener(view -> showRenameDeviceDialog());
    findViewById(R.id.pslink_row_reset_device).setOnClickListener(view -> showResetDeviceDialog());
    rowUpdateAdapterFw.setOnClickListener(view -> showUpdateAdapterDialog());
  }

  private void renderState(PsLinkState state) {
    currentState = state;
    boolean toggleEnabled =
        state.adapterPresent
            && state.status != AdapterStatus.AIRPLANE_MODE
            && !state.adapterUpdateInProgress;
    boolean toggleChecked = state.userEnabled && state.status != AdapterStatus.AIRPLANE_MODE;
    masterBar.setEnabled(toggleEnabled);
    masterTitle.setEnabled(toggleEnabled);
    masterSwitch.setEnabled(toggleEnabled);
    masterSwitch.setChecked(toggleChecked);

    if (state.status == AdapterStatus.CONNECTED && state.connectedDevice != null) {
      statusBanner.setVisibility(View.GONE);
      idleSection.setVisibility(View.GONE);
      footerSection.setVisibility(View.GONE);
      connectedSection.setVisibility(View.VISIBLE);
      renderConnected(state, state.connectedDevice);
    } else if (state.status == AdapterStatus.READY) {
      dismissDeviceDialogs();
      statusBanner.setVisibility(View.GONE);
      connectedSection.setVisibility(View.GONE);
      idleSection.setVisibility(View.VISIBLE);
      renderIdle(state);
    } else {
      dismissDeviceDialogs();
      idleSection.setVisibility(View.GONE);
      connectedSection.setVisibility(View.GONE);
      renderStatus(state);
    }

    renderDetails(state);
    scrollRoot.post(() -> headerHelper.updateCollapsingHeader(scrollRoot.getScrollY()));
  }

  private void onLevelChanged(boolean isSidetone, int progress, boolean fromUser) {
    if (!fromUser || controller == null) {
      return;
    }
    if (isSidetone) {
      controller.setSidetoneVolume(progress);
    } else {
      controller.setSpeakerVolume(progress);
    }
  }

  private void setLevelTracking(boolean isSidetone, boolean tracking) {
    if (isSidetone) {
      trackingSidetone = tracking;
    } else {
      trackingVolume = tracking;
    }
  }

  private void renderStatus(PsLinkState state) {
    AdapterStatus status = state.status;
    if (status == AdapterStatus.MIC_PRIVACY_BLOCKED) {
      showStatusBanner(
          getString(R.string.pslink_status_mic_blocked_title),
          getString(R.string.pslink_status_mic_blocked_body),
          true,
          true);
      return;
    }
    if (status == AdapterStatus.ERROR) {
      int bodyRes =
          state.errorMessageRes != 0 ? state.errorMessageRes : R.string.pslink_status_error_body;
      showStatusBanner(
          getString(R.string.pslink_status_error_title), getString(bodyRes), false, true);
      return;
    }

    // Informational off/unavailable states use a SettingsLib footer, matching Bluetooth.
    statusBanner.setVisibility(View.GONE);
    int footerRes;
    if (status == AdapterStatus.UNAVAILABLE_OTG) {
      footerRes = R.string.pslink_status_otg_body;
    } else if (status == AdapterStatus.AIRPLANE_MODE) {
      footerRes = R.string.pslink_status_airplane_body;
    } else if (status == AdapterStatus.DISABLED) {
      footerRes = R.string.pslink_status_disabled_body;
    } else {
      footerRes = R.string.pslink_status_usb_body;
    }
    showFooter(footerRes);
  }

  private void showStatusBanner(
      CharSequence title, String body, boolean showPrivacy, boolean showRetry) {
    footerSection.setVisibility(View.GONE);
    statusTitle.setText(title);
    statusBody.setText(body);
    statusPrivacyBtn.setVisibility(showPrivacy ? View.VISIBLE : View.GONE);
    statusRetryBtn.setVisibility(showRetry ? View.VISIBLE : View.GONE);
    statusBanner.setVisibility(View.VISIBLE);
  }

  private void showFooter(int textRes) {
    footerText.setText(textRes);
    footerSection.setVisibility(View.VISIBLE);
  }

  private void renderIdle(PsLinkState state) {
    NearbySnapshot nearby = state.nearbyDevice;
    if (nearby != null && nearby.firmwareNeedsUpdate) {
      idleNearbyContainer.setVisibility(View.GONE);
      showStatusBanner(
          getString(R.string.pslink_update_title, nearby.name),
          getString(R.string.pslink_update_body),
          false,
          false);
    } else if (nearby != null) {
      statusBanner.setVisibility(View.GONE);
      idleNearbyContainer.setVisibility(View.VISIBLE);
      idleNearbyIcon.setImageResource(PsLinkUiUtils.categoryIconRes(nearby.category));
      idleNearbyTitle.setText(getString(R.string.pslink_nearby_title, nearby.name));
      int iconPx = Math.round(idleNearbySubtitle.getTextSize() * 1.25f);
      int tint = idleNearbySubtitle.getCurrentTextColor();
      idleNearbySubtitle.setText(
          PsLinkUiUtils.formatWithPsLinkIcon(
              this, getString(R.string.pslink_nearby_subtitle), iconPx, tint));
    } else {
      statusBanner.setVisibility(View.GONE);
      idleNearbyContainer.setVisibility(View.GONE);
    }

    // Call after showStatusBanner so the idle pairing footer stays visible below the warning.
    showFooter(
        state.wiredHeadsetConnected
            ? R.string.pslink_wired_headset_body
            : R.string.pslink_not_connected_body);
  }

  private void renderConnected(PsLinkState state, DeviceSnapshot device) {
    deviceIcon.setImageResource(PsLinkUiUtils.categoryIconRes(device.category));
    deviceName.setText(device.name);
    renameSummary.setText(device.name);
    renderBatteries(device);

    if (!trackingVolume) {
      volumeSeekBar.setProgress(device.speakerVolume);
    }

    sidetoneContainer.setVisibility(device.sidetoneSupported ? View.VISIBLE : View.GONE);
    if (device.sidetoneSupported && !trackingSidetone) {
      sidetoneSeekBar.setProgress(device.sidetoneVolume);
    }

    muteSwitch.setChecked(state.micMuted);
    eqSummary.setText(
        PsLinkUiUtils.presetDisplayName(
            this, device.eqPreset, device.getEqPresetName(device.eqPreset)));

    if (eqDialog != null && eqDialog.isShowing() && eqHolder != null) {
      updateEqDialog(device);
    }
  }

  private void renderBatteries(DeviceSnapshot device) {
    batteryRow.removeAllViews();
    if (device.category == PsLinkReports.CATEGORY_EARBUDS) {
      addPairedBatteryItems(
          device, R.string.pslink_battery_earbud_l, R.string.pslink_battery_earbud_r);
      if (device.caseBatteryLevel > 0) {
        addBatteryItem(getString(R.string.pslink_battery_case), device.caseBatteryPercent, false);
      }
      return;
    }
    if (device.category == PsLinkReports.CATEGORY_COUPLED_SPEAKERS) {
      addPairedBatteryItems(
          device, R.string.pslink_battery_speaker_l, R.string.pslink_battery_speaker_r);
      return;
    }
    addBatteryItem(
        getString(R.string.pslink_battery_label), device.batteryPercent, device.charging);
  }

  private void addPairedBatteryItems(DeviceSnapshot device, int leftLabelRes, int rightLabelRes) {
    if (device.leftPresent) {
      addBatteryItem(getString(leftLabelRes), device.leftBatteryPercent, device.leftCharging);
    }
    if (device.rightPresent) {
      addBatteryItem(getString(rightLabelRes), device.rightBatteryPercent, device.rightCharging);
    }
    if (!device.leftPresent && !device.rightPresent) {
      addBatteryItem(
          getString(R.string.pslink_battery_label), device.batteryPercent, device.charging);
    }
  }

  private void addBatteryItem(String label, int percent, boolean charging) {
    View item = LayoutInflater.from(this).inflate(R.layout.item_pslink_battery, batteryRow, false);
    ImageView iconView = item.findViewById(R.id.pslink_battery_icon);
    TextView labelView = item.findViewById(R.id.pslink_battery_label);
    TextView valueView = item.findViewById(R.id.pslink_battery_value);

    iconView.setImageResource(PsLinkUiUtils.batteryIconRes(percent, charging));
    boolean isLow = !charging && PsLinkReports.batteryPercentToBars(percent) == 0;
    int tint = getColor(isLow ? R.color.pslink_error : R.color.pslink_on_surface_variant);
    iconView.setImageTintList(ColorStateList.valueOf(tint));

    labelView.setText(label);
    String formattedPercent = PsLinkUiUtils.formatPercent(this, percent);
    valueView.setText(
        charging
            ? getString(R.string.pslink_battery_percent_charging, formattedPercent)
            : formattedPercent);
    batteryRow.addView(item);
  }

  private void renderDetails(PsLinkState state) {
    boolean showDeviceFw = state.status == AdapterStatus.CONNECTED && state.connectedDevice != null;
    boolean showAdapterFw = !TextUtils.isEmpty(state.adapterVersion);
    boolean showUpdateAdapterFw =
        !TextUtils.isEmpty(state.availableAdapterUpdateVersion)
            && (state.status == AdapterStatus.READY
                || state.status == AdapterStatus.CONNECTED
                || state.adapterUpdateInProgress);
    if (!showDeviceFw && !showAdapterFw && !showUpdateAdapterFw) {
      detailsSection.setVisibility(View.GONE);
      return;
    }
    detailsSection.setVisibility(View.VISIBLE);
    rowDeviceFw.setVisibility(showDeviceFw ? View.VISIBLE : View.GONE);
    if (showDeviceFw) {
      String version = state.connectedDevice.firmwareVersion;
      deviceFwValue.setText(
          !TextUtils.isEmpty(version)
              ? getString(R.string.pslink_version_format, version)
              : getString(R.string.pslink_version_unknown));
    }
    rowAdapterFw.setVisibility(showAdapterFw ? View.VISIBLE : View.GONE);
    if (showAdapterFw) {
      adapterFwValue.setText(getString(R.string.pslink_version_format, state.adapterVersion));
    }
    rowUpdateAdapterFw.setVisibility(showUpdateAdapterFw ? View.VISIBLE : View.GONE);
    if (showUpdateAdapterFw) {
      boolean enabled = !state.adapterUpdateInProgress;
      rowUpdateAdapterFw.setEnabled(enabled);
      updateAdapterFwTitle.setEnabled(enabled);
      updateAdapterFwSummary.setEnabled(enabled);
      updateAdapterFwSummary.setText(
          getString(
              R.string.pslink_update_adapter_fw_summary, state.availableAdapterUpdateVersion));
    }
  }

  private void showUpdateAdapterDialog() {
    if (controller == null || currentState == null || currentState.adapterUpdateInProgress) {
      return;
    }
    String targetVersion = currentState.availableAdapterUpdateVersion;
    if (TextUtils.isEmpty(targetVersion)) {
      return;
    }
    String currentVersion =
        !TextUtils.isEmpty(currentState.adapterVersion)
            ? currentState.adapterVersion
            : getString(R.string.pslink_version_unknown);
    AlertDialog dialog =
        newDialogBuilder()
            .setTitle(R.string.pslink_update_adapter_dialog_title)
            .setMessage(
                getString(
                    R.string.pslink_update_adapter_dialog_message, currentVersion, targetVersion))
            .setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton(
                R.string.pslink_action_update,
                (dlg, which) -> startAdapterFirmwareUpdate(targetVersion))
            .create();
    showTrackedDialog(dialog, false);
  }

  private void startAdapterFirmwareUpdate(String targetVersion) {
    if (controller == null) {
      return;
    }
    dismissAdapterUpdateDialog();

    AlertDialog.Builder builder = newDialogBuilder();
    Context dialogContext = builder.getContext();
    LinearLayout container = new LinearLayout(dialogContext);
    container.setOrientation(LinearLayout.VERTICAL);
    int padHorizontal = PsLinkUiUtils.dpToPx(this, 24f);
    int padTop = PsLinkUiUtils.dpToPx(this, 16f);
    int padBottom = PsLinkUiUtils.dpToPx(this, 20f);
    container.setPadding(padHorizontal, padTop, padHorizontal, padBottom);

    TextView statusText = new TextView(dialogContext);
    statusText.setTextSize(14f);
    statusText.setTextColor(getColor(R.color.pslink_text_secondary));
    statusText.setText(getString(R.string.pslink_updating_adapter_progress, 0));
    container.addView(
        statusText,
        new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

    ProgressBar progressBar =
        new ProgressBar(dialogContext, null, android.R.attr.progressBarStyleHorizontal);
    progressBar.setMax(100);
    progressBar.setProgress(0);
    LinearLayout.LayoutParams barParams =
        new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
    barParams.topMargin = PsLinkUiUtils.dpToPx(this, 12f);
    container.addView(progressBar, barParams);

    AlertDialog dialog =
        builder
            .setTitle(R.string.pslink_updating_adapter_title)
            .setView(container)
            .setCancelable(false)
            .create();
    dialog.setCanceledOnTouchOutside(false);
    dialog.setOnDismissListener(dismissed -> {
      if (adapterUpdateDialog == dialog) {
        adapterUpdateDialog = null;
        adapterUpdateProgressBar = null;
        adapterUpdateProgressText = null;
      }
    });
    adapterUpdateDialog = dialog;
    adapterUpdateProgressBar = progressBar;
    adapterUpdateProgressText = statusText;
    dialog.show();
    if (dialog.getWindow() != null) {
      dialog.getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
    }

    controller.updateAdapterFirmware(
        percent -> {
          if (isFinishing() || isDestroyed()) {
            return;
          }
          if (adapterUpdateProgressBar != null) {
            adapterUpdateProgressBar.setProgress(percent);
          }
          if (adapterUpdateProgressText != null) {
            adapterUpdateProgressText.setText(
                getString(R.string.pslink_updating_adapter_progress, percent));
          }
        },
        success -> {
          if (isFinishing() || isDestroyed()) {
            return;
          }
          dismissAdapterUpdateDialog();
          Toast.makeText(
                  this,
                  success
                      ? getString(R.string.pslink_toast_adapter_updated, targetVersion)
                      : getString(R.string.pslink_toast_adapter_update_failed),
                  Toast.LENGTH_LONG)
              .show();
        });
  }

  private AlertDialog.Builder newDialogBuilder() {
    return new AlertDialog.Builder(this, R.style.Theme_QHen_PsLink_Dialog);
  }

  private void showInstructionDialog(int titleRes, int bodyRes) {
    int textColor = getColor(R.color.pslink_on_surface_variant);
    int iconPx = PsLinkUiUtils.dpToPx(this, 18f);
    CharSequence message =
        PsLinkUiUtils.formatWithPsLinkIcon(this, getString(bodyRes), iconPx, textColor);
    AlertDialog dialog =
        newDialogBuilder()
            .setTitle(titleRes)
            .setMessage(message)
            .setPositiveButton(R.string.pslink_action_close, null)
            .create();
    showTrackedDialog(dialog, false);
  }

  private void showEqDialog() {
    DeviceSnapshot device = getConnectedDevice();
    if (device == null) {
      return;
    }
    dismissEqDialog();

    AlertDialog.Builder builder = newDialogBuilder();
    Context dialogContext = builder.getContext();
    LayoutInflater inflater = LayoutInflater.from(dialogContext);
    View view = inflater.inflate(R.layout.dialog_pslink_eq, null, false);
    RadioGroup presetGroup = view.findViewById(R.id.pslink_eq_preset_group);
    LinearLayout bandsContainer = view.findViewById(R.id.pslink_eq_bands_container);
    Button renameBtn = view.findViewById(R.id.pslink_eq_rename_btn);
    Button resetBtn = view.findViewById(R.id.pslink_eq_reset_btn);

    EqDialogHolder holder = new EqDialogHolder();
    holder.userActions = view.findViewById(R.id.pslink_eq_user_actions);
    holder.selectedPreset = device.eqPreset;

    int rowMinHeight = PsLinkUiUtils.dpToPx(this, 48f);
    int textPadStart = PsLinkUiUtils.dpToPx(this, 12f);
    ColorStateList primaryText = getColorStateList(R.color.pslink_text_primary);
    for (int idx = 0; idx < PsLinkReports.EQ_PRESET_COUNT; idx++) {
      final int presetIndex = idx;
      RadioButton button = new RadioButton(dialogContext);
      button.setId(View.generateViewId());
      button.setMinHeight(rowMinHeight);
      button.setPaddingRelative(textPadStart, 0, 0, 0);
      button.setTextSize(16f);
      button.setTextColor(primaryText);
      button.setOnCheckedChangeListener((compoundButton, isChecked) -> {
        if (!isChecked || holder.updating) {
          return;
        }
        holder.selectedPreset = presetIndex;
        DeviceSnapshot latest = getConnectedDevice();
        if (latest != null) {
          renderEqBandsAndActions(holder, latest, presetIndex);
        }
        if (controller != null) {
          controller.setEqPreset(presetIndex);
        }
      });
      holder.presetButtons[idx] = button;
      presetGroup.addView(
          button,
          new RadioGroup.LayoutParams(
              ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
    }

    for (int band = 0; band < PsLinkReports.EQ_BAND_COUNT; band++) {
      View row = inflater.inflate(R.layout.item_pslink_eq_band, bandsContainer, false);
      TextView label = row.findViewById(R.id.pslink_eq_band_label);
      SeekBar slider = row.findViewById(R.id.pslink_eq_band_slider);
      TextView value = row.findViewById(R.id.pslink_eq_band_value);
      label.setText(EQ_BAND_LABEL_RES[band]);
      slider.setEnabled(false);
      holder.bandSliders[band] = slider;
      holder.bandValues[band] = value;
      bandsContainer.addView(row);
    }

    renameBtn.setOnClickListener(clicked -> showRenameEqPresetDialog(holder.selectedPreset));
    resetBtn.setOnClickListener(clicked -> {
      if (controller != null) {
        controller.resetEqPreset(holder.selectedPreset, null);
      }
    });

    eqHolder = holder;
    updateEqDialog(device);

    AlertDialog created =
        builder
            .setTitle(R.string.pslink_eq_presets)
            .setView(view)
            .setPositiveButton(R.string.pslink_action_close, null)
            .create();
    created.setOnDismissListener(dialog -> {
      if (eqDialog == created) {
        eqDialog = null;
        eqHolder = null;
      }
    });
    eqDialog = created;
    created.show();
  }

  private void updateEqDialog(DeviceSnapshot device) {
    EqDialogHolder holder = eqHolder;
    if (holder == null) {
      return;
    }
    holder.updating = true;
    holder.selectedPreset = device.eqPreset;
    for (int idx = 0; idx < PsLinkReports.EQ_PRESET_COUNT; idx++) {
      holder.presetButtons[idx].setText(
          PsLinkUiUtils.presetDisplayName(this, idx, device.getEqPresetName(idx)));
      holder.presetButtons[idx].setChecked(idx == device.eqPreset);
    }
    holder.updating = false;
    renderEqBandsAndActions(holder, device, device.eqPreset);
  }

  private void renderEqBandsAndActions(
      EqDialogHolder holder, DeviceSnapshot device, int presetIndex) {
    boolean isUserPreset = presetIndex >= PsLinkReports.EQ_USER_PRESET_FIRST;
    holder.userActions.setVisibility(isUserPreset ? View.VISIBLE : View.GONE);
    int[] bands = device.getEqBands(presetIndex);
    for (int band = 0; band < PsLinkReports.EQ_BAND_COUNT; band++) {
      int dbLevel = bands[band];
      holder.bandSliders[band].setProgress(dbLevel + EQ_SLIDER_OFFSET);
      holder.bandValues[band].setText(
          String.format(PsLinkUiUtils.primaryLocale(this), dbLevel > 0 ? "+%d" : "%d", dbLevel));
    }
  }

  private void showRenameEqPresetDialog(int presetIndex) {
    DeviceSnapshot device = getConnectedDevice();
    if (device == null || presetIndex < PsLinkReports.EQ_USER_PRESET_FIRST) {
      return;
    }
    String initial =
        PsLinkUiUtils.presetDisplayName(this, presetIndex, device.getEqPresetName(presetIndex));
    showNameInputDialog(
        R.string.pslink_eq_rename,
        R.string.pslink_edit_eq_preset_name,
        initial,
        true,
        newName -> {
          if (controller == null) {
            return;
          }
          controller.renameEqPreset(
              presetIndex,
              newName,
              success -> {
                if (!success && !isFinishing() && !isDestroyed()) {
                  Toast.makeText(this, R.string.pslink_toast_rename_failed, Toast.LENGTH_SHORT)
                      .show();
                }
              });
        });
  }

  private void showRenameDeviceDialog() {
    DeviceSnapshot device = getConnectedDevice();
    if (device == null) {
      return;
    }
    showNameInputDialog(
        R.string.pslink_edit_device_name_title,
        R.string.pslink_edit_device_name_message,
        device.name,
        false,
        newName -> {
          if (controller == null) {
            return;
          }
          controller.renameDevice(
              newName,
              success -> {
                if (!success && !isFinishing() && !isDestroyed()) {
                  Toast.makeText(this, R.string.pslink_toast_rename_failed, Toast.LENGTH_SHORT)
                      .show();
                }
              });
        });
  }

  private interface NameConsumer {
    void accept(String name);
  }

  private void showNameInputDialog(
      int titleRes, int messageRes, String initialValue, boolean allowEmpty, NameConsumer onSave) {
    AlertDialog.Builder builder = newDialogBuilder();
    Context dialogContext = builder.getContext();
    EditText input = new EditText(dialogContext);
    input.setSingleLine(true);
    input.setMinHeight(PsLinkUiUtils.dpToPx(this, 48f));
    input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
    input.setFilters(new InputFilter[] {new InputFilter.LengthFilter(MAX_NAME_LENGTH)});
    if (!TextUtils.isEmpty(initialValue)) {
      String clipped =
          initialValue.length() > MAX_NAME_LENGTH
              ? initialValue.substring(0, MAX_NAME_LENGTH)
              : initialValue;
      input.setText(clipped);
      input.setSelection(clipped.length());
    }

    // Match SettingsLib settingslib_preference_dialog_edittext.xml horizontal margins (20dp).
    FrameLayout container = new FrameLayout(dialogContext);
    int padHorizontal = PsLinkUiUtils.dpToPx(this, 20f);
    int padTop = PsLinkUiUtils.dpToPx(this, 8f);
    container.setPadding(padHorizontal, padTop, padHorizontal, 0);
    container.addView(
        input,
        new FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

    AlertDialog dialog =
        builder
            .setTitle(titleRes)
            .setMessage(messageRes)
            .setView(container)
            .setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton(R.string.pslink_action_save, null)
            .create();
    dialog.setOnShowListener(shown -> {
      Button saveButton = dialog.getButton(AlertDialog.BUTTON_POSITIVE);
      saveButton.setOnClickListener(clicked -> {
        String trimmed = input.getText().toString().trim();
        if (!allowEmpty && trimmed.isEmpty()) {
          input.setError(getString(R.string.pslink_name_empty_error));
          return;
        }
        dialog.dismiss();
        onSave.accept(trimmed);
      });
    });
    showTrackedDialog(dialog, true);
  }

  private void showResetDeviceDialog() {
    DeviceSnapshot device = getConnectedDevice();
    if (device == null) {
      return;
    }
    String targetName = device.name;
    AlertDialog dialog =
        newDialogBuilder()
            .setTitle(R.string.pslink_reset_device)
            .setMessage(getString(R.string.pslink_reset_device_message, targetName))
            .setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton(
                R.string.pslink_action_reset,
                (dlg, which) -> {
                  if (controller == null) {
                    return;
                  }
                  controller.resetConnectedDevice(success -> {
                    if (!success && !isFinishing() && !isDestroyed()) {
                      Toast.makeText(
                              this,
                              getString(R.string.pslink_toast_reset_failed, targetName),
                              Toast.LENGTH_SHORT)
                          .show();
                    }
                  });
                })
            .create();
    showTrackedDialog(dialog, true);
  }

  private void showClearPairingsDialog() {
    AlertDialog dialog =
        newDialogBuilder()
            .setTitle(R.string.pslink_clear_pairings)
            .setMessage(R.string.pslink_clear_pairings_message)
            .setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton(
                R.string.pslink_action_clear,
                (dlg, which) -> {
                  if (controller == null) {
                    showCantResetDialog();
                    return;
                  }
                  controller.clearAdapterPairings(success -> {
                    if (isFinishing() || isDestroyed()) {
                      return;
                    }
                    if (success) {
                      Toast.makeText(
                              this, R.string.pslink_toast_pairings_cleared, Toast.LENGTH_SHORT)
                          .show();
                    } else {
                      showCantResetDialog();
                    }
                  });
                })
            .create();
    showTrackedDialog(dialog, false);
  }

  private void showCantResetDialog() {
    AlertDialog dialog =
        newDialogBuilder()
            .setTitle(R.string.pslink_cant_reset_title)
            .setMessage(R.string.pslink_cant_reset_message)
            .setPositiveButton(android.R.string.ok, null)
            .create();
    showTrackedDialog(dialog, false);
  }

  private void openPrivacySettings() {
    try {
      startActivity(new Intent(Settings.ACTION_PRIVACY_SETTINGS));
    } catch (Throwable ignored) {
      // Privacy settings may be unavailable before first unlock.
    }
  }

  private void showTrackedDialog(AlertDialog dialog, boolean requiresDevice) {
    dismissDialogSafely(activeDialog);
    activeDialog = dialog;
    activeDialogRequiresDevice = requiresDevice;
    dialog.setOnDismissListener(dismissed -> {
      if (activeDialog == dialog) {
        activeDialog = null;
        activeDialogRequiresDevice = false;
      }
    });
    dialog.show();
  }

  private void dismissDeviceDialogs() {
    dismissEqDialog();
    if (activeDialogRequiresDevice) {
      dismissDialogSafely(activeDialog);
      activeDialog = null;
      activeDialogRequiresDevice = false;
    }
  }

  private void dismissEqDialog() {
    dismissDialogSafely(eqDialog);
    eqDialog = null;
    eqHolder = null;
  }

  private void dismissAdapterUpdateDialog() {
    dismissDialogSafely(adapterUpdateDialog);
    adapterUpdateDialog = null;
    adapterUpdateProgressBar = null;
    adapterUpdateProgressText = null;
  }

  private static void dismissDialogSafely(AlertDialog dialog) {
    if (dialog != null && dialog.isShowing()) {
      try {
        dialog.dismiss();
      } catch (Throwable ignored) {
        // Window already detached.
      }
    }
  }

  private DeviceSnapshot getConnectedDevice() {
    return currentState != null && currentState.status == AdapterStatus.CONNECTED
        ? currentState.connectedDevice
        : null;
  }
}
