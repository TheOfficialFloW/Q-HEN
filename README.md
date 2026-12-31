# Q-HEN: Android 15 for PlayStation Portal

Q-HEN lets you unlock your PlayStation Portal and install an **Android 15 Generic System Image (GSI)**.

![](screenshot.png)

> [!IMPORTANT]
>
> - **Disclaimer:** This is an independent personal project, not affiliated with or endorsed by any company or employer.
> - **Use at your own risk:** This software is provided as-is without warranty, and the authors are not responsible for any damage, data loss, or bricked devices.
> - **Supported models:** Original PlayStation Portal (`CFI-Y1000` / `CFI-Y1001` / `CFI-Y1016`). Newer 128 GB models (`CFI-Y2100` / `CFI-Y2105` / `CFIJ-18100`) are **not** supported.
> - **Requires firmware `7.3.0` (October 8, 2026) or earlier:** The eMudhra MITM vulnerability used for untrusted JavaScript code execution was patched in `7.3.2`, and the ABL bootloader unlock vulnerability ([`07665c08352d`](https://git.codelinaro.org/clo/la/abl/tianocore/edk2/-/commit/07665c08352d0051a627d5b42ae0ad1487f29afc)) was patched in `8.0.0`. Factory-sealed devices typically ship on `5.1.0` (or `1.0.0` on earlier models).

## Specifications

| Component | Details |
| :--- | :--- |
| **SoC** | Qualcomm Snapdragon SG4150P |
| **CPU** | 8-core aarch64 (4× 300 MHz – 1.90 GHz + 4× 300 MHz – 2.40 GHz) |
| **GPU** | Qualcomm Adreno 610 (320 MHz – 1.11 GHz) |
| **RAM** | 4 GB |
| **Storage** | 16 GB eMMC (~6.3 GB usable, up to ~8.8 GB with [extra partition](#extra-storage-partition-sdcardextra)) |
| **Display** | 1920 × 1080, 60 Hz, 500 nits |
| **OS / Kernel** | Android 15 (Linux 5.15.74) |

## Features

- **Bluetooth:** Wireless audio, controllers, keyboards, and mice.
- **DualSense:** Full gamepad input, dual virtual touchpads, rumble, RGB lightbar tile, and mic-mute LED sync.
- **PlayStation Link:** Native PULSE Explore / Elite support.
- **Recovery menu:** Accessible at boot by holding **Volume Up**.

## Prerequisites

A Linux `x86_64` host is required to build and install Q-HEN.

### System Packages (Debian / Ubuntu)

```bash
sudo apt update
sudo apt install -y \
    build-essential git curl unzip xz-utils python3 \
    clang llvm lld make e2fsprogs util-linux default-jdk adb \
    network-manager dnsmasq-base iptables iw
```

Install `mitmproxy` (`12.3+` with `--emudhra`, required by `qhen_serve`):

```bash
curl -fsSL https://downloads.mitmproxy.org/12.3.1/mitmproxy-12.3.1-linux-x86_64.tar.gz \
    | sudo tar -xz -C /usr/bin
```

### Android SDK & NDK

Install Build-Tools `34.0.0`, Platform `android-34`, and NDK `26.3.11579264`, and export `ANDROID_HOME` (if you use a different installed NDK revision, set `ANDROID_NDK_HOME` explicitly):

```bash
export ANDROID_HOME="$HOME/Android/Sdk"
export PATH="$PATH:$ANDROID_HOME/tools:$ANDROID_HOME/tools/bin:$ANDROID_HOME/platform-tools"
echo 'export ANDROID_HOME="$HOME/Android/Sdk"' >> ~/.bashrc
echo 'export PATH="$PATH:$ANDROID_HOME/tools:$ANDROID_HOME/tools/bin:$ANDROID_HOME/platform-tools"' >> ~/.bashrc

curl -fsSL https://dl.google.com/android/cli/latest/linux_x86_64/install.sh | bash
~/.local/bin/android sdk install "build-tools;34.0.0" "platforms;android-34" "ndk;26.3.11579264"
```

### Rust Toolchain (`rustup`)

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
. "$HOME/.cargo/env"
rustup default stable
rustup target add aarch64-linux-android aarch64-unknown-linux-musl
```

## Build

Clone the repository and run all subsequent build and installation commands from inside the `Q-HEN` directory:

```bash
git clone https://github.com/TheOfficialFloW/Q-HEN
cd Q-HEN
```

Fetch Cargo dependencies once and build all host and Android artifacts:

```bash
cargo fetch --locked
make -j"$(nproc)"
```

If `ANDROID_HOME` is in a non-default location:

```bash
ANDROID_HOME=/path/to/android-sdk make -j"$(nproc)"
```

### Docker Alternative

Build everything in Docker and export all artifacts to the repo directory:

```bash
docker build --target export -o . .
```

You still need the host runtime tools (`e2fsprogs`, `util-linux`, `adb`, and for `qhen_serve`: `network-manager`, `dnsmasq-base`, `iptables`, `iw`, `mitmproxy` `12.3+`) to run the exported binaries on your host.

## Installation

> [!IMPORTANT]
> **Never** connect the PlayStation Portal to an unproxied Wi-Fi access point, or else you may accidentally download and install an unsupported firmware. Keep the Portal connected through `qhen_serve` until Android 15 GSI is installed.

### Prepare Exploit

From inside the `Q-HEN` directory, clone the exploit repository:

```bash
git clone https://github.com/milh0usec/psportal-6.0.0-root
```

Stage `build/www_fw73/` from `7_3_0_WIP/` and inject your local `~/.android/adbkey.pub`:

```bash
adb start-server
python3 - <<'EOF'
import pathlib, sys
sys.path.insert(0, "psportal-6.0.0-root/tools")
import build_and_flash as bf
d = bf.stage_fw73_variant(with_apk=False)
key = (pathlib.Path.home() / ".android/adbkey.pub").read_text().strip()
p = d / "root_adb_payload.js"
p.write_text(p.read_text().replace("__ADB_PUB_KEY__", key, 1))
r = d / "root_adb.js"
cmd = 'F=/dev/__properties__/u:object_r:build_prop:s0; O=$(grep -abom1 ro.debuggable $F); [ $O ] && printf 1 | dd of=$F bs=1 seek=$((${O%%:*}-92)) conv=notrunc'
r.write_text(r.read_text().replace('"#!/system/bin/sh",', f'"#!/system/bin/sh", "{cmd}",', 1))
EOF
```

### Connect the PlayStation Portal

`qhen_serve` allows `.pup` updates up to `6.0.0`, blocks anything newer, and serves the staged web assets. Choose **one** of the two connection modes below and keep `qhen_serve` running through both **Update to `6.0.0`** and **Root and Unlock Bootloader**:

#### Variant 1: Wi-Fi AP Mode (Recommended)

Use this if your host has a dedicated AP-capable Wi-Fi adapter (e.g., a USB Wi-Fi dongle) while keeping another interface (such as Ethernet) with a working internet connection:

1. Start `qhen_serve` to create the **`Q-HEN`** access point (`10.42.0.1/24`):

   ```bash
   sudo ./build/host/qhen_serve --web-dir psportal-6.0.0-root/build/www_fw73
   ```

2. On the PlayStation Portal, open **Settings → Network → Set Up Internet Connection** and connect to the **`Q-HEN`** access point.

#### Variant 2: HTTP Proxy Mode (`--proxy`)

Use this if your host does not have an AP-capable Wi-Fi adapter and your host and Portal are on the same LAN:

1. Start `qhen_serve` in standalone proxy mode (listens on port `8080` by default; no `sudo` required):

   ```bash
   ./build/host/qhen_serve --proxy --web-dir psportal-6.0.0-root/build/www_fw73
   ```

   Note the `<HOST_IP>:8080` address printed in the terminal (`[+] Configure HTTP proxy on Portal: <HOST_IP>:8080`).

2. On the PlayStation Portal, open **Settings → Network → Set Up Internet Connection**, select your Wi-Fi network, and choose **Set Up Manually**:
   - Leave **IP Address Settings** on **Automatic** and **DNS Settings** on **Automatic**.
   - Set **Proxy Server** to **Use** and enter `<HOST_IP>` in **Address**.
   - Save and connect to the network.

### Update to `6.0.0`

> [!NOTE]
> **Skip this step** if your PlayStation Portal is already on firmware `6.0.0` through `7.3.0`. Under no circumstances should you perform a manual firmware update.

If your PlayStation Portal is on an older firmware (such as factory `5.1.0` or `1.0.0`), update it safely to `6.0.0` while connected through `qhen_serve`:

1. On the PlayStation Portal, trigger **System Software Update** (or proceed through initial setup).
2. Wait until you see `[*] Fetching info.json: https://dwc.dl.playstation.net/dwc/prod/...` in the `qhen_serve` logs, confirming `qhen_serve` intercepted the update check and served `6.0.0`.
3. If you do not see that log line, **never** click **Download**.
4. Let the update install and reboot.
5. Once on `6.0.0`, stay connected through `qhen_serve` and proceed to the next step.

> [!NOTE]
> If you see `[!] Blocked PUP targeting firmware 8.0.0 (max 6.0.0): ...` in the `qhen_serve` logs, your PlayStation Portal is already on firmware `6.0.0` or newer and no update is needed — proceed directly to **Root**.

### Root

1. Open the Portal's embedded browser:
   - **Initial setup:** proceed to **System Software Update**, then press **View Details**.
   - **Already set up:** open **Settings → Legal Notices → Other Documents** and click any link (or open the PSN sign-in page).

2. Tap **Jailbreak** and wait for `[REPORT] raw.verdict: SHELL_OK` in the `qhen_serve` logs (if the exploit fails, reboot the Portal and try again).

3. Connect over root ADB (`<PORTAL_IP>` is `10.42.0.x` in AP mode or your Portal's LAN IP in `--proxy` mode):

   ```bash
   adb connect <PORTAL_IP>:5555
   adb root
   adb connect <PORTAL_IP>:5555
   ```

### Decrypt 8.0.0 Firmware

Download `PS_Portal_remote_player_8.0.0.pup` on the host, serve it to the Portal over `adb reverse` (since `qhen_serve` blocks `8.0.0` `.pup` downloads), decrypt it on the device, and pull the `.zip` back to your host:

```bash
curl -fLO http://dwc.dl.playstation.net/dwc/prod/M1zrjgm2VFNiAdesQ9RJWXY5ILZkhE0o/package/2026_1116/3443b923502bd29b5ab564c8e9b5e6772120933fd413b3c9bf1e599e8fce03bd/PS_Portal_remote_player_8.0.0.pup

adb push build/android/qhen_pup_decrypt /data/local/tmp/
adb shell chmod 755 /data/local/tmp/qhen_pup_decrypt

adb reverse tcp:8000 tcp:8000
python3 -m http.server 8000 --bind 127.0.0.1 &
HTTP_PID=$!

adb shell '/data/local/tmp/qhen_pup_decrypt -i http://127.0.0.1:8000/PS_Portal_remote_player_8.0.0.pup -o /data/ota_package/PS_Portal_remote_player_8.0.0.zip'

kill "$HTTP_PID"
adb reverse --remove tcp:8000

adb pull /data/ota_package/PS_Portal_remote_player_8.0.0.zip .
adb shell rm -f /data/ota_package/PS_Portal_remote_player_8.0.0.zip
```

> [!IMPORTANT]
> Keep a safe backup of `PS_Portal_remote_player_8.0.0.zip`! You will need it whenever you rebuild or update Q-HEN GSI, or if you ever want to return to stock firmware.

### Unlock Bootloader

Run `qhen_unlock` to unlock the bootloader and install `qhen_init` and patched recovery. The device will reboot three times automatically — **do not power off the device**:

```bash
adb push build/android/qhen_unlock /data/local/tmp/
adb shell chmod 755 /data/local/tmp/qhen_unlock
adb shell /data/local/tmp/qhen_unlock --install
```

Unlocking wipes all device data and settings. Once unlocked, your device will always display `Your device has loaded a different operating system` at boot. That is intended.

### Build Q-HEN Android 15 GSI

Build the Q-HEN Android 15 GSI OTA on the host:

```bash
./build/host/qhen_ota_build --gsi \
    -i PS_Portal_remote_player_8.0.0.zip \
    -o PS_Portal_remote_player_8.0.0_gsi.zip
```

If you are updating an existing Q-HEN GSI installation and want to keep your user data, pass `--no-wipe` (do **not** pass `--no-wipe` when switching from stock firmware to GSI).

### Install Q-HEN Android 15 GSI

Reboot the PlayStation Portal (with USB unplugged) while holding **Volume Up** to enter Android recovery. Once in recovery, connect it to your host over USB, use **Volume Up** / **Volume Down** to navigate and the **Power** button to select **Apply update from ADB**, then sideload the GSI OTA:

```bash
adb sideload PS_Portal_remote_player_8.0.0_gsi.zip
```

Enjoy Android on your PlayStation Portal!

## Updating Q-HEN GSI via `fastbootd`

> [!IMPORTANT]
> This method is only supported when updating an **existing Q-HEN GSI** installation on the same base firmware version (do **not** use it when switching from stock firmware to GSI).

Build only `system.img` and `vbmeta_system.img` with `--images`:

```bash
./build/host/qhen_ota_build --gsi --images \
    -i PS_Portal_remote_player_8.0.0.zip \
    -o gsi_images
```

Connect the PlayStation Portal over USB, reboot into userspace `fastbootd`, and flash the images:

```bash
adb reboot fastboot
fastboot flash system gsi_images/system.img
fastboot flash vbmeta_system gsi_images/vbmeta_system.img
fastboot reboot
```

## Returning to Stock Firmware

To return to stock `8.0.0` PlayStation Portal OS while retaining your bootloader unlock and Q-HEN recovery, build a signed stock OTA with `--stock`:

```bash
./build/host/qhen_ota_build --stock \
    -i PS_Portal_remote_player_8.0.0.zip \
    -o PS_Portal_remote_player_8.0.0_stock.zip
```

Then reboot into Q-HEN recovery (hold **Volume Up** with USB unplugged), connect USB, select **Apply update from ADB**, and sideload it:

```bash
adb sideload PS_Portal_remote_player_8.0.0_stock.zip
```

> [!CAUTION]
> Passing `--unpatched` together with `--stock` builds an unpatched stock OTA. Installing it will **permanently remove the unlock and Q-HEN recovery**, and you will **not be able to return to Q-HEN**.

## Play Protect Certification (GMS)

A GMS GSI on PlayStation Portal is not OEM-certified, so each install must register its own decimal Google Services Framework (GSF) Android ID with Google. The exemption persists across slot reflashes; a factory reset generates a new ID that must be registered again.

1. **Read the device's decimal GSF ID** (over Wi-Fi ADB, reconnect with `adb connect <ip>:5555` if `adb root` or `adb unroot` drops the session):

   ```bash
   adb root
   adb shell 'grep "name=\"android_id\"" /data/user/0/com.google.android.gms/shared_prefs/Checkin.xml'
   ```

2. **Register it** at [https://www.google.com/android/uncertified/](https://www.google.com/android/uncertified/) using the numeric value from step 1.

3. **Apply it immediately** (optional — otherwise wait up to ~24 hours for GMS check-in and its periodic `noncompliant_sync` job to refresh automatically):

   ```bash
   # Trigger a fresh GMS check-in to pull the updated registration status.
   adb shell am broadcast -a android.server.checkin.CHECKIN -p com.google.android.gms
   adb shell am broadcast -a android.provider.Telephony.SECRET_CODE -d android_secret_code://2432546 -p com.google.android.gms
   sleep 5

   # Clear stale pre-registration compliance caches so GMS fetches the new verdict live.
   adb shell '
     for cache_file in /data/user/0/*/cache/gmscompliance.pb; do
       [ -f "$cache_file" ] || continue
       am force-stop "$(echo "$cache_file" | cut -d/ -f5)"
       rm -f "$cache_file"
     done
     am force-stop com.google.android.gms
     rm -f /data/user/0/com.google.android.gms/files/gmscompliance/shared/cache.pb
   '
   adb unroot
   ```

4. **Reopen the Play Store** (other Google apps refresh on their next launch). If it still blocks you, wait a few minutes for propagation and repeat step 3.

## Mesa Turnip Driver

Prebuilt Mesa Turnip Vulkan driver packages for the PlayStation Portal's Adreno 610 GPU — which can improve compatibility and boost performance in emulators that support custom Vulkan drivers — are available at [TheOfficialFloW/mesa](https://github.com/TheOfficialFloW/mesa) ([latest release](https://github.com/TheOfficialFloW/mesa/releases/latest)).

## Reclaiming Storage

Because the original PlayStation Portal only has ~6.3 GB of usable `/data` storage, Google app updates and Play Services can quickly consume over 700 MB. **We do not recommend doing this for normal use** — only run these commands if you really need to reclaim extra space and are comfortable with the compromises below. All commands are safe to run over `adb` without risking a brick (they only remove user-installed packages, clear app data, or revert updated system apps to their factory `/system` versions):

| Target | Approx. Savings | Command | Compromise |
| :--- | :--- | :--- | :--- |
| **Android Data Restore Tool** | ~35 MB | `adb shell pm uninstall com.google.android.apps.restore` | Only needed for initial device-to-device migration (installed automatically by Play Store). Can be reinstalled from Play Store if needed. |
| **Google TTS voice data** | ~19 MB | `adb shell pm clear com.google.android.tts` | Removes downloaded offline speech voices (re-downloads if text-to-speech is used). |
| **Chrome & WebView updates** | ~25+ MB *(if updated)* | `adb shell pm uninstall-system-updates com.android.chrome; adb shell pm uninstall-system-updates com.google.android.webview` | Reverts to the factory Chrome/WebView versions (older web/security fixes). Note: the GSI ships Chrome, WebView, and Trichrome as compressed stubs on `/system` that decompress to ~260 MB in `/data/app` by default, so this only frees space beyond those base stubs. |
| **Google Play Store updates & data** | ~155 MB | `adb shell pm uninstall-system-updates com.android.vending && adb shell pm clear com.android.vending` | Reverts to the factory Play Store version and resets Play Store settings; will self-update again when opened online. |
| **Google Play Services updates & data** | ~575 MB | `adb shell pm uninstall-system-updates com.google.android.gms && adb shell pm clear com.google.android.gms` | Reverts to factory Play Services; resets Google app tokens and some newer apps may prompt to update GMS. Will silently re-update when online. |

> [!NOTE]
> Play Store and Play Services will re-download updates automatically when connected to the internet. Turn off **Auto-update apps** in Play Store settings to keep Chrome/WebView from re-updating, or disable Play Store / Play Services (`adb shell pm disable-user --user 0 <package>`) if you do not need Google services (disabling `com.google.android.gms` breaks Play Store, Google sign-in, FCM push notifications, and apps that depend on GMS).

## Extra Storage Partition (`/sdcard/Extra`)

The PlayStation Portal's `super` partition (`6.0 GiB`) leaves ~2.77 GiB unallocated after installing the Q-HEN Android 15 GSI. You can safely carve out an optional read-write logical partition named `extra` in that unused space (~2.5 GiB while keeping 256 MiB of headroom for future `fastboot flash system` updates), and Q-HEN will automatically mount it at `/sdcard/Extra` (`/data/media/0/Extra`) on every boot.

1. Compute the available 1 MiB-aligned size dynamically via `lpdump`, create `extra` in `fastbootd`, and reboot:

   ```bash
   SIZE=$(adb shell lpdump --json | python3 -c '
   import json, sys
   d = json.load(sys.stdin)
   max_sz = min([int(g["maximum_size"]) for g in d.get("groups", []) if int(g.get("maximum_size", 0)) > 0] or [int(d["super_device"]["total_size"]) - 4*1024*1024])
   used_sz = int(d["super_device"]["used_size"])
   reserve = 256 * 1024 * 1024  # headroom for future fastboot flash system updates
   free = max(0, max_sz - used_sz - reserve)
   print((free // (1024 * 1024)) * (1024 * 1024))
   ')
   echo "Creating extra: $SIZE bytes ($((SIZE / 1024 / 1024)) MiB)"

   adb reboot fastboot
   fastboot create-logical-partition extra "$SIZE"
   fastboot reboot
   ```

2. Once Android boots back up, format `extra` once as `ext4` (with `-m 0` so no space is reserved for root) and mount it immediately (Q-HEN will auto-mount it on all future boots):

   ```bash
   adb root
   adb shell 'mke2fs -t ext4 -m 0 -F /dev/block/mapper/extra && /system/bin/sh /system/etc/qhen.sh mount-extra'
   ```

To remove `extra` later (for example, before a full OTA sideload or to make room for a larger GSI):

```bash
adb reboot fastboot
fastboot delete-logical-partition extra
fastboot reboot
```

> [!NOTE]
> - Flashing `system.img` via `fastbootd` will **not** corrupt `extra` (`fastbootd` grows `system` into the remaining free space or aborts safely if there isn't enough room).
> - Sideloading a **full OTA** (`adb sideload`) replaces the target slot's dynamic partition table and will wipe `extra` — back up `/sdcard/Extra` and delete `extra` before sideloading a full OTA.
> - Unlike `/data`, `extra` is unencrypted, and Android's **Settings → Storage** still reports `/data`'s free space (check `adb shell df -h /data/media/0/Extra` to see `extra`'s usage).

## Important Warnings

There is **no public EDL firehose** for the PlayStation Portal and **no bootloader fastboot** (`ABL` does not support `fastboot flash` or `fastboot boot`). Q-HEN's Android recovery (including userspace `fastbootd` and root `adb`) only works because our patched `init_boot` + `vbmeta` chain intercepts **Volume Up** at boot and loads the patched recovery ramdisk in memory.

Because there is no EDL firehose or bootloader fastboot to recover from a brick, **never** flash or erase bootloader, firmware, AVB, kernel, or vendor partitions (`vbmeta`, `init_boot`, `recovery`, `boot`, `vendor_boot`, `dtbo`, `vendor`, `abl`, `xbl`, `tz`, `super`, `misc`, etc.) over `fastbootd` or `adb`. Overwriting or breaking AVB verification on `vbmeta`, `init_boot`, `recovery`, `boot`, `vendor_boot`, `dtbo`, or `vendor` will permanently lock you out of recovery and brick the device.

Also **never** manually switch A/B slots (e.g. via `fastboot set_active` or `bootctl`): if Q-HEN's patched `init_boot` / recovery is not installed on the other slot, switching to it can lock you out of recovery.

Only the following partitions are safe to flash or erase (when Q-HEN is already installed on the same base firmware version):

- `system` (`system_a`, `system_b`)
- `vbmeta_system` (`vbmeta_system_a`, `vbmeta_system_b`)
- `userdata`
- `cache`

## Credits

Thanks to [sy1ens](https://x.com/sy1ens) and [redmoneydash](https://github.com/Redmoneydash) for qLiteOut.

## Discord

Join our [Discord channel](https://discord.gg/QpqUGymtwa).
