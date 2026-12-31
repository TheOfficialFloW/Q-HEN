# Building Q-HEN from Source

A Linux `x86_64` host is required to build Q-HEN.

## Prerequisites

### System Packages (Debian / Ubuntu)

```bash
sudo apt update
sudo apt install -y \
    build-essential git curl unzip xz-utils python3 \
    clang llvm lld make e2fsprogs util-linux default-jdk adb \
    network-manager dnsmasq-base iptables iw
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

## Docker Alternative

Build everything in Docker and export all artifacts to the repo directory:

```bash
docker build --target export -o . .
```

You still need the host runtime tools (`e2fsprogs`, `util-linux`, `adb`, and for `qhen_serve`: `network-manager`, `dnsmasq-base`, `iptables`, `iw`, `mitmproxy` `12.3+`) to run the exported binaries on your host.
