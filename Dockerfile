# Reproducible Debian Trixie build container for Q-HEN.
FROM debian:trixie-slim AS builder

ARG ANDROID_CLI_URL=https://dl.google.com/android/cli/latest/linux_x86_64/android
ARG ANDROID_NDK_PKG=ndk;26.3.11579264

ENV DEBIAN_FRONTEND=noninteractive \
    ANDROID_HOME=/opt/android-sdk \
    RUSTUP_HOME=/opt/rustup \
    CARGO_HOME=/opt/cargo
ENV PATH=/opt/cargo/bin:${ANDROID_HOME}/tools:${ANDROID_HOME}/tools/bin:${ANDROID_HOME}/platform-tools:${PATH}

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates build-essential git curl unzip xz-utils python3 \
        clang llvm lld make e2fsprogs util-linux default-jdk-headless adb \
    && rm -rf /var/lib/apt/lists/*

RUN curl -fsSL "${ANDROID_CLI_URL}" -o /usr/local/bin/android \
    && chmod +x /usr/local/bin/android \
    && android --no-metrics sdk install \
        "build-tools;34.0.0" "platforms;android-34" "${ANDROID_NDK_PKG}" \
    && rm -rf "${ANDROID_HOME}/.temp"

RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y \
        --no-modify-path --default-toolchain stable --profile minimal \
    && rustup component add rustfmt \
    && rustup target add aarch64-linux-android aarch64-unknown-linux-musl \
    && rm -rf "${RUSTUP_HOME}/downloads" "${RUSTUP_HOME}/tmp"

WORKDIR /workspace

# Install any optional packages declared by present mk/platform/*.mk hooks
# before copying the rest of the tree so this layer stays cached across edits.
COPY Makefile ./
COPY mk/ mk/
RUN extra_pkgs="$(make -s print-apt-packages)" \
    && if [ -n "${extra_pkgs}" ]; then \
        apt-get update \
        && apt-get install -y --no-install-recommends ${extra_pkgs} \
        && rm -rf /var/lib/apt/lists/*; \
    fi

COPY . .

# Empty by default so exported host binaries stay portable instead of using
# -C target-cpu=native from host/qhen_ota_build/Makefile.
ARG HOST_RUSTFLAGS=

# Run make clean after copying so any host-built artifacts not matched by
# .dockerignore are discarded and rebuilt cleanly inside the container.
RUN cargo fetch --locked \
    && make clean \
    && make -j"$(nproc)" HOST_RUSTFLAGS="${HOST_RUSTFLAGS}" \
    && make export EXPORT_DIR=/out

FROM scratch AS export
COPY --from=builder /out/ /

FROM builder
CMD ["/bin/bash"]
