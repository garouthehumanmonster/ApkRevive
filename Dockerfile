# ==============================================================================
# ApkRevive Containerization
# Base Image: Python 3.12 Slim (Debian Bookworm)
# ==============================================================================
FROM python:3.12-slim

# Prevent interactive prompts during apt installations and keep Python output unbuffered
ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

# Install required system tools:
# - openjdk-17-jre-headless: Required runtime for apksigner, d8, and DEX processing tools
# - wget, unzip: Required for fetching and unpacking external toolchain binaries
# - git: Required for repository and dependency metadata
RUN apt-get update && apt-get install -y --no-install-recommends \
    openjdk-17-jre-headless \
    wget \
    unzip \
    git \
    && rm -rf /var/lib/apt/lists/*

# Set up the working directory inside the container
WORKDIR /app

# Copy repository files into the container
COPY . /app

# Install apkrevive and its dependencies
RUN pip install .

# ==============================================================================
# User Guide: Mounting APKs and Passing Android SDK Build Tools
# ==============================================================================
#
# 1. MOUNTING LOCAL APKS:
#    Mount your local directory containing APK files to /data (or any path) inside
#    the container. For example:
#
#    # Inspect an APK:
#    docker run --rm -v "$(pwd)/apks:/data" apkrevive inspect /data/legacy_app.apk
#
#    # Patch an APK:
#    docker run --rm -v "$(pwd)/apks:/data" apkrevive patch /data/legacy_app.apk -o /data/revived_app.apk
#
#    # Run verification battery on a patched APK:
#    docker run --rm -v "$(pwd)/apks:/data" apkrevive verify /data/revived_app.apk
#
# 2. PASSING HOST ANDROID SDK BUILD-TOOLS:
#    ApkRevive automatically discovers Android SDK binaries (apksigner, aapt2, d8,
#    zipalign) via the ANDROID_HOME environment variable or PATH.
#
#    Option A: Mount host ANDROID_HOME and set the environment variable:
#    docker run --rm \
#      -v "$ANDROID_HOME:/opt/android-sdk:ro" \
#      -e ANDROID_HOME=/opt/android-sdk \
#      -v "$(pwd)/apks:/data" \
#      apkrevive patch /data/legacy_app.apk -o /data/revived_app.apk
#
#    Option B: Mount a specific build-tools version directly and append to PATH:
#    docker run --rm \
#      -v "$ANDROID_HOME/build-tools/34.0.0:/opt/build-tools:ro" \
#      -e PATH="/opt/build-tools:$PATH" \
#      -v "$(pwd)/apks:/data" \
#      apkrevive patch /data/legacy_app.apk -o /data/revived_app.apk
#
# 3. INTERACTIVE CONTAINER SHELL:
#    To start an interactive bash session for debugging:
#    docker run --rm -it -v "$(pwd)/apks:/data" --entrypoint bash apkrevive
# ==============================================================================

# Set the default entrypoint to apkrevive CLI
ENTRYPOINT ["apkrevive"]
