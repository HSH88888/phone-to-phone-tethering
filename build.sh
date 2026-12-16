#!/bin/sh
# 폰투폰테더링(p2ptether) — 순수 Rust USB-C 인터넷 공유 + 데이터 차단 앱 빌드 (Gradle 없이)
#
#   데이터 차단 앱(Rust-usb-net-oneweb, com.hsh.usbnet)과 **별개 패키지**로 나란히 설치된다.
#
#   sh build.sh              # Rust + Java + APK
#   sh build.sh --no-rust    # 캐시된 .so 재사용
#
# 도구: rustc aarch64-linux-android, Android SDK build-tools 34, JDK 17,
#       NDK sysroot(링커 래퍼). 외부 크레이트는 없다.
set -eu

cd "$(dirname "$0")"
ROOT=$(pwd)

SDK=${ANDROID_SDK_ROOT:-/workspace/toolchain/android-sdk}
BT="$SDK/build-tools/34.0.0"
PLATFORM="$SDK/platforms/android-34/android.jar"
JDK=${JAVA_HOME:-/workspace/toolchain/jdk17}
CARGO_BIN=${CARGO_HOME:-/workspace/.cargo}/bin
NDK_LD="$SDK/ndk/aarch64-linux-android26-clang.sh"

VERSION=2.0.13
VCODE=19
KS=${KS:-$ROOT/p2ptether.jks}
KS_PASS=${KS_PASS:-usbnet2026}
KS_ALIAS=${KS_ALIAS:-usbnet}

export PATH="$CARGO_BIN:$JDK/bin:$PATH"
export CARGO_HOME=${CARGO_HOME:-/workspace/.cargo}
export RUSTUP_HOME=${RUSTUP_HOME:-/workspace/.rustup}
export JAVA_HOME="$JDK"

BUILD=build
DIST=dist
rm -rf "$BUILD"
mkdir -p "$BUILD" "$DIST"

SO=rust/target/aarch64-linux-android/release/libusbnet.so

if [ "${1:-}" != "--no-rust" ]; then
    echo "==> 1/5 Rust 코어 (arm64-v8a, 외부 크레이트 0개)"
    (
        cd rust
        CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$NDK_LD" \
            cargo build --release --offline --target aarch64-linux-android -p usbnet-core
    )
else
    [ -f "$SO" ] || { echo "!! 캐시된 .so 없음"; exit 1; }
fi
ls -l "$SO"

echo "==> 2/5 리소스 + 매니페스트 (aapt2)"
mkdir -p "$BUILD/res" "$BUILD/classes" "$BUILD/dex"
"$BT/aapt2" compile --dir app/res -o "$BUILD/res/resources.zip"
"$BT/aapt2" link \
    -o "$BUILD/base.apk" \
    -I "$PLATFORM" \
    --manifest app/manifest.xml \
    -R "$BUILD/res/resources.zip" \
    --java "$BUILD/gen" \
    --min-sdk-version 26 \
    --target-sdk-version 34 \
    --version-code "$VCODE" \
    --version-name "$VERSION" \
    --auto-add-overlay

echo "==> 3/5 Java (javac -Xlint:all)"
"$JDK/bin/javac" -Xlint:all -Werror -source 8 -target 8 \
    -bootclasspath "$PLATFORM:$BT/core-lambda-stubs.jar" -classpath "$PLATFORM" \
    -d "$BUILD/classes" \
    app/java/com/hsh/p2ptether/*.java 2>"$BUILD/javac.log" || {
        echo "!! javac 실패"; cat "$BUILD/javac.log"; exit 1; }
grep -v '^Note:' "$BUILD/javac.log" | grep -v 'bootstrap class path' || true

echo "==> 4/5 dex + 패키징"
find "$BUILD/classes" -name '*.class' > "$BUILD/classes.txt"
"$BT/d8" --release --min-api 26 --lib "$PLATFORM" --output "$BUILD/dex" @"$BUILD/classes.txt"

python3 tools/pack_apk.py "$BUILD/base.apk" "$BUILD/dex/classes.dex" "$SO" "$BUILD/packed.apk"
"$BT/zipalign" -f -p 4 "$BUILD/packed.apk" "$BUILD/aligned.apk"

echo "==> 5/5 서명 (새 릴리스 키)"
if [ ! -f "$KS" ]; then
    "$JDK/bin/keytool" -genkeypair -v \
        -keystore "$KS" -storetype JKS \
        -alias "$KS_ALIAS" -keyalg RSA -keysize 2048 -validity 10950 \
        -storepass "$KS_PASS" -keypass "$KS_PASS" \
        -dname "CN=p2ptether, OU=HSH, O=HSH88888, L=Seoul, C=KR" 2>&1 | tail -2
fi
OUT="$DIST/p2ptether-v$VERSION.apk"
"$BT/apksigner" sign \
    --ks "$KS" --ks-pass "pass:$KS_PASS" --key-pass "pass:$KS_PASS" \
    --ks-key-alias "$KS_ALIAS" \
    --min-sdk-version 26 \
    --out "$OUT" "$BUILD/aligned.apk"
"$BT/apksigner" verify --verbose --print-certs "$OUT" | head -12

SZ=$(wc -c < "$OUT")
echo
echo "$(basename "$OUT")  ${SZ} bytes"
