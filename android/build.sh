#!/usr/bin/env bash
# Builds PasswordManager.apk using only the local Android SDK (no Gradle).
set -euo pipefail

cd "$(dirname "$0")"

SDK="${ANDROID_SDK:-$(cygpath -u "$LOCALAPPDATA")/Android/Sdk}"
BT="$(ls -d "$SDK"/build-tools/*/ | sort -V | tail -1)"
BT="${BT%/}"
PLATFORM="$(ls -d "$SDK"/platforms/*/ | sort -V | tail -1)"
PLATFORM="${PLATFORM%/}"
ANDROID_JAR="$PLATFORM/android.jar"

if [ -n "${JAVA_HOME:-}" ]; then
    JAVA_DIR="$(cygpath -u "$JAVA_HOME")"
else
    JAVA_DIR="$(ls -d /c/Program\ Files/Java/jdk-*/ | sort -V | tail -1)"
    JAVA_DIR="${JAVA_DIR%/}"
fi

JAVAC="$JAVA_DIR/bin/javac"
JAR="$JAVA_DIR/bin/jar"
KEYTOOL="$JAVA_DIR/bin/keytool"

BUILD="build"
rm -rf "$BUILD"
mkdir -p "$BUILD/classes" "$BUILD/dex"

echo "== Compiling Java =="
"$JAVAC" -source 11 -target 11 -classpath "$ANDROID_JAR" -d "$BUILD/classes" \
    src/com/oyesofede/passmanagere/MainActivity.java

echo "== Packaging classes.jar =="
(cd "$BUILD/classes" && "$JAR" cf ../classes.jar .)

echo "== Dexing =="
"$BT/d8.bat" --lib "$(cygpath -w "$ANDROID_JAR")" --min-api 26 \
    --output "$BUILD/dex" "$(cygpath -w "$BUILD/classes.jar")"

echo "== Building APK =="
"$BT/aapt2.exe" link --manifest AndroidManifest.xml -I "$ANDROID_JAR" \
    -o "$BUILD/unsigned.apk"
(cd "$BUILD/dex" && "$JAR" uf ../unsigned.apk classes.dex)

echo "== Aligning =="
"$BT/zipalign.exe" -f 4 "$BUILD/unsigned.apk" "$BUILD/aligned.apk"

if [ ! -f debug.keystore ]; then
    echo "== Creating debug keystore =="
    "$KEYTOOL" -genkeypair -keystore debug.keystore -alias androiddebugkey \
        -storepass android -keypass android -keyalg RSA -keysize 2048 \
        -validity 10000 -dname "CN=Android Debug,O=Android,C=US" >/dev/null
fi

echo "== Signing =="
"$BT/apksigner.bat" sign --ks debug.keystore --ks-pass pass:android \
    --key-pass pass:android --out "$BUILD/PasswordManager.apk" "$BUILD/aligned.apk"

echo
echo "Built: android/build/PasswordManager.apk"
