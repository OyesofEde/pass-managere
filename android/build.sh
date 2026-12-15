#!/usr/bin/env bash
# Builds PasswordManager.apk using only the local Android SDK (no Gradle).
set -euo pipefail

cd "$(dirname "$0")"

if [ -n "${ANDROID_SDK:-}" ]; then
    SDK="$ANDROID_SDK"
elif [ -n "${ANDROID_HOME:-}" ]; then
    SDK="$ANDROID_HOME"
elif command -v cygpath >/dev/null 2>&1 && [ -n "${LOCALAPPDATA:-}" ]; then
    SDK="$(cygpath -u "$LOCALAPPDATA")/Android/Sdk"
else
    SDK="$HOME/Android/Sdk"
fi

BT="$(ls -d "$SDK"/build-tools/*/ | sort -V | tail -1)"
BT="${BT%/}"
PLATFORM="$(ls -d "$SDK"/platforms/*/ | sort -V | tail -1)"
PLATFORM="${PLATFORM%/}"
ANDROID_JAR="$PLATFORM/android.jar"

if [ -n "${JAVA_HOME:-}" ]; then
    if command -v cygpath >/dev/null 2>&1; then
        JAVA_DIR="$(cygpath -u "$JAVA_HOME")"
    else
        JAVA_DIR="$JAVA_HOME"
    fi
    JAVAC="$JAVA_DIR/bin/javac"
    JAR="$JAVA_DIR/bin/jar"
    KEYTOOL="$JAVA_DIR/bin/keytool"
elif [ -d "/c/Program Files/Java" ]; then
    JAVA_DIR="$(ls -d /c/Program\ Files/Java/jdk-*/ | sort -V | tail -1)"
    JAVA_DIR="${JAVA_DIR%/}"
    JAVAC="$JAVA_DIR/bin/javac"
    JAR="$JAVA_DIR/bin/jar"
    KEYTOOL="$JAVA_DIR/bin/keytool"
else
    JAVAC=javac
    JAR=jar
    KEYTOOL=keytool
fi

tool() {
    for name in "$1" "$1.exe" "$1.bat"; do
        if [ -f "$BT/$name" ]; then
            echo "$BT/$name"
            return
        fi
    done
    echo "$1"
}

D8="$(tool d8)"
AAPT2="$(tool aapt2)"
ZIPALIGN="$(tool zipalign)"
APKSIGNER="$(tool apksigner)"

BUILD="build"
rm -rf "$BUILD"
mkdir -p "$BUILD/classes" "$BUILD/dex"

echo "== Compiling Java =="
"$JAVAC" -source 11 -target 11 -classpath "$ANDROID_JAR" -d "$BUILD/classes" \
    src/com/oyesofede/passmanagere/MainActivity.java

echo "== Packaging classes.jar =="
(cd "$BUILD/classes" && "$JAR" cf ../classes.jar .)

echo "== Dexing =="
"$D8" --lib "$ANDROID_JAR" --min-api 26 \
    --output "$BUILD/dex" "$BUILD/classes.jar"

echo "== Compiling resources =="
"$AAPT2" compile --dir res -o "$BUILD/res.zip"

echo "== Building APK =="
"$AAPT2" link --manifest AndroidManifest.xml -I "$ANDROID_JAR" \
    --auto-add-overlay -R "$BUILD/res.zip" -o "$BUILD/unsigned.apk"
(cd "$BUILD/dex" && "$JAR" uf ../unsigned.apk classes.dex)

echo "== Aligning =="
"$ZIPALIGN" -f 4 "$BUILD/unsigned.apk" "$BUILD/aligned.apk"

SIGN_KS=debug.keystore
SIGN_ALIAS=androiddebugkey
SIGN_PASS=android

if [ -f release.keystore ]; then
    SIGN_KS=release.keystore
    SIGN_ALIAS=passmanager
    SIGN_PASS=passmanager
fi

if [ ! -f "$SIGN_KS" ]; then
    echo "== Creating $SIGN_KS =="
    if [ "$SIGN_KS" = "release.keystore" ]; then
        DNAME="CN=Password Manager,O=OyesofEde,C=NG"
    else
        DNAME="CN=Android Debug,O=Android,C=US"
    fi
    "$KEYTOOL" -genkeypair -keystore "$SIGN_KS" -alias "$SIGN_ALIAS" \
        -storepass "$SIGN_PASS" -keypass "$SIGN_PASS" -keyalg RSA -keysize 2048 \
        -validity 10000 -dname "$DNAME" >/dev/null
fi

echo "== Signing with $SIGN_KS =="
"$APKSIGNER" sign --ks "$SIGN_KS" --ks-key-alias "$SIGN_ALIAS" \
    --ks-pass pass:"$SIGN_PASS" --key-pass pass:"$SIGN_PASS" \
    --out "$BUILD/PasswordManager.apk" "$BUILD/aligned.apk"

echo
echo "Built: android/build/PasswordManager.apk"
