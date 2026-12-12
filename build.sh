#!/usr/bin/env bash
# Сборка PCRemote с Linux под: Linux, Windows и Android (APK).
#
#   ./build.sh linux      — dist/pcremote-linux-x86_64
#   ./build.sh windows    — dist/pcremote-windows-x86_64.exe
#   ./build.sh apk        — dist/PCRemote.apk
#   ./build.sh all        — всё сразу
#
# Адрес сервера, зашитый в APK, можно поменять:
#   SERVER_URL=http://100.67.92.1:8787 ./build.sh apk
set -euo pipefail
cd "$(dirname "$0")"

SERVER_URL="${SERVER_URL:-http://100.67.92.1:8787}"
OUT="$PWD/dist"
mkdir -p "$OUT"

need() { command -v "$1" >/dev/null 2>&1 || { echo "✘ Не найдено: $1 — $2"; exit 1; }; }

build_linux() {
  need cargo "поставь Rust: https://rustup.rs"
  echo "▶ Linux"
  cargo build --release
  cp target/release/pcremote "$OUT/pcremote-linux-x86_64"
  echo "✔ $OUT/pcremote-linux-x86_64"
}

build_windows() {
  need cargo "поставь Rust: https://rustup.rs"
  need clang "Arch: sudo pacman -S clang lld llvm (Debian: sudo apt install clang lld llvm)"
  echo "▶ Windows (кросс-сборка через cargo-xwin)"
  command -v cargo-xwin >/dev/null 2>&1 || cargo install cargo-xwin --locked
  rustup target add x86_64-pc-windows-msvc
  cargo xwin build --release --target x86_64-pc-windows-msvc
  cp target/x86_64-pc-windows-msvc/release/pcremote.exe "$OUT/pcremote-windows-x86_64.exe"
  echo "✔ $OUT/pcremote-windows-x86_64.exe"
}

build_apk() {
  need node "нужен Node.js 18+"
  need npm  "нужен npm"
  need java "нужен JDK 17 (Arch: sudo pacman -S jdk17-openjdk && sudo archlinux-java set java-17-openjdk)"
  : "${ANDROID_HOME:?✘ Задай ANDROID_HOME — папку Android SDK (platforms;android-34, build-tools;34.0.0)}"
  echo "▶ Android APK → $SERVER_URL"

  rm -rf apk && mkdir -p apk/www && cd apk

  echo '{"name":"pcremote-app","version":"1.0.0","private":true}' > package.json
  npm i --silent @capacitor/core@6 @capacitor/cli@6 @capacitor/android@6

  cat > capacitor.config.json <<EOF
{
  "appId": "com.pcremote.app",
  "appName": "PCRemote",
  "webDir": "www",
  "backgroundColor": "#0b1620",
  "server": { "url": "$SERVER_URL", "cleartext": true, "errorPath": "error.html" }
}
EOF

  # заглушка, если Capacitor не смог открыть сервер (обычно выключен Tailscale)
  echo '<!doctype html><meta charset=utf-8><title>PCRemote</title>' > www/index.html
  cat > www/error.html <<'EOF'
<!doctype html><html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
html,body{height:100%;margin:0;background:#0b1620;color:#e7f1f6;font:16px "Segoe UI",Roboto,sans-serif}
body{display:flex;flex-direction:column;align-items:center;justify-content:center;gap:14px;padding:28px;text-align:center}
p{color:#7d97a8;max-width:300px;margin:0}
button{background:#4cc9f0;color:#04202b;border:0;border-radius:16px;padding:15px 34px;font:inherit;font-weight:700}
</style></head><body>
<h2 style="margin:0">Нет связи с компьютером</h2>
<p>Включи Tailscale на телефоне и убедись, что на ПК запущен pcremote.</p>
<button onclick="history.back()">Повторить</button>
</body></html>
EOF

  npx cap add android
  npx cap sync android

  echo "sdk.dir=$ANDROID_HOME" > android/local.properties
  (cd android && ./gradlew --no-daemon assembleDebug)

  cd ..
  cp apk/android/app/build/outputs/apk/debug/app-debug.apk "$OUT/PCRemote.apk"
  echo "✔ $OUT/PCRemote.apk   (установка: adb install -r dist/PCRemote.apk)"
}

case "${1:-all}" in
  linux)   build_linux ;;
  windows) build_windows ;;
  apk)     build_apk ;;
  all)     build_linux; build_windows; build_apk ;;
  *) echo "Использование: $0 {linux|windows|apk|all}"; exit 1 ;;
esac
