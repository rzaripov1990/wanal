#!/usr/bin/env bash
# Сборка "wanal.app" (универсальный бинарник arm64 + amd64) — только на macOS: нужен cgo/CoreWLAN.
# Использование: build/build-macos.sh [версия]
set -euo pipefail

if [[ "$(uname)" != "Darwin" ]]; then
  echo "Сборка .app возможна только на macOS (cgo + CoreWLAN)." >&2
  exit 1
fi

cd "$(dirname "$0")/.."
VERSION="${1:-$(git describe --tags --always --dirty 2>/dev/null || echo 0.0.0-dev)}"
APP="dist/macos/wanal.app"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

export CGO_ENABLED=1 MACOSX_DEPLOYMENT_TARGET=13.0
for arch in arm64 amd64; do
  GOOS=darwin GOARCH="$arch" \
  CGO_CFLAGS="-arch $([[ $arch == amd64 ]] && echo x86_64 || echo arm64) -mmacosx-version-min=13.0" \
  CGO_LDFLAGS="-arch $([[ $arch == amd64 ]] && echo x86_64 || echo arm64) -mmacosx-version-min=13.0" \
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" \
    -o "$TMP/wanal-$arch" ./cmd/wanal
done
lipo -create -output "$TMP/wanal" "$TMP/wanal-arm64" "$TMP/wanal-amd64"

# Иконка: PNG → .iconset → .icns
go run ./build/genicon -out "$TMP/png" -iconset "$TMP/AppIcon.iconset"
iconutil -c icns "$TMP/AppIcon.iconset" -o "$TMP/AppIcon.icns"

rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$TMP/wanal" "$APP/Contents/MacOS/wanal"
cp "$TMP/AppIcon.icns" "$APP/Contents/Resources/AppIcon.icns"
# CFBundleVersion должен быть числовым; для dev-сборок подставляем 0.0.0.
PLIST_VERSION="${VERSION#v}"
[[ "$PLIST_VERSION" =~ ^[0-9]+(\.[0-9]+)*$ ]] || PLIST_VERSION="0.0.0"
sed "s/@VERSION@/${PLIST_VERSION}/g" build/Info.plist > "$APP/Contents/Info.plist"

# Ad-hoc подпись: без неё macOS не запомнит разрешение на геолокацию для бандла.
codesign --force --deep -s - "$APP"
codesign --verify --verbose "$APP"
lipo -info "$APP/Contents/MacOS/wanal"
echo "готово: $APP"
echo "Первый запуск: ПКМ → Открыть (приложение не нотаризовано)."
