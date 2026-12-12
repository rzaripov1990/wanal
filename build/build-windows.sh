#!/usr/bin/env bash
# Сборка wanal.exe для Windows (amd64 и arm64). Работает на Linux, macOS и в WSL: cgo не нужен.
# Использование: build/build-windows.sh [версия]
set -euo pipefail

cd "$(dirname "$0")/.."
VERSION="${1:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}"
OUT="dist/windows"
mkdir -p "$OUT"

# Иконка и манифест (go-winres) → .syso, который линкуется автоматически.
go run ./build/genicon -out build/winres
go run github.com/tc-hib/go-winres@v0.3.3 make \
  --in build/winres/winres.json --out cmd/wanal/rsrc --arch amd64,arm64

for arch in amd64 arm64; do
  GOOS=windows GOARCH="$arch" CGO_ENABLED=0 go build -trimpath \
    -ldflags "-H windowsgui -s -w -X main.version=${VERSION}" \
    -o "$OUT/wanal-windows-${arch}.exe" ./cmd/wanal
  echo "собрано: $OUT/wanal-windows-${arch}.exe"
done
