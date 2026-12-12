# Сборка wanal.exe на Windows (PowerShell). cgo не нужен.
# Использование: powershell -ExecutionPolicy Bypass -File build\build-windows.ps1 [-Version 1.0.0]
param([string]$Version = "dev")
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
New-Item -ItemType Directory -Force dist\windows | Out-Null

go run ./build/genicon -out build/winres
go run github.com/tc-hib/go-winres@v0.3.3 make --in build/winres/winres.json --out cmd/wanal/rsrc --arch amd64,arm64

foreach ($arch in "amd64", "arm64") {
    $env:GOOS = "windows"; $env:GOARCH = $arch; $env:CGO_ENABLED = "0"
    go build -trimpath -ldflags "-H windowsgui -s -w -X main.version=$Version" `
        -o "dist\windows\wanal-windows-$arch.exe" ./cmd/wanal
    Write-Host "собрано: dist\windows\wanal-windows-$arch.exe"
}
Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED
