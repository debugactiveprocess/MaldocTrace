# Windows equivalent of web/build.sh.
param([string]$Version = "")
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
$ldflags = "-s -w"
if ($Version) { $ldflags += " -X github.com/debugactiveprocess/MaldocTrace.Version=$Version" }
$env:GOOS = "js"; $env:GOARCH = "wasm"
try { go build -trimpath -ldflags $ldflags -o web/maldoctrace.wasm ./cmd/maldoctrace-wasm } finally { $env:GOOS = ""; $env:GOARCH = "" }
Copy-Item (Join-Path (go env GOROOT) "lib/wasm/wasm_exec.js") web/ -Force
Get-Item web/maldoctrace.wasm | Select-Object Name, Length
