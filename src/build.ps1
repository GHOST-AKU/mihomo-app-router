$ErrorActionPreference = 'Stop'
$srcDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$rootDir = Split-Path -Parent $srcDir
$icoPath = Join-Path $rootDir 'icons\app.ico'
$sysoPath = Join-Path $srcDir 'rsrc_windows_amd64.syso'
$outExe = Join-Path $rootDir 'mihomo-app-router.exe'

Push-Location $srcDir
try {
    $env:CGO_ENABLED = '0'
    if (Test-Path $icoPath) {
        go run ./cmd/icosyso -ico $icoPath -out $sysoPath
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }
    go vet ./...
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    go test ./...
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    go build -ldflags '-H=windowsgui -s -w' -o $outExe .
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    Write-Host "Built: $outExe"
} finally {
    Pop-Location
}
