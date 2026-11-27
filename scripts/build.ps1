param(
    [string]$Version = "1.0.0"
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$DistDir = Join-Path $RepoRoot "dist"
$StageDir = Join-Path $DistDir "stage\kano_wireguard"

Write-Host "==> Running Go unit tests..." -ForegroundColor Cyan
Push-Location $RepoRoot
try {
    go test -v ./cmd/wg-ufi/...
    if ($LASTEXITCODE -ne 0) { throw "go test failed" }

    Write-Host "==> Cross-compiling static linux/arm64 wg-ufi..." -ForegroundColor Cyan
    New-Item -ItemType Directory -Force -Path $DistDir | Out-Null
    if (Test-Path (Join-Path $DistDir "stage")) {
        Remove-Item -Recurse -Force (Join-Path $DistDir "stage")
    }
    New-Item -ItemType Directory -Force -Path (Join-Path $StageDir "bin") | Out-Null
    New-Item -ItemType Directory -Force -Path (Join-Path $StageDir "conf") | Out-Null

    $env:GOOS = "linux"
    $env:GOARCH = "arm64"
    $env:CGO_ENABLED = "0"
    $OutBin = Join-Path $StageDir "bin\wg-ufi"
    go build -trimpath -ldflags="-s -w" -o $OutBin ./cmd/wg-ufi
    if ($LASTEXITCODE -ne 0) { throw "go build failed" }
    Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED -ErrorAction SilentlyContinue

    # Normalize text files to UTF-8 without BOM and LF endings for Android mksh
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $copyMap = @{
        (Join-Path $RepoRoot "device\service.sh")       = (Join-Path $StageDir "service.sh")
        (Join-Path $RepoRoot "device\settings.conf")    = (Join-Path $StageDir "settings.conf")
        (Join-Path $RepoRoot "device\wg0.conf.example") = (Join-Path $StageDir "conf\wg0.conf.example")
    }
    foreach ($src in $copyMap.Keys) {
        $dst = $copyMap[$src]
        $text = [System.IO.File]::ReadAllText($src, [System.Text.Encoding]::UTF8) -replace "`r`n", "`n"
        [System.IO.File]::WriteAllText($dst, $text, $utf8NoBom)
    }

    $ZipPath = Join-Path $DistDir "kano_wireguard.zip"
    if (Test-Path $ZipPath) { Remove-Item -Force $ZipPath }

    Write-Host "==> Packaging $ZipPath (POSIX forward slashes + Unix modes) ..." -ForegroundColor Cyan
    Add-Type -AssemblyName System.IO.Compression
    $fs = [System.IO.File]::Open($ZipPath, [System.IO.FileMode]::Create)
    $za = New-Object System.IO.Compression.ZipArchive($fs, [System.IO.Compression.ZipArchiveMode]::Create)
    try {
        $stageRoot = (Join-Path $DistDir "stage")
        $files = Get-ChildItem -Path $StageDir -Recurse -File
        foreach ($f in $files) {
            $rel = $f.FullName.Substring($stageRoot.Length + 1).Replace('\', '/')
            $entry = $za.CreateEntry($rel, [System.IO.Compression.CompressionLevel]::Optimal)
            if ($rel -match '(bin/wg-ufi|service\.sh)$') {
                $entry.ExternalAttributes = ([int]0x81ED) -shl 16 # -rwxr-xr-x
            } else {
                $entry.ExternalAttributes = ([int]0x81A4) -shl 16 # -rw-r--r--
            }
            $inStream = [System.IO.File]::OpenRead($f.FullName)
            $outStream = $entry.Open()
            try { $inStream.CopyTo($outStream) } finally { $outStream.Close(); $inStream.Close() }
        }
    } finally {
        $za.Dispose()
        $fs.Dispose()
    }

    $PluginDst = Join-Path $DistDir "WireGuard组网插件.js"
    $pluginText = [System.IO.File]::ReadAllText((Join-Path $RepoRoot "plugin\WireGuard组网插件.js"), [System.Text.Encoding]::UTF8) -replace "`r`n", "`n"
    [System.IO.File]::WriteAllText($PluginDst, $pluginText, $utf8NoBom)

    # Also emit SHA256SUMS.txt
    $hZip = (Get-FileHash $ZipPath -Algorithm SHA256).Hash.ToLower()
    $hJs  = (Get-FileHash $PluginDst -Algorithm SHA256).Hash.ToLower()
    $hBin = (Get-FileHash $OutBin -Algorithm SHA256).Hash.ToLower()
    $sums = @(
        "$hZip  kano_wireguard.zip"
        "$hJs  WireGuard组网插件.js"
        "$hBin  wg-ufi (linux/arm64)"
    ) -join "`n"
    [System.IO.File]::WriteAllText((Join-Path $DistDir "SHA256SUMS.txt"), $sums + "`n", $utf8NoBom)

    Write-Host "==> Build complete!" -ForegroundColor Green
    Get-Item $OutBin, $ZipPath, $PluginDst | Select-Object Name, Length | Format-Table -AutoSize
} finally {
    Pop-Location
}
