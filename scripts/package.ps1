<#
.SYNOPSIS
Builds clean v6_4each release archives locally and verifies unpacked outputs.

.DESCRIPTION
Compiles the Windows GUI executable (-ldflags="-s -w -H windowsgui"), bundles
wintun.dll + licenses + README.md into dist/v6lan-<Version>-win64.zip, verifies
the unpacked archive contents + SHA-256 + `v6lan.exe probe` JSON output, and
optionally cross-compiles macOS (arm64/amd64) .tar.gz archives. Writes
SHA256SUMS.txt in OutputDir.

.PARAMETER Version
Version label embedded in output archive filenames (default: "dev").

.PARAMETER OutputDir
Destination directory for archives and SHA256SUMS.txt (default: "dist").

.PARAMETER SkipTests
Skip `go vet ./...` and `go test -timeout 300s -count=1 -race ./...`.

.PARAMETER IncludeDarwin
Also cross-compile GOOS=darwin arm64 and amd64 .tar.gz archives using tar.

.PARAMETER StrictProbe
Fail if `v6lan.exe probe` exits non-zero (for example when the machine lacks
a public IPv6 address). By default, valid JSON with `probed_at` passes.
#>
[CmdletBinding()]
param(
    [string]$Version = "dev",
    [string]$OutputDir = "dist",
    [switch]$SkipTests,
    [switch]$IncludeDarwin,
    [switch]$StrictProbe
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot

if ([string]::IsNullOrWhiteSpace($Version) -or
    $Version -notmatch '^[0-9A-Za-z._-]+$' -or
    $Version.Contains("..")) {
    throw "Invalid Version '$Version'. Allowed characters: A-Z, a-z, 0-9, '.', '_', '-' (no '..')."
}

if (-not [IO.Path]::IsPathRooted($OutputDir)) {
    $OutputDir = Join-Path $repoRoot $OutputDir
}

function Assert-RepoFile {
    param([string]$RelPath)
    $full = Join-Path $repoRoot $RelPath
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) {
        throw "Required file missing: $full"
    }
    return $full
}

function Invoke-Go {
    param(
        [string[]]$Arguments,
        [hashtable]$EnvOverrides = @{}
    )
    $saved = @{}
    foreach ($k in $EnvOverrides.Keys) {
        $saved[$k] = [Environment]::GetEnvironmentVariable($k, "Process")
        [Environment]::SetEnvironmentVariable($k, [string]$EnvOverrides[$k], "Process")
    }
    try {
        & go @Arguments
        if ($LASTEXITCODE -ne 0) {
            throw "go $($Arguments -join ' ') failed with exit code $LASTEXITCODE"
        }
    }
    finally {
        foreach ($k in $EnvOverrides.Keys) {
            [Environment]::SetEnvironmentVariable($k, $saved[$k], "Process")
        }
    }
}

$readmePath = Assert-RepoFile "README.md"
$licensePath = Assert-RepoFile "LICENSE"
$wintunDllPath = Assert-RepoFile "drivers\wintun.dll"
$wintunLicPath = Assert-RepoFile "drivers\wintun-LICENSE.txt"
$null = Assert-RepoFile "go.mod"

if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
    throw "Go toolchain ('go') not found in PATH."
}

$null = New-Item -ItemType Directory -Path $OutputDir -Force
$workRoot = Join-Path ([IO.Path]::GetTempPath()) ("v6lan-pkg-" + [guid]::NewGuid().ToString("N"))
$null = New-Item -ItemType Directory -Path $workRoot -Force

Push-Location $repoRoot
try {
    if (-not $SkipTests) {
        Write-Host "==> Running go vet ./..."
        Invoke-Go -Arguments @("vet", "./...")

        Write-Host "==> Running go test -timeout 300s -count=1 -race ./..."
        Invoke-Go -Arguments @("test", "-timeout", "300s", "-count=1", "-race", "./...")
    }

    # --- Windows x64 archive ---
    $winStage = Join-Path $workRoot "stage-win64"
    $winDrivers = Join-Path $winStage "drivers"
    $winVerify = Join-Path $workRoot "verify-win64"
    $null = New-Item -ItemType Directory -Path $winDrivers, $winVerify -Force

    $stagedExe = Join-Path $winStage "v6lan.exe"
    Write-Host "==> Building Windows x64 binary ($Version)..."
    Invoke-Go `
        -Arguments @("build", "-trimpath", "-ldflags=-s -w -H windowsgui", "-o", $stagedExe, "./cmd/v6lan") `
        -EnvOverrides @{ CGO_ENABLED = "0"; GOOS = "windows"; GOARCH = "amd64" }

    Copy-Item -LiteralPath $wintunDllPath -Destination (Join-Path $winDrivers "wintun.dll")
    Copy-Item -LiteralPath $wintunLicPath -Destination (Join-Path $winDrivers "wintun-LICENSE.txt")
    Copy-Item -LiteralPath $readmePath -Destination (Join-Path $winStage "README.md")
    Copy-Item -LiteralPath $licensePath -Destination (Join-Path $winStage "LICENSE")

    $winZipName = "v6lan-$Version-win64.zip"
    $winZipPath = Join-Path $OutputDir $winZipName
    if (Test-Path -LiteralPath $winZipPath) {
        Remove-Item -LiteralPath $winZipPath -Force
    }
    Compress-Archive -Path (Join-Path $winStage "*") -DestinationPath $winZipPath -CompressionLevel Optimal

    Write-Host "==> Verifying unpacked $winZipName..."
    Expand-Archive -LiteralPath $winZipPath -DestinationPath $winVerify -Force
    foreach ($rel in @("v6lan.exe", "drivers\wintun.dll", "drivers\wintun-LICENSE.txt", "README.md", "LICENSE")) {
        $target = Join-Path $winVerify $rel
        if (-not (Test-Path -LiteralPath $target -PathType Leaf)) {
            throw "Unpacked archive missing expected file: $rel"
        }
    }

    foreach ($pair in @(
            @($stagedExe, (Join-Path $winVerify "v6lan.exe")),
            @((Join-Path $winDrivers "wintun.dll"), (Join-Path $winVerify "drivers\wintun.dll"))
        )) {
        $h1 = (Get-FileHash -LiteralPath $pair[0] -Algorithm SHA256).Hash
        $h2 = (Get-FileHash -LiteralPath $pair[1] -Algorithm SHA256).Hash
        if ($h1 -ne $h2) {
            throw "SHA-256 mismatch after unpacking for $($pair[1])"
        }
    }

    # Verify unpacked binary executes cleanly without leaking v6lan_state.json
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = Join-Path $winVerify "v6lan.exe"
    $psi.Arguments = "probe"
    $psi.WorkingDirectory = $winVerify
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true

    $proc = [System.Diagnostics.Process]::Start($psi)
    $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
    $stderrTask = $proc.StandardError.ReadToEndAsync()
    $proc.WaitForExit()
    $probeOut = $stdoutTask.GetAwaiter().GetResult()
    $probeErr = $stderrTask.GetAwaiter().GetResult()

    if ($StrictProbe -and $proc.ExitCode -ne 0) {
        throw "v6lan.exe probe failed (exit $($proc.ExitCode)): $probeErr"
    }

    try {
        $probeJson = $probeOut | ConvertFrom-Json
    }
    catch {
        throw "v6lan.exe probe did not output valid JSON (exit $($proc.ExitCode)). Stdout: '$probeOut' Stderr: '$probeErr'"
    }
    if ([string]::IsNullOrWhiteSpace([string]$probeJson.probed_at)) {
        throw "v6lan.exe probe JSON missing 'probed_at': $probeOut"
    }
    if (Test-Path -LiteralPath (Join-Path $winVerify "v6lan_state.json")) {
        throw "v6lan.exe probe unexpectedly wrote v6lan_state.json"
    }
    Write-Host "    probe verified (exit=$($proc.ExitCode), has_global_v6=$($probeJson.has_global_v6), probed_at=$($probeJson.probed_at))"

    $producedArchives = [System.Collections.Generic.List[string]]::new()
    $producedArchives.Add($winZipPath)

    # --- Optional macOS cross-compile archives ---
    if ($IncludeDarwin) {
        $tarCmd = Get-Command tar.exe -ErrorAction SilentlyContinue
        if (-not $tarCmd) {
            $tarCmd = Get-Command tar -ErrorAction SilentlyContinue
        }
        if (-not $tarCmd) {
            throw "'tar' is required when -IncludeDarwin is set."
        }

        foreach ($arch in @("arm64", "amd64")) {
            $macStage = Join-Path $workRoot "stage-darwin-$arch"
            $macVerify = Join-Path $workRoot "verify-darwin-$arch"
            $null = New-Item -ItemType Directory -Path $macStage, $macVerify -Force

            $stagedBin = Join-Path $macStage "v6lan"
            Write-Host "==> Cross-compiling macOS $arch binary ($Version)..."
            Invoke-Go `
                -Arguments @("build", "-trimpath", "-ldflags=-s -w", "-o", $stagedBin, "./cmd/v6lan") `
                -EnvOverrides @{ CGO_ENABLED = "0"; GOOS = "darwin"; GOARCH = $arch }

            Copy-Item -LiteralPath $readmePath -Destination (Join-Path $macStage "README.md")
            Copy-Item -LiteralPath $licensePath -Destination (Join-Path $macStage "LICENSE")

            $tarName = "v6lan-$Version-darwin-$arch.tar.gz"
            $tarPath = Join-Path $OutputDir $tarName
            if (Test-Path -LiteralPath $tarPath) {
                Remove-Item -LiteralPath $tarPath -Force
            }

            & $tarCmd.Source -C $macStage -czf $tarPath v6lan README.md LICENSE
            if ($LASTEXITCODE -ne 0) {
                throw "tar failed building $tarName (exit $LASTEXITCODE)"
            }

            Write-Host "==> Verifying unpacked $tarName..."
            & $tarCmd.Source -xzf $tarPath -C $macVerify
            if ($LASTEXITCODE -ne 0) {
                throw "tar failed extracting $tarName (exit $LASTEXITCODE)"
            }
            foreach ($req in @("v6lan", "README.md", "LICENSE")) {
                if (-not (Test-Path -LiteralPath (Join-Path $macVerify $req) -PathType Leaf)) {
                    throw "$tarName missing unpacked file: $req"
                }
            }
            $h1 = (Get-FileHash -LiteralPath $stagedBin -Algorithm SHA256).Hash
            $h2 = (Get-FileHash -LiteralPath (Join-Path $macVerify "v6lan") -Algorithm SHA256).Hash
            if ($h1 -ne $h2) {
                throw "SHA-256 mismatch after unpacking $tarName"
            }

            $producedArchives.Add($tarPath)
        }
    }

    # --- Write SHA256SUMS.txt ---
    $sumLines = foreach ($archive in ($producedArchives | Sort-Object)) {
        $hash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
        "$hash  $(Split-Path -Leaf $archive)"
    }
    $sumPath = Join-Path $OutputDir "SHA256SUMS.txt"
    [IO.File]::WriteAllLines($sumPath, [string[]]$sumLines, (New-Object System.Text.UTF8Encoding($false)))

    Write-Host ""
    Write-Host "Packaging complete in $OutputDir`:"
    Get-ChildItem -LiteralPath $OutputDir -File |
        Where-Object { $_.Name -like "v6lan-$Version-*" -or $_.Name -eq "SHA256SUMS.txt" } |
        Select-Object Name, Length, LastWriteTime |
        Format-Table -AutoSize
}
finally {
    Pop-Location
    if (Test-Path -LiteralPath $workRoot) {
        Remove-Item -LiteralPath $workRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
