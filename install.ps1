# go-ape Windows installer (inspired by wago).
#
#   irm https://go-ape.jairus.dev/install.ps1 | iex
#   $env:GOAPE_VERSION="v0.2.0"; irm https://go-ape.jairus.dev/install.ps1 | iex
#
# Environment variables:
#   GOAPE_VERSION       Version tag to install (default: latest; e.g. v0.2.0)
#   GOAPE_INSTALL_DIR   Install directory (default: $env:USERPROFILE\.go-ape\bin)
#   GOAPE_NO_PATH       Set to 1 to skip updating User PATH
#   GOAPE_REPO          GitHub repo (default: JairusSW/go-ape)
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

function Get-GoApeArch {
    try {
        $arch = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
        if ($arch -eq "Arm64") { return "arm64" }
        if ($arch -eq "X64")   { return "amd64" }
    } catch {}
    $envs = @($env:PROCESSOR_ARCHITEW6432, $env:PROCESSOR_ARCHITECTURE)
    if ($envs -contains "ARM64") { return "arm64" }
    if ($envs -contains "AMD64") { return "amd64" }
    throw "go-ape: unsupported Windows architecture"
}

function Get-FileSHA256([string]$path) {
    $stream = [IO.File]::OpenRead($path)
    try {
        $sha = [Security.Cryptography.SHA256]::Create()
        try {
            return ([BitConverter]::ToString($sha.ComputeHash($stream))).Replace("-", "").ToLowerInvariant()
        } finally { $sha.Dispose() }
    } finally { $stream.Dispose() }
}

function Verify-Checksum([string]$filePath, [string]$assetName, [string]$sumsPath) {
    if (-not (Test-Path -LiteralPath $sumsPath)) { return }
    $expected = $null
    foreach ($line in (Get-Content -LiteralPath $sumsPath)) {
        $parts = ($line.Trim() -split '\s+')
        if ($parts.Length -ge 2) {
            $name = $parts[1].TrimStart('*')
            if ($name -eq $assetName) {
                $expected = $parts[0].ToLowerInvariant()
                break
            }
        }
    }
    if (-not $expected) { return }
    $actual = Get-FileSHA256 $filePath
    if ($actual -ne $expected) {
        throw "go-ape: checksum verification failed for $assetName (got $actual, want $expected)"
    }
}

$repo       = if ($env:GOAPE_REPO) { $env:GOAPE_REPO } else { "JairusSW/go-ape" }
$apiBase    = if ($env:GOAPE_API_URL) { $env:GOAPE_API_URL.TrimEnd("/") } else { "https://api.github.com/repos/$repo/releases" }
$dlBase     = if ($env:GOAPE_DOWNLOAD_BASE) { $env:GOAPE_DOWNLOAD_BASE.TrimEnd("/") } else { "https://github.com/$repo/releases" }
$version    = if ($env:GOAPE_VERSION) { $env:GOAPE_VERSION } else { "latest" }
$installDir = if ($env:GOAPE_INSTALL_DIR) { $env:GOAPE_INSTALL_DIR } else { Join-Path $env:USERPROFILE ".go-ape\bin" }
$noPath     = $env:GOAPE_NO_PATH -eq "1"

$tmpDir = Join-Path ([IO.Path]::GetTempPath()) ("go-ape-install-{0}" -f [guid]::NewGuid().ToString("N"))

try {
    [void][IO.Directory]::CreateDirectory($tmpDir)
    $arch = Get-GoApeArch

    if ($version -eq "latest") {
        $release = Invoke-RestMethod "$apiBase/latest" -UseBasicParsing
        $tag = [string]$release.tag_name
        if (-not $tag) { throw "go-ape: could not resolve latest release tag" }
    } elseif ($version.StartsWith("v")) {
        $tag = $version
    } else {
        $tag = "v$version"
    }

    $ver = $tag.TrimStart("v")
    Write-Host "go-ape: installing $tag (windows/$arch)..."

    $sumsFile = Join-Path $tmpDir "checksums.txt"
    try {
        Invoke-WebRequest "$dlBase/download/$tag/checksums.txt" -OutFile $sumsFile -UseBasicParsing
    } catch {}

    [void][IO.Directory]::CreateDirectory($installDir)
    $destExe = Join-Path $installDir "go-ape.exe"

    $asset = "go-ape_${ver}_windows_${arch}.zip"
    $zipFile = Join-Path $tmpDir $asset
    $installed = $false

    try {
        Invoke-WebRequest "$dlBase/download/$tag/$asset" -OutFile $zipFile -UseBasicParsing
        Verify-Checksum $zipFile $asset $sumsFile
        $extractDir = Join-Path $tmpDir "extract"
        Expand-Archive -LiteralPath $zipFile -DestinationPath $extractDir -Force
        $bin = Join-Path $extractDir "go-ape.exe"
        if (-not (Test-Path -LiteralPath $bin)) {
            throw "go-ape: archive $asset did not contain go-ape.exe"
        }
        Copy-Item -LiteralPath $bin -Destination $destExe -Force
        $installed = $true
    } catch {
        # Fallback to universal APE binary (go-ape.com)
        $apeFile = Join-Path $tmpDir "go-ape.com"
        try {
            Invoke-WebRequest "$dlBase/download/$tag/go-ape.com" -OutFile $apeFile -UseBasicParsing
            Verify-Checksum $apeFile "go-ape.com" $sumsFile
            Copy-Item -LiteralPath $apeFile -Destination $destExe -Force
            $installed = $true
        } catch {}
    }

    if (-not $installed) {
        $goCmd = Get-Command -Name "go" -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($null -ne $goCmd) {
            Write-Host "go-ape: falling back to go run installer..."
            & $goCmd.Source run "github.com/$repo/cmd/go-ape@$tag" install --dir $installDir
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
            $installed = $true
        } else {
            throw "go-ape: could not download $asset ($tag)"
        }
    }

    if (-not $noPath) {
        $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
        $entries = @()
        if ($userPath) { $entries = $userPath -split ';' | Where-Object { $_ -ne "" } }
        $already = $false
        foreach ($e in $entries) {
            if ($e.TrimEnd('\') -ieq $installDir.TrimEnd('\')) { $already = $true; break }
        }
        if (-not $already) {
            $newUserPath = if ($userPath) { "$installDir;$userPath" } else { $installDir }
            [Environment]::SetEnvironmentVariable("Path", $newUserPath, "User")
            Write-Host "go-ape: added $installDir to User PATH"
        }
        if (-not ($env:Path -split ';' | Where-Object { $_.TrimEnd('\') -ieq $installDir.TrimEnd('\') })) {
            $env:Path = "$installDir;$env:Path"
        }
    }

    $verOut = & $destExe version 2>$null
    if (-not $verOut) { $verOut = "go-ape $tag" }
    Write-Host "go-ape: installed $verOut -> $destExe"
} finally {
    if (Test-Path -LiteralPath $tmpDir) {
        Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
