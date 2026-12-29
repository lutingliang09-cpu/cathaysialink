<#
.SYNOPSIS
  Single-source Semantic Versioning (SemVer 2.0.0) sync & check tool for CathaysiaLink.
.EXAMPLE
  .\scripts\bump-version.ps1 -Check
  .\scripts\bump-version.ps1 -Version 2.2.0
  .\scripts\bump-version.ps1 -Part patch
#>
param(
    [string]$Version,
    [ValidateSet("major", "minor", "patch")]
    [string]$Part,
    [switch]$Check
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$VersionFile = Join-Path $RepoRoot "VERSION"

if (-not (Test-Path $VersionFile)) {
    throw "Missing single-source VERSION file at $VersionFile"
}

function Read-Utf8([string]$Path) {
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    return [System.IO.File]::ReadAllText($Path, $utf8NoBom)
}

function Write-Utf8NoBom([string]$Path, [string]$Text) {
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Text, $utf8NoBom)
}

$current = (Read-Utf8 $VersionFile).Trim()
if ($current -notmatch '^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$') {
    throw "Invalid SemVer in VERSION file: '$current'"
}

$target = $current
if ($Version) {
    $clean = $Version.TrimStart('v', 'V').Trim()
    if ($clean -notmatch '^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$') {
        throw "Invalid target SemVer: '$Version'"
    }
    $target = $clean
} elseif ($Part) {
    if ($current -notmatch '^(\d+)\.(\d+)\.(\d+)') {
        throw "Cannot bump non-numeric SemVer '$current'"
    }
    $maj = [int]$Matches[1]; $min = [int]$Matches[2]; $pat = [int]$Matches[3]
    switch ($Part) {
        "major" { $maj++; $min = 0; $pat = 0 }
        "minor" { $min++; $pat = 0 }
        "patch" { $pat++ }
    }
    $target = "$maj.$min.$pat"
}

if ($target -notmatch '^(\d+\.\d+)\.\d+') {
    throw "Failed to extract major.minor from '$target'"
}
$majorMinor = $Matches[1]

$targets = @(
    @{
        Rel = "VERSION"
        CheckRe = "^$([regex]::Escape($target))\r?\n?$"
        Replace = { param($c) "$target`n" }
    },
    @{
        Rel = "Cargo.toml"
        CheckRe = '(?ms)^\[workspace\.package\].*?^version\s*=\s*"' + [regex]::Escape($target) + '"'
        Replace = { param($c) [regex]::Replace($c, '(?ms)(^\[workspace\.package\].*?^version\s*=\s*")[^"]+(")', "`${1}$target`${2}", 1) }
    },
    @{
        Rel = "apps\desktop\package.json"
        CheckRe = '"version"\s*:\s*"' + [regex]::Escape($target) + '"'
        Replace = { param($c) [regex]::Replace($c, '("version"\s*:\s*")[^"]+(")', "`${1}$target`${2}", 1) }
    },
    @{
        Rel = "apps\desktop\src-tauri\Cargo.toml"
        CheckRe = '(?ms)^\[package\].*?^version\s*=\s*"' + [regex]::Escape($target) + '"'
        Replace = { param($c) [regex]::Replace($c, '(?ms)(^\[package\].*?^version\s*=\s*")[^"]+(")', "`${1}$target`${2}", 1) }
    },
    @{
        Rel = "apps\desktop\src-tauri\tauri.conf.json"
        CheckRe = '"version"\s*:\s*"' + [regex]::Escape($target) + '"'
        Replace = { param($c) [regex]::Replace($c, '("version"\s*:\s*")[^"]+(")', "`${1}$target`${2}", 1) }
    },
    @{
        Rel = "apps\desktop\src\App.tsx"
        CheckRe = 'current_version \?\? "' + [regex]::Escape($target) + '"'
        Replace = { param($c) [regex]::Replace($c, '(current_version \?\? ")[^"]+(")', "`${1}$target`${2}") }
    },
    @{
        Rel = "crates\loca-server\src\panel_ui.html"
        CheckRe = '(?s)CYL v' + [regex]::Escape($majorMinor) + '.*CathaysiaLink v' + [regex]::Escape($majorMinor) + '.*placeholder="例如 ' + [regex]::Escape($target) + '"'
        Replace = {
            param($c)
            $x = [regex]::Replace($c, '(CYL v)\d+\.\d+', "`${1}$majorMinor")
            $x = [regex]::Replace($x, '(CathaysiaLink v)\d+\.\d+', "`${1}$majorMinor")
            $x = [regex]::Replace($x, '(placeholder="例如 )\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?(")', "`${1}$target`${3}")
            return $x
        }
    }
)

if ($Check) {
    $errors = @()
    foreach ($t in $targets) {
        $p = Join-Path $RepoRoot $t.Rel
        $content = Read-Utf8 $p
        if ($content -notmatch $t.CheckRe) {
            $errors += "Version mismatch in $($t.Rel) (expected $target / v$majorMinor)"
        }
    }
    if ($errors.Count -gt 0) {
        $errors | ForEach-Object { Write-Error $_ }
        exit 1
    }
    Write-Host "VERSION_SYNC_OK: v$target (all $($targets.Count) files synchronized)"
    exit 0
}

foreach ($t in $targets) {
    $p = Join-Path $RepoRoot $t.Rel
    $content = Read-Utf8 $p
    $updated = & $t.Replace $content
    if ($updated -ne $content) {
        Write-Utf8NoBom $p $updated
        Write-Host "Updated $($t.Rel) -> $target"
    } else {
        Write-Host "Unchanged $($t.Rel) ($target)"
    }
}

Write-Host "BUMP_COMPLETE: v$target"
