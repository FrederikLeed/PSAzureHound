#Requires -Version 7.0
# Copyright (C) 2026 PSAzureHound contributors
#
# This file is part of PSAzureHound, a PowerShell port of AzureHound.
# Licensed under the GNU General Public License v3 or later. See LICENSE.

<#
.SYNOPSIS
    Compare a Go azurehound output file against a PSAzureHound output file.

.DESCRIPTION
    Validates parity: per-kind object counts, kinds present in only one file, and
    (for kinds whose data carries an `id`) the set of object ids, so missing or
    extra objects are caught even when counts happen to match.

.EXAMPLE
    ./Compare-Parity.ps1 -GoFile azurehound.go.json -PsFile psazurehound.json
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$GoFile,
    [Parameter(Mandatory)][string]$PsFile
)

$ErrorActionPreference = 'Stop'
$go = (Get-Content $GoFile -Raw | ConvertFrom-Json)
$ps = (Get-Content $PsFile -Raw | ConvertFrom-Json)

function Group-Counts($data) {
    $h = @{}
    foreach ($w in $data) { $h[$w.kind] = ($h[$w.kind] + 1) }
    $h
}
$goCounts = Group-Counts $go.data
$psCounts = Group-Counts $ps.data

$allKinds = ($goCounts.Keys + $psCounts.Keys | Sort-Object -Unique)
$mismatch = 0

Write-Host ''
Write-Host ('{0,-40} {1,8} {2,8} {3,8}' -f 'Kind', 'Go', 'PS', 'Delta') -ForegroundColor Cyan
Write-Host ('-' * 66)
foreach ($k in $allKinds) {
    $g = [int]$goCounts[$k]; $p = [int]$psCounts[$k]; $d = $p - $g
    $color = if ($d -eq 0) { 'Gray' } else { $mismatch++; 'Yellow' }
    Write-Host ('{0,-40} {1,8} {2,8} {3,8}' -f $k, $g, $p, $d) -ForegroundColor $color
}
Write-Host ('-' * 66)
Write-Host ('{0,-40} {1,8} {2,8} {3,8}' -f 'TOTAL', $go.data.Count, $ps.data.Count, ($ps.data.Count - $go.data.Count))

# Id-set comparison for kinds whose data exposes an `id`.
Write-Host ''
Write-Host 'Per-id differences (kinds whose data has an id):' -ForegroundColor Cyan
$idKinds = $allKinds | Where-Object { $_ -in $goCounts.Keys -and $_ -in $psCounts.Keys }
$anyIdDiff = $false
foreach ($k in $idKinds) {
    $goIds = $go.data | Where-Object kind -eq $k | ForEach-Object { $_.data.id } | Where-Object { $_ } | Sort-Object -Unique
    $psIds = $ps.data | Where-Object kind -eq $k | ForEach-Object { $_.data.id } | Where-Object { $_ } | Sort-Object -Unique
    if (-not $goIds -and -not $psIds) { continue }  # grouped kinds without a top-level id
    $onlyGo = $goIds | Where-Object { $_ -notin $psIds }
    $onlyPs = $psIds | Where-Object { $_ -notin $goIds }
    if ($onlyGo -or $onlyPs) {
        $anyIdDiff = $true
        Write-Host ("  {0}: only-in-Go={1} only-in-PS={2}" -f $k, @($onlyGo).Count, @($onlyPs).Count) -ForegroundColor Yellow
        $onlyGo | Select-Object -First 3 | ForEach-Object { Write-Host "      Go-only: $_" }
        $onlyPs | Select-Object -First 3 | ForEach-Object { Write-Host "      PS-only: $_" }
    }
}
if (-not $anyIdDiff) { Write-Host '  none' -ForegroundColor Green }

Write-Host ''
if ($mismatch -eq 0) { Write-Host 'PARITY: per-kind counts match exactly.' -ForegroundColor Green }
else { Write-Host "PARITY: $mismatch kind(s) differ in count (see above)." -ForegroundColor Yellow }
