# Copyright (C) 2026 PSAzureHound contributors
#
# This file is part of PSAzureHound, a PowerShell port of AzureHound.
# Licensed under the GNU General Public License v3 or later. See LICENSE.

# Dot-source the module's files in dependency order: constants and the collector
# registry first, then the auth/REST layers, the engine, and finally the public
# command surface.

$ErrorActionPreference = 'Stop'

$loadOrder = @(
    'Data/Constants.ps1'
    'Data/Collectors.ps1'
    'Private/Auth/AzHAuth.ps1'
    'Private/Rest/AzHRest.ps1'
    'Private/Collectors/AzHEngine.ps1'
)

foreach ($relative in $loadOrder) {
    . (Join-Path $PSScriptRoot $relative)
}

# Load every public function and export it.
$publicFiles = Get-ChildItem -Path (Join-Path $PSScriptRoot 'Public') -Filter '*.ps1' -File
foreach ($file in $publicFiles) { . $file.FullName }

Export-ModuleMember -Function ($publicFiles.BaseName)
