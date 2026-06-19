# Copyright (C) 2026 PSAzureHound contributors
#
# This file is part of PSAzureHound, a PowerShell port of AzureHound.
#
# PSAzureHound is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# PSAzureHound is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

function Invoke-PSAzureHound {
    <#
    .SYNOPSIS
        Collect Azure / Entra ID data and write a BloodHound Community Edition
        ingest file (the equivalent of `azurehound list`).

    .DESCRIPTION
        PowerShell port of AzureHound. Authenticates to Microsoft Graph and Azure
        Resource Manager, collects every supported object type, and writes the
        result as a BloodHound CE JSON file:

            { "data": [ {"kind":"AZUser","data":{...}}, ... ],
              "meta": { "type":"azure", "version":5, "count":N } }

        Interactive user logon supports MFA via the device-code flow (default) or
        the browser auth-code flow (-Interactive). Enterprise applications can use
        a client secret or certificate. Refresh-token and raw-JWT passthrough are
        also supported.

    .EXAMPLE
        Invoke-PSAzureHound -TenantId contoso.onmicrosoft.com -OutFile contoso.json
        # Device-code logon (MFA-capable), then collect everything.

    .EXAMPLE
        Invoke-PSAzureHound -TenantId <guid> -ApplicationId <appId> -ClientSecret (Read-Host -AsSecureString) -OutFile contoso.json
        # Enterprise application (client secret).
    #>
    [CmdletBinding(DefaultParameterSetName = 'DeviceCode')]
    param(
        [Parameter(ParameterSetName = 'DeviceCode')]
        [Parameter(ParameterSetName = 'Interactive')]
        [Parameter(ParameterSetName = 'ClientSecret', Mandatory)]
        [Parameter(ParameterSetName = 'Certificate', Mandatory)]
        [Parameter(ParameterSetName = 'RefreshToken', Mandatory)]
        [string]$TenantId,

        [Parameter(ParameterSetName = 'DeviceCode')]
        [switch]$DeviceCode,

        [Parameter(ParameterSetName = 'Interactive', Mandatory)]
        [switch]$Interactive,

        [Parameter(ParameterSetName = 'ClientSecret', Mandatory)]
        [Parameter(ParameterSetName = 'Certificate', Mandatory)]
        [string]$ApplicationId,

        [Parameter(ParameterSetName = 'ClientSecret', Mandatory)]
        [securestring]$ClientSecret,

        [Parameter(ParameterSetName = 'Certificate')]
        [string]$CertificateThumbprint,

        [Parameter(ParameterSetName = 'Certificate')]
        [string]$CertificatePath,

        [Parameter(ParameterSetName = 'Certificate')]
        [securestring]$CertificatePassword,

        [Parameter(ParameterSetName = 'RefreshToken', Mandatory)]
        [string]$RefreshToken,

        [Parameter(ParameterSetName = 'Jwt', Mandatory)]
        [string]$Jwt,

        [ValidateSet('AzureCloud', 'AzureUSGovernment', 'AzureUSGovernmentL5', 'AzureChina')]
        [string]$Environment = 'AzureCloud',

        # Output JSON file. Defaults to .\azurehound.json in the current directory.
        [string]$OutFile = (Join-Path (Get-Location) 'azurehound.json'),

        # Optionally restrict collection to specific kinds (e.g. AZUser, AZGroup).
        [string[]]$IncludeKinds
    )

    # Build the auth session by forwarding only the relevant parameters.
    $connectArgs = @{ Environment = $Environment }
    switch ($PSCmdlet.ParameterSetName) {
        'DeviceCode'   { $connectArgs.DeviceCode = $true;  if ($TenantId) { $connectArgs.TenantId = $TenantId } }
        'Interactive'  { $connectArgs.Interactive = $true; if ($TenantId) { $connectArgs.TenantId = $TenantId } }
        'ClientSecret' { $connectArgs.TenantId = $TenantId; $connectArgs.ApplicationId = $ApplicationId; $connectArgs.ClientSecret = $ClientSecret }
        'Certificate'  {
            $connectArgs.TenantId = $TenantId; $connectArgs.ApplicationId = $ApplicationId
            if ($CertificateThumbprint) { $connectArgs.CertificateThumbprint = $CertificateThumbprint }
            if ($CertificatePath) { $connectArgs.CertificatePath = $CertificatePath }
            if ($CertificatePassword) { $connectArgs.CertificatePassword = $CertificatePassword }
        }
        'RefreshToken' { $connectArgs.TenantId = $TenantId; $connectArgs.RefreshToken = $RefreshToken }
        'Jwt'          { $connectArgs.Jwt = $Jwt }
    }

    Write-Host 'Authenticating...'
    $session = Connect-AzHSession @connectArgs

    # Open the output file and stream the BloodHound CE envelope, matching
    # AzureHound's sinks/file.go byte layout. Writer state lives at module scope
    # so the emit callback mutates it reliably regardless of call-site scope.
    $resolvedPath = [System.IO.Path]::GetFullPath($OutFile)
    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
    $script:AzHWriter = [System.IO.StreamWriter]::new($resolvedPath, $false, $utf8NoBom)
    $script:AzHEmitCount = 0
    $script:AzHWriteFirst = $true
    $count = 0
    try {
        $script:AzHWriter.Write("{`n`t`"data`": [`n")

        $emit = {
            param($Kind, $Data)
            $json = ([ordered]@{ kind = $Kind; data = $Data } | ConvertTo-Json -Depth 100 -Compress)
            if ($script:AzHWriteFirst) { $script:AzHWriter.Write("`t`t" + $json); $script:AzHWriteFirst = $false }
            else { $script:AzHWriter.Write(",`n`t`t" + $json) }
            $script:AzHEmitCount++
        }

        Write-Host 'Collecting...'
        Invoke-AzHCollection -Session $session -Emit $emit -IncludeKinds $IncludeKinds

        $count = $script:AzHEmitCount
        $meta = [ordered]@{ type = $script:AzHMetaType; version = $script:AzHMetaVersion; count = $count } | ConvertTo-Json -Compress
        $script:AzHWriter.Write("`n`t],`n`t`"meta`": $meta`n}`n")
    }
    finally {
        $script:AzHWriter.Flush(); $script:AzHWriter.Dispose()
        Remove-Variable -Name AzHWriter, AzHEmitCount, AzHWriteFirst -Scope Script -ErrorAction SilentlyContinue
    }

    Write-Host "Wrote $count objects to $resolvedPath"
    [pscustomobject]@{ OutFile = $resolvedPath; Count = $count; TenantId = $session.TenantId }
}
