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

# Authentication layer. Produces a session object that can mint valid bearer
# tokens for two resources: Microsoft Graph and Azure Resource Manager.
#
# AzureHound's "user auth" is the ROPC password grant, which Azure AD blocks for
# any MFA-enabled user. To support interactive logon WITH MFA this port uses the
# device-code flow (default) and the auth-code/interactive flow (opt-in) via the
# maintained Az.Accounts module; enterprise-app (client secret / certificate),
# refresh-token, and raw-JWT passthrough are also supported.

function ConvertFrom-AzHSecureToken {
    # Az.Accounts 5.x returns Get-AzAccessToken .Token as a SecureString. Accept
    # either a SecureString or a plain string and return plain text.
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [System.Security.SecureString]) {
        return [System.Net.NetworkCredential]::new('', $Value).Password
    }
    return [string]$Value
}

function Get-AzHJwtClaims {
    # Decode (without validating) the payload of a JWT to read claims such as
    # `aud` (audience) and `tid` (tenant id).
    param([Parameter(Mandatory)][string]$Jwt)
    $parts = $Jwt.Split('.')
    if ($parts.Count -lt 2) { throw 'Provided JWT is not in a valid format.' }
    $payload = $parts[1].Replace('-', '+').Replace('_', '/')
    switch ($payload.Length % 4) { 2 { $payload += '==' } 3 { $payload += '=' } }
    $json = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($payload))
    return $json | ConvertFrom-Json
}

function Assert-AzHAzAccountsModule {
    if (-not (Get-Module -ListAvailable -Name Az.Accounts)) {
        throw "The Az.Accounts module is required for this authentication method. Install it with: Install-Module Az.Accounts -Scope CurrentUser"
    }
    Import-Module Az.Accounts -ErrorAction Stop | Out-Null
}

function Connect-AzHSession {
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

        # Enterprise application (service principal) credentials.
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

        # Pre-acquired refresh token (uses the Az PowerShell public client id).
        [Parameter(ParameterSetName = 'RefreshToken', Mandatory)]
        [string]$RefreshToken,

        # Pre-acquired JWT; audience is auto-detected to Graph or ARM.
        [Parameter(ParameterSetName = 'Jwt', Mandatory)]
        [string]$Jwt,

        [ValidateSet('AzureCloud', 'AzureUSGovernment', 'AzureUSGovernmentL5', 'AzureChina')]
        [string]$Environment = 'AzureCloud'
    )

    $env = $script:AzHEnvironments[$Environment]
    $session = [pscustomobject]@{
        TenantId     = $TenantId
        Environment  = $env
        AuthMethod   = $PSCmdlet.ParameterSetName
        UseAz        = $false
        RefreshToken = $null
        Tokens       = @{ Graph = $null; Arm = $null }
    }

    switch ($PSCmdlet.ParameterSetName) {
        'ClientSecret' {
            # Enterprise application via the OAuth2 client-credentials grant. This
            # is a plain token POST (matching AzureHound's GenericAuthStrategy) and
            # needs no Az module; tokens are minted per resource on demand.
            $session | Add-Member -NotePropertyName ClientId -NotePropertyValue $ApplicationId
            $session | Add-Member -NotePropertyName ClientSecret -NotePropertyValue ([System.Net.NetworkCredential]::new('', $ClientSecret).Password)
        }
        { $_ -in 'DeviceCode', 'Interactive', 'Certificate' } {
            Assert-AzHAzAccountsModule
            $connect = @{ Tenant = $TenantId; WarningAction = 'SilentlyContinue' }
            if ($TenantId) { $connect.Tenant = $TenantId } else { $connect.Remove('Tenant') }

            switch ($PSCmdlet.ParameterSetName) {
                'DeviceCode'   { $connect.UseDeviceAuthentication = $true }
                'Interactive'  { } # default Connect-AzAccount opens the browser auth-code flow
                'Certificate' {
                    $connect.ServicePrincipal = $true
                    $connect.ApplicationId = $ApplicationId
                    if ($CertificateThumbprint) { $connect.CertificateThumbprint = $CertificateThumbprint }
                    elseif ($CertificatePath) {
                        $connect.CertificatePath = $CertificatePath
                        if ($CertificatePassword) { $connect.CertificatePassword = $CertificatePassword }
                    }
                    else { throw 'Certificate auth requires -CertificateThumbprint or -CertificatePath.' }
                }
            }
            $ctx = Connect-AzAccount @connect -ErrorAction Stop
            $session.UseAz = $true
            if (-not $session.TenantId) { $session.TenantId = (Get-AzContext).Tenant.Id }
        }
        'RefreshToken' {
            $session.RefreshToken = $RefreshToken
        }
        'Jwt' {
            $claims = Get-AzHJwtClaims -Jwt $Jwt
            $session.TenantId = $claims.tid
            $aud = ($claims.aud -replace '/+$', '')
            $expires = [DateTimeOffset]::FromUnixTimeSeconds([int64]$claims.exp).UtcDateTime
            $entry = @{ Token = $Jwt; Expires = $expires }
            if ($aud -eq ($env.MicrosoftGraphUrl -replace '/+$', '') -or $aud -like '*graph*') {
                $session.Tokens.Graph = $entry
            }
            elseif ($aud -eq ($env.ResourceManagerUrl -replace '/+$', '') -or $aud -like '*management*') {
                $session.Tokens.Arm = $entry
            }
            else {
                Write-Warning "Could not match JWT audience '$aud' to Graph or ARM; defaulting to Graph."
                $session.Tokens.Graph = $entry
            }
        }
    }

    return $session
}

function Request-AzHTokenViaRefresh {
    # Exchange a refresh token for a resource-scoped access token (no Az module).
    param(
        [Parameter(Mandatory)]$Session,
        [Parameter(Mandatory)][string]$Resource  # full resource URL
    )
    $tenant = if ($Session.TenantId) { $Session.TenantId } else { 'organizations' }
    $endpoint = "$($Session.Environment.Authority)/$tenant/oauth2/v2.0/token"
    $body = @{
        client_id     = $script:AzHAzurePowerShellClientId
        grant_type    = 'refresh_token'
        refresh_token = $Session.RefreshToken
        scope         = "$Resource/.default"
    }
    $resp = Invoke-RestMethod -Method Post -Uri $endpoint -Body $body -ContentType 'application/x-www-form-urlencoded' -ErrorAction Stop
    # Roll the refresh token forward if the IdP issued a new one.
    if ($resp.refresh_token) { $Session.RefreshToken = $resp.refresh_token }
    return @{
        Token   = $resp.access_token
        Expires = (Get-Date).ToUniversalTime().AddSeconds([int]$resp.expires_in)
    }
}

function Request-AzHTokenViaClientSecret {
    # OAuth2 client-credentials grant for an enterprise application (no Az module).
    param(
        [Parameter(Mandatory)]$Session,
        [Parameter(Mandatory)][string]$Resource  # full resource URL
    )
    $endpoint = "$($Session.Environment.Authority)/$($Session.TenantId)/oauth2/v2.0/token"
    $body = @{
        client_id     = $Session.ClientId
        client_secret = $Session.ClientSecret
        grant_type    = 'client_credentials'
        scope         = "$Resource/.default"
    }
    $resp = Invoke-RestMethod -Method Post -Uri $endpoint -Body $body -ContentType 'application/x-www-form-urlencoded' -ErrorAction Stop
    return @{
        Token   = $resp.access_token
        Expires = (Get-Date).ToUniversalTime().AddSeconds([int]$resp.expires_in)
    }
}

function Get-AzHToken {
    # Return a valid bearer token string for the requested resource, acquiring or
    # refreshing as needed. $Resource is 'Graph' or 'Arm'.
    param(
        [Parameter(Mandatory)]$Session,
        [Parameter(Mandatory)][ValidateSet('Graph', 'Arm')][string]$Resource
    )
    $resourceUrl = if ($Resource -eq 'Graph') { $Session.Environment.MicrosoftGraphUrl } else { $Session.Environment.ResourceManagerUrl }
    $cached = $Session.Tokens[$Resource]
    $skew = (Get-Date).ToUniversalTime().AddSeconds(60)
    if ($cached -and $cached.Expires -gt $skew) { return $cached.Token }

    switch ($Session.AuthMethod) {
        'Jwt' {
            if (-not $cached) { throw "No JWT available for the $Resource API. Provide a token whose audience targets $resourceUrl." }
            if ($cached.Expires -le $skew) { Write-Warning "The provided $Resource JWT has expired and cannot be refreshed." }
            return $cached.Token
        }
        'RefreshToken' {
            $entry = Request-AzHTokenViaRefresh -Session $Session -Resource $resourceUrl
        }
        'ClientSecret' {
            $entry = Request-AzHTokenViaClientSecret -Session $Session -Resource $resourceUrl
        }
        default {
            # Az.Accounts-backed flows: Az manages refresh internally.
            $raw = Get-AzAccessToken -ResourceUrl $resourceUrl -AsSecureString -WarningAction SilentlyContinue -ErrorAction Stop
            $entry = @{
                Token   = ConvertFrom-AzHSecureToken $raw.Token
                Expires = ([DateTimeOffset]$raw.ExpiresOn).UtcDateTime
            }
        }
    }
    $Session.Tokens[$Resource] = $entry
    return $entry.Token
}
