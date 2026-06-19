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

# REST engine. Two entry points -- Invoke-AzHGraph and Invoke-AzHArm -- handle
# query construction, bearer auth, throttling/retry, and result paging, then
# stream the raw `value[]` items to the pipeline.

function ConvertTo-AzHQueryString {
    param([hashtable]$Query)
    if (-not $Query -or $Query.Count -eq 0) { return '' }
    $pairs = foreach ($k in $Query.Keys) {
        $v = $Query[$k]
        if ($null -eq $v -or $v -eq '') { continue }
        '{0}={1}' -f $k, [uri]::EscapeDataString([string]$v)
    }
    if (-not $pairs) { return '' }
    return '?' + ($pairs -join '&')
}

function Invoke-AzHRequest {
    # Single HTTP GET with bearer auth and throttle/5xx retry. Returns the parsed
    # JSON body. $Resource selects which token ('Graph' or 'Arm') to attach.
    param(
        [Parameter(Mandatory)]$Session,
        [Parameter(Mandatory)][ValidateSet('Graph', 'Arm')][string]$Resource,
        [Parameter(Mandatory)][string]$Uri,
        [hashtable]$Headers,
        [int]$MaxRetries = 5
    )

    $attempt = 0
    while ($true) {
        $attempt++
        $token = Get-AzHToken -Session $Session -Resource $Resource
        $requestHeaders = @{
            Authorization = "Bearer $token"
            Accept        = 'application/json'
            'User-Agent'  = $script:AzHUserAgent
        }
        if ($Headers) { foreach ($h in $Headers.Keys) { $requestHeaders[$h] = $Headers[$h] } }

        try {
            return Invoke-RestMethod -Method Get -Uri $Uri -Headers $requestHeaders -ErrorAction Stop
        }
        catch {
            $status = $null
            try { $status = [int]$_.Exception.Response.StatusCode } catch { }

            # Retry on throttling (429) and transient server errors (5xx).
            if (($status -eq 429 -or ($status -ge 500 -and $status -lt 600)) -and $attempt -le $MaxRetries) {
                $delay = $null
                try {
                    $ra = $_.Exception.Response.Headers.RetryAfter
                    if ($ra) {
                        if ($ra.Delta)             { $delay = [int]$ra.Delta.TotalSeconds }
                        elseif ($ra.Date)          { $delay = [int]([DateTimeOffset]$ra.Date - [DateTimeOffset]::UtcNow).TotalSeconds }
                    }
                } catch { }
                if (-not $delay -or $delay -lt 1) { $delay = [Math]::Min(60, [Math]::Pow(2, $attempt)) }
                Write-Verbose "HTTP $status from $Uri; retry $attempt/$MaxRetries after ${delay}s"
                Start-Sleep -Seconds $delay
                continue
            }
            throw
        }
    }
}

function Invoke-AzHGraph {
    # List a Microsoft Graph collection, following @odata.nextLink. Emits each
    # element of `value[]`.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Session,
        [Parameter(Mandatory)][string]$Path,                 # e.g. /users
        [string]$Version = $script:AzHGraphApiVersion,        # v1.0 or beta
        [string[]]$Select,
        [string]$Filter,
        [string]$Expand,
        [int]$Top,
        [switch]$ConsistencyLevelEventual
    )

    $query = @{}
    if ($Select)         { $query['$select'] = ($Select -join ',') }
    if ($Filter)         { $query['$filter'] = $Filter }
    if ($Expand)         { $query['$expand'] = $Expand }
    if ($Top -gt 0)      { $query['$top']    = $Top }

    $base = $Session.Environment.MicrosoftGraphUrl.TrimEnd('/')
    $uri = "$base/$Version$Path" + (ConvertTo-AzHQueryString $query)

    $headers = @{}
    if ($ConsistencyLevelEventual) { $headers['ConsistencyLevel'] = 'eventual' }

    while ($uri) {
        $resp = Invoke-AzHRequest -Session $Session -Resource Graph -Uri $uri -Headers $headers
        if ($null -ne $resp.value) { foreach ($item in $resp.value) { $item } }
        elseif ($resp -and -not ($resp.PSObject.Properties.Name -contains 'value')) { $resp }
        $uri = $resp.'@odata.nextLink'
    }
}

function Invoke-AzHArm {
    # List an Azure Resource Manager collection, following nextLink. Emits each
    # element of `value[]`. $Path is an absolute ARM path (begins with /).
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Session,
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$ApiVersion,
        [string]$Filter,
        [int]$Top,
        [hashtable]$ExtraQuery
    )

    $query = @{ 'api-version' = $ApiVersion }
    if ($Filter)    { $query['$filter'] = $Filter }
    if ($Top -gt 0) { $query['$top']    = $Top }
    if ($ExtraQuery) { foreach ($k in $ExtraQuery.Keys) { $query[$k] = $ExtraQuery[$k] } }

    $base = $Session.Environment.ResourceManagerUrl.TrimEnd('/')
    $uri = "$base$Path" + (ConvertTo-AzHQueryString $query)

    while ($uri) {
        $resp = Invoke-AzHRequest -Session $Session -Resource Arm -Uri $uri
        if ($null -ne $resp.value) { foreach ($item in $resp.value) { $item } }
        elseif ($resp -and -not ($resp.PSObject.Properties.Name -contains 'value')) { $resp }
        $uri = $resp.nextLink
    }
}
