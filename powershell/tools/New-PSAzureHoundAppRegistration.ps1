#Requires -Version 7.0
# Copyright (C) 2026 PSAzureHound contributors
#
# This file is part of PSAzureHound, a PowerShell port of AzureHound.
# Licensed under the GNU General Public License v3 or later. See LICENSE.

<#
.SYNOPSIS
    Create (and configure) an Entra app registration for PSAzureHound collection.

.DESCRIPTION
    Self-contained bootstrap: signs you in with the device-code flow (run it as a
    Global Administrator or Privileged Role Administrator + Owner/User Access
    Administrator on the target scope), then:

      1. Creates an app registration + service principal.
      2. Adds the Microsoft Graph application permissions AzureHound needs.
      3. Grants tenant-wide admin consent for them.
      4. Creates a client secret.
      5. Assigns the Azure RBAC "Reader" role to the service principal so it can
         read Azure Resource Manager data (subscriptions, resources, role
         assignments). Defaults to every subscription you can see.

    Requires no PowerShell modules - it talks to Microsoft Graph and Azure
    Resource Manager directly. At the end it prints the TenantId / ClientId /
    Secret and a ready-to-run Invoke-PSAzureHound command.

    Graph permissions:
      - Directory.Read.All        (required - core directory data)
      - AuditLog.Read.All         (-FullPermissions: users' signInActivity)
      - RoleManagement.Read.All   (-FullPermissions: PIM role-management policies)

.EXAMPLE
    ./New-PSAzureHoundAppRegistration.ps1 -TenantId contoso.onmicrosoft.com -FullPermissions

.EXAMPLE
    ./New-PSAzureHoundAppRegistration.ps1 -TenantId <guid> -SubscriptionId <subId> -SecretValidityDays 90
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$TenantId,
    [string]$DisplayName = 'PSAzureHound-Collector',

    # Add AuditLog.Read.All + RoleManagement.Read.All on top of Directory.Read.All.
    [switch]$FullPermissions,

    # RBAC scope. Default: assign Reader on every subscription the signed-in user
    # can enumerate. Provide specific subscription id(s), a management group id, or
    # -SkipRbac to do none (e.g. you will assign Reader at the root MG yourself).
    [string[]]$SubscriptionId,
    [string]$ManagementGroupId,
    [switch]$SkipRbac,

    [int]$SecretValidityDays = 180,

    [ValidateSet('AzureCloud', 'AzureUSGovernment', 'AzureUSGovernmentL5', 'AzureChina')]
    [string]$Environment = 'AzureCloud'
)

$ErrorActionPreference = 'Stop'

# --- environment endpoints --------------------------------------------------
$envs = @{
    AzureCloud          = @{ Authority = 'https://login.microsoftonline.com'; Graph = 'https://graph.microsoft.com'; Arm = 'https://management.azure.com' }
    AzureUSGovernment   = @{ Authority = 'https://login.microsoftonline.us';  Graph = 'https://graph.microsoft.us';  Arm = 'https://management.usgovcloudapi.net' }
    AzureUSGovernmentL5  = @{ Authority = 'https://login.microsoftonline.us'; Graph = 'https://dod-graph.microsoft.us'; Arm = 'https://management.usgovcloudapi.net' }
    AzureChina          = @{ Authority = 'https://login.chinacloudapi.cn';   Graph = 'https://microsoftgraph.chinacloudapi.cn'; Arm = 'https://management.chinacloudapi.cn' }
}
$ep = $envs[$Environment]
$azPsClientId = '1950a258-227b-4e31-a9cf-717495945fc2'
$graphAppId   = '00000003-0000-0000-c000-000000000000'   # Microsoft Graph
$readerRoleId = 'acdd72a7-3385-48ef-bd42-f606fba81ae7'   # Azure RBAC Reader

# Microsoft Graph application permissions (app roles), referenced by name. Their
# ids are resolved at runtime from the Graph service principal's appRoles so a
# stale/incorrect hardcoded GUID can never break the script.
$wantedPerms = @('Directory.Read.All')
if ($FullPermissions) { $wantedPerms += 'AuditLog.Read.All', 'RoleManagement.Read.All' }

# --- device-code sign-in ----------------------------------------------------
function Get-DeviceCodeTokens {
    param([string]$Scope)
    $dc = Invoke-RestMethod -Method Post -Uri "$($ep.Authority)/$TenantId/oauth2/v2.0/devicecode" `
        -Body @{ client_id = $azPsClientId; scope = "$Scope offline_access" } -ContentType 'application/x-www-form-urlencoded'
    Write-Host ''
    Write-Host $dc.message -ForegroundColor Yellow
    Write-Host ''
    $interval = [int]$dc.interval; if ($interval -lt 1) { $interval = 5 }
    $deadline = (Get-Date).AddSeconds([int]$dc.expires_in)
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Seconds $interval
        try {
            return Invoke-RestMethod -Method Post -Uri "$($ep.Authority)/$TenantId/oauth2/v2.0/token" `
                -Body @{ client_id = $azPsClientId; grant_type = 'urn:ietf:params:oauth:grant-type:device_code'; device_code = $dc.device_code } `
                -ContentType 'application/x-www-form-urlencoded'
        }
        catch {
            $err = $null
            try { $err = ($_.ErrorDetails.Message | ConvertFrom-Json).error } catch { }
            if ($err -eq 'authorization_pending') { continue }
            if ($err -eq 'slow_down') { $interval += 5; continue }
            throw
        }
    }
    throw 'Device code expired before sign-in completed.'
}

function Get-ArmTokenFromRefresh {
    param([string]$RefreshToken)
    $resp = Invoke-RestMethod -Method Post -Uri "$($ep.Authority)/$TenantId/oauth2/v2.0/token" `
        -Body @{ client_id = $azPsClientId; grant_type = 'refresh_token'; refresh_token = $RefreshToken; scope = "$($ep.Arm)/.default" } `
        -ContentType 'application/x-www-form-urlencoded'
    return $resp.access_token
}

Write-Host "Signing in to tenant $TenantId (device code)..." -ForegroundColor Cyan
$tokens = Get-DeviceCodeTokens -Scope "$($ep.Graph)/.default"
$graphToken = $tokens.access_token
$graphHeaders = @{ Authorization = "Bearer $graphToken"; 'Content-Type' = 'application/json' }

function Invoke-Graph {
    param([string]$Method, [string]$Path, $Body)
    $uri = "$($ep.Graph)/v1.0$Path"
    $json = if ($Body) { $Body | ConvertTo-Json -Depth 20 } else { $null }
    Invoke-RestMethod -Method $Method -Uri $uri -Headers $graphHeaders -Body $json
}

# --- resolve Graph app-role ids from the live service principal -------------
Write-Host 'Resolving Microsoft Graph permission ids...' -ForegroundColor Cyan
$graphSp = (Invoke-Graph -Method GET -Path "/servicePrincipals?`$filter=appId eq '$graphAppId'").value[0]
$roleIdByValue = @{}
foreach ($r in $graphSp.appRoles) { $roleIdByValue[$r.value] = $r.id }
$resolved = @()
foreach ($perm in $wantedPerms) {
    if ($roleIdByValue.ContainsKey($perm)) { $resolved += $perm; Write-Host "  $perm -> $($roleIdByValue[$perm])" }
    else { Write-Warning "  app role '$perm' not found on Microsoft Graph; skipping" }
}

# --- create the app registration -------------------------------------------
Write-Host "Creating app registration '$DisplayName'..." -ForegroundColor Cyan
$requiredResourceAccess = @(@{
    resourceAppId  = $graphAppId
    resourceAccess = @($resolved | ForEach-Object { @{ id = $roleIdByValue[$_]; type = 'Role' } })
})
$app = Invoke-Graph -Method POST -Path '/applications' -Body @{
    displayName            = $DisplayName
    signInAudience         = 'AzureADMyOrg'
    requiredResourceAccess = $requiredResourceAccess
}
Write-Host "  appId (client id): $($app.appId)"

# Service principal for the app.
$sp = Invoke-Graph -Method POST -Path '/servicePrincipals' -Body @{ appId = $app.appId }
Write-Host "  service principal object id: $($sp.id)"

# Client secret FIRST, so a later consent/RBAC hiccup never costs you the creds.
# (Avoid $pwd: it collides with the automatic $PWD variable.)
$passwordCred = Invoke-Graph -Method POST -Path "/applications/$($app.id)/addPassword" -Body @{
    passwordCredential = @{ displayName = 'PSAzureHound'; endDateTime = (Get-Date).AddDays($SecretValidityDays).ToString('o') }
}
$secret = $passwordCred.secretText

# --- admin consent (app role assignments to the Graph SP) -------------------
# Best-effort: a failure on one permission must not abort the whole run.
Write-Host 'Granting admin consent for Graph permissions...' -ForegroundColor Cyan
foreach ($perm in $resolved) {
    try {
        Invoke-Graph -Method POST -Path "/servicePrincipals/$($sp.id)/appRoleAssignments" -Body @{
            principalId = $sp.id; resourceId = $graphSp.id; appRoleId = $roleIdByValue[$perm]
        } | Out-Null
        Write-Host "  consented: $perm"
    }
    catch {
        $detail = "$($_.ErrorDetails.Message) $($_.Exception.Message)"
        if ($detail -match 'already exists') { Write-Host "  already consented: $perm" }
        else { Write-Warning "  consent failed for ${perm}: $detail" }
    }
}

# --- Azure RBAC Reader assignment ------------------------------------------
if (-not $SkipRbac) {
    Write-Host 'Assigning Azure RBAC Reader...' -ForegroundColor Cyan
    $armToken = Get-ArmTokenFromRefresh -RefreshToken $tokens.refresh_token
    $armHeaders = @{ Authorization = "Bearer $armToken"; 'Content-Type' = 'application/json' }

    $scopes = @()
    if ($ManagementGroupId) {
        $scopes += "/providers/Microsoft.Management/managementGroups/$ManagementGroupId"
    }
    elseif ($SubscriptionId) {
        $scopes += $SubscriptionId | ForEach-Object { "/subscriptions/$_" }
    }
    else {
        $subs = (Invoke-RestMethod -Method GET -Uri "$($ep.Arm)/subscriptions?api-version=2020-01-01" -Headers $armHeaders).value
        if (-not $subs) { Write-Warning 'No subscriptions visible to your account; skipping RBAC. Assign Reader to the SP manually.' }
        $scopes += $subs | ForEach-Object { "/subscriptions/$($_.subscriptionId)" }
    }

    foreach ($scope in $scopes) {
        $assignmentId = [guid]::NewGuid().ToString()
        $uri = "$($ep.Arm)$scope/providers/Microsoft.Authorization/roleAssignments/$assignmentId`?api-version=2022-04-01"
        $body = @{ properties = @{ roleDefinitionId = "$scope/providers/Microsoft.Authorization/roleDefinitions/$readerRoleId"; principalId = $sp.id; principalType = 'ServicePrincipal' } } | ConvertTo-Json -Depth 10
        try {
            Invoke-RestMethod -Method PUT -Uri $uri -Headers $armHeaders -Body $body | Out-Null
            Write-Host "  Reader granted on $scope"
        }
        catch {
            if ("$($_.Exception.Message)" -match 'RoleAssignmentExists') { Write-Host "  Reader already present on $scope" }
            else { Write-Warning "  Failed on ${scope}: $($_.Exception.Message)" }
        }
    }
}

# --- output -----------------------------------------------------------------
Write-Host ''
Write-Host '==================== PSAzureHound app registration ====================' -ForegroundColor Green
Write-Host "TenantId      : $TenantId"
Write-Host "ApplicationId : $($app.appId)"
Write-Host "ClientSecret  : $secret"
Write-Host "Permissions   : $($resolved -join ', ')"
Write-Host "Secret expires: $((Get-Date).AddDays($SecretValidityDays).ToString('yyyy-MM-dd'))"
Write-Host '-----------------------------------------------------------------------'
Write-Host 'Run a collection with:' -ForegroundColor Cyan
Write-Host "  Invoke-PSAzureHound -TenantId $TenantId -ApplicationId $($app.appId) ``"
Write-Host "      -ClientSecret (ConvertTo-SecureString '<secret>' -AsPlainText -Force) -OutFile contoso.json"
Write-Host '=======================================================================' -ForegroundColor Green
Write-Warning 'Admin consent and RBAC can take a few minutes to propagate before collection works.'

[pscustomobject]@{ TenantId = $TenantId; ApplicationId = $app.appId; ClientSecret = $secret; ServicePrincipalObjectId = $sp.id }
