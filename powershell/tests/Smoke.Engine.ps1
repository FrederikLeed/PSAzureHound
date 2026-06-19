# Offline smoke test: stubs the REST + tenant primitives with fake data and runs
# the full collection engine, validating that every strategy emits well-formed
# wrappers and that the BloodHound CE envelope is valid JSON. No credentials.

$ErrorActionPreference = 'Stop'
$root = Join-Path $PSScriptRoot '..' 'PSAzureHound'

# Dot-source module files into this scope (so $script: == this scope).
. (Join-Path $root 'Data/Constants.ps1')
. (Join-Path $root 'Data/Collectors.ps1')
. (Join-Path $root 'Private/Collectors/AzHEngine.ps1')

$ownerGuid = $script:AzHRbacRoleIds.Owner

# --- stubs ------------------------------------------------------------------
function Get-AzHTenantInfo { param($Session) [pscustomobject]@{ TenantId = 'tid-123'; TenantName = 'Contoso' } }

function Invoke-AzHGraph {
    param($Session, $Path, $Version, $Select, $Filter, $Expand, $Top, [switch]$ConsistencyLevelEventual)
    switch -Regex ($Path) {
        '/organization$'                 { return [pscustomobject]@{ id = 'tid-123'; displayName = 'Contoso' } }
        '/users$'                        { return [pscustomobject]@{ id = 'u1'; displayName = 'Alice'; userPrincipalName = 'alice@contoso.com' } }
        '/groups$'                       { return [pscustomobject]@{ id = 'g1'; displayName = 'Admins'; securityEnabled = $true } }
        '/applications$'                 { return [pscustomobject]@{ id = 'a1'; appId = 'app-1'; displayName = 'MyApp' } }
        '/servicePrincipals$'            { return [pscustomobject]@{ id = 'sp1'; appId = 'app-1'; appRoles = @(@{ id = 'r' }) } }
        '/devices$'                      { return [pscustomobject]@{ id = 'd1'; displayName = 'LAPTOP' } }
        'roleDefinitions$'               { return [pscustomobject]@{ id = 'role-1'; displayName = 'Global Admin' } }
        '/groups/.*/members$'            { return [pscustomobject]@{ id = 'u1'; '@odata.type' = '#microsoft.graph.user' } }
        '/groups/.*/owners$'             { return [pscustomobject]@{ id = 'u1' } }
        '/applications/.*/owners$'       { return [pscustomobject]@{ id = 'u1' } }
        '/applications/.*/federatedIdentityCredentials$' { return [pscustomobject]@{ id = 'fic1'; name = 'gh'; subject = 'repo:org/r' } }
        '/servicePrincipals/.*/owners$'  { return [pscustomobject]@{ id = 'u1' } }
        'roleManagement/directory/roleAssignments$' { return [pscustomobject]@{ id = 'ra1'; principalId = 'u1'; directoryScopeId = '/'; roleDefinitionId = 'role-1' } }
        'appRoleAssignedTo$'             { return [pscustomobject]@{ id = 'ara1'; principalId = 'u1'; appRoleId = 'r' } }
        'roleEligibilityScheduleInstances$' { return [pscustomobject]@{ id = 'resi1'; roleDefinitionId = 'role-1'; principalId = 'u1'; directoryScopeId = '/'; startDateTime = '2026-01-01T00:00:00Z' } }
        'roleManagementPolicyAssignments$' {
            return [pscustomobject]@{ id = 'pa1'; roleDefinitionId = 'role-1'; policy = [pscustomobject]@{ rules = @(
                [pscustomobject]@{ '@odata.type' = '#microsoft.graph.unifiedRoleManagementPolicyEnablementRule'; target = [pscustomobject]@{ caller = 'EndUser' }; enabledRules = @('MultiFactorAuthentication','Justification') }
                [pscustomobject]@{ '@odata.type' = '#microsoft.graph.unifiedRoleManagementPolicyApprovalRule'; setting = [pscustomobject]@{ isApprovalRequired = $true; approvalStages = @([pscustomobject]@{ primaryApprovers = @([pscustomobject]@{ '@odata.type' = '#microsoft.graph.singleUser'; userId = 'u9' }) }) } }
            ) } }
        }
        default { return @() }
    }
}

function Invoke-AzHArm {
    param($Session, $Path, $ApiVersion, $Filter, $Top, $ExtraQuery)
    switch -Regex ($Path) {
        '/tenants$'        { return [pscustomobject]@{ id = '/tenants/tid-123'; tenantId = 'tid-123'; displayName = 'Contoso' } }
        '/subscriptions$'  { return [pscustomobject]@{ id = '/subscriptions/sub-1'; subscriptionId = 'sub-1'; displayName = 'Prod' } }
        'managementGroups$' { return [pscustomobject]@{ id = '/providers/Microsoft.Management/managementGroups/mg-1'; name = 'mg-1' } }
        'managementGroups/.*/descendants$' { return [pscustomobject]@{ id = '/subscriptions/sub-1'; name = 'sub-1'; type = 'Microsoft.Management/managementGroups/subscriptions' } }
        '/resourcegroups$' { return [pscustomobject]@{ id = '/subscriptions/sub-1/resourceGroups/rg1'; name = 'rg1' } }
        'Microsoft.Compute/virtualMachines$' { return [pscustomobject]@{ id = '/subscriptions/sub-1/resourceGroups/rg1/providers/Microsoft.Compute/virtualMachines/vm1'; name = 'vm1' } }
        'Microsoft.KeyVault/vaults$' { return [pscustomobject]@{ id = '/subscriptions/sub-1/resourceGroups/rg1/providers/Microsoft.KeyVault/vaults/kv1'; name = 'kv1'; properties = [pscustomobject]@{ accessPolicies = @([pscustomobject]@{ tenantId = 'tid-123'; objectId = 'u1'; permissions = [pscustomobject]@{ keys = @('Get') } }) } } }
        'Microsoft.Storage/storageAccounts$' { return [pscustomobject]@{ id = '/subscriptions/sub-1/resourceGroups/rg1/providers/Microsoft.Storage/storageAccounts/sa1'; name = 'sa1' } }
        'blobServices/default/containers$' { return [pscustomobject]@{ id = '/subscriptions/sub-1/resourceGroups/rg1/providers/Microsoft.Storage/storageAccounts/sa1/blobServices/default/containers/c1'; name = 'c1' } }
        'Microsoft.Web/sites$' { return [pscustomobject]@{ id = '/subscriptions/sub-1/resourceGroups/rg1/providers/Microsoft.Web/sites/web1'; name = 'web1' } }
        'Microsoft.Logic/workflows$' { return [pscustomobject]@{ id = '/subscriptions/sub-1/resourceGroups/rg1/providers/Microsoft.Logic/workflows/la1'; name = 'la1' } }
        'Microsoft.ContainerRegistry/registries$' { return [pscustomobject]@{ id = '/subscriptions/sub-1/resourceGroups/rg1/providers/Microsoft.ContainerRegistry/registries/acr1'; name = 'acr1' } }
        'Microsoft.ContainerService/managedClusters$' { return [pscustomobject]@{ id = '/subscriptions/sub-1/resourceGroups/rg1/providers/Microsoft.ContainerService/managedClusters/aks1'; name = 'aks1' } }
        'Microsoft.Compute/virtualMachineScaleSets$' { return [pscustomobject]@{ id = '/subscriptions/sub-1/resourceGroups/rg1/providers/Microsoft.Compute/virtualMachineScaleSets/vmss1'; name = 'vmss1' } }
        'Microsoft.Automation/automationAccounts$' { return [pscustomobject]@{ id = '/subscriptions/sub-1/resourceGroups/rg1/providers/Microsoft.Automation/automationAccounts/aa1'; name = 'aa1' } }
        'Microsoft.Authorization/roleAssignments$' {
            return [pscustomobject]@{ id = 'arm-ra1'; name = 'arm-ra1'; properties = [pscustomobject]@{ principalId = 'u1'; roleDefinitionId = "/subscriptions/sub-1/providers/Microsoft.Authorization/roleDefinitions/$ownerGuid"; scope = '/subscriptions/sub-1' } }
        }
        default { return @() }
    }
}

# --- run --------------------------------------------------------------------
$emitted = [System.Collections.Generic.List[object]]::new()
$badJson = 0
$emit = {
    param($Kind, $Data)
    $emitted.Add([pscustomobject]@{ Kind = $Kind; Data = $Data })
    try { ([ordered]@{ kind = $Kind; data = $Data } | ConvertTo-Json -Depth 100 -Compress) | Out-Null }
    catch { $script:badJson++; Write-Host "JSON FAIL for $Kind : $($_.Exception.Message)" -Foreground Red }
}
$script:badJson = 0

Invoke-AzHCollection -Session @{} -Emit $emit

$kinds = $emitted | Group-Object Kind | Sort-Object Name
Write-Host ("Emitted {0} wrappers across {1} kinds:" -f $emitted.Count, $kinds.Count) -Foreground Cyan
$kinds | ForEach-Object { Write-Host ("  {0,-40} x{1}" -f $_.Name, $_.Count) }

# Assert the aggregate-`list` contract (parity with the Go collector).
$kindNames = $kinds.Name
$subOwner = ($emitted | Where-Object Kind -eq 'AZSubscriptionOwner' | Select-Object -First 1).Data
Write-Host "---"
$fail = $false
# Derivations must still resolve (typed role-assignments are cached, not emitted).
if ($null -eq $subOwner.owners) { Write-Host 'FAIL: AZSubscriptionOwner has no owners' -Foreground Red; $fail = $true }
# Typed role-assignment kinds must NOT be emitted by the aggregate.
foreach ($k in 'AZSubscriptionRoleAssignment','AZResourceGroupRoleAssignment','AZKeyVaultRoleAssignment','AZVMRoleAssignment','AZManagementGroupRoleAssignment') {
    if ($k -in $kindNames) { Write-Host "FAIL: typed RA $k should not be emitted" -Foreground Red; $fail = $true }
}
# Storage must be excluded from the aggregate.
foreach ($k in 'AZStorageAccount','AZStorageContainer','AZStorageAccountRoleAssignment') {
    if ($k -in $kindNames) { Write-Host "FAIL: storage $k should be excluded from aggregate" -Foreground Red; $fail = $true }
}
Write-Host ("Derivations resolve: {0}; typed-RA + storage excluded: {1}" -f ($null -ne $subOwner.owners), (-not $fail))

Write-Host "---"
if ($script:badJson) { Write-Host "$($script:badJson) JSON serialization failures" -Foreground Red; exit 1 }
if ($fail) { exit 1 }
Write-Host "Aggregate kinds emitted: $($kinds.Count) (expected 56)" -Foreground Green
