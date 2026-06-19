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

# Collection engine. Walks the declarative registry (Collectors.ps1), runs each
# collector's strategy, caches base results so dependent collectors reuse them,
# and hands every {kind, data} pair to the emit callback for serialization.

# --- small helpers ----------------------------------------------------------

function Add-AzHContext {
    # Return a new object: the raw item's properties (in order) followed by the
    # supplied context properties. Does not mutate the original.
    #
    # Null / empty-string properties are dropped, approximating Go's `omitempty`
    # so the output does not carry `"field": null` noise that AzureHound omits.
    # (We deliberately do NOT drop false/0 the way Go does - that is lossy - and
    # we do not reproduce Go's empty-struct `{}` artifacts, which carry no data.)
    param($Raw, [System.Collections.IDictionary]$Context)
    $o = [ordered]@{}
    if ($Raw) {
        foreach ($p in $Raw.PSObject.Properties) {
            if ($null -eq $p.Value) { continue }
            if ($p.Value -is [string] -and $p.Value -eq '') { continue }
            $o[$p.Name] = $p.Value
        }
    }
    if ($Context) { foreach ($k in $Context.Keys) { $o[$k] = $Context[$k] } }
    [pscustomobject]$o
}

function ConvertTo-AzHNullableArray {
    # Go marshals a nil slice as `null` and a populated slice as `[...]`. AzureHound
    # builds these via append, so an empty result is nil -> null. Mirror that.
    # The unary comma keeps a single-element result from being unrolled by the
    # pipeline (which would otherwise collapse a 1-item array back to a scalar).
    param($Items)
    $arr = @($Items | Where-Object { $null -ne $_ })
    if ($arr.Count -eq 0) { return $null }
    return ,$arr
}

function Get-AzHRoleDefIdBase {
    # Equivalent of Go path.Base over a roleDefinitionId path -> trailing GUID.
    param([string]$RoleDefinitionId)
    if ([string]::IsNullOrEmpty($RoleDefinitionId)) { return '' }
    return ($RoleDefinitionId.TrimEnd('/') -split '/')[-1]
}

function Get-AzHResourceContext {
    # Build the requested context fields for an ARM resource from its id / parent.
    param(
        $Item,
        [string[]]$Fields,
        $Parent,
        $ParentIsResource
    )
    $ctx = [ordered]@{}
    $id = if ($Item -and $Item.id) { [string]$Item.id } else { '' }
    $subPath = $null; $rgName = $null; $rgId = $null
    if ($id -match '(?i)^(/subscriptions/[^/]+)') { $subPath = $Matches[1] }
    if ($id -match '(?i)^(/subscriptions/[^/]+)/resourceGroups/([^/]+)') {
        $subPath = $Matches[1]; $rgName = $Matches[2]; $rgId = "$($Matches[1])/resourceGroups/$($Matches[2])"
    }
    # Fall back to the parent (e.g. subscription scope, or storage account parent).
    if (-not $subPath -and $Parent) {
        if ($ParentIsResource -and $Parent.id -and ([string]$Parent.id) -match '(?i)^(/subscriptions/[^/]+)') { $subPath = $Matches[1] }
        elseif ($Parent.id) { $subPath = [string]$Parent.id }
    }
    foreach ($f in $Fields) {
        switch ($f) {
            'subscriptionId'    { $ctx['subscriptionId']    = $subPath }
            'resourceGroupId'   { $ctx['resourceGroupId']   = $rgId }
            'resourceGroupName' { $ctx['resourceGroupName'] = $rgName }
            'resourceGroup'     { $ctx['resourceGroup']     = $rgName }
            'storageAccountId'  { $ctx['storageAccountId']  = if ($Parent) { [string]$Parent.id } else { $null } }
            default             { $ctx[$f] = $null }
        }
    }
    return $ctx
}

function Test-AzHGraphAuthDenied {
    param($ErrorRecord)
    # Inspect both the exception message and the Graph JSON error body; the body
    # (ErrorDetails.Message) carries the real Graph error code, whereas the
    # exception message is often just the generic "403 (Forbidden)" status line.
    $msg = "$($ErrorRecord.Exception.Message) $($ErrorRecord.ErrorDetails.Message)"
    $lower = $msg.ToLowerInvariant()
    if ($msg -match 'Authentication_MSGraphPermissionMissing' -and $lower -match 'auditlog\.read\.all') { return $true }
    if ($msg -match 'UnknownError' -and $lower -match 'does not have authorization') { return $true }
    if ($msg -match 'Authentication_RequestFromUnsupportedUserRole') { return $true }
    return $false
}

function Get-AzHHttpStatus {
    param($ErrorRecord)
    try { return [int]$ErrorRecord.Exception.Response.StatusCode } catch { return $null }
}

# --- strategy implementations ----------------------------------------------

function Invoke-AzHStrategy_GraphRoot {
    param($Spec, $Ctx)
    $tenantCtx = [ordered]@{ tenantId = $Ctx.TenantId; tenantName = $Ctx.TenantName }
    $cache = $null; if ($Spec.Cache) { $cache = [System.Collections.Generic.List[object]]::new() }

    $select = $Spec.Select
    if ($Spec.SignInActivityFallback) {
        # First attempt requests signInActivity; on an authorization failure with
        # no results, retry the whole list without it (missing AuditLog.Read.All).
        $withActivity = @($Spec.Select) + 'signInActivity'
        $collected = $null
        try {
            $collected = @(Invoke-AzHGraph -Session $Ctx.Session -Path $Spec.Path -Version $Spec.Version -Select $withActivity -Filter $Spec.Filter -Top $Spec.Top)
        }
        catch {
            # signInActivity needs AuditLog.Read.All; without it Graph returns 403
            # (sometimes a generic status, sometimes a specific error code). On any
            # such denial, retry the list without signInActivity.
            if ((Get-AzHHttpStatus $_) -eq 403 -or (Test-AzHGraphAuthDenied $_)) {
                Write-Warning "Authorization denied for signInActivity (missing AuditLog.Read.All); retrying without it."
                $collected = @(Invoke-AzHGraph -Session $Ctx.Session -Path $Spec.Path -Version $Spec.Version -Select $Spec.Select -Filter $Spec.Filter -Top $Spec.Top)
            }
            else { throw }
        }
        foreach ($item in $collected) {
            Write-AzHObject $Ctx $Spec.Kind (Add-AzHContext $item $tenantCtx)
            if ($null -ne $cache) { $cache.Add($item) }
        }
    }
    else {
        Invoke-AzHGraph -Session $Ctx.Session -Path $Spec.Path -Version $Spec.Version -Select $select -Filter $Spec.Filter -Top $Spec.Top | ForEach-Object {
            Write-AzHObject $Ctx $Spec.Kind (Add-AzHContext $_ $tenantCtx)
            if ($null -ne $cache) { $cache.Add($_) }
        }
    }
    if ($null -ne $cache) { $Ctx.Raw[$Spec.Kind] = $cache }
}

function Invoke-AzHStrategy_GraphNav {
    param($Spec, $Ctx)
    $parents = $Ctx.Raw[$Spec.ParentKind]
    if (-not $parents) { return }
    foreach ($parent in $parents) {
        $parentId = [string]$parent.id
        $path = [string]::Format($Spec.PathTemplate, $parentId)
        $children = foreach ($child in (Invoke-AzHGraph -Session $Ctx.Session -Path $path -Version $Spec.Version -Select $Spec.Select -Top $Spec.Top)) {
            $e = [ordered]@{}
            $e[$Spec.ItemField] = $child
            $e[$Spec.IdField] = $parentId
            [pscustomobject]$e
        }
        $arrayValue = ConvertTo-AzHNullableArray $children
        # Upstream skips the wrapper entirely for parents with no children (e.g.
        # federated identity credentials are only emitted when present).
        if ($Spec.SkipEmptyArray -and $null -eq $arrayValue) { continue }
        $data = [ordered]@{}
        $data[$Spec.ArrayField] = $arrayValue
        $data[$Spec.IdField] = $parentId
        if ($Spec.IncludeTenant) { $data['tenantId'] = $Ctx.TenantId; $data['tenantName'] = $Ctx.TenantName }
        Write-AzHObject $Ctx $Spec.Kind ([pscustomobject]$data)
    }
}

function Invoke-AzHStrategy_ArmRoot {
    param($Spec, $Ctx)
    $cache = $null; if ($Spec.Cache) { $cache = [System.Collections.Generic.List[object]]::new() }
    Invoke-AzHArm -Session $Ctx.Session -Path $Spec.Path -ApiVersion $Spec.ApiVersion | ForEach-Object {
        Write-AzHObject $Ctx $Spec.Kind (Add-AzHContext $_ ([ordered]@{ tenantId = $Ctx.TenantId }))
        if ($null -ne $cache) { $cache.Add($_) }
    }
    if ($null -ne $cache) { $Ctx.Raw[$Spec.Kind] = $cache }
}

function Invoke-AzHStrategy_ArmTenant {
    param($Spec, $Ctx)
    Invoke-AzHArm -Session $Ctx.Session -Path '/tenants' -ApiVersion '2020-01-01' -ExtraQuery @{ '$includeAllTenantCategories' = 'true' } | ForEach-Object {
        Write-AzHObject $Ctx $Spec.Kind (Add-AzHContext $_ ([ordered]@{ collected = $true }))
    }
}

function Invoke-AzHStrategy_ArmChild {
    param($Spec, $Ctx)
    $parents = $Ctx.Raw[$Spec.ParentKind]
    if (-not $parents) { return }
    $cache = $null; if ($Spec.Cache) { $cache = [System.Collections.Generic.List[object]]::new() }
    foreach ($parent in $parents) {
        $scope = [string]$parent.id
        $path = [string]::Format($Spec.PathTemplate, $scope)
        Invoke-AzHArm -Session $Ctx.Session -Path $path -ApiVersion $Spec.ApiVersion | ForEach-Object {
            $context = Get-AzHResourceContext -Item $_ -Fields $Spec.Context -Parent $parent -ParentIsResource:$Spec.ParentIsResource
            $context['tenantId'] = $Ctx.TenantId
            Write-AzHObject $Ctx $Spec.Kind (Add-AzHContext $_ $context)
            if ($null -ne $cache) { $cache.Add($_) }
        }
    }
    if ($null -ne $cache) { $Ctx.Raw[$Spec.Kind] = $cache }
}

function Invoke-AzHStrategy_ArmMgDescendants {
    param($Spec, $Ctx)
    $parents = $Ctx.Raw['AZManagementGroup']
    if (-not $parents) { return }
    foreach ($mg in $parents) {
        $path = "/providers/Microsoft.Management/managementGroups/$($mg.name)/descendants"
        Invoke-AzHArm -Session $Ctx.Session -Path $path -ApiVersion '2020-05-01' -Top 3000 | ForEach-Object {
            Write-AzHObject $Ctx $Spec.Kind $_
        }
    }
}

function Invoke-AzHStrategy_ArmRoleAssign {
    param($Spec, $Ctx)
    $parents = $Ctx.Raw[$Spec.ParentKind]
    if (-not $parents) { return }
    $grouped = $null; if ($Spec.Cache) { $grouped = [System.Collections.Generic.List[object]]::new() }
    foreach ($parent in $parents) {
        $scopeId = [string]$parent.id
        $path = "$scopeId/providers/Microsoft.Authorization/roleAssignments"
        $assignments = @(Invoke-AzHArm -Session $Ctx.Session -Path $path -ApiVersion '2015-07-01' -Filter $Spec.Filter)

        if ($Spec.Style -eq 'typed') {
            $arr = foreach ($a in $assignments) {
                $e = [ordered]@{}; $e['roleAssignment'] = $a; $e[$Spec.IdField] = $scopeId; [pscustomobject]$e
            }
            $data = [ordered]@{}
            $data['roleAssignments'] = ConvertTo-AzHNullableArray $arr
            $data[$Spec.IdField] = $scopeId
            $obj = [pscustomobject]$data
            # Typed role-assignment kinds are cached for the derived collectors but
            # not emitted by the aggregate (NoEmit), matching upstream's `list`.
            if (-not $Spec.NoEmit) { Write-AzHObject $Ctx $Spec.Kind $obj }
            if ($null -ne $grouped) { $grouped.Add($obj) }
        }
        else {
            $assignees = foreach ($a in $assignments) {
                $e = [ordered]@{}
                $e['assignee'] = $a
                $e['objectId'] = $scopeId
                $e['roleDefinitionId'] = Get-AzHRoleDefIdBase $a.properties.roleDefinitionId
                [pscustomobject]$e
            }
            $data = [ordered]@{ objectId = $scopeId; assignees = ConvertTo-AzHNullableArray $assignees }
            Write-AzHObject $Ctx $Spec.Kind ([pscustomobject]$data)
        }
    }
    if ($null -ne $grouped) { $Ctx.Grouped[$Spec.Kind] = $grouped }
}

function Invoke-AzHStrategy_Derive {
    param($Spec, $Ctx)
    $source = $Ctx.Grouped[$Spec.Source]
    if (-not $source) { return }
    $sourceIdField = if ($Spec.SourceIdField) { $Spec.SourceIdField } else { $Spec.IdField }
    foreach ($grouped in $source) {
        $parentId = [string]$grouped.$sourceIdField
        $matched = foreach ($el in @($grouped.roleAssignments)) {
            if ($null -eq $el) { continue }
            if ((Get-AzHRoleDefIdBase $el.roleAssignment.properties.roleDefinitionId) -eq $Spec.RoleId) {
                $e = [ordered]@{}; $e[$Spec.Singular] = $el.roleAssignment; $e[$Spec.IdField] = $parentId; [pscustomobject]$e
            }
        }
        $data = [ordered]@{}
        $data[$Spec.Plural] = ConvertTo-AzHNullableArray $matched
        $data[$Spec.IdField] = $parentId
        Write-AzHObject $Ctx $Spec.Kind ([pscustomobject]$data)
    }
}

function Invoke-AzHStrategy_KeyVaultPolicies {
    param($Spec, $Ctx)
    $vaults = $Ctx.Raw['AZKeyVault']
    if (-not $vaults) { return }
    foreach ($kv in $vaults) {
        $kvId = [string]$kv.id
        $policies = $kv.properties.accessPolicies
        if (-not $policies) { continue }
        foreach ($policy in $policies) {
            # Aggregate `list` keeps only policies granting Get on the configured
            # permission categories (upstream passes certificates + keys).
            if ($Spec.AccessFilter) {
                $keep = $false
                foreach ($cat in $Spec.AccessFilter) {
                    if (@($policy.permissions.$cat) -contains 'Get') { $keep = $true; break }
                }
                if (-not $keep) { continue }
            }
            Write-AzHObject $Ctx $Spec.Kind (Add-AzHContext $policy ([ordered]@{ keyVaultId = $kvId }))
        }
    }
}

function Invoke-AzHStrategy_GraphRoleAssign {
    param($Spec, $Ctx)
    $roles = $Ctx.Raw['AZRole']
    if (-not $roles) { return }
    foreach ($role in $roles) {
        $rid = [string]$role.id
        $assignments = foreach ($a in (Invoke-AzHGraph -Session $Ctx.Session -Path '/roleManagement/directory/roleAssignments' -Version 'v1.0' -Filter "roleDefinitionId eq '$rid'" -Expand 'directoryScope' -Top 999)) {
            # App-scoped assignments: rewrite directoryScopeId to /{appId}.
            if ($a.directoryScopeId -and $a.directoryScopeId -ne '/' -and $a.directoryScope -and $a.directoryScope.appId) {
                $clone = [ordered]@{}
                foreach ($p in $a.PSObject.Properties) { if ($p.Name -ne 'directoryScope') { $clone[$p.Name] = $p.Value } }
                $clone['directoryScopeId'] = "/$($a.directoryScope.appId)"
                [pscustomobject]$clone
            }
            else {
                $clone = [ordered]@{}
                foreach ($p in $a.PSObject.Properties) { if ($p.Name -ne 'directoryScope') { $clone[$p.Name] = $p.Value } }
                [pscustomobject]$clone
            }
        }
        $data = [ordered]@{
            roleAssignments  = ConvertTo-AzHNullableArray $assignments
            roleDefinitionId = $rid
            tenantId         = $Ctx.TenantId
        }
        Write-AzHObject $Ctx $Spec.Kind ([pscustomobject]$data)
    }
}

function Invoke-AzHStrategy_GraphAppRoleAssign {
    param($Spec, $Ctx)
    $sps = $Ctx.Raw['AZServicePrincipal']
    if (-not $sps) { return }
    foreach ($sp in $sps) {
        if (-not $sp.appRoles -or @($sp.appRoles).Count -eq 0) { continue }
        Invoke-AzHGraph -Session $Ctx.Session -Path "/servicePrincipals/$($sp.id)/appRoleAssignedTo" -Version 'v1.0' -Top 999 | ForEach-Object {
            Write-AzHObject $Ctx $Spec.Kind (Add-AzHContext $_ ([ordered]@{ appId = $sp.appId; tenantId = $Ctx.TenantId }))
        }
    }
}

function Invoke-AzHStrategy_GraphRoleEligible {
    param($Spec, $Ctx)
    Invoke-AzHGraph -Session $Ctx.Session -Path '/roleManagement/directory/roleEligibilityScheduleInstances' -Version 'v1.0' | ForEach-Object {
        $data = [ordered]@{}
        foreach ($f in 'id','roleDefinitionId','principalId','directoryScopeId','startDateTime') {
            if ($_.$f) { $data[$f] = $_.$f }   # omitempty
        }
        $data['tenantId'] = $Ctx.TenantId
        Write-AzHObject $Ctx $Spec.Kind ([pscustomobject]$data)
    }
}

function Invoke-AzHStrategy_GraphPimPolicy {
    param($Spec, $Ctx)
    $items = Invoke-AzHGraph -Session $Ctx.Session -Path '/policies/roleManagementPolicyAssignments' -Version 'v1.0' `
        -Filter "scopeId eq '/' and scopeType eq 'Directory'" -Expand 'policy($expand=rules)'
    foreach ($item in $items) {
        # These fields describe the END-USER ASSIGNMENT (activation) requirements,
        # so resolve them from the rule whose target is caller=EndUser,
        # level=Assignment. AzureHound instead applies every rule with last-one-
        # wins and no target filter, which is ORDER-DEPENDENT: Microsoft Graph
        # returns policy.rules in an unstable order, so AzureHound's own result for
        # a policy whose enablement rules differ by target is non-deterministic.
        # Filtering to the end-user assignment rule is deterministic and correct.
        $requiresApproval = $false; $capContext = $false
        $userApprovers = @(); $groupApprovers = @()
        $requiresMFA = $false; $requiresJust = $false; $requiresTicket = $false

        foreach ($rule in @($item.policy.rules)) {
            $type = [string]$rule.'@odata.type'
            if (-not ($rule.target -and $rule.target.caller -eq 'EndUser' -and $rule.target.level -eq 'Assignment')) { continue }
            if ($type -like '*unifiedRoleManagementPolicyApprovalRule') {
                $u = [System.Collections.Generic.List[string]]::new()
                $g = [System.Collections.Generic.List[string]]::new()
                foreach ($stage in @($rule.setting.approvalStages)) {
                    foreach ($approver in @($stage.primaryApprovers)) {
                        $at = [string]$approver.'@odata.type'
                        if ($at -like '*singleUser') { $u.Add([string]$approver.userId) }
                        elseif ($at -like '*groupMembers') { $g.Add([string]$approver.groupId) }
                    }
                }
                $userApprovers = $u.ToArray(); $groupApprovers = $g.ToArray()
                $requiresApproval = [bool]$rule.setting.isApprovalRequired
            }
            elseif ($type -like '*unifiedRoleManagementPolicyEnablementRule') {
                $enabled = @($rule.enabledRules)
                $requiresMFA    = [bool]($enabled -contains 'MultiFactorAuthentication')
                $requiresJust   = [bool]($enabled -contains 'Justification')
                $requiresTicket = [bool]($enabled -contains 'Ticketing')
            }
            elseif ($type -like '*unifiedRoleManagementPolicyAuthenticationContextRule') {
                $capContext = [bool]$rule.isEnabled
            }
        }

        # Go embeds the entire raw assignment (policyId, scopeId, scopeType, the
        # expanded policy + rules) and then adds the flattened fields. Pass the raw
        # item through verbatim, then append the computed fields (omitempty).
        $data = [ordered]@{}
        foreach ($p in $item.PSObject.Properties) { $data[$p.Name] = $p.Value }
        if ($requiresApproval) { $data['endUserAssignmentRequiresApproval'] = $true }
        if ($capContext)       { $data['endUserAssignmentRequiresCAPAuthenticationContext'] = $true }
        if (@($userApprovers).Count)  { $data['endUserAssignmentUserApprovers'] = $userApprovers }
        if (@($groupApprovers).Count) { $data['endUserAssignmentGroupApprovers'] = $groupApprovers }
        if ($requiresMFA)    { $data['endUserAssignmentRequiresMFA'] = $true }
        if ($requiresJust)   { $data['endUserAssignmentRequiresJustification'] = $true }
        if ($requiresTicket) { $data['endUserAssignmentRequiresTicketInformation'] = $true }
        $data['tenantId'] = $Ctx.TenantId
        Write-AzHObject $Ctx $Spec.Kind ([pscustomobject]$data)
    }
}

# --- orchestration ----------------------------------------------------------

function Write-AzHObject {
    param($Ctx, [string]$Kind, $Data)
    if ($Ctx.Kinds -and -not $Ctx.Kinds.Contains($Kind)) { return }
    & $Ctx.Emit $Kind $Data
}

function Get-AzHTenantInfo {
    # Bootstrap tenant id + display name from Graph /organization (the default
    # path AzureHound uses to populate tenantId / tenantName context fields).
    param($Session)
    $org = Invoke-AzHGraph -Session $Session -Path '/organization' -Version 'v1.0' | Select-Object -First 1
    if (-not $org) { throw 'Could not read /organization; the identity may lack directory read access.' }
    return [pscustomobject]@{ TenantId = $org.id; TenantName = $org.displayName }
}

function Invoke-AzHCollection {
    # Run the full (or filtered) collection. $Emit is a scriptblock { param($kind,$data) }.
    param(
        [Parameter(Mandatory)]$Session,
        [Parameter(Mandatory)][scriptblock]$Emit,
        [string[]]$IncludeKinds
    )

    $tenant = Get-AzHTenantInfo -Session $Session
    Write-Verbose "Tenant: $($tenant.TenantName) ($($tenant.TenantId))"

    $kindSet = $null
    if ($IncludeKinds) {
        $kindSet = [System.Collections.Generic.HashSet[string]]::new([string[]]$IncludeKinds, [System.StringComparer]::OrdinalIgnoreCase)
    }

    $ctx = @{
        Session    = $Session
        TenantId   = $tenant.TenantId
        TenantName = $tenant.TenantName
        Emit       = $Emit
        Raw        = @{}
        Grouped    = @{}
        Kinds      = $kindSet
    }

    foreach ($spec in Get-AzHCollectorRegistry) {
        # Non-aggregate collectors (e.g. storage) run only when explicitly named.
        if ($spec.Aggregate -eq $false -and -not ($kindSet -and $kindSet.Contains($spec.Kind))) {
            continue
        }
        $fn = "Invoke-AzHStrategy_$($spec.Strategy)"
        Write-Verbose "Collecting $($spec.Kind) [$($spec.Strategy)]"
        try {
            & $fn -Spec $spec -Ctx $ctx
        }
        catch {
            Write-Warning "Collector $($spec.Kind) failed: $($_.Exception.Message)"
            Write-Verbose $_.ScriptStackTrace
        }
    }
}
