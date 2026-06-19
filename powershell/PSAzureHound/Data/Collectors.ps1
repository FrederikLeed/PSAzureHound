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

# Declarative collector registry. Each entry describes one BloodHound `kind` and
# the strategy the engine (AzHEngine.ps1) uses to collect it. The order matters:
# base collectors are listed before the nav/role-assignment/derived collectors
# that consume their cached output.
#
# Strategies:
#   GraphRoot          - list a Graph collection; emit item + tenant context
#   GraphNav           - per-parent Graph nav; emit one grouped wrapper per parent
#   GraphRoleAssign    - AZRoleAssignment (per directory role, directoryScope rewrite)
#   GraphAppRoleAssign - AZAppRoleAssignment (per service principal w/ appRoles)
#   GraphRoleEligible  - AZRoleEligibilityScheduleInstance (projected fields)
#   GraphPimPolicy     - AZRoleManagementPolicyAssignment (rule discrimination)
#   ArmRoot            - list an ARM collection with no parent (subscriptions, MGs)
#   ArmTenant          - AZTenant from ARM /tenants
#   ArmChild           - per-subscription (or per-parent) ARM resource list
#   ArmMgDescendants   - AZManagementGroupDescendant
#   ArmRoleAssign      - per-resource Microsoft.Authorization/roleAssignments
#   KeyVaultPolicies   - AZKeyVaultAccessPolicy (from key vault accessPolicies)
#   Derive             - filter a typed role-assignment cache by an RBAC role GUID

function Get-AzHCollectorRegistry {

    $rbac = $script:AzHRbacRoleIds

    @(
        # ---- Microsoft Graph: top-level directory objects ------------------
        @{ Kind = 'AZUser'; Strategy = 'GraphRoot'; Version = 'v1.0'; Path = '/users'; Top = 999
           Select = @('accountEnabled','createdDateTime','displayName','jobTitle','lastPasswordChangeDateTime','mail','onPremisesSecurityIdentifier','onPremisesSyncEnabled','userPrincipalName','userType','id')
           SignInActivityFallback = $true }

        @{ Kind = 'AZGroup'; Strategy = 'GraphRoot'; Version = 'v1.0'; Path = '/groups'; Top = 99
           Filter = 'securityEnabled eq true'; Cache = $true }

        @{ Kind = 'AZApp'; Strategy = 'GraphRoot'; Version = 'v1.0'; Path = '/applications'; Top = 99; Cache = $true }

        @{ Kind = 'AZServicePrincipal'; Strategy = 'GraphRoot'; Version = 'v1.0'; Path = '/servicePrincipals'; Top = 999; Cache = $true }

        @{ Kind = 'AZDevice'; Strategy = 'GraphRoot'; Version = 'v1.0'; Path = '/devices'; Top = 999 }

        @{ Kind = 'AZRole'; Strategy = 'GraphRoot'; Version = 'v1.0'; Path = '/roleManagement/directory/roleDefinitions'; Cache = $true }

        # ---- Microsoft Graph: per-parent navigations (beta) ----------------
        @{ Kind = 'AZGroupMember'; Strategy = 'GraphNav'; ParentKind = 'AZGroup'; Version = 'beta'
           PathTemplate = '/groups/{0}/members'; Select = @('id','displayName','createdDateTime')
           ArrayField = 'members'; ItemField = 'member'; IdField = 'groupId' }

        @{ Kind = 'AZGroupOwner'; Strategy = 'GraphNav'; ParentKind = 'AZGroup'; Version = 'beta'; Top = 99
           PathTemplate = '/groups/{0}/owners'; ArrayField = 'owners'; ItemField = 'owner'; IdField = 'groupId' }

        @{ Kind = 'AZAppOwner'; Strategy = 'GraphNav'; ParentKind = 'AZApp'; Version = 'beta'; Top = 99
           PathTemplate = '/applications/{0}/owners'; ArrayField = 'owners'; ItemField = 'owner'; IdField = 'appId' }

        # Upstream emits a FIC wrapper only for apps that actually have FICs.
        @{ Kind = 'AZFederatedIdentityCredential'; Strategy = 'GraphNav'; ParentKind = 'AZApp'; Version = 'beta'; Top = 99
           PathTemplate = '/applications/{0}/federatedIdentityCredentials'; ArrayField = 'fics'; ItemField = 'fic'
           IdField = 'appId'; IncludeTenant = $true; SkipEmptyArray = $true }

        @{ Kind = 'AZServicePrincipalOwner'; Strategy = 'GraphNav'; ParentKind = 'AZServicePrincipal'; Version = 'beta'; Top = 999
           PathTemplate = '/servicePrincipals/{0}/owners'; ArrayField = 'owners'; ItemField = 'owner'; IdField = 'servicePrincipalId' }

        # ---- Microsoft Graph: special handling -----------------------------
        @{ Kind = 'AZRoleAssignment'; Strategy = 'GraphRoleAssign' }
        @{ Kind = 'AZAppRoleAssignment'; Strategy = 'GraphAppRoleAssign' }
        @{ Kind = 'AZRoleEligibilityScheduleInstance'; Strategy = 'GraphRoleEligible' }
        @{ Kind = 'AZRoleManagementPolicyAssignment'; Strategy = 'GraphPimPolicy' }

        # ---- Azure Resource Manager: roots ---------------------------------
        @{ Kind = 'AZTenant'; Strategy = 'ArmTenant' }
        @{ Kind = 'AZSubscription'; Strategy = 'ArmRoot'; Path = '/subscriptions'; ApiVersion = '2020-01-01'; Cache = $true }
        @{ Kind = 'AZManagementGroup'; Strategy = 'ArmRoot'; Path = '/providers/Microsoft.Management/managementGroups'; ApiVersion = '2020-05-01'; Cache = $true }
        @{ Kind = 'AZManagementGroupDescendant'; Strategy = 'ArmMgDescendants' }

        # ---- Azure Resource Manager: per-subscription resources ------------
        @{ Kind = 'AZResourceGroup'; Strategy = 'ArmChild'; ParentKind = 'AZSubscription'
           PathTemplate = '{0}/resourcegroups'; ApiVersion = '2021-04-01'; Context = @('subscriptionId'); Cache = $true }

        @{ Kind = 'AZVM'; Strategy = 'ArmChild'; ParentKind = 'AZSubscription'
           PathTemplate = '{0}/providers/Microsoft.Compute/virtualMachines'; ApiVersion = '2021-07-01'
           Context = @('subscriptionId','resourceGroupId'); Cache = $true }

        @{ Kind = 'AZVMScaleSet'; Strategy = 'ArmChild'; ParentKind = 'AZSubscription'
           PathTemplate = '{0}/providers/Microsoft.Compute/virtualMachineScaleSets'; ApiVersion = '2022-11-01'
           Context = @('subscriptionId','resourceGroupId'); Cache = $true }

        @{ Kind = 'AZManagedCluster'; Strategy = 'ArmChild'; ParentKind = 'AZSubscription'
           PathTemplate = '{0}/providers/Microsoft.ContainerService/managedClusters'; ApiVersion = '2021-07-01'
           Context = @('subscriptionId','resourceGroupId'); Cache = $true }

        @{ Kind = 'AZKeyVault'; Strategy = 'ArmChild'; ParentKind = 'AZSubscription'
           PathTemplate = '{0}/providers/Microsoft.KeyVault/vaults'; ApiVersion = '2019-09-01'
           Context = @('subscriptionId','resourceGroup'); Cache = $true }

        # Storage is NOT part of upstream's aggregate `list` (only standalone
        # subcommands). Excluded from the default run (Aggregate=$false); still
        # reachable via -IncludeKinds AZStorageAccount/AZStorageContainer.
        @{ Kind = 'AZStorageAccount'; Strategy = 'ArmChild'; ParentKind = 'AZSubscription'; Aggregate = $false
           PathTemplate = '{0}/providers/Microsoft.Storage/storageAccounts'; ApiVersion = '2022-05-01'
           Context = @('subscriptionId','resourceGroupId','resourceGroupName'); Cache = $true }

        @{ Kind = 'AZStorageContainer'; Strategy = 'ArmChild'; ParentKind = 'AZStorageAccount'; Aggregate = $false
           PathTemplate = '{0}/blobServices/default/containers'; ApiVersion = '2022-05-01'
           Context = @('subscriptionId','resourceGroupId','resourceGroupName','storageAccountId'); ParentIsResource = $true }

        @{ Kind = 'AZWebApp'; Strategy = 'ArmChild'; ParentKind = 'AZSubscription'
           PathTemplate = '{0}/providers/Microsoft.Web/sites'; ApiVersion = '2022-03-01'
           Context = @('subscriptionId','resourceGroupId','resourceGroupName'); Cache = $true }

        @{ Kind = 'AZFunctionApp'; Strategy = 'ArmChild'; ParentKind = 'AZSubscription'
           PathTemplate = '{0}/providers/Microsoft.Web/sites'; ApiVersion = '2022-03-01'
           Context = @('subscriptionId','resourceGroupId','resourceGroupName'); Cache = $true }

        @{ Kind = 'AZLogicApp'; Strategy = 'ArmChild'; ParentKind = 'AZSubscription'
           PathTemplate = '{0}/providers/Microsoft.Logic/workflows'; ApiVersion = '2016-06-01'
           Context = @('subscriptionId','resourceGroupId','resourceGroupName'); Cache = $true }

        @{ Kind = 'AZContainerRegistry'; Strategy = 'ArmChild'; ParentKind = 'AZSubscription'
           PathTemplate = '{0}/providers/Microsoft.ContainerRegistry/registries'; ApiVersion = '2023-01-01-preview'
           Context = @('subscriptionId','resourceGroupId','resourceGroupName'); Cache = $true }

        @{ Kind = 'AZAutomationAccount'; Strategy = 'ArmChild'; ParentKind = 'AZSubscription'
           PathTemplate = '{0}/providers/Microsoft.Automation/automationAccounts'; ApiVersion = '2021-06-22'
           Context = @('subscriptionId','resourceGroupId','resourceGroupName'); Cache = $true }

        # ---- Azure Resource Manager: role assignments (typed) --------------
        # Typed style caches a grouped object reused by the derived collectors but
        # is NOT emitted by the aggregate `list` (NoEmit) - matching upstream,
        # which consumes these channels only to derive owners/contributors/UAA.
        @{ Kind = 'AZSubscriptionRoleAssignment'; Strategy = 'ArmRoleAssign'; ParentKind = 'AZSubscription'
           Filter = 'atScope()'; IdField = 'subscriptionId'; Style = 'typed'; Cache = $true; NoEmit = $true }
        @{ Kind = 'AZManagementGroupRoleAssignment'; Strategy = 'ArmRoleAssign'; ParentKind = 'AZManagementGroup'
           Filter = 'atScope()'; IdField = 'managementGroupId'; Style = 'typed'; Cache = $true; NoEmit = $true }
        @{ Kind = 'AZResourceGroupRoleAssignment'; Strategy = 'ArmRoleAssign'; ParentKind = 'AZResourceGroup'
           IdField = 'resourceGroupId'; Style = 'typed'; Cache = $true; NoEmit = $true }
        @{ Kind = 'AZVMRoleAssignment'; Strategy = 'ArmRoleAssign'; ParentKind = 'AZVM'
           IdField = 'virtualMachineId'; Style = 'typed'; Cache = $true; NoEmit = $true }
        # NOTE: upstream tags KeyVaultId's JSON as "virtualMachineId" (copy-paste
        # bug); replicated here for byte-compatible output.
        @{ Kind = 'AZKeyVaultRoleAssignment'; Strategy = 'ArmRoleAssign'; ParentKind = 'AZKeyVault'
           IdField = 'virtualMachineId'; Style = 'typed'; Cache = $true; NoEmit = $true }

        # ---- Azure Resource Manager: role assignments (generic) ------------
        @{ Kind = 'AZVMScaleSetRoleAssignment'; Strategy = 'ArmRoleAssign'; ParentKind = 'AZVMScaleSet'; Style = 'generic' }
        @{ Kind = 'AZManagedClusterRoleAssignment'; Strategy = 'ArmRoleAssign'; ParentKind = 'AZManagedCluster'; Style = 'generic' }
        @{ Kind = 'AZStorageAccountRoleAssignment'; Strategy = 'ArmRoleAssign'; ParentKind = 'AZStorageAccount'; Style = 'generic'; Aggregate = $false }
        @{ Kind = 'AZWebAppRoleAssignment'; Strategy = 'ArmRoleAssign'; ParentKind = 'AZWebApp'; Style = 'generic' }
        @{ Kind = 'AZFunctionAppRoleAssignment'; Strategy = 'ArmRoleAssign'; ParentKind = 'AZFunctionApp'; Style = 'generic' }
        @{ Kind = 'AZLogicAppRoleAssignment'; Strategy = 'ArmRoleAssign'; ParentKind = 'AZLogicApp'; Style = 'generic' }
        @{ Kind = 'AZContainerRegistryRoleAssignment'; Strategy = 'ArmRoleAssign'; ParentKind = 'AZContainerRegistry'; Style = 'generic' }
        @{ Kind = 'AZAutomationAccountRoleAssignment'; Strategy = 'ArmRoleAssign'; ParentKind = 'AZAutomationAccount'; Style = 'generic' }

        # ---- Key Vault access policies -------------------------------------
        # Upstream's aggregate `list` filters access policies to those granting
        # Get on certificates or keys (it passes GetCerts, GetKeys); a policy is
        # emitted if any listed permission category contains 'Get'.
        @{ Kind = 'AZKeyVaultAccessPolicy'; Strategy = 'KeyVaultPolicies'; ParentKind = 'AZKeyVault'
           AccessFilter = @('certificates','keys') }

        # ---- Derived principals (filter typed role-assignment caches) ------
        # Subscription
        @{ Kind = 'AZSubscriptionOwner'; Strategy = 'Derive'; Source = 'AZSubscriptionRoleAssignment'; RoleId = $rbac.Owner; IdField = 'subscriptionId'; Singular = 'owner'; Plural = 'owners' }
        @{ Kind = 'AZSubscriptionContributor'; Strategy = 'Derive'; Source = 'AZSubscriptionRoleAssignment'; RoleId = $rbac.Contributor; IdField = 'subscriptionId'; Singular = 'contributor'; Plural = 'contributors' }
        @{ Kind = 'AZSubscriptionUserAccessAdmin'; Strategy = 'Derive'; Source = 'AZSubscriptionRoleAssignment'; RoleId = $rbac.UserAccessAdmin; IdField = 'subscriptionId'; Singular = 'userAccessAdmin'; Plural = 'userAccessAdmins' }
        # Resource group
        @{ Kind = 'AZResourceGroupOwner'; Strategy = 'Derive'; Source = 'AZResourceGroupRoleAssignment'; RoleId = $rbac.Owner; IdField = 'resourceGroupId'; Singular = 'owner'; Plural = 'owners' }
        @{ Kind = 'AZResourceGroupContributor'; Strategy = 'Derive'; Source = 'AZResourceGroupRoleAssignment'; RoleId = $rbac.Contributor; IdField = 'resourceGroupId'; Singular = 'contributor'; Plural = 'contributors' }
        @{ Kind = 'AZResourceGroupUserAccessAdmin'; Strategy = 'Derive'; Source = 'AZResourceGroupRoleAssignment'; RoleId = $rbac.UserAccessAdmin; IdField = 'resourceGroupId'; Singular = 'userAccessAdmin'; Plural = 'userAccessAdmins' }
        # Management group
        @{ Kind = 'AZManagementGroupOwner'; Strategy = 'Derive'; Source = 'AZManagementGroupRoleAssignment'; RoleId = $rbac.Owner; IdField = 'managementGroupId'; Singular = 'owner'; Plural = 'owners' }
        @{ Kind = 'AZManagementGroupContributor'; Strategy = 'Derive'; Source = 'AZManagementGroupRoleAssignment'; RoleId = $rbac.Contributor; IdField = 'managementGroupId'; Singular = 'contributor'; Plural = 'contributors' }
        @{ Kind = 'AZManagementGroupUserAccessAdmin'; Strategy = 'Derive'; Source = 'AZManagementGroupRoleAssignment'; RoleId = $rbac.UserAccessAdmin; IdField = 'managementGroupId'; Singular = 'userAccessAdmin'; Plural = 'userAccessAdmins' }
        # Virtual machine
        @{ Kind = 'AZVMOwner'; Strategy = 'Derive'; Source = 'AZVMRoleAssignment'; RoleId = $rbac.Owner; IdField = 'virtualMachineId'; Singular = 'owner'; Plural = 'owners' }
        @{ Kind = 'AZVMContributor'; Strategy = 'Derive'; Source = 'AZVMRoleAssignment'; RoleId = $rbac.Contributor; IdField = 'virtualMachineId'; Singular = 'contributor'; Plural = 'contributors' }
        @{ Kind = 'AZVMUserAccessAdmin'; Strategy = 'Derive'; Source = 'AZVMRoleAssignment'; RoleId = $rbac.UserAccessAdmin; IdField = 'virtualMachineId'; Singular = 'userAccessAdmin'; Plural = 'userAccessAdmins' }
        @{ Kind = 'AZVMVMContributor'; Strategy = 'Derive'; Source = 'AZVMRoleAssignment'; RoleId = $rbac.VirtualMachineContributor; IdField = 'virtualMachineId'; Singular = 'vmContributor'; Plural = 'vmContributors' }
        @{ Kind = 'AZVMAvereContributor'; Strategy = 'Derive'; Source = 'AZVMRoleAssignment'; RoleId = $rbac.AvereContributor; IdField = 'virtualMachineId'; Singular = 'avereContributor'; Plural = 'avereContributors' }
        @{ Kind = 'AZVMAdminLogin'; Strategy = 'Derive'; Source = 'AZVMRoleAssignment'; RoleId = $rbac.VirtualMachineAdminLogin; IdField = 'virtualMachineId'; Singular = 'adminLogin'; Plural = 'adminLogins' }
        # Key vault (note: source idField is the buggy "virtualMachineId")
        @{ Kind = 'AZKeyVaultOwner'; Strategy = 'Derive'; Source = 'AZKeyVaultRoleAssignment'; RoleId = $rbac.Owner; IdField = 'keyVaultId'; SourceIdField = 'virtualMachineId'; Singular = 'owner'; Plural = 'owners' }
        @{ Kind = 'AZKeyVaultContributor'; Strategy = 'Derive'; Source = 'AZKeyVaultRoleAssignment'; RoleId = $rbac.Contributor; IdField = 'keyVaultId'; SourceIdField = 'virtualMachineId'; Singular = 'contributor'; Plural = 'contributors' }
        @{ Kind = 'AZKeyVaultUserAccessAdmin'; Strategy = 'Derive'; Source = 'AZKeyVaultRoleAssignment'; RoleId = $rbac.UserAccessAdmin; IdField = 'keyVaultId'; SourceIdField = 'virtualMachineId'; Singular = 'userAccessAdmin'; Plural = 'userAccessAdmins' }
        @{ Kind = 'AZKeyVaultKVContributor'; Strategy = 'Derive'; Source = 'AZKeyVaultRoleAssignment'; RoleId = $rbac.KeyVaultContributor; IdField = 'keyVaultId'; SourceIdField = 'virtualMachineId'; Singular = 'kvContributor'; Plural = 'kvContributors' }
    )
}
