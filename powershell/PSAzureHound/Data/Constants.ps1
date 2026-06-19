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

# Constants ported from AzureHound's constants/ package.

# The Azure PowerShell first-party public client id. Used for all delegated /
# public-client flows (device code, auth code, refresh token), matching upstream.
$script:AzHAzurePowerShellClientId = '1950a258-227b-4e31-a9cf-717495945fc2'

# Microsoft Graph API version segments.
$script:AzHGraphApiVersion     = 'v1.0'
$script:AzHGraphApiBetaVersion = 'beta'

# The BloodHound CE ingest metadata. The data-collector contract: the output
# file is { "data": [ {kind,data}, ... ], "meta": { type, version, count } }.
$script:AzHMetaType    = 'azure'
$script:AzHMetaVersion = 5

# User-Agent sent on every request.
$script:AzHUserAgent = 'psazurehound/1.0.0'

# Cloud environments (constants/environments.go). Each entry holds the three
# base URLs AzureHound uses: the AAD authority (login), Microsoft Graph, and
# the Azure Resource Manager (management) endpoint.
$script:AzHEnvironments = @{
    AzureCloud = @{
        Authority         = 'https://login.microsoftonline.com'
        MicrosoftGraphUrl = 'https://graph.microsoft.com'
        ResourceManagerUrl = 'https://management.azure.com'
    }
    AzureUSGovernment = @{
        Authority         = 'https://login.microsoftonline.us'
        MicrosoftGraphUrl = 'https://graph.microsoft.us'
        ResourceManagerUrl = 'https://management.usgovcloudapi.net'
    }
    AzureUSGovernmentL5 = @{
        Authority         = 'https://login.microsoftonline.us'
        MicrosoftGraphUrl = 'https://dod-graph.microsoft.us'
        ResourceManagerUrl = 'https://management.usgovcloudapi.net'
    }
    AzureChina = @{
        Authority         = 'https://login.chinacloudapi.cn'
        MicrosoftGraphUrl = 'https://microsoftgraph.chinacloudapi.cn'
        ResourceManagerUrl = 'https://management.chinacloudapi.cn'
    }
}

# Azure RBAC role-definition GUIDs referenced by the derived (filtered)
# collectors. These are matched against the trailing GUID segment of a
# roleAssignment's roleDefinitionId (Go path.Base), per constants/roles.go.
$script:AzHRbacRoleIds = @{
    Owner                       = '8e3af657-a8ff-443c-a75c-2fe8c4bcb635'
    Contributor                 = 'b24988ac-6180-42a0-ab88-20f7382dd24c'
    UserAccessAdmin             = '18d7d88d-d35e-4fb5-a5c3-7773c20a72d9'
    KeyVaultContributor         = 'f25e0fa2-a7c8-4377-a976-54943a77a395'
    VirtualMachineContributor   = '9980e02c-c2be-4d73-94e8-173b1dc7cf3c'
    AvereContributor            = '4f8fab4f-1852-4a58-a46a-8eaf358af14a'
    VirtualMachineAdminLogin    = '1c0163c0-47e6-4577-8991-ea5c82e286e4'
}
