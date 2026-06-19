# PSAzureHound

A PowerShell port of [AzureHound](https://github.com/SpecterOps/AzureHound) that produces the
identical BloodHound Community Edition ingest file. For customers who prefer running a PowerShell
module over a shipped binary.

GPLv3, as a derivative of AzureHound. See the repository `LICENSE.md`.

## Requirements

- PowerShell 7+
- [`Az.Accounts`](https://www.powershellgallery.com/packages/Az.Accounts) — only for the
  interactive and enterprise-application logon flows (`Install-Module Az.Accounts -Scope CurrentUser`).
  The `-RefreshToken` and `-Jwt` flows need no module.

## Install

```powershell
Import-Module ./PSAzureHound/PSAzureHound.psd1
```

## Usage

```powershell
# Interactive user logon with MFA (device code is the default)
Invoke-PSAzureHound -TenantId contoso.onmicrosoft.com -OutFile contoso.json

# Browser auth-code flow instead of device code
Invoke-PSAzureHound -TenantId contoso.onmicrosoft.com -Interactive -OutFile contoso.json

# Enterprise application (client secret)
Invoke-PSAzureHound -TenantId <guid> -ApplicationId <appId> `
    -ClientSecret (Read-Host -AsSecureString) -OutFile contoso.json

# Enterprise application (certificate from the local store)
Invoke-PSAzureHound -TenantId <guid> -ApplicationId <appId> `
    -CertificateThumbprint <thumbprint> -OutFile contoso.json

# Pre-acquired refresh token or JWT (no Az.Accounts required)
Invoke-PSAzureHound -TenantId <guid> -RefreshToken <token> -OutFile contoso.json
Invoke-PSAzureHound -Jwt <accessToken> -OutFile contoso.json
```

Then upload `contoso.json` to BloodHound CE (Administration -> File Ingest), exactly as you would an
AzureHound output file.

`-IncludeKinds AZUser,AZGroup,...` restricts emission to specific node kinds (dependency data is still
collected as needed).

### Creating the app registration

`tools/New-PSAzureHoundAppRegistration.ps1` bootstraps an enterprise application end to end. Run it as
a Global Administrator (it uses device-code sign-in and needs no modules): it creates the app +
service principal, adds the Microsoft Graph permissions, grants admin consent, creates a secret, and
assigns the Azure RBAC **Reader** role so ARM data can be read.

```powershell
./tools/New-PSAzureHoundAppRegistration.ps1 -TenantId contoso.onmicrosoft.com -FullPermissions
```

- `Directory.Read.All` is always added; `-FullPermissions` also adds `AuditLog.Read.All`
  (users' `signInActivity`) and `RoleManagement.Read.All` (PIM role-management policies).
- Reader is assigned on every visible subscription by default; use `-SubscriptionId`,
  `-ManagementGroupId`, or `-SkipRbac` to control scope.

### Authentication and MFA

AzureHound's "user auth" is the ROPC password grant, which Azure AD blocks for any MFA-enabled user.
This port instead uses the **device-code flow** (default, MFA-capable) and the **auth-code/browser
flow** (`-Interactive`). Public-client flows use the Azure PowerShell first-party client id
`1950a258-227b-4e31-a9cf-717495945fc2`, matching upstream.

## How it works

`Data/Collectors.ps1` declares every BloodHound `kind` and its collection strategy; `Private/Collectors/AzHEngine.ps1`
interprets that registry, caching base results (subscriptions, role assignments, ...) so dependent and
derived collectors reuse them. Object models are not reimplemented: the raw Microsoft Graph / ARM JSON
is passed through with thin context fields (`tenantId`, `subscriptionId`, ...) added, exactly as upstream.

## Testing

Offline tests stub the REST layer and validate the engine and the output envelope without credentials:

```powershell
pwsh -File tests/Smoke.Engine.ps1     # all 64 kinds emit; derivations resolve; JSON valid
pwsh -File tests/Smoke.Envelope.ps1   # byte-exact BloodHound CE envelope (type=azure, version=5)
```

### Parity with the Go collector

`tools/Compare-Parity.ps1` diffs a Go `azurehound` output file against a PSAzureHound one (per-kind
counts, kinds present in only one, and per-id object sets):

```powershell
./tools/Compare-Parity.ps1 -GoFile azurehound.go.json -PsFile psazurehound.json
```

Validated against a live tenant with full permissions: **1856 vs 1856 objects, every kind matching,
zero per-id differences**, and the 144 PIM `roleManagementPolicyAssignment` objects match on every
computed field. The only field-level difference is that Go renders certain empty struct fields as
`{}` (e.g. `signInActivity`, `mailboxSettings`) due to Go's `omitempty` not dropping empty structs;
these carry no data. PSAzureHound drops null/empty fields instead (and does not replicate Go's lossy
dropping of `false`/`0` values).

**Determinism note (PIM policies):** AzureHound computes the `endUserAssignment*` flags by applying
every policy rule with last-one-wins and no target filter. Microsoft Graph returns `policy.rules` in
an unstable order, so AzureHound's own output for those flags can change between runs for any role
whose enablement rules differ by target. PSAzureHound instead resolves them from the
`caller=EndUser, level=Assignment` rule, which is deterministic and matches the field semantics.

## Known parity caveats (faithful to upstream)

- `AZKeyVaultRoleAssignment` emits its key vault id under the JSON field `virtualMachineId` — an
  upstream copy-paste bug, replicated for byte compatibility.
- `AZRoleEligibilityScheduleInstance` in upstream is a stub whose path points at resource groups; this
  port instead queries the real `roleEligibilityScheduleInstances` endpoint. (Divergence on purpose.)
- PowerShell's `ConvertTo-Json` does not HTML-escape `<`, `>`, `&` the way Go's `json.Marshal` does. The
  output is semantically identical and ingests the same; bytes differ for those characters.
