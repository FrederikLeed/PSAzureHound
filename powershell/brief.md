---
project: PSAzureHound
repo: https://github.com/FrederikLeed/PSAzureHound
updated: 2026-06-19
status: active
---

# PSAzureHound

A pure-PowerShell port of [AzureHound](https://github.com/SpecterOps/AzureHound) — the BloodHound
data collector for Microsoft Azure / Entra ID. It produces the exact same BloodHound Community
Edition ingest file (`{"data":[...],"meta":{"type":"azure","version":5,"count":N}}`) that the Go
binary does, so the JSON can be uploaded to BloodHound CE unchanged.

**Why a PowerShell port?** Some customers prefer running a PowerShell module over executing a
shipped binary, even when they could build it themselves. This port keeps the collectors as raw
REST calls and uses `Az.Accounts` only for token acquisition.

This lives in the `powershell/` subdirectory of a fork that also retains the upstream Go source,
which is used as the parity oracle (diff Go output vs PowerShell output on the same tenant).

## Status

Functional and validated for 1:1 parity with the Go collector, on branch `feature/powershell-port`.
A live full-permission run against a test tenant produced **1856 objects matching the Go `azurehound`
output exactly** (every kind, zero per-id differences; verified with `tools/Compare-Parity.ps1`), and
all 144 PIM `roleManagementPolicyAssignment` objects match on every computed field. The only field-level
difference is Go rendering some empty structs as `{}` (no data). Auth layer, REST engine, declarative
collector registry, engine, `Invoke-PSAzureHound`, the app-registration bootstrap, and the parity
harness are all in place.

Notably, the parity work surfaced a non-determinism bug in AzureHound's PIM policy handling (it relies
on Microsoft Graph's unstable rule ordering); PSAzureHound resolves those flags deterministically.

The parity comparison surfaced and fixed four divergences: typed ARM role-assignment kinds are cached
for derivations but not emitted by the aggregate; storage is excluded from the aggregate; federated
identity credentials are emitted only when present; key-vault access policies are filtered to Get on
certs/keys - all matching upstream's `list` command.

## Architecture

- **Auth** (`Private/Auth`) — acquires Microsoft Graph + ARM bearer tokens. Param sets:
  `DeviceCode` (default, MFA-capable), `Interactive`/auth-code, `ClientSecret`, `Certificate`,
  `RefreshToken`, `Jwt`. Public flows use the Az PowerShell first-party client id
  `1950a258-227b-4e31-a9cf-717495945fc2`, matching upstream. Token acquisition via `Az.Accounts`
  (`Get-AzAccessToken` issues both Graph and ARM tokens); `-Jwt`/`-RefreshToken` need no module.
- **REST engine** (`Private/Rest`) — `Invoke-AzHGraph` / `Invoke-AzHArm`: `@odata.nextLink` /
  ARM `nextLink` paging, 429 + `Retry-After` backoff, `$select`/`$filter`/`$top`, and the
  users `signInActivity` permission-fallback from upstream.
- **Collector table** (`Data/`) — every BloodHound `kind` described declaratively: API surface,
  path template, api-version, `$select`, and (for derived kinds) the base collector + RBAC role
  GUID to filter on. The engine walks the dependency graph (subscriptions -> RBAC assignments ->
  owners/contributors/UAA) so base data is fetched once and fanned out, matching the Go pipeline.
- **Output** — the v5 envelope, byte-compatible with BloodHound CE.

## Key decisions

- **`Az.Accounts`, not `MSAL.PS`** — MSAL.PS is deprecated/archived (read-only since 2023, "not
  supported by Microsoft"). Az.Accounts is the maintained module that can mint both Graph and ARM
  tokens from one place.
- **Models are passthrough** — upstream models are essentially the raw Graph/ARM JSON plus a thin
  context wrapper (`tenantId`, `subscriptionId`, ...). The port passes through the
  `Invoke-RestMethod` objects and adds wrapper fields, so ~200 model structs do not need porting.
  `$select` lists control which fields appear, exactly as upstream.
- **Full parity** — all ~62 `kind` values are targeted, not an MVP subset.

## Gotchas inherited from upstream (handled deliberately, not blindly copied)

- Graph nested navigation (group/app/SP members & owners, app federated identity credentials) uses
  the **beta** endpoint; top-level lists use **v1.0**.
- ARM role assignments use api-version `2015-07-01`; `$filter=atScope()` is applied only for
  subscription and management-group scopes.
- Derived kinds (owners/contributors/user-access-admins/etc.) make **no** API call — they filter
  the role-assignment stream by `path.Base(roleDefinitionId)` against an RBAC role GUID.
- `roleEligibilityScheduleInstance` is a known upstream bug (its path is hardcoded to resource
  groups, not PIM eligibility) — flagged, not blindly replicated.

## License

GPLv3, as a derivative work of AzureHound. License headers are retained.
