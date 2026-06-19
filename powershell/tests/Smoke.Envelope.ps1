# Validates the real Invoke-PSAzureHound output writer: stubs auth + collection,
# runs the command, then re-parses the produced file and checks the BloodHound CE
# envelope shape ({data:[{kind,data}],meta:{type,version,count}}).

$ErrorActionPreference = 'Stop'
$root = Join-Path $PSScriptRoot '..' 'PSAzureHound'

. (Join-Path $root 'Data/Constants.ps1')
. (Join-Path $root 'Data/Collectors.ps1')
. (Join-Path $root 'Private/Auth/AzHAuth.ps1')
. (Join-Path $root 'Private/Rest/AzHRest.ps1')
. (Join-Path $root 'Private/Collectors/AzHEngine.ps1')
. (Join-Path $root 'Public/Invoke-PSAzureHound.ps1')

# Stubs replacing the network-dependent pieces.
function Connect-AzHSession { param([Parameter(ValueFromRemainingArguments)]$rest) [pscustomobject]@{ TenantId = 'tid-123' } }
function Invoke-AzHCollection {
    param($Session, [scriptblock]$Emit, [string[]]$IncludeKinds)
    & $Emit 'AZUser'  ([pscustomobject]@{ id = 'u1'; displayName = 'Alice <test> & co'; tenantId = 'tid-123' })
    & $Emit 'AZGroup' ([pscustomobject]@{ id = 'g1'; displayName = 'Admins'; tenantId = 'tid-123' })
    & $Emit 'AZSubscriptionOwner' ([pscustomobject]@{ owners = @([pscustomobject]@{ owner = @{ id = 'ra1' }; subscriptionId = '/subscriptions/s1' }); subscriptionId = '/subscriptions/s1' })
}

$out = Join-Path ([System.IO.Path]::GetTempPath()) 'psazurehound-test.json'
$result = Invoke-PSAzureHound -DeviceCode -OutFile $out

Write-Host "--- raw file ---" -Foreground Cyan
Get-Content $out -Raw | Write-Host

$parsed = Get-Content $out -Raw | ConvertFrom-Json
$ok = $true
if ($parsed.meta.type -ne 'azure')   { Write-Host "FAIL meta.type=$($parsed.meta.type)" -Foreground Red; $ok = $false }
if ($parsed.meta.version -ne 5)      { Write-Host "FAIL meta.version=$($parsed.meta.version)" -Foreground Red; $ok = $false }
if ($parsed.meta.count -ne 3)        { Write-Host "FAIL meta.count=$($parsed.meta.count)" -Foreground Red; $ok = $false }
if ($parsed.data.Count -ne 3)        { Write-Host "FAIL data.Count=$($parsed.data.Count)" -Foreground Red; $ok = $false }
if ($parsed.data[0].kind -ne 'AZUser') { Write-Host "FAIL data[0].kind=$($parsed.data[0].kind)" -Foreground Red; $ok = $false }
if ($result.Count -ne 3)             { Write-Host "FAIL result.Count=$($result.Count)" -Foreground Red; $ok = $false }

Remove-Item $out -ErrorAction SilentlyContinue
Write-Host "---"
if ($ok) { Write-Host "Envelope OK: type=azure version=5 count=3, 3 data records, valid JSON" -Foreground Green }
else { exit 1 }
