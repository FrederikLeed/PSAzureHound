@{
    RootModule        = 'PSAzureHound.psm1'
    ModuleVersion     = '1.0.0'
    GUID              = '89d4b80f-6888-471f-8cc0-2a247d92ba59'
    Author            = 'PSAzureHound contributors'
    Description       = 'PowerShell port of AzureHound: collects Microsoft Azure / Entra ID data and writes a BloodHound Community Edition ingest file. Interactive logon supports MFA (device-code / auth-code) and enterprise applications (client secret / certificate).'
    PowerShellVersion = '7.0'

    # Az.Accounts is required only for the interactive (device-code / auth-code)
    # and enterprise-application flows; the refresh-token and JWT flows need no
    # module. It is therefore validated at runtime rather than hard-required here,
    # so JWT/refresh-token users are not forced to install it.
    # RequiredModules = @(@{ ModuleName = 'Az.Accounts'; ModuleVersion = '2.12.0' })

    FunctionsToExport = @('Invoke-PSAzureHound')
    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = @()

    PrivateData = @{
        PSData = @{
            Tags       = @('Azure', 'EntraID', 'BloodHound', 'AzureHound', 'Security', 'BloodHoundCE')
            LicenseUri = 'https://www.gnu.org/licenses/gpl-3.0.en.html'
            ProjectUri = 'https://github.com/FrederikLeed/PSAzureHound'
        }
    }
}
