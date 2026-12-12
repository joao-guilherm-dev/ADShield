@{
    RootModule           = 'ADShield.psm1'
    ModuleVersion        = '1.0.0'
    GUID                 = '949640aa-a8d6-463f-9bd1-f24934ccda6f'
    Author               = 'João Guilherme'
    CompanyName          = 'joao-guilherm-dev'
    Copyright            = '(c) 2026 João Guilherme. Licença MIT.'
    Description          = 'Auditoria somente-leitura de segurança do Active Directory, com relatório HTML, nota de 0 a 100 e mapeamento MITRE ATT&CK.'
    PowerShellVersion    = '5.1'
    CompatiblePSEditions = @('Desktop', 'Core')
    FunctionsToExport    = @('Invoke-ADShieldAudit', 'Export-ADShieldSnapshot', 'Get-ADShieldCheck')
    CmdletsToExport      = @()
    VariablesToExport    = @()
    AliasesToExport      = @()
    PrivateData          = @{
        PSData = @{
            Tags       = @('ActiveDirectory', 'Security', 'Audit', 'Hardening', 'MITRE', 'BlueTeam', 'Windows')
            LicenseUri = 'https://github.com/joao-guilherm-dev/ADShield/blob/main/LICENSE'
            ProjectUri = 'https://github.com/joao-guilherm-dev/ADShield'
        }
    }
}
