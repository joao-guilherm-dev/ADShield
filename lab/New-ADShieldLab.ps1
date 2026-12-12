#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Monta um laboratório de AD "vulnerável de propósito" para testar o ADShield.

.DESCRIPTION
    USE SOMENTE EM UMA VM DE LABORATÓRIO. Este script ALTERA o Active Directory.

    Passo 1 (-Promote): instala o AD DS e promove o Windows Server a controlador de um novo
    domínio. O servidor reinicia sozinho no final.

    Passo 2 (-Populate): cria a OU "ADShield-Lab" com usuários, computadores e GPOs
    configurados errado de propósito, para que as verificações do ADShield disparem.

    Inatividade (ADS-001/002) não dá para simular: o AD preenche LastLogonDate sozinho.

.EXAMPLE
    .\New-ADShieldLab.ps1 -Promote -DomainName lab.local

.EXAMPLE
    .\New-ADShieldLab.ps1 -Populate
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Promote')]
    [switch]$Promote,

    [Parameter(ParameterSetName = 'Promote')]
    [ValidatePattern('^[a-z0-9-]+\.(local|lab|test|internal)$')]
    [string]$DomainName = 'lab.local',

    [Parameter(Mandatory, ParameterSetName = 'Populate')]
    [switch]$Populate,

    # Por segurança, -Populate se recusa a rodar em domínio com mais de 50 usuários (cara de produção).
    [Parameter(ParameterSetName = 'Populate')]
    [switch]$Force
)

function Get-LabPassword {
    # Senha aleatória gerada direto num SecureString (nunca existe em texto puro).
    $chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%*-_'.ToCharArray()
    $bytes = New-Object byte[] 24
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $secure = New-Object System.Security.SecureString
    foreach ($c in 'A', 'a', '1', '!') { $secure.AppendChar([char]$c) }
    foreach ($b in $bytes) { $secure.AppendChar($chars[$b % $chars.Length]) }
    $secure.MakeReadOnly()
    $secure
}

if ($Promote) {
    if ($PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Instalar AD DS e criar a floresta $DomainName")) {
        Install-WindowsFeature AD-Domain-Services -IncludeManagementTools | Out-Null
        $dsrm = Read-Host -AsSecureString 'Senha do modo de restauração (DSRM)'
        Install-ADDSForest -DomainName $DomainName -SafeModeAdministratorPassword $dsrm -InstallDns -Force
    }
    return
}

Import-Module ActiveDirectory, GroupPolicy -ErrorAction Stop
$domain = Get-ADDomain
$userCount = @(Get-ADUser -Filter * -ResultSetSize 60).Count
if ($userCount -gt 50 -and -not $Force) {
    throw "O domínio $($domain.DNSRoot) tem mais de 50 usuários e não parece um laboratório. Abortado."
}
if (-not $PSCmdlet.ShouldProcess($domain.DNSRoot, 'Criar objetos vulneráveis de propósito')) { return }

$ouName = 'ADShield-Lab'
$ou = "OU=$ouName,$($domain.DistinguishedName)"
if (-not (Get-ADOrganizationalUnit -Filter "Name -eq '$ouName'" -ErrorAction SilentlyContinue)) {
    New-ADOrganizationalUnit -Name $ouName -Path $domain.DistinguishedName -ProtectedFromAccidentalDeletion $false
}

function Add-LabUser {
    param([string]$Name, [hashtable]$Extra = @{})
    if (Get-ADUser -Filter "SamAccountName -eq '$Name'" -ErrorAction SilentlyContinue) { return }
    New-ADUser -Name $Name -SamAccountName $Name -Path $ou -AccountPassword (Get-LabPassword) -Enabled $true @Extra
    Write-Verbose "Usuário criado: $Name"
}

# Usuários limpos
'joao.silva', 'maria.souza' | ForEach-Object { Add-LabUser $_ }

# ADS-003 + ADS-007: conta de serviço com SPN e senha que nunca expira
Add-LabUser 'svc.web' @{ PasswordNeverExpires = $true; ServicePrincipalNames = @('HTTP/web01.' + $domain.DNSRoot) }
# ADS-007 + ADS-016: conta de serviço privilegiada com SPN
Add-LabUser 'svc.backup' @{ PasswordNeverExpires = $true; ServicePrincipalNames = @('MSSQLSvc/sql01.' + $domain.DNSRoot + ':1433') }
Add-ADGroupMember -Identity 'S-1-5-32-551' -Members 'svc.backup'
# ADS-008: sem pré-autenticação Kerberos
Add-LabUser 'ana.pereira'
Set-ADAccountControl -Identity 'ana.pereira' -DoesNotRequirePreAuth $true
# ADS-004: senha não obrigatória
Add-LabUser 'teste.temp'
Set-ADAccountControl -Identity 'teste.temp' -PasswordNotRequired $true
# ADS-009: usuário com delegação irrestrita
Add-LabUser 'pedro.costa'
Set-ADAccountControl -Identity 'pedro.costa' -TrustedForDelegation $true
# ADS-010: AdminCount órfão
Add-LabUser 'ex.admin'
Set-ADUser -Identity 'ex.admin' -Replace @{ adminCount = 1 }
# ADS-005: excesso de Domain Admins (grupo localizado pelo SID, funciona em AD em português)
$domainAdmins = Get-ADGroup -Identity "$($domain.DomainSID.Value)-512"
1..5 | ForEach-Object { Add-LabUser "ti.admin$_" }
Add-ADGroupMember -Identity $domainAdmins -Members (1..5 | ForEach-Object { "ti.admin$_" })

# Computadores
foreach ($c in @(
        @{ Name = 'SRV-APP02'; OS = 'Windows Server 2019 Standard'; Deleg = $true }   # ADS-009
        @{ Name = 'SRV-FILE01'; OS = 'Windows Server 2012 R2 Standard'; Deleg = $false } # ADS-014
        @{ Name = 'WS-002'; OS = 'Windows 10 Pro'; Deleg = $false }                     # ADS-012, ADS-014
    )) {
    if (-not (Get-ADComputer -Filter "Name -eq '$($c.Name)'" -ErrorAction SilentlyContinue)) {
        New-ADComputer -Name $c.Name -Path $ou -OperatingSystem $c.OS -TrustedForDelegation $c.Deleg
    }
}

# ADS-011: GPO vazia e sem vínculo
if (-not (Get-GPO -Name 'Teste - nao usar' -ErrorAction SilentlyContinue)) { New-GPO -Name 'Teste - nao usar' | Out-Null }

# ADS-013: política de senha fraca
Set-ADDefaultDomainPasswordPolicy -Identity $domain.DNSRoot -MinPasswordLength 7 -LockoutThreshold 0

# ADS-015: Convidado habilitado (RID 501)
Enable-ADAccount -Identity "$($domain.DomainSID.Value)-501"

Write-Output "Laboratório pronto em $ou. Agora rode: Invoke-ADShieldAudit -OutputPath .\relatorio"
