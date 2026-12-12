function Get-ADShieldSnapshot {
    <#
    .SYNOPSIS
        Coleta do Active Directory os dados que as regras precisam. SOMENTE LEITURA.
    .DESCRIPTION
        Requer o módulo ActiveDirectory (RSAT). Não usa o módulo GroupPolicy: GPOs e vínculos
        são lidos direto do LDAP (CN=Policies e atributo gPLink).
        Grupos privilegiados são localizados por SID/RID bem-conhecido, então funciona em AD
        com nomes traduzidos (ex.: "Admins. do domínio").
    #>
    [CmdletBinding()]
    param([string]$Server)

    if (-not (Get-Module -ListAvailable -Name ActiveDirectory)) {
        throw 'Módulo ActiveDirectory não encontrado. Instale o RSAT (Add-WindowsCapability -Online -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0) ou use -FromSnapshot com um snapshot exportado.'
    }
    Import-Module ActiveDirectory -ErrorAction Stop -Verbose:$false

    $ad = @{}
    if ($Server) { $ad.Server = $Server }

    Write-Verbose 'Lendo domínio e política de senha...'
    $domain = Get-ADDomain @ad
    $rootDse = Get-ADRootDSE @ad
    $policy = Get-ADDefaultDomainPasswordPolicy @ad

    # --- LAPS: só pede o atributo se ele existir no schema (pedir atributo inexistente gera erro)
    $lapsAttributes = @()
    foreach ($attr in 'ms-Mcs-AdmPwdExpirationTime', 'msLAPS-PasswordExpirationTime') {
        $found = Get-ADObject @ad -SearchBase $rootDse.schemaNamingContext -LDAPFilter "(lDAPDisplayName=$attr)" -ErrorAction SilentlyContinue
        if ($found) { $lapsAttributes += $attr }
    }
    if ($lapsAttributes.Count -eq 0) { Write-Verbose 'Nenhum atributo de LAPS no schema: LAPS não implantado.' }

    Write-Verbose 'Lendo usuários...'
    $userProps = 'LastLogonDate', 'PasswordLastSet', 'PasswordNeverExpires', 'PasswordNotRequired', 'DoesNotRequirePreAuth',
    'ServicePrincipalName', 'AdminCount', 'TrustedForDelegation', 'WhenCreated', 'Description'
    $users = foreach ($u in (Get-ADUser @ad -Filter * -Properties $userProps)) {
        [pscustomobject]@{
            SamAccountName        = $u.SamAccountName
            Rid                   = [int]($u.SID.Value.Split('-')[-1])
            Enabled               = [bool]$u.Enabled
            LastLogonDate         = Format-ADShieldDate $u.LastLogonDate
            PasswordLastSet       = Format-ADShieldDate $u.PasswordLastSet
            WhenCreated           = Format-ADShieldDate $u.WhenCreated
            PasswordNeverExpires  = [bool]$u.PasswordNeverExpires
            PasswordNotRequired   = [bool]$u.PasswordNotRequired
            DoesNotRequirePreAuth = [bool]$u.DoesNotRequirePreAuth
            ServicePrincipalNames = @($u.ServicePrincipalName)
            AdminCount            = [int]$u.AdminCount
            TrustedForDelegation  = [bool]$u.TrustedForDelegation
            Description           = [string]$u.Description
        }
    }

    Write-Verbose 'Lendo computadores...'
    $computerProps = @('LastLogonDate', 'OperatingSystem', 'TrustedForDelegation', 'PrimaryGroupID') + $lapsAttributes
    $computers = foreach ($c in (Get-ADComputer @ad -Filter * -Properties $computerProps)) {
        $hasLaps = $false
        foreach ($attr in $lapsAttributes) { if ($null -ne $c.$attr) { $hasLaps = $true } }
        [pscustomobject]@{
            Name                 = $c.Name
            Enabled              = [bool]$c.Enabled
            LastLogonDate        = Format-ADShieldDate $c.LastLogonDate
            OperatingSystem      = [string]$c.OperatingSystem
            TrustedForDelegation = [bool]$c.TrustedForDelegation
            IsDomainController   = (@(516, 521) -contains [int]$c.PrimaryGroupID)
            LapsPresent          = $hasLaps
        }
    }

    Write-Verbose 'Lendo grupos privilegiados (por SID)...'
    $privileged = [ordered]@{}
    $domainSid = $domain.DomainSID.Value
    $forestSid = $domainSid
    $forestAd = $ad
    if ($domain.Forest -ne $domain.DNSRoot) {
        try {
            $forestAd = @{ Server = $domain.Forest }
            $forestSid = (Get-ADDomain -Identity $domain.Forest -Server $domain.Forest).DomainSID.Value
        }
        catch { Write-Warning "Não foi possível consultar o domínio raiz da floresta: $($_.Exception.Message)" }
    }
    $wellKnown = [ordered]@{
        'Domain Admins'     = @{ Sid = "$domainSid-512"; Ad = $ad }
        'Enterprise Admins' = @{ Sid = "$forestSid-519"; Ad = $forestAd }
        'Schema Admins'     = @{ Sid = "$forestSid-518"; Ad = $forestAd }
        'Administrators'    = @{ Sid = 'S-1-5-32-544'; Ad = $ad }
        'Account Operators' = @{ Sid = 'S-1-5-32-548'; Ad = $ad }
        'Server Operators'  = @{ Sid = 'S-1-5-32-549'; Ad = $ad }
        'Print Operators'   = @{ Sid = 'S-1-5-32-550'; Ad = $ad }
        'Backup Operators'  = @{ Sid = 'S-1-5-32-551'; Ad = $ad }
    }
    foreach ($name in $wellKnown.Keys) {
        $entry = $wellKnown[$name]
        $groupAd = $entry.Ad
        try {
            $members = Get-ADGroupMember @groupAd -Identity $entry.Sid -Recursive -ErrorAction Stop |
                Where-Object { $_.objectClass -eq 'user' } |
                ForEach-Object { $_.SamAccountName }
            $privileged[$name] = @($members)
        }
        catch {
            Write-Warning "Não foi possível ler o grupo $name ($($entry.Sid)): $($_.Exception.Message)"
            $privileged[$name] = @()
        }
    }

    Write-Verbose 'Lendo GPOs e vínculos...'
    $linkScopes = @($domain.DistinguishedName, "CN=Sites,$($rootDse.configurationNamingContext)")
    $linked = @{}
    foreach ($scope in $linkScopes) {
        $containers = Get-ADObject @ad -SearchBase $scope -LDAPFilter '(gPLink=*)' -Properties gPLink -ErrorAction SilentlyContinue
        foreach ($obj in $containers) {
            foreach ($m in [regex]::Matches([string]$obj.gPLink, '\{[0-9A-Fa-f\-]{36}\}')) {
                $linked[$m.Value.ToUpperInvariant()] = $true
            }
        }
    }
    $gpoBase = "CN=Policies,CN=System,$($domain.DistinguishedName)"
    $gpos = foreach ($g in (Get-ADObject @ad -SearchBase $gpoBase -SearchScope OneLevel -LDAPFilter '(objectClass=groupPolicyContainer)' -Properties displayName, versionNumber, whenChanged)) {
        $version = [int]$g.versionNumber
        [pscustomobject]@{
            DisplayName     = [string]$g.displayName
            Guid            = [string]$g.Name
            Linked          = $linked.ContainsKey(([string]$g.Name).ToUpperInvariant())
            UserVersion     = ($version -shr 16)
            ComputerVersion = ($version -band 0xFFFF)
            WhenChanged     = Format-ADShieldDate $g.whenChanged
        }
    }

    $moduleVersion = $MyInvocation.MyCommand.Module.Version
    [pscustomobject]@{
        Meta             = [pscustomobject]@{
            Domain      = $domain.DNSRoot
            CollectedAt = Format-ADShieldDate (Get-Date)
            Tool        = "ADShield $moduleVersion"
        }
        Domain           = [pscustomobject]@{
            DnsRoot        = $domain.DNSRoot
            DomainMode     = [string]$domain.DomainMode
            ForestMode     = [string](Get-ADForest @ad).ForestMode
            PasswordPolicy = [pscustomobject]@{
                MinPasswordLength    = [int]$policy.MinPasswordLength
                ComplexityEnabled    = [bool]$policy.ComplexityEnabled
                LockoutThreshold     = [int]$policy.LockoutThreshold
                PasswordHistoryCount = [int]$policy.PasswordHistoryCount
                MaxPasswordAgeDays   = [int]$policy.MaxPasswordAge.TotalDays
            }
        }
        Users            = @($users)
        Computers        = @($computers)
        PrivilegedGroups = [pscustomobject]$privileged
        GPOs             = @($gpos)
    }
}
