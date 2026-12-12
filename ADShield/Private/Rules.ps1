# Catálogo de verificações do ADShield.
# Cada regra é uma função pura sobre o snapshot: recebe ($Snapshot, $Context) e devolve
# a lista de itens afetados (strings). Lista vazia = sem achado.
# $Context: Now (datetime UTC), InactiveDays, PrivilegedPasswordDays, KrbtgtDays, MaxAdmins.

$script:ADShieldAdminGroups = @('Domain Admins', 'Enterprise Admins', 'Schema Admins')

$script:ADShieldRules = @(
    @{
        Id             = 'ADS-001'
        Title          = 'Usuários habilitados e inativos'
        Severity       = 'Medium'
        Mitre          = 'T1078.002'
        Description    = 'Contas habilitadas sem logon recente são alvo fácil: ninguém percebe quando alguém as usa.'
        Recommendation = 'Desabilite contas sem logon no período, mova para uma OU de quarentena e exclua após o prazo da política.'
        Test           = {
            param($Snapshot, $Context)
            foreach ($u in (Get-ADShieldEnabledUser $Snapshot)) {
                if (@(500, 501, 502) -contains [int]$u.Rid) { continue }
                $age = Get-ADShieldAgeDay $u.LastLogonDate $Context.Now
                if ($null -ne $age) {
                    if ($age -gt $Context.InactiveDays) {
                        '{0} (último logon: {1})' -f $u.SamAccountName, (Get-ADShieldShortDate $u.LastLogonDate)
                    }
                }
                else {
                    $created = Get-ADShieldAgeDay $u.WhenCreated $Context.Now
                    if ($null -ne $created -and $created -gt $Context.InactiveDays) {
                        '{0} (nunca fez logon, criada em {1})' -f $u.SamAccountName, (Get-ADShieldShortDate $u.WhenCreated)
                    }
                }
            }
        }
    },
    @{
        Id             = 'ADS-002'
        Title          = 'Computadores habilitados e inativos'
        Severity       = 'Low'
        Mitre          = 'T1078'
        Description    = 'Contas de computador abandonadas poluem o inventário e podem ser reaproveitadas por um atacante.'
        Recommendation = 'Desabilite computadores sem logon no período e remova após confirmar que a máquina não existe mais.'
        Test           = {
            param($Snapshot, $Context)
            foreach ($c in (Get-ADShieldEnabledComputer $Snapshot)) {
                $age = Get-ADShieldAgeDay $c.LastLogonDate $Context.Now
                if ($null -ne $age -and $age -gt $Context.InactiveDays) {
                    '{0} (último logon: {1})' -f $c.Name, (Get-ADShieldShortDate $c.LastLogonDate)
                }
            }
        }
    },
    @{
        Id             = 'ADS-003'
        Title          = 'Senha que nunca expira'
        Severity       = 'Medium'
        Mitre          = 'T1110'
        Description    = 'Senhas que nunca expiram ficam anos iguais; se vazarem, continuam valendo.'
        Recommendation = 'Remova a flag PasswordNeverExpires. Para contas de serviço, use gMSA (senha gerenciada pelo AD).'
        Test           = {
            param($Snapshot, $Context)
            foreach ($u in (Get-ADShieldEnabledUser $Snapshot)) {
                if ($u.PasswordNeverExpires -eq $true) { $u.SamAccountName }
            }
        }
    },
    @{
        Id             = 'ADS-004'
        Title          = 'Senha não obrigatória (PASSWD_NOTREQD)'
        Severity       = 'High'
        Mitre          = 'T1110'
        Description    = 'Com essa flag a conta pode ter senha em branco, ignorando a política do domínio.'
        Recommendation = 'Remova a flag: Set-ADUser <conta> -PasswordNotRequired $false, e defina uma senha forte.'
        Test           = {
            param($Snapshot, $Context)
            foreach ($u in (Get-ADShieldEnabledUser $Snapshot)) {
                if ($u.PasswordNotRequired -eq $true) { $u.SamAccountName }
            }
        }
    },
    @{
        Id             = 'ADS-005'
        Title          = 'Excesso de administradores do domínio'
        Severity       = 'High'
        Mitre          = 'T1078.002'
        Description    = 'Cada conta em Domain/Enterprise/Schema Admins é uma chave mestra do domínio. Quanto menos, melhor.'
        Recommendation = 'Mantenha só o necessário (ideal: até 5). Use contas administrativas separadas e delegação por OU no lugar de Domain Admins.'
        Test           = {
            param($Snapshot, $Context)
            $enabled = @{}
            foreach ($u in (Get-ADShieldEnabledUser $Snapshot)) { $enabled["$($u.SamAccountName)".ToLowerInvariant()] = $true }
            $admins = @(Get-ADShieldPrivilegedMember -Snapshot $Snapshot -Group $script:ADShieldAdminGroups |
                    Where-Object { $enabled.ContainsKey($_) })
            if ($admins.Count -gt $Context.MaxAdmins) { $admins }
        }
    },
    @{
        Id             = 'ADS-006'
        Title          = 'Senha do krbtgt antiga'
        Severity       = 'High'
        Mitre          = 'T1558.001'
        Description    = 'Quem obtém o hash do krbtgt forja Golden Tickets. Trocar a senha periodicamente invalida tickets forjados.'
        Recommendation = 'Troque a senha do krbtgt duas vezes (com intervalo maior que a vida do ticket, ex.: 10h) usando o script oficial da Microsoft.'
        Test           = {
            param($Snapshot, $Context)
            $k = @(Get-ADShieldList $Snapshot.Users) | Where-Object { [int]$_.Rid -eq 502 -or $_.SamAccountName -eq 'krbtgt' } | Select-Object -First 1
            if ($k) {
                $age = Get-ADShieldAgeDay $k.PasswordLastSet $Context.Now
                if ($null -eq $age -or $age -gt $Context.KrbtgtDays) {
                    'krbtgt (senha trocada em {0})' -f (Get-ADShieldShortDate $k.PasswordLastSet)
                }
            }
        }
    },
    @{
        Id             = 'ADS-007'
        Title          = 'Contas vulneráveis a Kerberoasting'
        Severity       = 'High'
        Mitre          = 'T1558.003'
        Description    = 'Qualquer usuário do domínio pode pedir um ticket de serviço para contas com SPN e quebrar a senha offline.'
        Recommendation = 'Migre para gMSA. Se não der, use senha com 25+ caracteres e AES apenas. Contas privilegiadas com SPN são prioridade máxima.'
        Test           = {
            param($Snapshot, $Context)
            $priv = Get-ADShieldPrivilegedMember -Snapshot $Snapshot
            foreach ($u in (Get-ADShieldEnabledUser $Snapshot)) {
                if ([int]$u.Rid -eq 502) { continue }
                $spns = @(Get-ADShieldList $u.ServicePrincipalNames)
                if ($spns.Count -gt 0) {
                    $label = $u.SamAccountName
                    if ($priv -contains "$($u.SamAccountName)".ToLowerInvariant()) { $label += ' (privilegiada)' }
                    '{0} [{1}]' -f $label, ($spns -join ', ')
                }
            }
        }
    },
    @{
        Id             = 'ADS-008'
        Title          = 'Contas vulneráveis a AS-REP Roasting'
        Severity       = 'High'
        Mitre          = 'T1558.004'
        Description    = 'Sem pré-autenticação Kerberos, qualquer um pede um AS-REP da conta e quebra a senha offline, sem nem estar logado.'
        Recommendation = 'Habilite a pré-autenticação: Set-ADAccountControl <conta> -DoesNotRequirePreAuth $false.'
        Test           = {
            param($Snapshot, $Context)
            foreach ($u in (Get-ADShieldEnabledUser $Snapshot)) {
                if ($u.DoesNotRequirePreAuth -eq $true) { $u.SamAccountName }
            }
        }
    },
    @{
        Id             = 'ADS-009'
        Title          = 'Delegação irrestrita (fora dos DCs)'
        Severity       = 'Critical'
        Mitre          = 'T1558'
        Description    = 'Máquinas com delegação irrestrita guardam o TGT de quem se autentica nelas. Comprometer uma delas pode render o TGT de um admin.'
        Recommendation = 'Troque por delegação restrita (ou baseada em recurso) e marque contas sensíveis como "não pode ser delegada" / Protected Users.'
        Test           = {
            param($Snapshot, $Context)
            foreach ($c in (Get-ADShieldEnabledComputer $Snapshot)) {
                if ($c.TrustedForDelegation -eq $true -and $c.IsDomainController -ne $true) { '{0} (computador)' -f $c.Name }
            }
            foreach ($u in (Get-ADShieldEnabledUser $Snapshot)) {
                if ($u.TrustedForDelegation -eq $true) { '{0} (usuário)' -f $u.SamAccountName }
            }
        }
    },
    @{
        Id             = 'ADS-010'
        Title          = 'AdminCount órfão'
        Severity       = 'Low'
        Mitre          = 'T1078.002'
        Description    = 'Contas que já foram privilegiadas mantêm AdminCount=1 e ACLs travadas pelo SDProp, mesmo fora dos grupos.'
        Recommendation = 'Zere o AdminCount e reative a herança de permissões da conta.'
        Test           = {
            param($Snapshot, $Context)
            $priv = Get-ADShieldPrivilegedMember -Snapshot $Snapshot
            foreach ($u in (Get-ADShieldEnabledUser $Snapshot)) {
                if ([int]$u.AdminCount -eq 1 -and -not ($priv -contains "$($u.SamAccountName)".ToLowerInvariant())) {
                    $u.SamAccountName
                }
            }
        }
    },
    @{
        Id             = 'ADS-011'
        Title          = 'GPOs vazias ou desvinculadas'
        Severity       = 'Low'
        Mitre          = 'T1484.001'
        Description    = 'GPOs sem configuração ou sem vínculo só aumentam a superfície e confundem quem administra.'
        Recommendation = 'Faça backup (Backup-GPO) e remova as GPOs sem uso, ou vincule-as onde deveriam estar.'
        Test           = {
            param($Snapshot, $Context)
            foreach ($g in (Get-ADShieldList $Snapshot.GPOs)) {
                $empty = ([int]$g.UserVersion -eq 0 -and [int]$g.ComputerVersion -eq 0)
                $reasons = @()
                if ($empty) { $reasons += 'vazia' }
                if ($g.Linked -ne $true) { $reasons += 'sem vínculo' }
                if ($reasons.Count -gt 0) { '{0} ({1})' -f $g.DisplayName, ($reasons -join ', ') }
            }
        }
    },
    @{
        Id             = 'ADS-012'
        Title          = 'Computadores sem LAPS'
        Severity       = 'High'
        Mitre          = 'T1078.003'
        Description    = 'Sem LAPS, a senha do administrador local costuma ser igual em todas as máquinas: comprometeu uma, comprometeu todas.'
        Recommendation = 'Implante o Windows LAPS (nativo desde abril/2023) via GPO ou Intune.'
        Test           = {
            param($Snapshot, $Context)
            foreach ($c in (Get-ADShieldEnabledComputer $Snapshot)) {
                if ($c.IsDomainController -ne $true -and $c.LapsPresent -ne $true) { $c.Name }
            }
        }
    },
    @{
        Id             = 'ADS-013'
        Title          = 'Política de senha fraca'
        Severity       = 'High'
        Mitre          = 'T1110'
        Description    = 'A política padrão do domínio define o mínimo para todo mundo. Política fraca facilita força bruta e password spraying.'
        Recommendation = 'Mínimo de 12 caracteres (14+ para admins), complexidade ativa, bloqueio após 5–10 tentativas e histórico de 24 senhas.'
        Test           = {
            param($Snapshot, $Context)
            $p = $Snapshot.Domain.PasswordPolicy
            if ($null -eq $p) { 'Política de senha não coletada'; return }
            if ([int]$p.MinPasswordLength -lt 12) { 'Tamanho mínimo {0} (recomendado: 12 ou mais)' -f $p.MinPasswordLength }
            if ($p.ComplexityEnabled -ne $true) { 'Complexidade desativada' }
            if ([int]$p.LockoutThreshold -eq 0) { 'Bloqueio de conta desativado (limite 0)' }
            if ([int]$p.PasswordHistoryCount -lt 12) { 'Histórico de apenas {0} senhas (recomendado: 24)' -f $p.PasswordHistoryCount }
        }
    },
    @{
        Id             = 'ADS-014'
        Title          = 'Sistemas operacionais sem suporte'
        Severity       = 'High'
        Mitre          = 'T1210'
        Description    = 'Sistemas fora do suporte não recebem correções de segurança: são a porta de entrada clássica para movimentação lateral.'
        Recommendation = 'Atualize ou isole em VLAN restrita. Se o upgrade não for possível agora, avalie as ESU (atualizações estendidas) pagas.'
        Test           = {
            param($Snapshot, $Context)
            $eol = 'Windows (XP|Vista|7|8(\.1)?)\b|Windows Server (2000|2003|2008|2012)'
            foreach ($c in (Get-ADShieldEnabledComputer $Snapshot)) {
                $os = "$($c.OperatingSystem)"
                $win10 = ($os -match 'Windows 10' -and $os -notmatch 'LTS[BC]')
                if ($os -match $eol -or $win10) { '{0} ({1})' -f $c.Name, $os }
            }
        }
    },
    @{
        Id             = 'ADS-015'
        Title          = 'Conta Convidado (Guest) habilitada'
        Severity       = 'Medium'
        Mitre          = 'T1078.001'
        Description    = 'A conta Convidado permite acesso sem identificação de quem está usando.'
        Recommendation = 'Desabilite a conta Convidado (RID 501).'
        Test           = {
            param($Snapshot, $Context)
            foreach ($u in (Get-ADShieldEnabledUser $Snapshot)) {
                if ([int]$u.Rid -eq 501) { $u.SamAccountName }
            }
        }
    },
    @{
        Id             = 'ADS-016'
        Title          = 'Contas privilegiadas com senha antiga'
        Severity       = 'Medium'
        Mitre          = 'T1078.002'
        Description    = 'Senha de conta privilegiada sem troca há mais de um ano aumenta o estrago de qualquer vazamento antigo.'
        Recommendation = 'Troque as senhas das contas privilegiadas e adote rotação (ou PAM/gMSA para contas de serviço).'
        Test           = {
            param($Snapshot, $Context)
            $priv = Get-ADShieldPrivilegedMember -Snapshot $Snapshot
            foreach ($u in (Get-ADShieldEnabledUser $Snapshot)) {
                if (-not ($priv -contains "$($u.SamAccountName)".ToLowerInvariant())) { continue }
                $age = Get-ADShieldAgeDay $u.PasswordLastSet $Context.Now
                if ($null -eq $age -or $age -gt $Context.PrivilegedPasswordDays) {
                    '{0} (senha trocada em {1})' -f $u.SamAccountName, (Get-ADShieldShortDate $u.PasswordLastSet)
                }
            }
        }
    }
)

function Get-ADShieldRuleCatalog {
    [CmdletBinding()]
    param()
    $script:ADShieldRules
}

function Invoke-ADShieldRule {
    <#
    .SYNOPSIS
        Executa todas as regras do catálogo sobre o snapshot e devolve os achados,
        ordenados do mais grave para o menos grave.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$Snapshot,
        [Parameter(Mandatory)][hashtable]$Context
    )

    $findings = foreach ($rule in (Get-ADShieldRuleCatalog)) {
        try {
            $affected = @(& $rule.Test $Snapshot $Context | Where-Object { $null -ne $_ -and "$_" -ne '' })
        }
        catch {
            Write-Warning ("Regra {0} falhou e foi ignorada: {1}" -f $rule.Id, $_.Exception.Message)
            continue
        }
        if ($affected.Count -eq 0) { continue }

        [pscustomobject]@{
            Id             = $rule.Id
            Title          = $rule.Title
            Severity       = $rule.Severity
            SeverityLabel  = Get-ADShieldSeverityLabel $rule.Severity
            Mitre          = $rule.Mitre
            Description    = $rule.Description
            Recommendation = $rule.Recommendation
            Count          = $affected.Count
            Affected       = [string[]]$affected
        }
    }

    @($findings) | Sort-Object -Property @{ Expression = { Get-ADShieldSeverityWeight $_.Severity }; Descending = $true }, Id
}
