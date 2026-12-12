#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

BeforeAll {
    $script:Root = Split-Path -Path $PSScriptRoot -Parent
    $script:Sample = Join-Path $Root 'samples/snapshot-exemplo.json'
    Import-Module (Join-Path $Root 'ADShield/ADShield.psd1') -Force

    function Get-SampleSnapshot {
        Get-Content -LiteralPath $script:Sample -Raw -Encoding UTF8 | ConvertFrom-Json
    }

    function Save-Snapshot {
        param($Snapshot, [string]$Name)
        $path = Join-Path $TestDrive "$Name.json"
        $Snapshot | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $path -Encoding UTF8
        $path
    }

    function Get-CleanSnapshot {
        [pscustomobject]@{
            Meta             = [pscustomobject]@{ Domain = 'limpo.local'; CollectedAt = '2026-12-01T12:00:00Z' }
            Domain           = [pscustomobject]@{
                PasswordPolicy = [pscustomobject]@{ MinPasswordLength = 14; ComplexityEnabled = $true; LockoutThreshold = 10; PasswordHistoryCount = 24 }
            }
            Users            = @(
                [pscustomobject]@{ SamAccountName = 'administrator'; Rid = 500; Enabled = $true; LastLogonDate = '2026-11-30T10:00:00Z'; PasswordLastSet = '2026-09-01T10:00:00Z'; WhenCreated = '2020-01-01T00:00:00Z'; PasswordNeverExpires = $false; PasswordNotRequired = $false; DoesNotRequirePreAuth = $false; ServicePrincipalNames = @(); AdminCount = 1; TrustedForDelegation = $false },
                [pscustomobject]@{ SamAccountName = 'krbtgt'; Rid = 502; Enabled = $false; LastLogonDate = $null; PasswordLastSet = '2026-10-01T10:00:00Z'; WhenCreated = '2020-01-01T00:00:00Z'; PasswordNeverExpires = $false; PasswordNotRequired = $false; DoesNotRequirePreAuth = $false; ServicePrincipalNames = @('kadmin/changepw'); AdminCount = 1; TrustedForDelegation = $false }
            )
            Computers        = @(
                [pscustomobject]@{ Name = 'DC01'; Enabled = $true; LastLogonDate = '2026-11-30T10:00:00Z'; OperatingSystem = 'Windows Server 2025 Datacenter'; TrustedForDelegation = $true; IsDomainController = $true; LapsPresent = $false },
                [pscustomobject]@{ Name = 'WS-01'; Enabled = $true; LastLogonDate = '2026-11-30T10:00:00Z'; OperatingSystem = 'Windows 11 Enterprise'; TrustedForDelegation = $false; IsDomainController = $false; LapsPresent = $true }
            )
            PrivilegedGroups = [pscustomobject]@{ 'Domain Admins' = @('administrator'); 'Administrators' = @('administrator') }
            GPOs             = @([pscustomobject]@{ DisplayName = 'Default Domain Policy'; Linked = $true; UserVersion = 0; ComputerVersion = 3 })
        }
    }
}

Describe 'Catálogo de verificações' {
    It 'tem 16 verificações com IDs únicos' {
        $checks = @(Get-ADShieldCheck)
        $checks.Count | Should -Be 16
        @($checks.Id | Sort-Object -Unique).Count | Should -Be 16
    }

    It 'toda verificação tem severidade válida, MITRE e recomendação' {
        foreach ($c in Get-ADShieldCheck) {
            $c.Severity | Should -BeIn @('Critical', 'High', 'Medium', 'Low')
            $c.Mitre | Should -Match '^T\d{4}(\.\d{3})?$'
            $c.Recommendation | Should -Not -BeNullOrEmpty
        }
    }

    It 'filtra por severidade' {
        (Get-ADShieldCheck -Severity Critical).Id | Should -Be 'ADS-009'
    }
}

Describe 'Regras sobre o snapshot de exemplo' {
    BeforeAll {
        $script:Result = Invoke-ADShieldAudit -FromSnapshot $Sample -OutputPath (Join-Path $TestDrive 'exemplo')
        $script:ById = @{}
        foreach ($f in $Result.Findings) { $script:ById[$f.Id] = ($f.Affected -join "`n") }
    }

    It '<Id> aponta <Hit> e ignora <Miss>' -TestCases @(
        @{ Id = 'ADS-001'; Hit = 'carlos.antigo'; Miss = 'joao.silva' }
        @{ Id = 'ADS-001'; Hit = 'estagiario.2024 (nunca fez logon'; Miss = 'guest' }
        @{ Id = 'ADS-002'; Hit = 'WS-003'; Miss = 'WS-OLD' }
        @{ Id = 'ADS-003'; Hit = 'svc.web'; Miss = 'desligado.user' }
        @{ Id = 'ADS-004'; Hit = 'teste.temp'; Miss = 'maria.souza' }
        @{ Id = 'ADS-005'; Hit = 'ti.admin5'; Miss = 'svc.backup' }
        @{ Id = 'ADS-006'; Hit = 'krbtgt (senha trocada em 10/03/2021)'; Miss = 'administrator' }
        @{ Id = 'ADS-007'; Hit = 'svc.backup (privilegiada)'; Miss = 'krbtgt' }
        @{ Id = 'ADS-008'; Hit = 'ana.pereira'; Miss = 'joao.silva' }
        @{ Id = 'ADS-009'; Hit = 'SRV-APP02 (computador)'; Miss = 'DC01' }
        @{ Id = 'ADS-009'; Hit = 'pedro.costa (usuário)'; Miss = 'svc.web' }
        @{ Id = 'ADS-010'; Hit = 'ex.admin'; Miss = 'ti.admin1' }
        @{ Id = 'ADS-011'; Hit = 'Teste - nao usar (vazia, sem vínculo)'; Miss = 'Default Domain Policy' }
        @{ Id = 'ADS-012'; Hit = 'WS-002'; Miss = 'DC01' }
        @{ Id = 'ADS-013'; Hit = 'Bloqueio de conta desativado'; Miss = 'Complexidade' }
        @{ Id = 'ADS-014'; Hit = 'SRV-FILE01'; Miss = 'WS-LTSC' }
        @{ Id = 'ADS-015'; Hit = 'guest'; Miss = 'administrator' }
        @{ Id = 'ADS-016'; Hit = 'svc.backup'; Miss = 'ti.admin1' }
    ) {
        $ById.ContainsKey($Id) | Should -BeTrue -Because "$Id deveria ter disparado"
        $ById[$Id] | Should -Match ([regex]::Escape($Hit))
        $ById[$Id] | Should -Not -Match ([regex]::Escape($Miss))
    }

    It 'dispara as 16 regras e calcula a nota 2 (F)' {
        $Result.Findings.Count | Should -Be 16
        $Result.Score | Should -Be 2
        $Result.Grade | Should -Be 'F'
    }

    It 'ordena do mais grave para o menos grave' {
        $Result.Findings[0].Severity | Should -Be 'Critical'
        $Result.Findings[-1].Severity | Should -Be 'Low'
    }

    It 'nunca acusa contas desabilitadas' {
        ($Result.Findings.Affected -join "`n") | Should -Not -Match 'desligado\.user|WS-OLD'
    }
}

Describe 'Domínio bem configurado' {
    It 'tira nota 100 (A) sem achados' {
        $path = Save-Snapshot (Get-CleanSnapshot) 'limpo'
        $r = Invoke-ADShieldAudit -FromSnapshot $path -OutputPath (Join-Path $TestDrive 'limpo')
        @($r.Findings).Count | Should -Be 0
        $r.Score | Should -Be 100
        $r.Grade | Should -Be 'A'
        Get-Content -LiteralPath $r.ReportPath -Raw | Should -Match 'Nenhum achado'
        Test-Path -LiteralPath $r.CsvPath | Should -BeTrue
    }
}

Describe 'Parâmetros' {
    It '-InactiveDays maior deixa de acusar quem logou há 9 meses' {
        $r = Invoke-ADShieldAudit -FromSnapshot $Sample -OutputPath (Join-Path $TestDrive 'dias') -InactiveDays 400
        $aff = (@($r.Findings | Where-Object Id -EQ 'ADS-001').Affected) -join "`n"
        $aff | Should -Not -Match 'carlos\.antigo'
        $aff | Should -Match 'estagiario\.2024'
    }

    It 'falha com mensagem clara para snapshot incompleto' {
        $path = Join-Path $TestDrive 'quebrado.json'
        '{"Meta":{"Domain":"x"}}' | Set-Content -LiteralPath $path
        { Invoke-ADShieldAudit -FromSnapshot $path -OutputPath $TestDrive } | Should -Throw '*Snapshot inválido*'
    }
}

Describe 'Saídas' {
    BeforeAll {
        $script:Out = Invoke-ADShieldAudit -FromSnapshot $Sample -OutputPath (Join-Path $TestDrive 'saidas')
    }

    It 'gera HTML, CSV e JSON' {
        Test-Path -LiteralPath $Out.ReportPath | Should -BeTrue
        Test-Path -LiteralPath $Out.CsvPath | Should -BeTrue
        Test-Path -LiteralPath $Out.JsonPath | Should -BeTrue
    }

    It 'CSV usa ";" e tem uma linha por achado' {
        @(Import-Csv -LiteralPath $Out.CsvPath -Delimiter ';').Count | Should -Be 16
    }

    It 'JSON traz nota e achados' {
        $j = Get-Content -LiteralPath $Out.JsonPath -Raw -Encoding UTF8 | ConvertFrom-Json
        $j.Score | Should -Be 2
        @($j.Findings).Count | Should -Be 16
    }

    It 'HTML linka a técnica no MITRE ATT&CK' {
        Get-Content -LiteralPath $Out.ReportPath -Raw | Should -Match 'attack\.mitre\.org/techniques/T1558/003/'
    }
}

Describe 'Segurança do relatório' {
    It 'codifica HTML vindo do AD (sem XSS)' {
        $s = Get-SampleSnapshot
        $s.Meta.Domain = '<script>alert(1)</script>.local'
        $s.GPOs[3].DisplayName = '<img src=x onerror=alert(2)>'
        $r = Invoke-ADShieldAudit -FromSnapshot (Save-Snapshot $s 'xss') -OutputPath (Join-Path $TestDrive 'xss')
        $html = Get-Content -LiteralPath $r.ReportPath -Raw
        $html | Should -Not -Match '<script>alert'
        $html | Should -Not -Match '<img src=x'
        $html | Should -Match '&lt;script&gt;alert\(1\)&lt;/script&gt;'
    }

    It 'limita a lista do HTML a 200 itens e mostra o restante como +N' {
        $s = Get-SampleSnapshot
        $template = $s.Users | Where-Object SamAccountName -EQ 'carlos.antigo'
        $extra = foreach ($i in 1..250) {
            $u = $template | ConvertTo-Json | ConvertFrom-Json
            $u.SamAccountName = "inativo$i"
            $u.Rid = 5000 + $i
            $u
        }
        $s.Users = @($s.Users) + @($extra)
        $r = Invoke-ADShieldAudit -FromSnapshot (Save-Snapshot $s 'grande') -OutputPath (Join-Path $TestDrive 'grande')
        @($r.Findings | Where-Object Id -EQ 'ADS-001').Count | Should -Be 1
        (Get-Content -LiteralPath $r.ReportPath -Raw) | Should -Match '\+52 itens'
    }
}

Describe 'Datas' {
    It 'aceita string ISO e DateTime (PS 5.1 e 7)' {
        InModuleScope ADShield {
            $fromString = ConvertTo-ADShieldDate '2026-12-01T12:00:00Z'
            $fromDate = ConvertTo-ADShieldDate ([datetime]::new(2026, 12, 1, 12, 0, 0, [System.DateTimeKind]::Utc))
            $fromString | Should -Be $fromDate
            $fromString.Kind | Should -Be 'Utc'
            ConvertTo-ADShieldDate $null | Should -BeNullOrEmpty
            ConvertTo-ADShieldDate '' | Should -BeNullOrEmpty
        }
    }
}

Describe 'Qualidade do código' {
    BeforeAll {
        $script:CodeFiles = Get-ChildItem -Path (Join-Path $Root 'ADShield') -Recurse -Include '*.ps1', '*.psm1', '*.psd1'
    }

    It 'nenhum cmdlet que altera o AD dentro do módulo (somente leitura)' {
        $pattern = '\b(Set|New|Remove|Add|Move|Rename|Enable|Disable|Unlock|Clear|Reset)-AD[A-Za-z]+'
        foreach ($f in $CodeFiles) {
            # Recomendações de correção são texto entre aspas; código executável não pode chamar esses cmdlets.
            $tokens = $null; $errors = $null
            [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tokens, [ref]$errors) | Out-Null
            $commands = $tokens | Where-Object { $_.TokenFlags -band [System.Management.Automation.Language.TokenFlags]::CommandName }
            ($commands.Text -join ' ') | Should -Not -Match $pattern -Because $f.Name
        }
    }

    It 'arquivos com acento estão em UTF-8 com BOM (Windows PowerShell 5.1)' {
        foreach ($f in $CodeFiles) {
            $bytes = [System.IO.File]::ReadAllBytes($f.FullName)
            ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) |
                Should -BeTrue -Because "$($f.Name) precisa de BOM"
        }
    }

    It 'passa no PSScriptAnalyzer' -Skip:(-not (Get-Module -ListAvailable PSScriptAnalyzer)) {
        $settings = Join-Path $Root 'PSScriptAnalyzerSettings.psd1'
        $issues = @(Invoke-ScriptAnalyzer -Path (Join-Path $Root 'ADShield') -Recurse -Settings $settings)
        ($issues | ForEach-Object { '{0}:{1} {2}' -f $_.ScriptName, $_.Line, $_.RuleName }) -join "`n" | Should -BeNullOrEmpty
    }
}

Describe 'Coleta online' {
    It 'explica como instalar o RSAT quando o módulo ActiveDirectory não existe' -Skip:([bool](Get-Module -ListAvailable ActiveDirectory)) {
        { Export-ADShieldSnapshot -Path (Join-Path $TestDrive 'x.json') } | Should -Throw '*ActiveDirectory*'
    }
}
