function Invoke-ADShieldAudit {
    <#
    .SYNOPSIS
        Audita a segurança do Active Directory e gera relatório HTML, CSV e JSON.
    .DESCRIPTION
        Somente leitura: nenhuma alteração é feita no AD.
        Sem -FromSnapshot, coleta direto do domínio (requer RSAT / módulo ActiveDirectory).
        Com -FromSnapshot, analisa um arquivo exportado por Export-ADShieldSnapshot.
    .PARAMETER InactiveDays
        Dias sem logon para considerar usuário ou computador inativo. Padrão: 90.
    .EXAMPLE
        Invoke-ADShieldAudit -OutputPath .\relatorio
    .EXAMPLE
        Invoke-ADShieldAudit -FromSnapshot .\samples\snapshot-exemplo.json -OutputPath .\demo
    #>
    [CmdletBinding(DefaultParameterSetName = 'Online')]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Offline')]
        [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
        [string]$FromSnapshot,

        [Parameter(ParameterSetName = 'Online')]
        [string]$Server,

        [Parameter(Mandatory)]
        [string]$OutputPath,

        [ValidateRange(1, 3650)]
        [int]$InactiveDays = 90
    )

    if ($PSCmdlet.ParameterSetName -eq 'Offline') {
        Write-Verbose "Lendo snapshot $FromSnapshot"
        $snapshot = Get-Content -LiteralPath $FromSnapshot -Raw -Encoding UTF8 | ConvertFrom-Json
    }
    else {
        # Ida e volta pelo JSON: o modo online e o offline passam pelo mesmo formato de dados.
        $snapshot = Get-ADShieldSnapshot -Server $Server | ConvertTo-Json -Depth 6 | ConvertFrom-Json
    }
    Assert-ADShieldSnapshot -Snapshot $snapshot

    $context = @{
        Now                    = ConvertTo-ADShieldDate $snapshot.Meta.CollectedAt
        InactiveDays           = $InactiveDays
        PrivilegedPasswordDays = 365
        KrbtgtDays             = 180
        MaxAdmins              = 5
    }

    $findings = @(Invoke-ADShieldRule -Snapshot $snapshot -Context $context)
    $score = Get-ADShieldScore -Findings $findings

    $summary = [pscustomobject]@{
        Domain      = [string]$snapshot.Meta.Domain
        CollectedAt = $context.Now
        Score       = $score.Score
        Grade       = $score.Grade
        Counts      = [pscustomobject]@{
            Critical = @($findings | Where-Object Severity -EQ 'Critical').Count
            High     = @($findings | Where-Object Severity -EQ 'High').Count
            Medium   = @($findings | Where-Object Severity -EQ 'Medium').Count
            Low      = @($findings | Where-Object Severity -EQ 'Low').Count
        }
        Stats       = [pscustomobject]@{
            Users     = @($snapshot.Users).Count
            Computers = @($snapshot.Computers).Count
            GPOs      = @($snapshot.GPOs).Count
            Checks    = @(Get-ADShieldRuleCatalog).Count
        }
        Findings    = $findings
        ReportPath  = $null
        CsvPath     = $null
        JsonPath    = $null
    }

    if (-not (Test-Path -LiteralPath $OutputPath)) {
        New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
    }
    $out = (Resolve-Path -LiteralPath $OutputPath).ProviderPath
    $summary.ReportPath = Join-Path $out 'ADShield-relatorio.html'
    $summary.CsvPath = Join-Path $out 'ADShield-achados.csv'
    $summary.JsonPath = Join-Path $out 'ADShield-achados.json'

    ConvertTo-ADShieldHtml -Summary $summary | Set-Content -LiteralPath $summary.ReportPath -Encoding UTF8

    # CSV com ";" para abrir direto no Excel em português.
    if ($findings.Count -eq 0) {
        Set-Content -LiteralPath $summary.CsvPath -Encoding UTF8 -Value '"Id";"SeverityLabel";"Title";"Mitre";"Count";"Affected";"Recommendation"'
    }
    $findings | Select-Object Id, SeverityLabel, Title, Mitre, Count,
    @{ Name = 'Affected'; Expression = { $_.Affected -join ' | ' } }, Recommendation |
        Export-Csv -LiteralPath $summary.CsvPath -NoTypeInformation -Encoding UTF8 -Delimiter ';'

    $summary | Select-Object Domain, @{ Name = 'CollectedAt'; Expression = { Format-ADShieldDate $_.CollectedAt } },
    Score, Grade, Counts, Stats, Findings |
        ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $summary.JsonPath -Encoding UTF8

    Write-Verbose ("Nota {0} ({1}) — {2} achado(s). Relatório: {3}" -f $summary.Score, $summary.Grade, $findings.Count, $summary.ReportPath)
    $summary
}
