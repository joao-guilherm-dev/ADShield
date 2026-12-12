function ConvertTo-ADShieldDate {
    <#
    .SYNOPSIS
        Converte string ISO 8601 ou DateTime em DateTime UTC. Retorna $null para vazio.
    .NOTES
        O PowerShell 7 converte datas ISO automaticamente no ConvertFrom-Json; o 5.1 não.
        Esta função aceita os dois formatos.
    #>
    [CmdletBinding()]
    [OutputType([datetime])]
    param([Parameter(Position = 0)][AllowNull()][object]$Value)

    if ($null -eq $Value -or ($Value -is [string] -and [string]::IsNullOrWhiteSpace($Value))) {
        return $null
    }
    if ($Value -is [datetime]) {
        if ($Value.Kind -eq [System.DateTimeKind]::Unspecified) {
            return [datetime]::SpecifyKind($Value, [System.DateTimeKind]::Utc)
        }
        return $Value.ToUniversalTime()
    }
    $styles = [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal
    return [datetime]::Parse([string]$Value, [System.Globalization.CultureInfo]::InvariantCulture, $styles)
}

function Format-ADShieldDate {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Position = 0)][AllowNull()][object]$Value)

    $date = ConvertTo-ADShieldDate $Value
    if ($null -eq $date) { return $null }
    return $date.ToString('o', [System.Globalization.CultureInfo]::InvariantCulture)
}

function Get-ADShieldAgeDay {
    <# .SYNOPSIS Dias entre uma data e o "agora" da auditoria. $null se a data for vazia. #>
    [CmdletBinding()]
    param(
        [Parameter(Position = 0)][AllowNull()][object]$Date,
        [Parameter(Mandatory, Position = 1)][datetime]$Now
    )
    $d = ConvertTo-ADShieldDate $Date
    if ($null -eq $d) { return $null }
    return [int][math]::Floor(($Now - $d).TotalDays)
}

function Get-ADShieldShortDate {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Position = 0)][AllowNull()][object]$Value)
    $d = ConvertTo-ADShieldDate $Value
    if ($null -eq $d) { return 'nunca' }
    return $d.ToString('dd/MM/yyyy', [System.Globalization.CultureInfo]::InvariantCulture)
}

function Get-ADShieldList {
    <# .SYNOPSIS Normaliza um valor (null, escalar ou array) em array sem itens vazios. #>
    [CmdletBinding()]
    param([Parameter(Position = 0)][AllowNull()][object]$Value)
    $Value | Where-Object { $null -ne $_ -and "$_" -ne '' }
}

function Get-ADShieldEnabledUser {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$Snapshot)
    @(Get-ADShieldList $Snapshot.Users) | Where-Object { $_.Enabled -eq $true }
}

function Get-ADShieldEnabledComputer {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$Snapshot)
    @(Get-ADShieldList $Snapshot.Computers) | Where-Object { $_.Enabled -eq $true }
}

function Get-ADShieldPrivilegedMember {
    <#
    .SYNOPSIS
        Membros únicos (sAMAccountName) dos grupos privilegiados informados.
    .PARAMETER Group
        Chaves canônicas (em inglês) do snapshot. Sem -Group, usa todos os grupos.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$Snapshot,
        [string[]]$Group
    )
    $groups = $Snapshot.PrivilegedGroups
    if ($null -eq $groups) { return }

    $names = @($groups.PSObject.Properties | ForEach-Object { $_.Name })
    if ($Group) { $names = @($names | Where-Object { $Group -contains $_ }) }

    $members = foreach ($n in $names) { Get-ADShieldList $groups.$n }
    $members | ForEach-Object { "$_".ToLowerInvariant() } | Sort-Object -Unique
}

function Get-ADShieldSeverityWeight {
    [CmdletBinding()]
    [OutputType([int])]
    param([Parameter(Mandatory, Position = 0)][ValidateSet('Critical', 'High', 'Medium', 'Low')][string]$Severity)
    switch ($Severity) {
        'Critical' { 15 }
        'High' { 8 }
        'Medium' { 4 }
        'Low' { 1 }
    }
}

function Get-ADShieldSeverityLabel {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory, Position = 0)][string]$Severity)
    switch ($Severity) {
        'Critical' { 'Crítico' }
        'High' { 'Alto' }
        'Medium' { 'Médio' }
        'Low' { 'Baixo' }
        default { $Severity }
    }
}

function Get-ADShieldScore {
    <#
    .SYNOPSIS
        Nota de 0 a 100: começa em 100 e desconta o peso de cada achado (Crítico 15, Alto 8, Médio 4, Baixo 1).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Findings)

    $penalty = 0
    foreach ($f in $Findings) { $penalty += Get-ADShieldSeverityWeight $f.Severity }
    $score = [math]::Max(0, 100 - $penalty)

    $grade = 'F'
    if ($score -ge 90) { $grade = 'A' }
    elseif ($score -ge 75) { $grade = 'B' }
    elseif ($score -ge 60) { $grade = 'C' }
    elseif ($score -ge 40) { $grade = 'D' }

    [pscustomobject]@{ Score = [int]$score; Grade = $grade }
}

function Assert-ADShieldSnapshot {
    <# .SYNOPSIS Valida a estrutura mínima do snapshot e falha com mensagem clara. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$Snapshot)

    $missing = foreach ($p in 'Meta', 'Domain', 'Users', 'Computers', 'PrivilegedGroups', 'GPOs') {
        if (-not ($Snapshot.PSObject.Properties.Name -contains $p)) { $p }
    }
    if ($missing) {
        throw "Snapshot inválido: faltam as seções $($missing -join ', '). Gere um novo com Export-ADShieldSnapshot."
    }
    if ($null -eq (ConvertTo-ADShieldDate $Snapshot.Meta.CollectedAt)) {
        throw 'Snapshot inválido: Meta.CollectedAt ausente.'
    }
}
