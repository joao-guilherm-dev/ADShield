function Export-ADShieldSnapshot {
    <#
    .SYNOPSIS
        Coleta os dados do AD (somente leitura) e salva um snapshot JSON.
    .DESCRIPTION
        Útil para coletar em uma máquina do domínio e analisar em outra:
        Invoke-ADShieldAudit -FromSnapshot <arquivo>.
        O arquivo contém nomes de contas e computadores: trate como informação interna.
    .EXAMPLE
        Export-ADShieldSnapshot -Path .\corp-2026-12.json
    .EXAMPLE
        Export-ADShieldSnapshot -Path .\filial.json -Server dc02.filial.corp.local
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [string]$Server
    )

    $snapshot = Get-ADShieldSnapshot -Server $Server
    $folder = Split-Path -Path $Path -Parent
    if ($folder -and -not (Test-Path -LiteralPath $folder)) {
        New-Item -ItemType Directory -Path $folder -Force | Out-Null
    }
    $snapshot | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $Path -Encoding UTF8
    Write-Warning 'O snapshot contém nomes de contas e computadores do domínio. Guarde em local restrito e não publique.'
    Get-Item -LiteralPath $Path
}
