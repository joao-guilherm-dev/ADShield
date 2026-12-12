function Get-ADShieldCheck {
    <#
    .SYNOPSIS
        Lista as verificações que o ADShield executa.
    .EXAMPLE
        Get-ADShieldCheck | Format-Table
    .EXAMPLE
        Get-ADShieldCheck -Severity Critical, High
    #>
    [CmdletBinding()]
    param(
        [ValidateSet('Critical', 'High', 'Medium', 'Low')]
        [string[]]$Severity
    )

    foreach ($rule in (Get-ADShieldRuleCatalog)) {
        if ($Severity -and -not ($Severity -contains $rule.Severity)) { continue }
        [pscustomobject]@{
            Id             = $rule.Id
            Title          = $rule.Title
            Severity       = $rule.Severity
            Mitre          = $rule.Mitre
            Recommendation = $rule.Recommendation
        }
    }
}
