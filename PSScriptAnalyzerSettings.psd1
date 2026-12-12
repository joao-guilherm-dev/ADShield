@{
    Severity     = @('Error', 'Warning')
    ExcludeRules = @(
        # Toda regra do catálogo tem a mesma assinatura param($Snapshot, $Context),
        # mesmo as que não usam $Context. É intencional.
        'PSReviewUnusedParameter'
    )
}
