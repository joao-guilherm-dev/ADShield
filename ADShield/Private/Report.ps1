function ConvertTo-ADShieldHtmlText {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Position = 0)][AllowNull()][object]$Value)
    if ($null -eq $Value) { return '' }
    return [System.Net.WebUtility]::HtmlEncode([string]$Value)
}

function Get-ADShieldMitreUrl {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory, Position = 0)][string]$Technique)
    return 'https://attack.mitre.org/techniques/{0}/' -f ($Technique -replace '\.', '/')
}

function ConvertTo-ADShieldHtml {
    <#
    .SYNOPSIS
        Gera o relatório HTML (arquivo único, sem dependências externas).
    .PARAMETER MaxAffected
        Quantos itens afetados mostrar por achado. O restante fica no CSV/JSON.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][object]$Summary,
        [int]$MaxAffected = 200
    )

    $e = { param($v) ConvertTo-ADShieldHtmlText $v }

    $scoreColor = '#ff4d6d'
    if ($Summary.Score -ge 90) { $scoreColor = '#3ddc97' }
    elseif ($Summary.Score -ge 75) { $scoreColor = '#a3d95b' }
    elseif ($Summary.Score -ge 60) { $scoreColor = '#ffd166' }
    elseif ($Summary.Score -ge 40) { $scoreColor = '#ff8c42' }

    $collected = $Summary.CollectedAt.ToString('dd/MM/yyyy HH:mm', [System.Globalization.CultureInfo]::InvariantCulture) + ' UTC'

    $css = @'
:root{--bg:#0b0f17;--panel:#121826;--line:#1f2a3d;--text:#e6ebf5;--muted:#8a96ad;
--crit:#ff4d6d;--high:#ff8c42;--med:#ffd166;--low:#6cc4ff;--ok:#3ddc97}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);
font:15px/1.55 "Segoe UI",system-ui,-apple-system,sans-serif}
.wrap{max-width:1080px;margin:0 auto;padding:32px 20px 60px}
header{display:flex;justify-content:space-between;align-items:flex-end;gap:16px;flex-wrap:wrap;
border-bottom:1px solid var(--line);padding-bottom:18px}
.brand{font:700 26px/1 Consolas,"Cascadia Code",monospace;letter-spacing:.5px}
.brand span{color:var(--ok)}.meta{color:var(--muted);font-size:13px;text-align:right}
.meta b{color:var(--text)}
.hero{display:grid;grid-template-columns:200px 1fr;gap:28px;margin:28px 0;align-items:center}
.ring{width:180px;height:180px;border-radius:50%;display:grid;place-items:center;
background:conic-gradient(var(--c) calc(var(--s)*1%),#1b2436 0)}
.ring>div{width:146px;height:146px;border-radius:50%;background:var(--bg);display:grid;place-items:center;text-align:center}
.ring .n{font:700 46px/1 Consolas,monospace}.ring .g{color:var(--muted);font-size:13px}
.chips{display:flex;gap:10px;flex-wrap:wrap;margin-bottom:16px}
.chip{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:10px 14px;min-width:110px;
cursor:pointer;color:var(--text);font:inherit;text-align:left}
.chip.active{outline:2px solid var(--text)}
.chip .k{font:700 24px/1 Consolas,monospace;display:block}.chip .l{color:var(--muted);font-size:12px}
.stats{color:var(--muted);font-size:13px}.stats b{color:var(--text)}
.card{background:var(--panel);border:1px solid var(--line);border-left:5px solid var(--sev);
border-radius:10px;padding:16px 18px;margin:14px 0}
.card h3{margin:0 0 6px;font-size:17px;display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.id{font:600 12px Consolas,monospace;color:var(--muted)}
.tag{font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.6px;padding:2px 8px;border-radius:99px;
background:color-mix(in srgb,var(--sev) 18%,transparent);color:var(--sev)}
.mitre{font:12px Consolas,monospace;color:var(--low);text-decoration:none;border:1px solid var(--line);
padding:1px 7px;border-radius:6px}.mitre:hover{border-color:var(--low)}
.count{margin-left:auto;color:var(--muted);font-size:13px}
.desc{color:#c3cbdb;margin:4px 0 10px}
.fix{background:#0e1420;border:1px dashed var(--line);border-radius:8px;padding:9px 12px;font-size:14px}
.fix b{color:var(--ok)}
details{margin-top:10px}summary{cursor:pointer;color:var(--muted);font-size:13px}
ul.aff{columns:2;column-gap:28px;margin:10px 0 0;padding-left:18px;font:13px Consolas,monospace}
ul.aff li{break-inside:avoid;margin:2px 0}.more{color:var(--muted);font-style:italic}
.empty{background:var(--panel);border:1px solid var(--ok);border-radius:10px;padding:26px;text-align:center}
footer{margin-top:40px;color:var(--muted);font-size:12px;border-top:1px solid var(--line);padding-top:14px}
@media(max-width:720px){.hero{grid-template-columns:1fr;justify-items:center}ul.aff{columns:1}.meta{text-align:left}}
@media print{.chip{cursor:default}details{display:block}body{background:#fff;color:#000}}
'@

    $js = @'
document.querySelectorAll('.chip[data-sev]').forEach(function(b){b.addEventListener('click',function(){
var on=b.classList.toggle('active');document.querySelectorAll('.chip[data-sev]').forEach(function(o){if(o!==b)o.classList.remove('active')});
document.querySelectorAll('.card').forEach(function(c){c.style.display=(!on||c.dataset.sev===b.dataset.sev)?'':'none'})})});
'@

    $sevVar = @{ Critical = 'var(--crit)'; High = 'var(--high)'; Medium = 'var(--med)'; Low = 'var(--low)' }

    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine('<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8">')
    [void]$sb.AppendLine('<meta name="viewport" content="width=device-width,initial-scale=1">')
    [void]$sb.AppendLine(('<title>ADShield — {0}</title><style>{1}</style></head><body><div class="wrap">' -f (& $e $Summary.Domain), $css))

    [void]$sb.AppendLine('<header><div class="brand">AD<span>Shield</span></div>')
    [void]$sb.AppendLine(('<div class="meta">Domínio <b>{0}</b><br>Coletado em {1}</div></header>' -f (& $e $Summary.Domain), $collected))

    [void]$sb.AppendLine(('<section class="hero"><div class="ring" style="--s:{0};--c:{1}"><div><div><div class="n">{0}</div><div class="g">nota {2}</div></div></div></div><div>' -f $Summary.Score, $scoreColor, $Summary.Grade))
    [void]$sb.AppendLine('<div class="chips">')
    foreach ($sev in 'Critical', 'High', 'Medium', 'Low') {
        [void]$sb.AppendLine(('<button class="chip" data-sev="{0}" style="--sev:{1}"><span class="k" style="color:{1}">{2}</span><span class="l">{3}</span></button>' -f $sev, $sevVar[$sev], $Summary.Counts.$sev, (Get-ADShieldSeverityLabel $sev)))
    }
    [void]$sb.AppendLine('</div>')
    [void]$sb.AppendLine(('<div class="stats"><b>{0}</b> usuários · <b>{1}</b> computadores · <b>{2}</b> GPOs · <b>{3}</b> verificações executadas · clique numa severidade para filtrar</div></div></section>' -f $Summary.Stats.Users, $Summary.Stats.Computers, $Summary.Stats.GPOs, $Summary.Stats.Checks))

    $findings = @($Summary.Findings)
    if ($findings.Count -eq 0) {
        [void]$sb.AppendLine('<div class="empty"><b>Nenhum achado.</b> Todas as verificações passaram — bom trabalho.</div>')
    }
    foreach ($f in $findings) {
        [void]$sb.AppendLine(('<article class="card" data-sev="{0}" style="--sev:{1}">' -f $f.Severity, $sevVar[$f.Severity]))
        [void]$sb.AppendLine(('<h3><span class="id">{0}</span>{1}<span class="tag">{2}</span><a class="mitre" href="{3}" target="_blank" rel="noopener">ATT&amp;CK {4}</a><span class="count">{5} afetado(s)</span></h3>' -f
                (& $e $f.Id), (& $e $f.Title), (& $e $f.SeverityLabel), (Get-ADShieldMitreUrl $f.Mitre), (& $e $f.Mitre), $f.Count))
        [void]$sb.AppendLine(('<p class="desc">{0}</p><div class="fix"><b>Como corrigir:</b> {1}</div>' -f (& $e $f.Description), (& $e $f.Recommendation)))
        $open = ''
        if ($f.Count -le 10) { $open = ' open' }
        [void]$sb.AppendLine(('<details{0}><summary>Ver itens afetados</summary><ul class="aff">' -f $open))
        $shown = @($f.Affected) | Select-Object -First $MaxAffected
        foreach ($item in $shown) { [void]$sb.AppendLine(('<li>{0}</li>' -f (& $e $item))) }
        if ($f.Count -gt $MaxAffected) {
            [void]$sb.AppendLine(('<li class="more">+{0} itens — lista completa no CSV/JSON</li>' -f ($f.Count - $MaxAffected)))
        }
        [void]$sb.AppendLine('</ul></details></article>')
    }

    [void]$sb.AppendLine('<footer>Gerado pelo ADShield · auditoria somente leitura, nenhuma alteração foi feita no Active Directory · ')
    [void]$sb.AppendLine('Nota: começa em 100 e desconta 15 (crítico), 8 (alto), 4 (médio) e 1 (baixo) por achado.</footer>')
    [void]$sb.AppendLine(('</div><script>{0}</script></body></html>' -f $js))
    $sb.ToString()
}
