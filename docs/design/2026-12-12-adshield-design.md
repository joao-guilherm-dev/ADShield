# ADShield — design (curto)

## Por quê
Projeto de portfólio do João (sysadmin Windows) para mostrar PowerShell + Active Directory + segurança
a recrutadores de infra e SOC. O GitHub atual é quase todo Python.

## O que é
Módulo PowerShell `ADShield` que audita um domínio AD **somente leitura** e gera relatório HTML
(nota 0–100) + CSV + JSON. Cada achado: severidade, ID MITRE ATT&CK, recomendação.

## Metas
- `Invoke-ADShieldAudit -OutputPath <dir>` roda tudo.
- ~15 verificações: usuários/computadores inativos, senha nunca expira, senha não exigida,
  grupos privilegiados, idade da senha do krbtgt, Kerberoasting (SPN em conta de usuário),
  AS-REP Roasting, delegação irrestrita, órfãos de AdminCount, GPOs vazias/desvinculadas,
  cobertura LAPS, política de senha fraca, SO sem suporte, contas de serviço com senha antiga,
  conta Guest habilitada.
- Modo offline `-FromSnapshot <json>` (demo, testes e CI sem AD).
- `Export-ADShieldSnapshot` para coletar um snapshot de um AD real.
- Pester + PSScriptAnalyzer no GitHub Actions.
- Script de laboratório opcional (`lab/`) que promove um Windows Server a DC e cria dados "sujos".

## Não-metas / anti-metas
- Nunca alterar o AD (sem `-Fix`). Ferramenta de auditoria que muda coisa é anti-meta.
- Sem dependências fora do RSAT (ActiveDirectory / GroupPolicy) no modo online.

## Abordagens consideradas
1. **Coleta → snapshot → regras puras (escolhida):** a coleta vira um objeto/JSON; cada verificação é
   uma função pura sobre o snapshot. Testável sem AD, permite modo offline.
2. Cada verificação consulta o AD direto: mais simples, mas impossível de testar sem domínio.
3. Python + ldap3: já existe a ideia do AD Recon Toolkit, mas o objetivo é justamente PowerShell.

## Decisões do builder
- PowerShell 7+ e Windows PowerShell 5.1 compatíveis.
- Pontuação: começa em 100, desconta por severidade (Crítico 15, Alto 8, Médio 4, Baixo 1), mínimo 0.
- Relatório HTML single-file, sem CDN, tema escuro.
