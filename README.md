# ADShield

[![CI](https://github.com/joao-guilherm-dev/ADShield/actions/workflows/ci.yml/badge.svg)](https://github.com/joao-guilherm-dev/ADShield/actions/workflows/ci.yml)
![PowerShell](https://img.shields.io/badge/PowerShell-5.1%20%7C%207%2B-5391FE?logo=powershell&logoColor=white)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-red)
![License](https://img.shields.io/badge/license-MIT-green)

**Auditoria de segurança do Active Directory em PowerShell.** Roda 16 verificações, dá uma nota de 0 a 100 ao domínio e gera um relatório HTML com o que corrigir primeiro. Cada achado vem mapeado no MITRE ATT&CK.

> *EN: Read-only Active Directory security audit module. 16 checks, 0–100 score, HTML/CSV/JSON report, MITRE ATT&CK mapping, offline mode, Pester-tested.*

![Relatório do ADShield](docs/relatorio-exemplo.png)

## Por que existe

Em quase todo domínio que já passou por alguns anos de uso aparecem as mesmas coisas: conta de serviço com SPN e senha de 2019, ex-admin que ainda tem `AdminCount=1`, servidor com delegação irrestrita "porque o sistema pedia", Domain Admins com 15 pessoas. Os atacantes conhecem essa lista. O ADShield faz a mesma lista antes deles.

## Destaques

- **Somente leitura.** O módulo não altera nada no AD, e um teste automatizado garante que nenhum cmdlet `Set-AD*`/`New-AD*`/`Remove-AD*` entre no código.
- **Funciona em AD em português.** Os grupos privilegiados são achados pelo SID (`-512`, `S-1-5-32-544`…), não pelo nome, então "Admins. do domínio" é reconhecido.
- **Modo offline.** Exporte um snapshot numa máquina do domínio e analise em outra, ou rode a demo sem AD nenhum.
- **Sem dependências extras.** Só o RSAT (módulo ActiveDirectory). As GPOs são lidas direto do LDAP, sem precisar do módulo GroupPolicy.
- **Windows PowerShell 5.1 e PowerShell 7**, testados no CI (Windows e Linux).

## Começo rápido

```powershell
git clone https://github.com/joao-guilherm-dev/ADShield.git
cd ADShield
Import-Module .\ADShield\ADShield.psd1

# Demo sem AD: usa o domínio fictício "corp.local"
Invoke-ADShieldAudit -FromSnapshot .\samples\snapshot-exemplo.json -OutputPath .\demo

# Domínio real (máquina no domínio, com RSAT)
Invoke-ADShieldAudit -OutputPath .\relatorio

# Coletar aqui, analisar em outro lugar
Export-ADShieldSnapshot -Path .\corp.json
Invoke-ADShieldAudit -FromSnapshot .\corp.json -OutputPath .\relatorio
```

Saídas em `-OutputPath`:

| Arquivo | Para quê |
|---|---|
| `ADShield-relatorio.html` | Relatório visual, arquivo único, abre offline, com filtro por severidade |
| `ADShield-achados.csv` | Lista completa, separada por `;` (abre direto no Excel em português) |
| `ADShield-achados.json` | Para integrar com SIEM, dashboards ou comparar execuções |

O comando também devolve um objeto (`Score`, `Grade`, `Findings`…), então dá pra usar em pipeline:

```powershell
$r = Invoke-ADShieldAudit -OutputPath .\relatorio
if ($r.Counts.Critical -gt 0) { Send-MailMessage ... }
```

## Verificações

| ID | Verificação | Severidade | MITRE ATT&CK |
|---|---|---|---|
| ADS-001 | Usuários habilitados e inativos (padrão: 90 dias, `-InactiveDays`) | Médio | [T1078.002](https://attack.mitre.org/techniques/T1078/002/) |
| ADS-002 | Computadores habilitados e inativos | Baixo | [T1078](https://attack.mitre.org/techniques/T1078/) |
| ADS-003 | Senha que nunca expira | Médio | [T1110](https://attack.mitre.org/techniques/T1110/) |
| ADS-004 | Senha não obrigatória (`PASSWD_NOTREQD`) | Alto | [T1110](https://attack.mitre.org/techniques/T1110/) |
| ADS-005 | Mais de 5 contas em Domain/Enterprise/Schema Admins | Alto | [T1078.002](https://attack.mitre.org/techniques/T1078/002/) |
| ADS-006 | Senha do krbtgt com mais de 180 dias | Alto | [T1558.001](https://attack.mitre.org/techniques/T1558/001/) |
| ADS-007 | Kerberoasting (usuário com SPN) | Alto | [T1558.003](https://attack.mitre.org/techniques/T1558/003/) |
| ADS-008 | AS-REP Roasting (sem pré-autenticação) | Alto | [T1558.004](https://attack.mitre.org/techniques/T1558/004/) |
| ADS-009 | Delegação irrestrita fora dos DCs | **Crítico** | [T1558](https://attack.mitre.org/techniques/T1558/) |
| ADS-010 | `AdminCount` órfão | Baixo | [T1078.002](https://attack.mitre.org/techniques/T1078/002/) |
| ADS-011 | GPOs vazias ou sem vínculo | Baixo | [T1484.001](https://attack.mitre.org/techniques/T1484/001/) |
| ADS-012 | Computadores sem LAPS | Alto | [T1078.003](https://attack.mitre.org/techniques/T1078/003/) |
| ADS-013 | Política de senha fraca | Alto | [T1110](https://attack.mitre.org/techniques/T1110/) |
| ADS-014 | Sistema operacional sem suporte | Alto | [T1210](https://attack.mitre.org/techniques/T1210/) |
| ADS-015 | Conta Convidado habilitada | Médio | [T1078.001](https://attack.mitre.org/techniques/T1078/001/) |
| ADS-016 | Conta privilegiada com senha de mais de 1 ano | Médio | [T1078.002](https://attack.mitre.org/techniques/T1078/002/) |

`Get-ADShieldCheck` lista tudo isso no terminal, com a recomendação de correção.

**Nota:** começa em 100 e cada achado desconta 15 (crítico), 8 (alto), 4 (médio) ou 1 (baixo). A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, F abaixo disso.

## Como funciona

```mermaid
flowchart LR
    AD[(Active Directory)] -->|Get-ADUser / Get-ADComputer / LDAP| C[Coletor<br/>somente leitura]
    C --> S[Snapshot JSON]
    F[snapshot exportado] --> S
    S --> R[16 regras puras<br/>Rules.ps1]
    R --> N[Nota 0–100]
    R --> O[HTML · CSV · JSON]
```

Cada regra é uma função pura que recebe o snapshot e devolve a lista de afetados. Por isso dá pra testar tudo sem um domínio: os testes rodam contra `samples/snapshot-exemplo.json`, um domínio fictício montado com um problema para cada regra.

```
ADShield/
├── ADShield/                 # o módulo
│   ├── Public/               # Invoke-ADShieldAudit, Export-ADShieldSnapshot, Get-ADShieldCheck
│   └── Private/              # coletor, regras, helpers, relatório
├── samples/                  # snapshot fictício (corp.local)
├── tests/                    # Pester 5
├── lab/                      # script que monta um AD vulnerável de propósito
└── .github/workflows/ci.yml  # Pester + PSScriptAnalyzer em Windows 5.1, Windows 7 e Linux
```

## Laboratório

Não tem AD pra testar? Numa VM com Windows Server (a versão de avaliação de 180 dias serve):

```powershell
.\lab\New-ADShieldLab.ps1 -Promote -DomainName lab.local   # reinicia no final
.\lab\New-ADShieldLab.ps1 -Populate                          # cria os objetos "errados"
Invoke-ADShieldAudit -OutputPath .\relatorio
```

> ⚠️ O script do laboratório **altera** o AD. Ele se recusa a rodar em domínios com mais de 50 usuários, mas use só em VM isolada.

## Testes

```powershell
Install-Module Pester -MinimumVersion 5.5.0 -Scope CurrentUser -SkipPublisherCheck
Invoke-Pester ./tests -Output Detailed
```

38 testes cobrem cada regra (acerta o alvo e ignora a conta limpa), a nota, as saídas, a codificação contra XSS no HTML, o limite de itens em domínios grandes, a compatibilidade de datas entre 5.1 e 7 e a garantia de somente leitura.

## Uso responsável

Rodar o ADShield só lê informações que qualquer usuário autenticado do domínio já consegue ler, mas **peça autorização antes de auditar um ambiente que não é seu**. Snapshots e relatórios contêm nomes de contas: trate como informação interna (o `.gitignore` já bloqueia `*.json` fora de `samples/`).

## Roadmap

- [ ] Comparar dois snapshots e mostrar o que melhorou ou piorou
- [ ] Verificações de ACL perigosa (GenericAll/WriteDacl em objetos sensíveis)
- [ ] Contas em Protected Users e flag "sensível, não pode ser delegada"
- [ ] Exportar achados no formato do Wazuh/Elastic

## Autor

**João Guilherme**, sysadmin Windows em São Luís/MA, com foco em automação, segurança e dados.
[github.com/joao-guilherm-dev](https://github.com/joao-guilherm-dev)

Licença [MIT](LICENSE).
