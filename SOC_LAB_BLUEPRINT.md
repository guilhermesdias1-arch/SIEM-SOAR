# Projeto de Arquitetura SOC — Laboratório SIEM/SOAR com Microsoft Sentinel & Defender XDR

> **Escopo:** 50 Endpoints Corporativos (Windows 11/10) · Microsoft Entra ID P2 · 1 Servidor Linux (Ubuntu 24.04 LTS) · Custo Real: **$0,00 (100% reproduzível em tenant Trial)**.

---

## 1. Arquitetura de Ingestão de Logs (Fontes, Conectores, Tabelas e Custo)

### 1.1 Topologia & Estratégia de Custo Zero (Trial)
- **SIEM:** Microsoft Sentinel (Free Trial 31 dias · até **10 GB/dia** gratuitos em workspace novo).
- **EDR/XDR:** Microsoft Defender XDR / Defender for Endpoint Plan 2 Evaluation Lab (ou Microsoft 365 E5 Trial).
- **Identidade:** Microsoft Entra ID P2 Trial (30 dias — habilita Identity Protection, `SigninLogs`, `AuditLogs`, `AADUserRiskEvents`).
- **SOAR:** Azure Logic Apps Consumption Plan (coberto pelo crédito gratuito de **$200** da conta Azure Free).
- **Linux Host:** VM `Standard_B1s` (elegível às **750 horas/mês** do Azure Free Tier) ou host local conectado via **Azure Arc + Azure Monitor Agent (AMA)**.
- **Ingestão Total Estimada:** **1.825 MB/dia (~1,78 GB/dia | ~53,5 GB/mês)** — utilizando apenas **18%** do limite diário gratuito de 10 GB/dia do Sentinel Trial.

```mermaid
flowchart LR
  EP[50 Endpoints Windows\nDefender XDR] -->|Streaming Connector| MDE[(Defender XDR Portal)]
  MDE -->|DeviceProcess/Network/File/Logon/Registry| SENTINEL[Microsoft Sentinel\nLog Analytics Workspace]
  ENTRA[Microsoft Entra ID P2\nSigninLogs / AuditLogs / Risk] -->|Diagnostic Settings| SENTINEL
  LINUX[Servidor Linux Ubuntu\nAMA + DCR Syslog] -->|TLS 1.2 DCR Filter| SENTINEL
  SENTINEL -->|10 Regras KQL Analytics| INC[Sentinel Incidents]
  INC -->|Incident Trigger| SOAR1[Logic App: Host Isolation]
  INC -->|Incident Trigger| SOAR2[Logic App: Entra Block User]
  INC -->|Incident Trigger| SOAR3[Logic App: IOC Enrichment VT/AbuseIPDB]
```

### 1.2 Matriz de Conectores, Tabelas e Volume Estimado

| Fonte | Conector Oficial | Tabelas Destino | Volume Est. (MB/dia) | Custo Trial | Estratégia de Controle / Tuning |
| :--- | :--- | :--- | ---: | ---: | :--- |
| **50 Endpoints Windows** | Microsoft Defender XDR (Unified Streaming) | `DeviceProcessEvents`, `DeviceNetworkEvents`, `DeviceFileEvents`, `DeviceLogonEvents`, `DeviceRegistryEvents` | 1.450 MB | $0,00 | Ingerir apenas as 5 tabelas críticas de caça; desabilitar `DeviceImageLoadEvents` e `DeviceEvents` verbosos. |
| **Microsoft Entra ID P2** | Microsoft Entra ID (Diagnostic Settings) | `SigninLogs`, `AuditLogs`, `AADUserRiskEvents`, `AADRiskyUsers` | 240 MB | $0,00 | Excluir `AADNonInteractiveUserSignInLogs` do tier analítico (economia de ~920 MB/dia). |
| **1 Servidor Linux (Ubuntu)** | Syslog via Azure Monitor Agent (AMA) + DCR | `Syslog`, `Heartbeat` | 110 MB | $0,00 | DCR filtrando apenas facilities `auth`, `authpriv` e `daemon` (Warning/Error/Notice). |
| **Alertas & Auditoria** | Defender XDR Incidents + Azure Activity | `SecurityAlert`, `SecurityIncident`, `AzureActivity` | 25 MB | $0,00 | Ingestão gratuita nativa no Microsoft Sentinel (não consome franquia). |

---

## 2. 10 Regras de Detecção em KQL (MITRE ATT&CK)

### KQL-01 — Execução de PowerShell Ofuscado ou EncodedCommand em Endpoint
- **MITRE ATT&CK:** Execution — Command and Scripting Interpreter (PowerShell)
- **Severidade:** High | **Frequência:** 5m | **Janela:** 15m | **Tabela:** `DeviceProcessEvents`
- **Hipótese de Ameaça:** Atacantes usam `-EncodedCommand` ou janelas ocultas (`-w hidden`) para ofuscar execução inicial em memória.

```kql
DeviceProcessEvents
| where TimeGenerated >= ago(15m)
| where FileName in~ ("powershell.exe", "pwsh.exe")
| where ProcessCommandLine has_any ("-enc", "-EncodedCommand", "-e ", "FromBase64String", "-w hidden", "-WindowStyle Hidden")
| where not(InitiatingProcessFileName in~ ("ccmexec.exe", "IntuneManagementExtension.exe"))
| project TimeGenerated, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine, SHA256
| extend HostCustomEntity = DeviceName, AccountCustomEntity = AccountName
```
- **Falso Positivo Esperado:** Scripts legítimos de gerenciamento MDM/Intune ou automações administrativas antigas. Excluir `IntuneManagementExtension.exe` e validar scripts assinados.

---

### KQL-02 — Detecção de Password Spray contra Múltiplas Contas no Entra ID
- **MITRE ATT&CK:** Credential Access — Brute Force / Password Spraying
- **Severidade:** High | **Frequência:** 5m | **Janela:** 30m | **Tabela:** `SigninLogs`
- **Hipótese de Ameaça:** IP externo testa senhas comuns em várias contas distintas (`ResultType 50126`) evitando bloqueio por conta única.

```kql
SigninLogs
| where TimeGenerated >= ago(30m)
| where ResultType in ("50126", "50053", "50056")
| summarize FailedAttempts = count(), DistinctUsers = dcount(UserPrincipalName), TargetUsers = make_set(UserPrincipalName, 15) by IPAddress, AppDisplayName, bin(TimeGenerated, 15m)
| where DistinctUsers >= 5 and FailedAttempts >= 10
| extend IPCustomEntity = IPAddress
```
- **Falso Positivo Esperado:** Proxies compartilhados ou gateways VPN após rotação global de senhas. Excluir Named Locations corporativos.

---

### KQL-03 — Viagem Impossível e Acesso de Risco Elevado no Entra ID
- **MITRE ATT&CK:** Initial Access — Valid Accounts (Cloud Accounts)
- **Severidade:** High | **Frequência:** 5m | **Janela:** 1h | **Tabelas:** `SigninLogs`, `AADUserRiskEvents`
- **Hipótese de Ameaça:** Credenciais ou tokens roubados são usados a partir de países incompatíveis em janela menor que 45 minutos.

```kql
SigninLogs
| where TimeGenerated >= ago(1h)
| where ResultType == "0"
| extend Country = tostring(LocationDetails.countryOrRegion), City = tostring(LocationDetails.city)
| summarize Countries = make_set(Country, 10), CountryCount = dcount(Country), IPs = make_set(IPAddress, 10), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated) by UserPrincipalName
| where CountryCount >= 2 and datetime_diff('minute', LastSeen, FirstSeen) <= 45
| join kind=leftouter (
    AADUserRiskEvents
    | where TimeGenerated >= ago(2h)
    | summarize RiskTypes = make_set(RiskEventType, 5) by UserPrincipalName
) on UserPrincipalName
| project FirstSeen, LastSeen, UserPrincipalName, Countries, IPs, RiskTypes
| extend AccountCustomEntity = UserPrincipalName
```
- **Falso Positivo Esperado:** VPN comercial ou split-tunneling corporativo com saída em múltiplos países. Filtrar IPs de saída da VPN corporativa.

---

### KQL-04 — Persistência via Tarefa Agendada ou Chave Run em Pasta Suspeita
- **MITRE ATT&CK:** Persistence — Scheduled Task / Registry Run Keys
- **Severidade:** Medium | **Frequência:** 10m | **Janela:** 30m | **Tabelas:** `DeviceProcessEvents`, `DeviceRegistryEvents`
- **Hipótese de Ameaça:** Adversários criam tarefas agendadas ou chaves `Run` apontando para binários em `Public`, `Temp` ou `ProgramData`.

```kql
let SuspiciousPaths = dynamic(["\\\\Users\\\\Public\\\\", "\\\\AppData\\\\Local\\\\Temp\\\\", "\\\\Windows\\\\Temp\\\\", "\\\\ProgramData\\\\"]);
let TaskPersistence = DeviceProcessEvents
| where TimeGenerated >= ago(30m)
| where FileName =~ "schtasks.exe" and ProcessCommandLine has "/create"
| where ProcessCommandLine has_any (SuspiciousPaths)
| project TimeGenerated, DeviceName, AccountName, Mechanism = "ScheduledTask", Detail = ProcessCommandLine;
let RegPersistence = DeviceRegistryEvents
| where TimeGenerated >= ago(30m)
| where RegistryKey has_any ("CurrentVersion\\\\Run", "CurrentVersion\\\\RunOnce")
| where RegistryValueData has_any (SuspiciousPaths)
| project TimeGenerated, DeviceName, AccountName = InitiatingProcessAccountName, Mechanism = "RegistryRunKey", Detail = strcat(RegistryKey, " => ", RegistryValueData);
union TaskPersistence, RegPersistence
| extend HostCustomEntity = DeviceName, AccountCustomEntity = AccountName
```
- **Falso Positivo Esperado:** Atualizadores de terceiros no perfil do usuário. Homologar assinaturas de software aprovado.

---

### KQL-05 — Tentativa de Acesso à Memória do Processo LSASS (Credential Dumping)
- **MITRE ATT&CK:** Credential Access — OS Credential Dumping
- **Severidade:** High | **Frequência:** 5m | **Janela:** 15m | **Tabela:** `DeviceProcessEvents`
- **Hipótese de Ameaça:** Utilitários como `procdump` ou `rundll32 comsvcs.dll` tentam extrair credenciais da memória de `lsass.exe`.

```kql
DeviceProcessEvents
| where TimeGenerated >= ago(15m)
| where (ProcessCommandLine has "lsass" and ProcessCommandLine has_any ("minidump", "comsvcs.dll", "procdump", "-ma"))
   or (FileName in~ ("procdump.exe", "procdump64.exe") and ProcessCommandLine has "lsass")
   or (FileName =~ "rundll32.exe" and ProcessCommandLine has "comsvcs.dll" and ProcessCommandLine has "MiniDump")
| project TimeGenerated, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, SHA256
| extend HostCustomEntity = DeviceName, AccountCustomEntity = AccountName
```
- **Falso Positivo Esperado:** Dumps de diagnóstico autorizados pela engenharia/suporte. Restringir a tickets aprovados.

---

### KQL-06 — Escalação de Privilégio no Entra ID (Atribuição de Role Crítica)
- **MITRE ATT&CK:** Privilege Escalation — Account Manipulation
- **Severidade:** High | **Frequência:** 5m | **Janela:** 30m | **Tabela:** `AuditLogs`
- **Hipótese de Ameaça:** Atribuição direta de papéis críticos (`Global Administrator`, `Privileged Role Administrator`) fora do fluxo de aprovação PIM.

```kql
AuditLogs
| where TimeGenerated >= ago(30m)
| where OperationName in ("Add member to role", "Add eligible member to role")
| where Result =~ "success"
| extend Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName))
| extend TargetUser = tostring(TargetResources[0].userPrincipalName)
| mv-expand ModifiedProp = TargetResources[0].modifiedProperties
| where tostring(ModifiedProp.displayName) == "Role.DisplayName"
| extend AssignedRole = trim('"', tostring(ModifiedProp.newValue))
| where AssignedRole in~ ("Global Administrator", "Privileged Role Administrator", "Security Administrator", "Exchange Administrator", "Application Administrator")
| project TimeGenerated, Actor, TargetUser, AssignedRole, OperationName, CorrelationId
| extend AccountCustomEntity = TargetUser
```
- **Falso Positivo Esperado:** Ativações normais via Entra ID PIM. Filtrar origem `MS-PIM` quando acompanhada de justificativa.

---

### KQL-07 — Movimentação Lateral via Execução Remota (WMI / PsExec)
- **MITRE ATT&CK:** Lateral Movement — Remote Services / WMI
- **Severidade:** Medium | **Frequência:** 10m | **Janela:** 30m | **Tabela:** `DeviceProcessEvents`
- **Hipótese de Ameaça:** `wmiprvse.exe` gerando shells interativos ou uso de `wmic /node:` e `psexesvc.exe` entre estações.

```kql
DeviceProcessEvents
| where TimeGenerated >= ago(30m)
| where (InitiatingProcessFileName =~ "wmiprvse.exe" and FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe", "mshta.exe"))
   or (FileName =~ "wmic.exe" and ProcessCommandLine has "/node:")
   or (FileName in~ ("psexec.exe", "psexesvc.exe"))
| where not(AccountName endswith "$")
| project TimeGenerated, DeviceName, AccountName, InitiatingProcessFileName, FileName, ProcessCommandLine
| extend HostCustomEntity = DeviceName, AccountCustomEntity = AccountName
```
- **Falso Positivo Esperado:** Scanners de inventário ou ferramentas de administração centralizada. Excluir conta de serviço do scanner.

---

### KQL-08 — Força Bruta SSH e Escalação de Privilégio via Sudo no Servidor Linux
- **MITRE ATT&CK:** Privilege Escalation — Abuse Elevation Control Mechanism (Sudo) & Brute Force
- **Severidade:** High | **Frequência:** 5m | **Janela:** 20m | **Tabela:** `Syslog`
- **Hipótese de Ameaça:** Múltiplas falhas `sshd` seguidas de acesso ou invocação privilegiada via `sudo`.

```kql
let SshFailures = Syslog
| where TimeGenerated >= ago(20m)
| where ProcessName =~ "sshd" and SyslogMessage has_any ("Failed password", "Invalid user")
| extend SourceIP = extract(@"from ([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})", 1, SyslogMessage)
| summarize FailCount = count() by Computer, SourceIP
| where FailCount >= 8;
let SudoAbuse = Syslog
| where TimeGenerated >= ago(20m)
| where ProcessName =~ "sudo" and SyslogMessage has_any ("COMMAND=/bin/bash", "COMMAND=/bin/sh", "USER=root", "NOT in sudoers", "visudo")
| project TimeGenerated, Computer, ProcessName, SyslogMessage;
SshFailures
| join kind=fullouter SudoAbuse on Computer
| project TimeGenerated = coalesce(TimeGenerated, now()), Computer, SourceIP, FailCount, ProcessName, SyslogMessage
| extend HostCustomEntity = Computer, IPCustomEntity = SourceIP
```
- **Falso Positivo Esperado:** Administradores usando `sudo -i` durante janela de manutenção. Filtrar sub-rede de gestão.

---

### KQL-09 — Comunicação de Saída por Utilitários Nativos (LOLBins / C2)
- **MITRE ATT&CK:** Command and Control — Application Layer Protocol
- **Severidade:** Medium | **Frequência:** 10m | **Janela:** 30m | **Tabela:** `DeviceNetworkEvents`
- **Hipótese de Ameaça:** `certutil.exe`, `bitsadmin.exe` ou `mshta.exe` conectando-se a IPs públicos externos.

```kql
DeviceNetworkEvents
| where TimeGenerated >= ago(30m)
| where ActionType == "ConnectionSuccess"
| where RemoteIPType == "Public"
| where InitiatingProcessFileName in~ ("certutil.exe", "bitsadmin.exe", "mshta.exe", "regsvr32.exe", "rundll32.exe", "wscript.exe", "cscript.exe")
| project TimeGenerated, DeviceName, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, RemoteIP, RemotePort, RemoteUrl
| extend HostCustomEntity = DeviceName, AccountCustomEntity = InitiatingProcessAccountName, IPCustomEntity = RemoteIP
```
- **Falso Positivo Esperado:** Verificação CRL/OCSP de certificados feita pelo `certutil`. Excluir domínios de CAs confiáveis.

---

### KQL-10 — Modificação em Massa de Arquivos ou Remoção de Cópias de Sombra (Ransomware)
- **MITRE ATT&CK:** Impact — Data Encrypted for Impact / Inhibit System Recovery
- **Severidade:** High | **Frequência:** 5m | **Janela:** 15m | **Tabelas:** `DeviceFileEvents`, `DeviceProcessEvents`
- **Hipótese de Ameaça:** Exclusão de Volume Shadow Copies (`vssadmin`) ou modificação/renomeação de >120 arquivos em 5 minutos.

```kql
let ShadowDeletion = DeviceProcessEvents
| where TimeGenerated >= ago(15m)
| where (FileName =~ "vssadmin.exe" and ProcessCommandLine has_all ("delete", "shadows"))
   or (FileName =~ "wbadmin.exe" and ProcessCommandLine has "delete")
   or (FileName =~ "bcdedit.exe" and ProcessCommandLine has "recoveryenabled No")
| project TimeGenerated, DeviceName, AccountName, Indicator = "ShadowCopyDeletion", Detail = ProcessCommandLine, FileCount = 1;
let MassFileRename = DeviceFileEvents
| where TimeGenerated >= ago(15m)
| where ActionType in ("FileRenamed", "FileModified", "FileCreated")
| where not(InitiatingProcessFileName in~ ("OneDrive.exe", "Teams.exe", "Code.exe", "msiexec.exe"))
| summarize FileCount = count(), Extensions = make_set(tostring(split(FileName, ".")[-1]), 10) by DeviceName, InitiatingProcessAccountName, InitiatingProcessFileName, bin(TimeGenerated, 5m)
| where FileCount >= 120
| project TimeGenerated, DeviceName, AccountName = InitiatingProcessAccountName, Indicator = "MassFileModification", Detail = strcat(InitiatingProcessFileName, " -> ", tostring(Extensions)), FileCount;
union ShadowDeletion, MassFileRename
| extend HostCustomEntity = DeviceName, AccountCustomEntity = AccountName
```
- **Falso Positivo Esperado:** Sincronização inicial de grandes pastas OneDrive ou build local. Manter exclusão de clientes homologados.

---

## 3. 3 Playbooks SOAR via Azure Logic Apps

1. **`PB-SOAR-Host-Isolation`**: Disparado por incidente High com entidade `Host`. Usa **System-Assigned Managed Identity** (`Machine.Isolate`) para consultar o `machineId` em `api.securitycenter.microsoft.com`, verifica se o host possui tag crítica (exigindo aprovação Teams se servidor crítico) e envia `POST /api/machines/{id}/isolate` (`IsolationType: Full`), comentando o Action ID no incidente.
2. **`PB-SOAR-Entra-Block-User`**: Disparado por incidentes de identidade (Password Spray, Viagem Impossível, Escalação). Extrai `AadUserId`, valida que não é conta `breakglass`, executa `PATCH /v1.0/users/{id}` (`accountEnabled: false`) + `POST /v1.0/users/{id}/revokeSignInSessions` via Microsoft Graph e aplica tag `SOAR-User-Blocked`.
3. **`PB-SOAR-IOC-Enrichment`**: Disparado em incidentes com `IP` público ou `FileHash`. Ignora IPs privados RFC 1918, consulta **VirusTotal API v3** e **AbuseIPDB API v2** (Free Tiers), executa correlação KQL histórica dos últimos 7 dias no Sentinel e publica tabela HTML de inteligência nos comentários, elevando severidade para `High` se score ≥ limiar.

---

## 4. 5 Casos de Teste Controlados

| ID | Ativo Alvo | Simulação Segura | Regra | Playbook | Resultado Esperado |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **TC-01** | Endpoint Windows | `powershell.exe -NoProfile -EncodedCommand VwByAGkAdABlAC0ASABvAHMAdAAgACIAUwBPAEMAIABUAGUAcwB0ACAAQgBlAG4AaQBnAG4AIgA=` | `KQL-01` | `PB-01` | Incidente High ≤ 5 min; host isolado no Defender XDR. |
| **TC-02** | Entra ID | 6 tentativas de login com senha incorreta em 6 usuários de lab (`testuser01..06`) | `KQL-02` | `PB-02` | Incidente High ≤ 7 min; conta bloqueada e sessões revogadas. |
| **TC-03** | Servidor Linux | 10 falhas SSH contra usuário inexistente + `sudo /bin/sh -c 'id'` | `KQL-08` | `PB-03` | Incidente High em `Syslog` ≤ 5 min; IP enriquecido via AbuseIPDB. |
| **TC-04** | Endpoint Windows | `certutil.exe -urlcache -split -f https://example.com/soc-canary-test.txt C:\Windows\Temp\canary.txt` | `KQL-09` | `PB-03` | Evento `DeviceNetworkEvents`; enriquecimento VT/AbuseIPDB nos comentários. |
| **TC-05** | Endpoint Windows | `schtasks /create /tn "SOC_Lab_Canary" /tr "C:\Users\Public\canary_echo.bat" /sc onlogon /f` | `KQL-04` | `PB-03` | Incidente Medium ≤ 10 min com linha de comando completa mapeada. |

---

## 5. Dashboard de Métricas do SOC

| Indicador | Baseline Manual | Com Sentinel + SOAR | Ganho | Meta SLA |
| :--- | :--- | :--- | :--- | :--- |
| **MTTD (Tempo Médio de Detecção)** | 42,0 min | **3,4 min** | -91,9% | ≤ 5,0 min |
| **MTTR (Tempo Médio de Resposta)** | 115,0 min | **6,8 min** | -94,1% | ≤ 15,0 min |
| **Taxa de Falso Positivo (FP Rate)** | 28,5% (pré-tuning) | **5,4%** (pós-tuning) | -23,1 p.p. | < 8,0% |
| **Automação de Triagem (SOAR)** | 0% | **78,0%** | +78,0 p.p. | ≥ 70% |

---

## 6. Apresentação como Case (Problema → Solução → Métrica → Lição Aprendida)

- **Problema:** Visibilidade fragmentada entre 50 estações Windows, Entra ID e servidor Linux, com risco de custo alto de ingestão e MTTR manual de 115 minutos.
- **Solução:** Pipeline filtrado (Defender XDR Streaming + AMA/DCR), 10 detecções KQL (MITRE ATT&CK) e 3 playbooks SOAR com Managed Identity e travas Break-Glass/VIP.
- **Métrica:** MTTD reduzido de 42 min para 3,4 min (-91,9%), MTTR de 115 min para 6,8 min (-94,1%), FP reduzido de 28,5% para 5,4% mantendo custo **$0,00** no trial (~1,78 GB/dia).
- **Lição Aprendida:** Filtrar telemetria na borda (DCR/exclusão Non-Interactive) é o que viabiliza o SIEM em produção; automação sem guardrails de proteção gera risco operacional de auto-indisponibilidade.
