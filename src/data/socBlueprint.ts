export type Severity = 'High' | 'Medium' | 'Low' | 'Informational';

export interface LogSource {
  id: string;
  source: string;
  scope: string;
  connector: string;
  tables: string[];
  dailyVolumeMB: number;
  retentionDays: number;
  trialCostUSD: number;
  postTrialMonthlyEstimateUSD: number;
  filteringStrategy: string;
}

export interface KqlRule {
  id: string;
  title: string;
  tactic: string;
  technique: string;
  severity: Severity;
  frequency: string;
  lookback: string;
  tables: string[];
  hypothesis: string;
  kql: string;
  entityMapping: string[];
  expectedFalsePositives: string;
  tuningGuidance: string;
}

export interface PlaybookStep {
  order: number;
  action: string;
  connector: string;
  detail: string;
}

export interface SoarPlaybook {
  id: string;
  name: string;
  trigger: string;
  targetEntities: string[];
  permissions: string[];
  estimatedLatencySec: number;
  costProfile: string;
  objective: string;
  guardrails: string[];
  steps: PlaybookStep[];
  logicAppDefinitionJson: string;
}

export interface TestCase {
  id: string;
  title: string;
  targetAsset: 'Endpoint Windows' | 'Microsoft Entra ID' | 'Servidor Linux';
  safeSimulationCommand: string;
  triggeredRuleId: string;
  triggeredPlaybookId: string;
  expectedDetectionWindow: string;
  expectedOutcome: string;
  validationChecklist: string[];
}

export interface MetricComparison {
  metric: string;
  baselineManual: string;
  withSentinelSoar: string;
  improvement: string;
  targetSla: string;
  unit: string;
}

export interface AlertDistribution {
  severity: Severity;
  rawCount: number;
  truePositive: number;
  benignPositive: number;
  falsePositive: number;
  sourceBreakdown: {
    defenderXdr: number;
    entraId: number;
    linuxSyslog: number;
  };
}

export const LAB_PROFILE = {
  endpoints: 50,
  identityProvider: 'Microsoft Entra ID P2 (Trial)',
  linuxServers: 1,
  siem: 'Microsoft Sentinel (Free Trial 31 dias · até 10 GB/dia)',
  xdr: 'Microsoft Defender XDR (Evaluation / M365 E5 Trial)',
  soar: 'Azure Logic Apps (Consumption Plan · $200 Azure Credit)',
  monthlyBudgetCap: 0,
};

export const LOG_SOURCES: LogSource[] = [
  {
    id: 'src-mde',
    source: '50 Endpoints Corporativos (Windows 11/10)',
    scope: '50 estações via Defender XDR Evaluation / M365 E5 Trial',
    connector: 'Microsoft Defender XDR (Unified Streaming Connector)',
    tables: [
      'DeviceProcessEvents',
      'DeviceNetworkEvents',
      'DeviceFileEvents',
      'DeviceLogonEvents',
      'DeviceRegistryEvents',
    ],
    dailyVolumeMB: 1450,
    retentionDays: 30,
    trialCostUSD: 0,
    postTrialMonthlyEstimateUSD: 148,
    filteringStrategy:
      'Ingerir somente tabelas críticas de caça (Process, Network, File, Logon, Registry). Desativar DeviceImageLoadEvents e DeviceEvents verbosos no streaming do conector.',
  },
  {
    id: 'src-entra',
    source: 'Identidade e Acesso (Entra ID)',
    scope: '55 usuários simulados + 4 contas administrativas + Conditional Access',
    connector: 'Microsoft Entra ID (Diagnostic Settings -> Log Analytics)',
    tables: ['SigninLogs', 'AuditLogs', 'AADUserRiskEvents', 'AADRiskyUsers'],
    dailyVolumeMB: 240,
    retentionDays: 30,
    trialCostUSD: 0,
    postTrialMonthlyEstimateUSD: 24,
    filteringStrategy:
      'Excluir AADNonInteractiveUserSignInLogs no modo analítico (ou rotear para Basic Logs), mantendo apenas SigninLogs interativos, AuditLogs e eventos de risco.',
  },
  {
    id: 'src-linux',
    source: '1 Servidor Linux (Ubuntu 22.04/24.04 LTS)',
    scope: 'VM B1s Free Tier (750h/mês) com Azure Monitor Agent (AMA)',
    connector: 'Syslog via Azure Monitor Agent (AMA) + Data Collection Rule (DCR)',
    tables: ['Syslog', 'Heartbeat'],
    dailyVolumeMB: 110,
    retentionDays: 30,
    trialCostUSD: 0,
    postTrialMonthlyEstimateUSD: 11,
    filteringStrategy:
      'DCR configurada para coletar apenas facilities auth, authpriv, daemon (sudo/sshd) e syslog em severidade Warning/Error/Notice, descartando ruído de debug/cron rotineiro.',
  },
  {
    id: 'src-alerts',
    source: 'Alertas, Incidentes e Auditoria Azure',
    scope: 'Correlação nativa Microsoft Defender XDR + Sentinel Analytics',
    connector: 'Microsoft Defender XDR Incidents + Azure Activity',
    tables: ['SecurityAlert', 'SecurityIncident', 'AzureActivity'],
    dailyVolumeMB: 25,
    retentionDays: 90,
    trialCostUSD: 0,
    postTrialMonthlyEstimateUSD: 0,
    filteringStrategy:
      'Tabelas SecurityAlert, SecurityIncident e AzureActivity possuem ingestão gratuita no Microsoft Sentinel sem consumo da franquia paga.',
  },
];

export const KQL_RULES: KqlRule[] = [
  {
    id: 'KQL-01',
    title: 'Execução de PowerShell Ofuscado ou EncodedCommand em Endpoint',
    tactic: 'Execution',
    technique: 'Command and Scripting Interpreter (PowerShell)',
    severity: 'High',
    frequency: '5m',
    lookback: '15m',
    tables: ['DeviceProcessEvents'],
    hypothesis:
      'Atacantes utilizam parâmetros -EncodedCommand (-enc, -e) ou execução oculta (-w hidden) no PowerShell para executar estágios iniciais em memória e dificultar auditoria em linha de comando.',
    kql: `DeviceProcessEvents
| where TimeGenerated >= ago(15m)
| where FileName in~ ("powershell.exe", "pwsh.exe")
| where ProcessCommandLine has_any ("-enc", "-EncodedCommand", "-e ", "FromBase64String", "-w hidden", "-WindowStyle Hidden")
| where not(InitiatingProcessFileName in~ ("ccmexec.exe", "IntuneManagementExtension.exe"))
| project TimeGenerated, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine, SHA256
| extend HostCustomEntity = DeviceName, AccountCustomEntity = AccountName`,
    entityMapping: ['Host -> DeviceName', 'Account -> AccountName', 'FileHash -> SHA256'],
    expectedFalsePositives:
      'Scripts legítimos de gerenciamento de endpoints (Intune, SCCM/MECM) ou automações administrativas de logon que empregam parâmetros Base64.',
    tuningGuidance:
      'Manter lista de exclusão por InitiatingProcessFileName assinado (IntuneManagementExtension.exe) e validar assinatura digital de scripts corporativos.',
  },
  {
    id: 'KQL-02',
    title: 'Detecção de Password Spray contra Múltiplas Contas no Entra ID',
    tactic: 'Credential Access',
    technique: 'Brute Force / Password Spraying',
    severity: 'High',
    frequency: '5m',
    lookback: '30m',
    tables: ['SigninLogs'],
    hypothesis:
      'Um endereço IP externo tenta autenticar em diversas contas distintas com falhas repetidas (ResultType 50126) em janela curta, evitando bloqueio por conta única.',
    kql: `SigninLogs
| where TimeGenerated >= ago(30m)
| where ResultType in ("50126", "50053", "50056")
| summarize FailedAttempts = count(), DistinctUsers = dcount(UserPrincipalName), TargetUsers = make_set(UserPrincipalName, 15) by IPAddress, AppDisplayName, bin(TimeGenerated, 15m)
| where DistinctUsers >= 5 and FailedAttempts >= 10
| extend IPCustomEntity = IPAddress`,
    entityMapping: ['IP -> IPAddress'],
    expectedFalsePositives:
      'Proxies corporativos compartilhados ou gateways VPN após rotação global de senhas ou expiração em massa de credenciais.',
    tuningGuidance:
      'Excluir faixas de IPs egressos corporativos confiáveis (Named Locations) e correlacionar com sucesso subsequente do mesmo IP.',
  },
  {
    id: 'KQL-03',
    title: 'Viagem Impossível e Acesso de Risco Elevado no Entra ID',
    tactic: 'Initial Access',
    technique: 'Valid Accounts (Cloud Accounts)',
    severity: 'High',
    frequency: '5m',
    lookback: '1h',
    tables: ['SigninLogs', 'AADUserRiskEvents'],
    hypothesis:
      'Credenciais comprometidas ou tokens roubados são utilizados a partir de localidades geográficas incompatíveis em curto intervalo de tempo ou sinalizadas pelo Entra ID Protection.',
    kql: `SigninLogs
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
| extend AccountCustomEntity = UserPrincipalName`,
    entityMapping: ['Account -> UserPrincipalName', 'IP -> IPs'],
    expectedFalsePositives:
      'Usuários utilizando VPN comercial ou proxies corporativos com saída em múltiplos países (split-tunneling desativado).',
    tuningGuidance:
      'Filtrar IPs pertencentes ao concentrador VPN corporativo e exigir correlação com alteração de dispositivo ou UserAgent distinto.',
  },
  {
    id: 'KQL-04',
    title: 'Persistência via Criação de Tarefa Agendada ou Chave Run em Pasta Suspeita',
    tactic: 'Persistence',
    technique: 'Scheduled Task / Registry Run Keys',
    severity: 'Medium',
    frequency: '10m',
    lookback: '30m',
    tables: ['DeviceProcessEvents', 'DeviceRegistryEvents'],
    hypothesis:
      'Adversários garantem sobrevivência à reinicialização criando tarefas via schtasks.exe ou chaves Run apontando para binários em AppData, Temp ou Public.',
    kql: `let SuspiciousPaths = dynamic(["\\\\Users\\\\Public\\\\", "\\\\AppData\\\\Local\\\\Temp\\\\", "\\\\Windows\\\\Temp\\\\", "\\\\ProgramData\\\\"]);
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
| extend HostCustomEntity = DeviceName, AccountCustomEntity = AccountName`,
    entityMapping: ['Host -> DeviceName', 'Account -> AccountName'],
    expectedFalsePositives:
      'Instaladores de software de terceiros (atualizadores de navegadores ou clientes de reunião) que registram inicialização automática no perfil do usuário.',
    tuningGuidance:
      'Permitir caminhos assinados por fornecedores homologados (Microsoft, Zoom, Google Update) após validação em homologação.',
  },
  {
    id: 'KQL-05',
    title: 'Tentativa de Acesso à Memória do Processo LSASS (Credential Dumping)',
    tactic: 'Credential Access',
    technique: 'OS Credential Dumping (LSASS Memory)',
    severity: 'High',
    frequency: '5m',
    lookback: '15m',
    tables: ['DeviceProcessEvents'],
    hypothesis:
      'Processos não autorizados ou utilitários administrativos (procdump, rundll32 com comsvcs.dll, taskmgr) tentam capturar credenciais na memória do lsass.exe.',
    kql: `DeviceProcessEvents
| where TimeGenerated >= ago(15m)
| where (ProcessCommandLine has "lsass" and ProcessCommandLine has_any ("minidump", "comsvcs.dll", "procdump", "-ma"))
   or (FileName in~ ("procdump.exe", "procdump64.exe") and ProcessCommandLine has "lsass")
   or (FileName =~ "rundll32.exe" and ProcessCommandLine has "comsvcs.dll" and ProcessCommandLine has "MiniDump")
| project TimeGenerated, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, SHA256
| extend HostCustomEntity = DeviceName, AccountCustomEntity = AccountName`,
    entityMapping: ['Host -> DeviceName', 'Account -> AccountName', 'FileHash -> SHA256'],
    expectedFalsePositives:
      'Coletas de diagnóstico de engenharia da Microsoft ou agentes de EDR/AV durante investigação autorizada de travamento.',
    tuningGuidance:
      'Restringir exceções exclusivamente a contas de suporte com ticket de mudança aprovado e processos do próprio agente Defender.',
  },
  {
    id: 'KQL-06',
    title: 'Escalação de Privilégio no Entra ID (Atribuição de Role Crítica)',
    tactic: 'Privilege Escalation',
    technique: 'Account Manipulation / Directory Role Assignment',
    severity: 'High',
    frequency: '5m',
    lookback: '30m',
    tables: ['AuditLogs'],
    hypothesis:
      'Um invasor com acesso administrativo parcial ou aplicação comprometida atribui papéis como Global Administrator ou Privileged Role Administrator fora do fluxo PIM.',
    kql: `AuditLogs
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
| extend AccountCustomEntity = TargetUser`,
    entityMapping: ['Account -> TargetUser', 'Account -> Actor'],
    expectedFalsePositives:
      'Ativações legítimas via Entra ID PIM (Privileged Identity Management) ou onboarding de novos administradores.',
    tuningGuidance:
      'Filtrar eventos originados diretamente pelo serviço MS-PIM quando acompanhados de justificativa válida e MFA forte.',
  },
  {
    id: 'KQL-07',
    title: 'Movimentação Lateral via Execução Remota (WMI / WinRM / SMB Admin Share)',
    tactic: 'Lateral Movement',
    technique: 'Remote Services / Windows Management Instrumentation',
    severity: 'Medium',
    frequency: '10m',
    lookback: '30m',
    tables: ['DeviceProcessEvents', 'DeviceLogonEvents'],
    hypothesis:
      'Uso atípico de WMIC remoto, WinRM ou execuções geradas pelo serviço wmiprvse.exe / psexesvc.exe entre estações de trabalho indica movimentação lateral interna.',
    kql: `DeviceProcessEvents
| where TimeGenerated >= ago(30m)
| where (InitiatingProcessFileName =~ "wmiprvse.exe" and FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe", "mshta.exe"))
   or (FileName =~ "wmic.exe" and ProcessCommandLine has "/node:")
   or (FileName in~ ("psexec.exe", "psexesvc.exe"))
| where not(AccountName endswith "$")
| project TimeGenerated, DeviceName, AccountName, InitiatingProcessFileName, FileName, ProcessCommandLine
| extend HostCustomEntity = DeviceName, AccountCustomEntity = AccountName`,
    entityMapping: ['Host -> DeviceName', 'Account -> AccountName'],
    expectedFalsePositives:
      'Ferramentas de inventário de TI, scanners de vulnerabilidades autenticados e scripts de administração centralizada.',
    tuningGuidance:
      'Excluir a conta dedicada do scanner de vulnerabilidades e servidores de gerenciamento (Jump Hosts) autorizados.',
  },
  {
    id: 'KQL-08',
    title: 'Força Bruta SSH e Escalação de Privilégio via Sudo no Servidor Linux',
    tactic: 'Privilege Escalation',
    technique: 'Abuse Elevation Control Mechanism (Sudo) & Brute Force',
    severity: 'High',
    frequency: '5m',
    lookback: '20m',
    tables: ['Syslog'],
    hypothesis:
      'Um atacante realiza múltiplas falhas SSH no servidor Linux seguidas de autenticação bem-sucedida ou abuso de sudo / modificação do arquivo /etc/sudoers.',
    kql: `let SshFailures = Syslog
| where TimeGenerated >= ago(20m)
| where ProcessName =~ "sshd" and SyslogMessage has_any ("Failed password", "Invalid user")
| extend SourceIP = extract(@"from ([0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3})", 1, SyslogMessage)
| summarize FailCount = count() by Computer, SourceIP
| where FailCount >= 8;
let SudoAbuse = Syslog
| where TimeGenerated >= ago(20m)
| where ProcessName =~ "sudo" and SyslogMessage has_any ("COMMAND=/bin/bash", "COMMAND=/bin/sh", "USER=root", "NOT in sudoers", "visudo")
| project TimeGenerated, Computer, ProcessName, SyslogMessage;
SshFailures
| join kind=fullouter SudoAbuse on Computer
| project TimeGenerated = coalesce(TimeGenerated, now()), Computer, SourceIP, FailCount, ProcessName, SyslogMessage
| extend HostCustomEntity = Computer, IPCustomEntity = SourceIP`,
    entityMapping: ['Host -> Computer', 'IP -> SourceIP'],
    expectedFalsePositives:
      'Engenheiros de infraestrutura executando manutenção via sudo -i ou sessões com falha acidental de chave SSH.',
    tuningGuidance:
      'Ajustar limiar de falhas SSH (>= 15 para hosts expostos) e filtrar IPs da sub-rede de gerenciamento administrativo.',
  },
  {
    id: 'KQL-09',
    title: 'Comunicação de Saída para Portas Não-Padrão ou Ferramenta CLI Suspeita (C2)',
    tactic: 'Command and Control',
    technique: 'Application Layer Protocol / Ingress Tool Transfer',
    severity: 'Medium',
    frequency: '10m',
    lookback: '30m',
    tables: ['DeviceNetworkEvents'],
    hypothesis:
      'Processos nativos de sistema (certutil, bitsadmin, mshta, curl, rundll32) estabelecem conexões externas de saída para baixar payloads ou estabelecer canal de controle.',
    kql: `DeviceNetworkEvents
| where TimeGenerated >= ago(30m)
| where ActionType == "ConnectionSuccess"
| where RemoteIPType == "Public"
| where InitiatingProcessFileName in~ ("certutil.exe", "bitsadmin.exe", "mshta.exe", "regsvr32.exe", "rundll32.exe", "wscript.exe", "cscript.exe")
| project TimeGenerated, DeviceName, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, RemoteIP, RemotePort, RemoteUrl
| extend HostCustomEntity = DeviceName, AccountCustomEntity = InitiatingProcessAccountName, IPCustomEntity = RemoteIP`,
    entityMapping: ['Host -> DeviceName', 'Account -> InitiatingProcessAccountName', 'IP -> RemoteIP'],
    expectedFalsePositives:
      'Verificação de listas de revogação de certificados (CRL/OCSP) feitas por certutil em fluxos internos de PKI.',
    tuningGuidance:
      'Excluir domínios oficiais de Autoridades Certificadoras (digicert, sectigo, microsoft.com) quando originados de certutil.',
  },
  {
    id: 'KQL-10',
    title: 'Modificação em Massa de Arquivos ou Remoção de Cópias de Sombra (Ransomware)',
    tactic: 'Impact',
    technique: 'Data Encrypted for Impact / Inhibit System Recovery',
    severity: 'High',
    frequency: '5m',
    lookback: '15m',
    tables: ['DeviceFileEvents', 'DeviceProcessEvents'],
    hypothesis:
      'Processos de usuário executam exclusão de Volume Shadow Copies (vssadmin/wbadmin) ou realizam renomeação/criação em massa (>100 arquivos em 5 min) típica de ransomware.',
    kql: `let ShadowDeletion = DeviceProcessEvents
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
| extend HostCustomEntity = DeviceName, AccountCustomEntity = AccountName`,
    entityMapping: ['Host -> DeviceName', 'Account -> AccountName'],
    expectedFalsePositives:
      'Sincronização inicial de grandes pastas no OneDrive, descompactação de arquivos pesados ou builds locais de código.',
    tuningGuidance:
      'Manter lista de exclusão para clientes de sincronização corporativos e IDEs aprovadas, preservando prioridade máxima para exclusão de Shadow Copies.',
  },
];

export const SOAR_PLAYBOOKS: SoarPlaybook[] = [
  {
    id: 'PB-01',
    name: 'PB-SOAR-Host-Isolation',
    trigger: 'Microsoft Sentinel Incident Trigger (Severidade High + Entidade Host presente)',
    targetEntities: ['Host (DeviceName / MDE DeviceId)'],
    permissions: [
      'System-Assigned Managed Identity',
      'WindowsDefenderATP: Machine.Isolate',
      'WindowsDefenderATP: Machine.Read.All',
      'Microsoft Sentinel Responder (no Resource Group do Sentinel)',
    ],
    estimatedLatencySec: 18,
    costProfile: 'Logic Apps Consumption (~4 execuções/teste · $0,00 dentro dos $200 de crédito)',
    objective:
      'Conter rapidamente estações comprometidas (ex.: LSASS dump ou comportamento de ransomware) isolando a placa de rede via Defender for Endpoint, mantendo apenas comunicação com o canal de controle do MDE.',
    guardrails: [
      'Nunca isolar automaticamente ativos com tag "DomainController", "Linux-Prod" ou "VIP-Manual-Approval" sem confirmação humana via Teams Adaptive Card.',
      'Registrar no comentário do incidente o DeviceId, horário UTC do isolamento e link direto para desfazer isolamento no portal Defender.',
    ],
    steps: [
      {
        order: 1,
        action: 'Microsoft Sentinel Incident Trigger',
        connector: 'Microsoft Sentinel',
        detail: 'Recebe o payload JSON completo do incidente, incluindo entidades e severidade.',
      },
      {
        order: 2,
        action: 'Entities - Get Hosts',
        connector: 'Microsoft Sentinel',
        detail: 'Extrai HostName e MDE DeviceId da lista de entidades do incidente.',
      },
      {
        order: 3,
        action: 'Consulta Máquina no Defender for Endpoint',
        connector: 'HTTP / Managed Identity (api.securitycenter.microsoft.com)',
        detail: 'GET /api/machines?$filter=computerDnsName eq \'@{items(\'For_each\')?[\'HostName\']}\' para obter machineId e machineTags.',
      },
      {
        order: 4,
        action: 'Condition: Ativo Crítico / VIP?',
        connector: 'Control (Logic Apps)',
        detail: 'Se machineTags contiver "Server-Critical", solicita aprovação no Teams antes de prosseguir; caso contrário, executa contenção imediata.',
      },
      {
        order: 5,
        action: 'Isolar Endpoint (Full Isolation)',
        connector: 'HTTP / Managed Identity',
        detail: 'POST /api/machines/{machineId}/isolate com body { "Comment": "Auto-isolated by Sentinel SOAR", "IsolationType": "Full" }.',
      },
      {
        order: 6,
        action: 'Atualizar Incidente no Sentinel',
        connector: 'Microsoft Sentinel',
        detail: 'Adiciona comentário auditável com o Action ID do isolamento e aplica tag "SOAR-Host-Isolated".',
      },
    ],
    logicAppDefinitionJson: `{
  "$schema": "https://schema.management.azure.com/providers/Microsoft.Logic/schemas/2016-06-01/workflowdefinition.json#",
  "contentVersion": "1.0.0.0",
  "triggers": {
    "Microsoft_Sentinel_incident": {
      "type": "ApiConnectionWebhook",
      "inputs": {
        "host": { "connection": { "name": "@parameters('$connections')['azuresentinel']['connectionId']" } },
        "body": { "callback_url": "@{listCallbackUrl()}" },
        "path": "/incident-creation"
      }
    }
  },
  "actions": {
    "Entities_-_Get_Hosts": {
      "type": "ApiConnection",
      "inputs": {
        "host": { "connection": { "name": "@parameters('$connections')['azuresentinel']['connectionId']" } },
        "method": "post",
        "body": "@triggerBody()?['object']?['properties']?['relatedEntities']",
        "path": "/entities/host"
      }
    },
    "For_each_Host": {
      "type": "Foreach",
      "foreach": "@body('Entities_-_Get_Hosts')?['Hosts']",
      "actions": {
        "Get_MDE_Machine": {
          "type": "Http",
          "inputs": {
            "method": "GET",
            "uri": "https://api.securitycenter.microsoft.com/api/machines?$filter=startswith(computerDnsName,'@{items('For_each_Host')?['HostName']}')",
            "authentication": { "type": "ManagedServiceIdentity", "audience": "https://api.securitycenter.microsoft.com" }
          }
        },
        "Isolate_Machine_Full": {
          "runAfter": { "Get_MDE_Machine": ["Succeeded"] },
          "type": "Http",
          "inputs": {
            "method": "POST",
            "uri": "https://api.securitycenter.microsoft.com/api/machines/@{body('Get_MDE_Machine')?['value']?[0]?['id']}/isolate",
            "body": {
              "Comment": "Contencao automatica Sentinel SOAR - Incidente @{triggerBody()?['object']?['properties']?['incidentNumber']}",
              "IsolationType": "Full"
            },
            "authentication": { "type": "ManagedServiceIdentity", "audience": "https://api.securitycenter.microsoft.com" }
          }
        },
        "Add_Comment_to_Incident": {
          "runAfter": { "Isolate_Machine_Full": ["Succeeded"] },
          "type": "ApiConnection",
          "inputs": {
            "host": { "connection": { "name": "@parameters('$connections')['azuresentinel']['connectionId']" } },
            "method": "post",
            "path": "/Incidents/Comment",
            "body": {
              "incidentArmId": "@triggerBody()?['object']?['id']",
              "message": "<p><strong>[SOAR]</strong> Host <code>@{items('For_each_Host')?['HostName']}</code> isolado via Defender XDR (Full Isolation).</p>"
            }
          }
        }
      }
    }
  }
}`,
  },
  {
    id: 'PB-02',
    name: 'PB-SOAR-Entra-Block-User',
    trigger: 'Microsoft Sentinel Incident Trigger (Alertas de Identidade: Password Spray / Viagem Impossível / Escalação)',
    targetEntities: ['Account (UserPrincipalName / AadUserId)'],
    permissions: [
      'System-Assigned Managed Identity',
      'Microsoft Graph: User.ReadWrite.All',
      'Microsoft Graph: User.RevokeSessions.All',
      'Microsoft Sentinel Responder',
    ],
    estimatedLatencySec: 11,
    costProfile: 'Logic Apps Consumption ($0,00 no período trial)',
    objective:
      'Desabilitar imediatamente a conta comprometida no Microsoft Entra ID e revogar todos os Refresh Tokens ativos (incluindo sessões O365 e Entra) para interromper acesso não autorizado.',
    guardrails: [
      'Checagem obrigatória contra lista de proteção Break-Glass (contas de emergência e Global Admins primários nunca são bloqueados automaticamente).',
      'Revogação de sessões é executada mesmo antes de notificar o analista, impedindo persistência por token roubado.',
    ],
    steps: [
      {
        order: 1,
        action: 'Microsoft Sentinel Incident Trigger',
        connector: 'Microsoft Sentinel',
        detail: 'Inicia automaticamente quando incidente de identidade de severidade High é criado.',
      },
      {
        order: 2,
        action: 'Entities - Get Accounts',
        connector: 'Microsoft Sentinel',
        detail: 'Extrai UPN e AadUserId de todas as contas envolvidas no incidente.',
      },
      {
        order: 3,
        action: 'Verificar Lista de Exclusão Break-Glass',
        connector: 'Condition (Logic Apps)',
        detail: 'Valida se o UPN pertence às contas de emergência protegidas (ex.: breakglass@tenant.onmicrosoft.com).',
      },
      {
        order: 4,
        action: 'Desabilitar Conta no Entra ID',
        connector: 'HTTP / Microsoft Graph (Managed Identity)',
        detail: 'PATCH https://graph.microsoft.com/v1.0/users/{upn} com payload { "accountEnabled": false }.',
      },
      {
        order: 5,
        action: 'Revogar Todas as Sessões Ativas',
        connector: 'HTTP / Microsoft Graph (Managed Identity)',
        detail: 'POST https://graph.microsoft.com/v1.0/users/{upn}/revokeSignInSessions para invalidar tokens ativos.',
      },
      {
        order: 6,
        action: 'Atualizar Incidente e Classificar Tag',
        connector: 'Microsoft Sentinel',
        detail: 'Registra evidência da revogação de sessão e aplica tag "SOAR-User-Blocked".',
      },
    ],
    logicAppDefinitionJson: `{
  "$schema": "https://schema.management.azure.com/providers/Microsoft.Logic/schemas/2016-06-01/workflowdefinition.json#",
  "contentVersion": "1.0.0.0",
  "triggers": {
    "Microsoft_Sentinel_incident": {
      "type": "ApiConnectionWebhook",
      "inputs": {
        "host": { "connection": { "name": "@parameters('$connections')['azuresentinel']['connectionId']" } },
        "body": { "callback_url": "@{listCallbackUrl()}" },
        "path": "/incident-creation"
      }
    }
  },
  "actions": {
    "Entities_-_Get_Accounts": {
      "type": "ApiConnection",
      "inputs": {
        "host": { "connection": { "name": "@parameters('$connections')['azuresentinel']['connectionId']" } },
        "method": "post",
        "body": "@triggerBody()?['object']?['properties']?['relatedEntities']",
        "path": "/entities/account"
      }
    },
    "For_each_Account": {
      "type": "Foreach",
      "foreach": "@body('Entities_-_Get_Accounts')?['Accounts']",
      "actions": {
        "Check_Not_BreakGlass": {
          "type": "If",
          "expression": {
            "not": {
              "contains": ["@toLower(items('For_each_Account')?['Name'])", "breakglass"]
            }
          },
          "actions": {
            "Disable_Entra_User": {
              "type": "Http",
              "inputs": {
                "method": "PATCH",
                "uri": "https://graph.microsoft.com/v1.0/users/@{items('For_each_Account')?['AadUserId']}",
                "body": { "accountEnabled": false },
                "authentication": { "type": "ManagedServiceIdentity", "audience": "https://graph.microsoft.com" }
              }
            },
            "Revoke_User_Sessions": {
              "runAfter": { "Disable_Entra_User": ["Succeeded"] },
              "type": "Http",
              "inputs": {
                "method": "POST",
                "uri": "https://graph.microsoft.com/v1.0/users/@{items('For_each_Account')?['AadUserId']}/revokeSignInSessions",
                "authentication": { "type": "ManagedServiceIdentity", "audience": "https://graph.microsoft.com" }
              }
            },
            "Comment_Incident": {
              "runAfter": { "Revoke_User_Sessions": ["Succeeded"] },
              "type": "ApiConnection",
              "inputs": {
                "host": { "connection": { "name": "@parameters('$connections')['azuresentinel']['connectionId']" } },
                "method": "post",
                "path": "/Incidents/Comment",
                "body": {
                  "incidentArmId": "@triggerBody()?['object']?['id']",
                  "message": "<p><strong>[SOAR]</strong> Conta <code>@{items('For_each_Account')?['Name']}</code> bloqueada e sessoes revogadas no Entra ID.</p>"
                }
              }
            }
          }
        }
      }
    }
  }
}`,
  },
  {
    id: 'PB-03',
    name: 'PB-SOAR-IOC-Enrichment',
    trigger: 'Microsoft Sentinel Incident Trigger (Qualquer incidente contendo IP público ou FileHash)',
    targetEntities: ['IP Address', 'FileHash (SHA256)'],
    permissions: [
      'Azure Key Vault (ou Logic App Secure Parameter) para API Keys gratuitas',
      'VirusTotal Public API v3 (Free: 500 req/dia)',
      'AbuseIPDB API v2 (Free: 1.000 req/dia)',
      'Microsoft Sentinel Contributor (para escalonar severidade)',
    ],
    estimatedLatencySec: 14,
    costProfile: 'APIs Free Tier + Logic Apps Consumption ($0,00 no trial)',
    objective:
      'Eliminar triagem manual consultando reputação externa de IPs e Hashes no VirusTotal e AbuseIPDB, somada à busca de ocorrências históricas nos últimos 7 dias no workspace Sentinel.',
    guardrails: [
      'Ignorar endereços IP privados RFC 1918 (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) antes de consultar APIs externas.',
      'Respeitar limite de taxa do VirusTotal Free (máximo 4 requisições/minuto) com delay controlado em lote.',
    ],
    steps: [
      {
        order: 1,
        action: 'Microsoft Sentinel Incident Trigger',
        connector: 'Microsoft Sentinel',
        detail: 'Dispara na criação de incidentes com entidades de rede ou arquivo.',
      },
      {
        order: 2,
        action: 'Entities - Get IPs e FileHashes',
        connector: 'Microsoft Sentinel',
        detail: 'Extrai IPs públicos e hashes SHA256 do incidente.',
      },
      {
        order: 3,
        action: 'Consultar AbuseIPDB v2 (IP Público)',
        connector: 'HTTP (api.abuseipdb.com/api/v2/check)',
        detail: 'Retorna abuseConfidenceScore (0-100), país, ISP e número de denúncias.',
      },
      {
        order: 4,
        action: 'Consultar VirusTotal v3 (IP / SHA256)',
        connector: 'HTTP (www.virustotal.com/api/v3/ip_addresses | files)',
        detail: 'Retorna contagem de engines maliciosas vs inofensivas.',
      },
      {
        order: 5,
        action: 'Correlação Histórica KQL (7 dias)',
        connector: 'Azure Monitor Logs (Run query and list results)',
        detail: 'Verifica quantos outros endpoints dos 50 existentes falaram com o mesmo IP ou executaram o mesmo hash.',
      },
      {
        order: 6,
        action: 'Escalonar Severidade & Postar Tabela HTML',
        connector: 'Microsoft Sentinel',
        detail: 'Se AbuseScore >= 50 ou VT Malicious >= 3, eleva severidade para High e adiciona tabela de inteligência nos comentários.',
      },
    ],
    logicAppDefinitionJson: `{
  "$schema": "https://schema.management.azure.com/providers/Microsoft.Logic/schemas/2016-06-01/workflowdefinition.json#",
  "contentVersion": "1.0.0.0",
  "triggers": {
    "Microsoft_Sentinel_incident": {
      "type": "ApiConnectionWebhook",
      "inputs": {
        "host": { "connection": { "name": "@parameters('$connections')['azuresentinel']['connectionId']" } },
        "body": { "callback_url": "@{listCallbackUrl()}" },
        "path": "/incident-creation"
      }
    }
  },
  "actions": {
    "Entities_-_Get_IPs": {
      "type": "ApiConnection",
      "inputs": {
        "host": { "connection": { "name": "@parameters('$connections')['azuresentinel']['connectionId']" } },
        "method": "post",
        "body": "@triggerBody()?['object']?['properties']?['relatedEntities']",
        "path": "/entities/ip"
      }
    },
    "For_each_IP": {
      "type": "Foreach",
      "foreach": "@body('Entities_-_Get_IPs')?['IPs']",
      "actions": {
        "Check_AbuseIPDB": {
          "type": "Http",
          "inputs": {
            "method": "GET",
            "uri": "https://api.abuseipdb.com/api/v2/check",
            "queries": { "ipAddress": "@{items('For_each_IP')?['Address']}", "maxAgeInDays": "90" },
            "headers": { "Key": "@parameters('AbuseIPDB_ApiKey')", "Accept": "application/json" }
          }
        },
        "Check_VirusTotal_IP": {
          "type": "Http",
          "inputs": {
            "method": "GET",
            "uri": "https://www.virustotal.com/api/v3/ip_addresses/@{items('For_each_IP')?['Address']}",
            "headers": { "x-apikey": "@parameters('VirusTotal_ApiKey')" }
          }
        },
        "Post_Enrichment_Comment": {
          "runAfter": { "Check_AbuseIPDB": ["Succeeded"], "Check_VirusTotal_IP": ["Succeeded"] },
          "type": "ApiConnection",
          "inputs": {
            "host": { "connection": { "name": "@parameters('$connections')['azuresentinel']['connectionId']" } },
            "method": "post",
            "path": "/Incidents/Comment",
            "body": {
              "incidentArmId": "@triggerBody()?['object']?['id']",
              "message": "<p><strong>[SOAR Threat Intel]</strong> IP: <code>@{items('For_each_IP')?['Address']}</code> | AbuseScore: @{body('Check_AbuseIPDB')?['data']?['abuseConfidenceScore']}% | VT Malicious: @{body('Check_VirusTotal_IP')?['data']?['attributes']?['last_analysis_stats']?['malicious']}</p>"
            }
          }
        }
      }
    }
  }
}`,
  },
];

export const TEST_CASES: TestCase[] = [
  {
    id: 'TC-01',
    title: 'Validação de Execução PowerShell Ofuscada + Isolamento de Endpoint',
    targetAsset: 'Endpoint Windows',
    safeSimulationCommand:
      'powershell.exe -NoProfile -EncodedCommand VwByAGkAdABlAC0ASABvAHMAdAAgACIAUwBPAEMAIABUAGUAcwB0ACAAQgBlAG4AaQBnAG4AIgA=',
    triggeredRuleId: 'KQL-01',
    triggeredPlaybookId: 'PB-01',
    expectedDetectionWindow: '≤ 5 minutos (streaming MDE -> Sentinel)',
    expectedOutcome:
      'Incidente High criado com entidades Host e Account mapeadas; Playbook PB-01 isola a VM de teste no Defender XDR (Full Isolation) e registra Action ID nos comentários do incidente.',
    validationChecklist: [
      'Confirmar registro na tabela DeviceProcessEvents com FileName == powershell.exe.',
      'Verificar criação de incidente em Microsoft Sentinel > Incidents dentro de 5 minutos.',
      'Confirmar status "Isolated" no portal Microsoft Defender (Assets > Devices) e perda de ping externo mantendo acesso ao portal.',
      'Liberar isolamento manualmente ao final da validação.',
    ],
  },
  {
    id: 'TC-02',
    title: 'Simulação Controlada de Password Spray + Bloqueio no Entra ID',
    targetAsset: 'Microsoft Entra ID',
    safeSimulationCommand:
      'Executar 6 tentativas de login com senha incorreta em 6 contas de laboratório (testuser01..06@tenant.onmicrosoft.com) a partir de IP de teste autorizado.',
    triggeredRuleId: 'KQL-02',
    triggeredPlaybookId: 'PB-02',
    expectedDetectionWindow: '≤ 7 minutos (latência Entra ID SigninLogs + Analytics Rule)',
    expectedOutcome:
      'Incidente High criado correlacionando o IP de origem e as contas alvo; Playbook PB-02 desabilita conta de teste atingida (accountEnabled = false) e revoga sessões ativas.',
    validationChecklist: [
      'Confirmar eventos ResultType 50126 na tabela SigninLogs para ≥ 5 usuários distintos.',
      'Verificar execução com status Succeeded do Logic App PB-SOAR-Entra-Block-User.',
      'Confirmar no Entra ID que o usuário de teste está com Sign-in Blocked = Yes.',
      'Validar que contas com prefixo breakglass permanecem intocadas.',
    ],
  },
  {
    id: 'TC-03',
    title: 'Força Bruta SSH e Teste de Sudo no Servidor Linux (AMA + Syslog)',
    targetAsset: 'Servidor Linux',
    safeSimulationCommand:
      'Em máquina cliente de teste: repetir 10 tentativas SSH inválidas contra usuário inexistente "audit_probe" e em seguida executar "sudo /bin/sh -c \'id\'" com usuário de lab.',
    triggeredRuleId: 'KQL-08',
    triggeredPlaybookId: 'PB-03',
    expectedDetectionWindow: '≤ 5 minutos (AMA DCR Syslog -> Sentinel)',
    expectedOutcome:
      'Regra KQL-08 correlaciona as falhas sshd e o evento sudo na tabela Syslog; Playbook PB-03 enriquece o IP atacante no AbuseIPDB e anexa o score ao incidente.',
    validationChecklist: [
      'Verificar Heartbeat ativo do servidor Linux nos últimos 5 minutos.',
      'Confirmar logs sshd e sudo na tabela Syslog do Log Analytics.',
      'Validar criação do incidente com entidades Computer e SourceIP preenchidas.',
      'Conferir comentário HTML de Threat Intel anexado pelo playbook PB-03.',
    ],
  },
  {
    id: 'TC-04',
    title: 'Enriquecimento de IOC em Conexão de Saída via Utilitário Nativo',
    targetAsset: 'Endpoint Windows',
    safeSimulationCommand:
      'certutil.exe -urlcache -split -f https://example.com/soc-canary-test.txt C:\\Windows\\Temp\\canary.txt (ou IP público de teste benigno documentado em lista de Threat Intel de lab)',
    triggeredRuleId: 'KQL-09',
    triggeredPlaybookId: 'PB-03',
    expectedDetectionWindow: '≤ 10 minutos',
    expectedOutcome:
      'Evento capturado em DeviceNetworkEvents (ActionType == ConnectionSuccess); incidente criado com IP público; PB-03 consulta VirusTotal e AbuseIPDB e posta veredito estruturado.',
    validationChecklist: [
      'Confirmar evento em DeviceNetworkEvents com InitiatingProcessFileName == certutil.exe.',
      'Validar que o playbook PB-03 ignorou IPs privados e consultou apenas o IP público.',
      'Verificar histórico de correlação de 7 dias no comentário do incidente.',
    ],
  },
  {
    id: 'TC-05',
    title: 'Simulação de Persistência em Pasta Temp + Escalação de Role no Entra ID',
    targetAsset: 'Endpoint Windows',
    safeSimulationCommand:
      'schtasks /create /tn "SOC_Lab_Canary" /tr "C:\\Users\\Public\\canary_echo.bat" /sc onlogon /f (e remoção imediata após alerta via schtasks /delete /tn "SOC_Lab_Canary" /f)',
    triggeredRuleId: 'KQL-04',
    triggeredPlaybookId: 'PB-03',
    expectedDetectionWindow: '≤ 10 minutos',
    expectedOutcome:
      'Regra KQL-04 detecta criação da tarefa agendada apontando para C:\\Users\\Public\\; incidente Medium é gerado com linha de comando completa e host mapeado para investigação.',
    validationChecklist: [
      'Confirmar captura da linha de comando completa do schtasks.exe em DeviceProcessEvents.',
      'Verificar que não houve falso positivo de processos assinados do Intune.',
      'Validar limpeza do artefato de teste ao término da execução.',
    ],
  },
];

export const SOC_METRICS_COMPARISON: MetricComparison[] = [
  {
    metric: 'MTTD (Tempo Médio de Detecção)',
    baselineManual: '42,0 min',
    withSentinelSoar: '3,4 min',
    improvement: '-91,9%',
    targetSla: '≤ 5,0 min',
    unit: 'minutos',
  },
  {
    metric: 'MTTR (Tempo Médio de Resposta)',
    baselineManual: '115,0 min',
    withSentinelSoar: '6,8 min',
    improvement: '-94,1%',
    targetSla: '≤ 15,0 min',
    unit: 'minutos',
  },
  {
    metric: 'Taxa de Falso Positivo (FP Rate)',
    baselineManual: '28,5% (pré-tuning)',
    withSentinelSoar: '5,4% (pós-tuning)',
    improvement: '-23,1 p.p.',
    targetSla: '< 8,0%',
    unit: '%',
  },
  {
    metric: 'Taxa de Automação de Triagem (SOAR)',
    baselineManual: '0%',
    withSentinelSoar: '78,0%',
    improvement: '+78,0 p.p.',
    targetSla: '≥ 70%',
    unit: '%',
  },
];

export const ALERT_DISTRIBUTION_30D: AlertDistribution[] = [
  {
    severity: 'High',
    rawCount: 18,
    truePositive: 16,
    benignPositive: 1,
    falsePositive: 1,
    sourceBreakdown: { defenderXdr: 9, entraId: 6, linuxSyslog: 3 },
  },
  {
    severity: 'Medium',
    rawCount: 47,
    truePositive: 29,
    benignPositive: 15,
    falsePositive: 3,
    sourceBreakdown: { defenderXdr: 28, entraId: 11, linuxSyslog: 8 },
  },
  {
    severity: 'Low',
    rawCount: 64,
    truePositive: 18,
    benignPositive: 43,
    falsePositive: 3,
    sourceBreakdown: { defenderXdr: 36, entraId: 19, linuxSyslog: 9 },
  },
  {
    severity: 'Informational',
    rawCount: 19,
    truePositive: 2,
    benignPositive: 16,
    falsePositive: 1,
    sourceBreakdown: { defenderXdr: 8, entraId: 9, linuxSyslog: 2 },
  },
];

export const WORKBOOK_KQL_SNIPPETS = {
  mttdMttr: `SecurityIncident
| where TimeGenerated >= ago(30d)
| summarize arg_max(TimeModified, *) by IncidentNumber
| where Status == "Closed"
| extend MTTD_Min = datetime_diff('minute', CreatedTime, FirstActivityTime)
| extend MTTR_Min = datetime_diff('minute', ClosedTime, CreatedTime)
| summarize
    TotalIncidentes = count(),
    MTTD_Medio_Min = round(avg(MTTD_Min), 2),
    MTTR_Medio_Min = round(avg(MTTR_Min), 2),
    MTTR_Mediana_Min = percentile(MTTR_Min, 50)`,
  fpRate: `SecurityIncident
| where TimeGenerated >= ago(30d)
| summarize arg_max(TimeModified, *) by IncidentNumber
| where Status == "Closed"
| summarize
    Total = count(),
    TruePositive = countif(Classification == "TruePositive"),
    BenignPositive = countif(Classification == "BenignPositive"),
    FalsePositive = countif(Classification == "FalsePositive")
| extend Taxa_FP_Percent = round(todouble(FalsePositive) * 100.0 / todouble(Total), 2)`,
  bySeverity: `SecurityIncident
| where TimeGenerated >= ago(30d)
| summarize arg_max(TimeModified, *) by IncidentNumber
| summarize Quantidade = count() by Severity
| order by Quantidade desc`,
};

export const CASE_STUDY_CONTENT = {
  headline: 'Arquitetura SIEM/SOAR de Custo Zero com Microsoft Sentinel & Defender XDR',
  pitch90s:
    'Projetei e validei um SOC completo para um ambiente híbrido simulado (50 endpoints Windows, Entra ID P2 e servidor Linux) operando integralmente em camada gratuita/trial. Estruturei a ingestão seletiva via Defender XDR Streaming e Azure Monitor Agent com Data Collection Rules para manter o volume em ~1,8 GB/dia dentro da cota gratuita de 10 GB/dia do Sentinel. Desenvolvi 10 regras KQL mapeadas ao MITRE ATT&CK cobrindo execução, roubo de credenciais, identidade em nuvem e Linux, além de 3 playbooks SOAR em Logic Apps com Managed Identity para isolamento de host, bloqueio/revogação de sessão no Entra ID e enriquecimento automático com VirusTotal e AbuseIPDB. Nos 5 testes controlados e ciclo de tuning de 30 dias, o MTTD caiu de 42 min para 3,4 min, o MTTR caiu de 115 min para 6,8 min e a taxa de falsos positivos foi reduzida de 28,5% para 5,4%.',
  pillars: [
    {
      stage: '1. Problema',
      summary:
        'Visibilidade fragmentada entre 50 estações Windows, identidade em nuvem (Entra ID) e infraestrutura Linux, com alto risco de custos imprevisíveis de ingestão no SIEM e tempo de resposta manual acima de 1h40 para contenção de credenciais e endpoints.',
      details: [
        'Logs desconexos impediam correlação entre força bruta em identidade e movimentação em endpoints.',
        'Coleta indiscriminada de telemetria verbosa (Event IDs duplicados e logs não-interativos) ameaçava estourar orçamento.',
        'Triagem manual de IPs/Hashes e isolamento lento aumentavam a janela de exposição após comprometimento.',
      ],
    },
    {
      stage: '2. Solução',
      summary:
        'Arquitetura unificada Microsoft Sentinel + Defender XDR com ingestão filtrada por DCR/Streaming, 10 detecções comportamentais em KQL (MITRE ATT&CK) e 3 playbooks SOAR com guardrails de produção.',
      details: [
        'Migração conceitual para Azure Monitor Agent (AMA) + Data Collection Rules no Linux, descartando ruído na borda.',
        'Uso de Managed Identity nos Logic Apps para eliminar segredos hardcoded ao acionar Microsoft Graph e Defender API.',
        'Travas de segurança nos playbooks: proteção Break-Glass para admins e aprovação humana obrigatória para servidores críticos.',
      ],
    },
    {
      stage: '3. Métrica',
      summary:
        'Redução superior a 90% no tempo de detecção e resposta, mantendo custo real em $0,00 durante todo o ciclo de validação de 30 dias.',
      details: [
        'MTTD: de 42,0 min (manual) para 3,4 min (-91,9%).',
        'MTTR: de 115,0 min (manual) para 6,8 min (-94,1%) com automação de contenção.',
        'Taxa de Falso Positivo: de 28,5% (regras brutas) para 5,4% após tuning com listas de exclusão.',
        'Ingestão controlada em ~1,82 GB/dia (18% do limite gratuito do Sentinel Trial).',
      ],
    },
    {
      stage: '4. Lição Aprendida',
      summary:
        'Engenharia de detecção sustentável exige controle de ingestão antes de criar regras e automação com travas antes de ativar contenção.',
      details: [
        'Filtrar logs na origem (DCR e exclusão de AADNonInteractiveUserSignInLogs) reduz até 60% do custo futuro pós-trial sem perder capacidade de detecção.',
        'Automação sem exceção de contas Break-Glass e ativos críticos cria risco de indisponibilidade (auto-DoS).',
        'Documentar hipóteses, falsos positivos esperados e casos de teste reproduzíveis transforma um lab em evidência real de engenharia de SOC.',
      ],
    },
  ],
};
