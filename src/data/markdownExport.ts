import {
  ALERT_DISTRIBUTION_30D,
  CASE_STUDY_CONTENT,
  KQL_RULES,
  LAB_PROFILE,
  LOG_SOURCES,
  SOC_METRICS_COMPARISON,
  SOAR_PLAYBOOKS,
  TEST_CASES,
  WORKBOOK_KQL_SNIPPETS,
} from './socBlueprint';

export function buildFullMarkdownBlueprint(): string {
  const totalDailyMB = LOG_SOURCES.reduce((acc, s) => acc + s.dailyVolumeMB, 0);
  const totalDailyGB = (totalDailyMB / 1024).toFixed(2);
  const totalMonthlyGB = ((totalDailyMB * 30) / 1024).toFixed(1);

  const lines: string[] = [];

  lines.push('# Projeto de Arquitetura SOC — Laboratório SIEM/SOAR com Microsoft Sentinel & Defender XDR');
  lines.push('');
  lines.push('> **Escopo:** 50 Endpoints Corporativos (Windows 11/10) · Microsoft Entra ID P2 · 1 Servidor Linux (Ubuntu LTS) · Custo Real: **$0,00 (100% reproduzível em tenant Trial)**.');
  lines.push('');
  lines.push('---');
  lines.push('');
  lines.push('## 1. Arquitetura de Ingestão de Logs (Fontes, Conectores, Tabelas e Custo)');
  lines.push('');
  lines.push('### 1.1 Topologia & Estratégia de Custo Zero (Trial)');
  lines.push(`- **SIEM:** ${LAB_PROFILE.siem}`);
  lines.push(`- **EDR/XDR:** ${LAB_PROFILE.xdr}`);
  lines.push(`- **Identidade:** ${LAB_PROFILE.identityProvider}`);
  lines.push(`- **SOAR:** ${LAB_PROFILE.soar}`);
  lines.push(`- **Ingestão Total Estimada:** **${totalDailyMB} MB/dia (~${totalDailyGB} GB/dia | ~${totalMonthlyGB} GB/mês)** — mantendo folga de ~82% abaixo do teto de 10 GB/dia do período trial de 31 dias do Sentinel.`);
  lines.push('');
  lines.push('```mermaid');
  lines.push('flowchart LR');
  lines.push('  EP[50 Endpoints Windows\\nDefender XDR] -->|Streaming Connector| MDE[(Defender XDR Portal)]');
  lines.push('  MDE -->|DeviceProcess/Network/File/Logon/Registry| SENTINEL[Microsoft Sentinel\\nLog Analytics Workspace]');
  lines.push('  ENTRA[Microsoft Entra ID P2\\nSigninLogs / AuditLogs / Risk] -->|Diagnostic Settings| SENTINEL');
  lines.push('  LINUX[Servidor Linux Ubuntu\\nAMA + DCR Syslog] -->|TLS 1.2 DCR Filter| SENTINEL');
  lines.push('  SENTINEL -->|10 Regras KQL Analytics| INC[Sentinel Incidents]');
  lines.push('  INC -->|Incident Trigger| SOAR1[Logic App: Host Isolation]');
  lines.push('  INC -->|Incident Trigger| SOAR2[Logic App: Entra Block User]');
  lines.push('  INC -->|Incident Trigger| SOAR3[Logic App: IOC Enrichment VT/AbuseIPDB]');
  lines.push('```');
  lines.push('');
  lines.push('### 1.2 Matriz de Conectores, Tabelas e Estimativa de Volume');
  lines.push('');
  lines.push('| Fonte | Conector Oficial | Tabelas Destino | Volume Est. (MB/dia) | Custo Trial | Estratégia de Controle / Tuning |');
  lines.push('| :--- | :--- | :--- | ---: | ---: | :--- |');
  for (const src of LOG_SOURCES) {
    lines.push(
      `| **${src.source}** | ${src.connector} | \`${src.tables.join('`, `')}\` | ${src.dailyVolumeMB} MB | $${src.trialCostUSD.toFixed(2)} | ${src.filteringStrategy} |`
    );
  }
  lines.push('');
  lines.push('### 1.3 Como Reproduzir Sem Custo Real');
  lines.push('1. Criar conta gratuita do Azure (**$200 de crédito por 30 dias** + **750h/mês VM Linux B1s Free Tier**).');
  lines.push('2. Criar um Workspace Log Analytics novo e ativar o **Microsoft Sentinel Free Trial (31 dias até 10 GB/dia sem cobrança de ingestão Sentinel/Log Analytics)**.');
  lines.push('3. Ativar tenant de demonstração/avaliação **Microsoft 365 E5 Trial (30 dias)** ou **Microsoft Defender for Endpoint Plan 2 Evaluation Lab** para onboarding de endpoints simulados.');
  lines.push('4. No servidor Linux Ubuntu, instalar o **Azure Monitor Agent (AMA)** via Azure Arc ou VM Azure e vincular uma **Data Collection Rule (DCR)** filtrando apenas `auth`, `authpriv` e `daemon`.');
  lines.push('5. Usar chaves **Free Tier** do VirusTotal (500 req/dia) e AbuseIPDB (1.000 req/dia) no Logic App Consumption.');
  lines.push('');
  lines.push('---');
  lines.push('');
  lines.push('## 2. 10 Regras de Detecção em KQL (MITRE ATT&CK)');
  lines.push('');
  for (const rule of KQL_RULES) {
    lines.push(`### ${rule.id} — ${rule.title}`);
    lines.push(`- **Tática & Técnica (MITRE ATT&CK):** ${rule.tactic} — *${rule.technique}*`);
    lines.push(`- **Severidade:** ${rule.severity} | **Frequência:** ${rule.frequency} | **Janela (Lookback):** ${rule.lookback}`);
    lines.push(`- **Tabelas:** \`${rule.tables.join('`, `')}\``);
    lines.push(`- **Entidades Mapeadas:** ${rule.entityMapping.join(', ')}`);
    lines.push(`- **Hipótese de Ameaça:** ${rule.hypothesis}`);
    lines.push('');
    lines.push('```kql');
    lines.push(rule.kql);
    lines.push('```');
    lines.push('');
    lines.push(`- **Falso Positivo Esperado:** ${rule.expectedFalsePositives}`);
    lines.push(`- **Tuning Recomendado:** ${rule.tuningGuidance}`);
    lines.push('');
  }

  lines.push('---');
  lines.push('');
  lines.push('## 3. 3 Playbooks SOAR via Azure Logic Apps');
  lines.push('');
  for (const pb of SOAR_PLAYBOOKS) {
    lines.push(`### ${pb.id} — ${pb.name}`);
    lines.push(`- **Trigger:** ${pb.trigger}`);
    lines.push(`- **Entidades Alvo:** ${pb.targetEntities.join(', ')}`);
    lines.push(`- **Permissões (Least Privilege):** ${pb.permissions.join(' · ')}`);
    lines.push(`- **Latência Média:** ~${pb.estimatedLatencySec}s | **Custo:** ${pb.costProfile}`);
    lines.push(`- **Objetivo:** ${pb.objective}`);
    lines.push('');
    lines.push('**Guardrails de Segurança:**');
    for (const g of pb.guardrails) {
      lines.push(`- ${g}`);
    }
    lines.push('');
    lines.push('**Fluxo de Execução:**');
    for (const st of pb.steps) {
      lines.push(`${st.order}. **${st.action}** (*${st.connector}*): ${st.detail}`);
    }
    lines.push('');
    lines.push('<details>');
    lines.push(`<summary>Definição JSON (Workflow Logic App — ${pb.name})</summary>`);
    lines.push('');
    lines.push('```json');
    lines.push(pb.logicAppDefinitionJson);
    lines.push('```');
    lines.push('</details>');
    lines.push('');
  }

  lines.push('---');
  lines.push('');
  lines.push('## 4. 5 Casos de Teste Controlados (Purple Team / End-to-End)');
  lines.push('');
  for (const tc of TEST_CASES) {
    lines.push(`### ${tc.id} — ${tc.title}`);
    lines.push(`- **Ativo Alvo:** ${tc.targetAsset}`);
    lines.push(`- **Regra Acionada:** ${tc.triggeredRuleId} | **Playbook SOAR:** ${tc.triggeredPlaybookId}`);
    lines.push(`- **Janela Esperada de Detecção:** ${tc.expectedDetectionWindow}`);
    lines.push(`- **Procedimento Seguro de Simulação:**`);
    lines.push('```text');
    lines.push(tc.safeSimulationCommand);
    lines.push('```');
    lines.push(`- **Resultado Esperado:** ${tc.expectedOutcome}`);
    lines.push('- **Checklist de Validação:**');
    for (const item of tc.validationChecklist) {
      lines.push(`  - [ ] ${item}`);
    }
    lines.push('');
  }

  lines.push('---');
  lines.push('');
  lines.push('## 5. Dashboard de Métricas do SOC (MTTD, MTTR, Severidade e Taxa de FP)');
  lines.push('');
  lines.push('| Indicador | Baseline Manual | Com Sentinel + SOAR | Ganho | Meta SLA |');
  lines.push('| :--- | :--- | :--- | :--- | :--- |');
  for (const m of SOC_METRICS_COMPARISON) {
    lines.push(`| **${m.metric}** | ${m.baselineManual} | ${m.withSentinelSoar} | ${m.improvement} | ${m.targetSla} |`);
  }
  lines.push('');
  lines.push('### 5.1 Distribuição de Alertas por Severidade (Ciclo Simulado de 30 Dias)');
  lines.push('| Severidade | Total Bruto | True Positive | Benign Positive | False Positive | Defender XDR | Entra ID | Linux Syslog |');
  lines.push('| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |');
  for (const row of ALERT_DISTRIBUTION_30D) {
    lines.push(
      `| **${row.severity}** | ${row.rawCount} | ${row.truePositive} | ${row.benignPositive} | ${row.falsePositive} | ${row.sourceBreakdown.defenderXdr} | ${row.sourceBreakdown.entraId} | ${row.sourceBreakdown.linuxSyslog} |`
    );
  }
  lines.push('');
  lines.push('### 5.2 Queries KQL para Sentinel Workbook');
  lines.push('```kql');
  lines.push('// MTTD e MTTR');
  lines.push(WORKBOOK_KQL_SNIPPETS.mttdMttr);
  lines.push('');
  lines.push('// Taxa de Falso Positivo');
  lines.push(WORKBOOK_KQL_SNIPPETS.fpRate);
  lines.push('```');
  lines.push('');
  lines.push('---');
  lines.push('');
  lines.push('## 6. Apresentação como Case (Problema → Solução → Métrica → Lição Aprendida)');
  lines.push('');
  lines.push(`### Pitch Executivo (90 segundos)`);
  lines.push(`> ${CASE_STUDY_CONTENT.pitch90s}`);
  lines.push('');
  for (const p of CASE_STUDY_CONTENT.pillars) {
    lines.push(`### ${p.stage}`);
    lines.push(p.summary);
    for (const d of p.details) {
      lines.push(`- ${d}`);
    }
    lines.push('');
  }

  return lines.join('\n');
}
