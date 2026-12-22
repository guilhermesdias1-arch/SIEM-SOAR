import { useMemo, useState } from 'react';
import { Check, Copy } from 'lucide-react';
import {
  ALERT_DISTRIBUTION_30D,
  SOC_METRICS_COMPARISON,
  WORKBOOK_KQL_SNIPPETS,
} from '../data/socBlueprint';

type SourceFilter = 'all' | 'defenderXdr' | 'entraId' | 'linuxSyslog';

export function MetricsDashboardView() {
  const [sourceFilter, setSourceFilter] = useState<SourceFilter>('all');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const computedAlerts = useMemo(() => {
    return ALERT_DISTRIBUTION_30D.map((row) => {
      const countBySource =
        sourceFilter === 'all' ? row.rawCount : row.sourceBreakdown[sourceFilter];
      const ratio = countBySource / row.rawCount;
      return {
        ...row,
        displayCount: countBySource,
        displayTP: Math.round(row.truePositive * ratio),
        displayBP: Math.round(row.benignPositive * ratio),
        displayFP: Math.round(row.falsePositive * ratio),
      };
    });
  }, [sourceFilter]);

  const totalAlerts = computedAlerts.reduce((acc, r) => acc + r.displayCount, 0);
  const totalFP = computedAlerts.reduce((acc, r) => acc + r.displayFP, 0);
  const fpRate = totalAlerts > 0 ? ((totalFP / totalAlerts) * 100).toFixed(1) : '0.0';

  const handleCopySnippet = async (key: string, text: string) => {
    await navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey((prev) => (prev === key ? null : prev)), 2000);
  };

  const severityBarColor = (sev: string) => {
    switch (sev) {
      case 'High':
        return 'bg-red-500';
      case 'Medium':
        return 'bg-amber-500';
      case 'Low':
        return 'bg-sky-500';
      default:
        return 'bg-slate-500';
    }
  };

  return (
    <div className="space-y-8">
      <section className="flex flex-col gap-3 md:flex-row md:items-end md:justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-50 text-balance">
            05. Dashboard de Métricas do SOC (30 Dias de Operação Simulada)
          </h1>
          <p className="mt-1 text-sm text-slate-400 max-w-3xl leading-relaxed">
            Acompanhamento executivo de eficiência operacional (MTTD, MTTR, distribuição de severidade e taxa de falso positivo pré e pós-tuning) baseado na tabela <code className="text-slate-200">SecurityIncident</code>.
          </p>
        </div>

        {/* Source Filter */}
        <div className="flex items-center gap-1 bg-slate-900 p-1 rounded-md border border-slate-800 shrink-0">
          {[
            { id: 'all', label: 'Todas Fontes' },
            { id: 'defenderXdr', label: 'Defender XDR' },
            { id: 'entraId', label: 'Entra ID' },
            { id: 'linuxSyslog', label: 'Linux Syslog' },
          ].map((opt) => (
            <button
              key={opt.id}
              type="button"
              onClick={() => setSourceFilter(opt.id as SourceFilter)}
              className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                sourceFilter === opt.id
                  ? 'bg-slate-800 text-slate-50'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {opt.label}
            </button>
          ))}
        </div>
      </section>

      {/* Primary KPI Strip */}
      <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {SOC_METRICS_COMPARISON.map((item) => (
          <div
            key={item.metric}
            className="border border-slate-800 bg-slate-900/60 rounded-lg p-5 space-y-2"
          >
            <div className="text-xs text-slate-400">{item.metric}</div>
            <div className="flex items-baseline justify-between gap-2">
              <span className="text-2xl font-semibold font-mono tabular-nums text-slate-50">
                {item.withSentinelSoar}
              </span>
              <span className="text-xs font-mono tabular-nums text-emerald-400 font-medium">
                {item.improvement}
              </span>
            </div>
            <div className="text-xs text-slate-500 font-mono tabular-nums pt-1 border-t border-slate-800/80">
              Baseline: {item.baselineManual} · Meta: {item.targetSla}
            </div>
          </div>
        ))}
      </section>

      {/* Severity Distribution + Pre/Post Tuning Comparison */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-7 border border-slate-800 bg-slate-900/60 rounded-lg p-6 space-y-5">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-200">
              Alertas por Severidade e Classificação
            </h2>
            <span className="text-xs font-mono tabular-nums text-slate-400">
              Total filtrado: {totalAlerts} incidentes · FP atual: {fpRate}%
            </span>
          </div>

          <div className="space-y-4">
            {computedAlerts.map((row) => {
              const widthPct = totalAlerts > 0 ? Math.round((row.displayCount / totalAlerts) * 100) : 0;
              return (
                <div key={row.severity} className="space-y-1.5">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-medium text-slate-200">{row.severity}</span>
                    <span className="font-mono tabular-nums text-slate-400">
                      {row.displayCount} ({widthPct}%) · TP {row.displayTP} / BP {row.displayBP} / FP {row.displayFP}
                    </span>
                  </div>
                  <div className="w-full h-2.5 bg-slate-950 rounded-sm overflow-hidden border border-slate-800/80">
                    <div
                      className={`h-full ${severityBarColor(row.severity)} transition-all duration-200`}
                      style={{ width: `${Math.max(widthPct, 4)}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>

          <div className="overflow-x-auto pt-3 border-t border-slate-800">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="text-slate-400 border-b border-slate-800">
                  <th className="py-2 font-medium">Severidade</th>
                  <th className="py-2 font-medium text-right">Total</th>
                  <th className="py-2 font-medium text-right">True Positive</th>
                  <th className="py-2 font-medium text-right">Benign Positive</th>
                  <th className="py-2 font-medium text-right">False Positive</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 font-mono tabular-nums">
                {computedAlerts.map((r) => (
                  <tr key={r.severity}>
                    <td className="py-2 font-sans text-slate-200">{r.severity}</td>
                    <td className="py-2 text-right text-slate-100">{r.displayCount}</td>
                    <td className="py-2 text-right text-emerald-400">{r.displayTP}</td>
                    <td className="py-2 text-right text-sky-400">{r.displayBP}</td>
                    <td className="py-2 text-right text-red-400">{r.displayFP}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Tuning Impact & FP Reduction */}
        <div className="lg:col-span-5 border border-slate-800 bg-slate-900/60 rounded-lg p-6 space-y-5">
          <div>
            <h2 className="text-sm font-semibold text-slate-200">
              Evolução da Taxa de Falso Positivo (Tuning)
            </h2>
            <p className="text-xs text-slate-400 mt-1">
              Redução semanal obtida ao aplicar exclusões de processos assinados e Named Locations.
            </p>
          </div>

          <div className="space-y-3 text-xs">
            {[
              { phase: 'Semana 1 (Regras brutas sem allowlist)', rate: 28.5, note: 'Intune & VPN gerando ruído' },
              { phase: 'Semana 2 (Exclusão Intune/SCCM + Named IPs)', rate: 14.2, note: 'Queda imediata em KQL-01/03' },
              { phase: 'Semana 3 (Ajuste limiar SSH & OneDrive)', rate: 7.8, note: 'Abaixo do SLA alvo (< 8%)' },
              { phase: 'Semana 4 (Estabilizado + Correlação SOAR)', rate: 5.4, note: 'Operação nominal validada' },
            ].map((item) => (
              <div key={item.phase} className="space-y-1">
                <div className="flex justify-between">
                  <span className="text-slate-200 font-medium">{item.phase}</span>
                  <span className="font-mono tabular-nums text-slate-100">{item.rate.toFixed(1)}%</span>
                </div>
                <div className="w-full h-2 bg-slate-950 rounded-sm overflow-hidden border border-slate-800">
                  <div
                    className={item.rate <= 8 ? 'h-full bg-emerald-500' : 'h-full bg-amber-500'}
                    style={{ width: `${Math.min(item.rate * 2.8, 100)}%` }}
                  />
                </div>
                <div className="text-[11px] text-slate-500">{item.note}</div>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Workbook KQL Queries */}
      <section className="border border-slate-800 bg-slate-900/60 rounded-lg p-6 space-y-4">
        <div>
          <h2 className="text-sm font-semibold text-slate-200">
            Queries KQL Prontas para Azure Sentinel Workbook
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Cole diretamente em Microsoft Sentinel &gt; Workbooks para gerar métricas reais de MTTD, MTTR e Taxa de Falso Positivo.
          </p>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          {[
            { key: 'mttdMttr', title: 'MTTD & MTTR (em minutos)', kql: WORKBOOK_KQL_SNIPPETS.mttdMttr },
            { key: 'fpRate', title: 'Taxa de Falso Positivo (Closed Incidents)', kql: WORKBOOK_KQL_SNIPPETS.fpRate },
          ].map((snippet) => (
            <div key={snippet.key} className="space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-slate-300">{snippet.title}</span>
                <button
                  type="button"
                  onClick={() => handleCopySnippet(snippet.key, snippet.kql)}
                  className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 rounded transition-colors cursor-pointer whitespace-nowrap shrink-0"
                >
                  {copiedKey === snippet.key ? (
                    <>
                      <Check className="w-3.5 h-3.5 text-emerald-400" />
                      <span>Copiado</span>
                    </>
                  ) : (
                    <>
                      <Copy className="w-3.5 h-3.5" />
                      <span>Copiar Query</span>
                    </>
                  )}
                </button>
              </div>
              <pre className="bg-slate-950 border border-slate-800 rounded-md p-3.5 overflow-x-auto text-xs font-mono text-sky-200 leading-relaxed">
                <code>{snippet.kql}</code>
              </pre>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
