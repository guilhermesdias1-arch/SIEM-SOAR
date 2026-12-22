import { useMemo, useState } from 'react';
import { Check, Copy, Search } from 'lucide-react';
import { KQL_RULES, type KqlRule, type Severity } from '../data/socBlueprint';

export function DetectionRulesView() {
  const [selectedSeverity, setSelectedSeverity] = useState<'Todas' | Severity>('Todas');
  const [searchTerm, setSearchTerm] = useState('');
  const [activeRuleId, setActiveRuleId] = useState<string>(KQL_RULES[0].id);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const filteredRules = useMemo(() => {
    return KQL_RULES.filter((rule) => {
      const matchesSeverity = selectedSeverity === 'Todas' || rule.severity === selectedSeverity;
      const q = searchTerm.trim().toLowerCase();
      const matchesQuery =
        !q ||
        rule.id.toLowerCase().includes(q) ||
        rule.title.toLowerCase().includes(q) ||
        rule.tactic.toLowerCase().includes(q) ||
        rule.technique.toLowerCase().includes(q) ||
        rule.tables.some((t) => t.toLowerCase().includes(q)) ||
        rule.kql.toLowerCase().includes(q);
      return matchesSeverity && matchesQuery;
    });
  }, [selectedSeverity, searchTerm]);

  const activeRule: KqlRule =
    filteredRules.find((r) => r.id === activeRuleId) ?? filteredRules[0] ?? KQL_RULES[0];

  const handleCopyKql = async (rule: KqlRule) => {
    await navigator.clipboard.writeText(rule.kql);
    setCopiedId(rule.id);
    setTimeout(() => setCopiedId((prev) => (prev === rule.id ? null : prev)), 2000);
  };

  const severityColor = (severity: Severity) => {
    switch (severity) {
      case 'High':
        return 'text-red-400';
      case 'Medium':
        return 'text-amber-400';
      case 'Low':
        return 'text-sky-400';
      default:
        return 'text-slate-400';
    }
  };

  return (
    <div className="space-y-6">
      <section className="flex flex-col gap-3 md:flex-row md:items-end md:justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-50 text-balance">
            02. Catálogo de 10 Regras de Detecção em KQL
          </h1>
          <p className="mt-1 text-sm text-slate-400 max-w-3xl leading-relaxed">
            Regras analíticas agendadas (Scheduled Analytics Rules) mapeadas ao MITRE ATT&CK cobrindo execução em endpoints Windows, abuso de identidade no Entra ID e ameaças no servidor Linux.
          </p>
        </div>
        <div className="text-xs font-mono tabular-nums text-slate-400 whitespace-nowrap">
          {filteredRules.length} de {KQL_RULES.length} regras exibidas
        </div>
      </section>

      {/* Filter Toolbar */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between border-b border-slate-800 pb-4">
        <div className="relative flex-1 max-w-md">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            placeholder="Filtrar por KQL, tabela (SigninLogs, Syslog) ou tática MITRE..."
            className="w-full bg-slate-900 border border-slate-800 rounded-md pl-9 pr-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-sky-500"
          />
        </div>

        <div className="flex items-center gap-1 bg-slate-900 p-1 rounded-md border border-slate-800">
          {(['Todas', 'High', 'Medium'] as const).map((sev) => (
            <button
              key={sev}
              type="button"
              onClick={() => setSelectedSeverity(sev)}
              className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                selectedSeverity === sev
                  ? 'bg-slate-800 text-slate-50'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {sev === 'Todas' ? 'Todas (10)' : `Severidade ${sev}`}
            </button>
          ))}
        </div>
      </div>

      {filteredRules.length === 0 ? (
        <div className="border border-slate-800 bg-slate-900/50 rounded-lg p-8 text-center space-y-3">
          <p className="text-sm text-slate-300">Nenhuma regra KQL corresponde ao filtro aplicado.</p>
          <button
            type="button"
            onClick={() => {
              setSearchTerm('');
              setSelectedSeverity('Todas');
            }}
            className="px-4 py-2 text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-100 rounded-md transition-colors cursor-pointer"
          >
            Limpar Filtros
          </button>
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          {/* Left Master List */}
          <div className="lg:col-span-5 border border-slate-800 bg-slate-900/60 rounded-lg divide-y divide-slate-800/80 overflow-hidden">
            {filteredRules.map((rule) => {
              const isSelected = rule.id === activeRule.id;
              return (
                <button
                  key={rule.id}
                  type="button"
                  onClick={() => setActiveRuleId(rule.id)}
                  className={`w-full text-left px-4 py-3.5 transition-colors cursor-pointer ${
                    isSelected ? 'bg-slate-800/80' : 'hover:bg-slate-800/40'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <span className="font-mono text-slate-400 tabular-nums">
                      {rule.id} · {rule.tactic}
                    </span>
                    <span className={`font-medium ${severityColor(rule.severity)}`}>
                      {rule.severity}
                    </span>
                  </div>
                  <div className="mt-1 text-sm font-medium text-slate-100 leading-snug">
                    {rule.title}
                  </div>
                  <div className="mt-1.5 text-xs text-slate-400 font-mono truncate">
                    {rule.tables.join(', ')} · Execução a cada {rule.frequency}
                  </div>
                </button>
              );
            })}
          </div>

          {/* Right Detail Panel */}
          <div className="lg:col-span-7 border border-slate-800 bg-slate-900/60 rounded-lg p-6 space-y-6">
            <div className="space-y-2 border-b border-slate-800 pb-4">
              <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
                <span className="font-mono text-sky-400 font-semibold">{activeRule.id}</span>
                <span aria-hidden="true">·</span>
                <span className={severityColor(activeRule.severity)}>
                  Severidade {activeRule.severity}
                </span>
                <span aria-hidden="true">·</span>
                <span>MITRE ATT&CK: {activeRule.tactic} ({activeRule.technique})</span>
              </div>
              <h2 className="text-lg font-semibold text-slate-50 leading-snug">
                {activeRule.title}
              </h2>
              <div className="text-xs font-mono text-slate-400 tabular-nums">
                Frequência: {activeRule.frequency} · Lookback: {activeRule.lookback} · Tabelas: {activeRule.tables.join(', ')}
              </div>
            </div>

            <div className="space-y-1.5">
              <h3 className="text-xs font-semibold text-slate-300">Hipótese de Ameaça</h3>
              <p className="text-sm text-slate-300 leading-relaxed">{activeRule.hypothesis}</p>
            </div>

            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <h3 className="text-xs font-semibold text-slate-300">Query KQL (Pronta para Sentinel)</h3>
                <button
                  type="button"
                  onClick={() => handleCopyKql(activeRule)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 rounded transition-colors cursor-pointer whitespace-nowrap shrink-0"
                >
                  {copiedId === activeRule.id ? (
                    <>
                      <Check className="w-3.5 h-3.5 text-emerald-400" />
                      <span>Copiado</span>
                    </>
                  ) : (
                    <>
                      <Copy className="w-3.5 h-3.5" />
                      <span>Copiar KQL</span>
                    </>
                  )}
                </button>
              </div>
              <pre className="bg-slate-950 border border-slate-800 rounded-md p-4 overflow-x-auto text-xs font-mono text-sky-200 leading-relaxed">
                <code>{activeRule.kql}</code>
              </pre>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-6 pt-2 border-t border-slate-800 text-xs leading-relaxed">
              <div className="space-y-1.5">
                <h4 className="font-semibold text-slate-200">Falso Positivo Esperado</h4>
                <p className="text-slate-400">{activeRule.expectedFalsePositives}</p>
              </div>
              <div className="space-y-1.5">
                <h4 className="font-semibold text-slate-200">Estratégia de Tuning</h4>
                <p className="text-slate-400">{activeRule.tuningGuidance}</p>
              </div>
            </div>

            <div className="pt-2 border-t border-slate-800 text-xs text-slate-400">
              <span className="font-semibold text-slate-300">Mapeamento de Entidades: </span>
              <span className="font-mono text-slate-300">{activeRule.entityMapping.join(' · ')}</span>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
