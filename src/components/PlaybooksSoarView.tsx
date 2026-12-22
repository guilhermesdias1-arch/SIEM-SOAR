import { useState } from 'react';
import { Check, ChevronDown, ChevronUp, Copy } from 'lucide-react';
import { SOAR_PLAYBOOKS, type SoarPlaybook } from '../data/socBlueprint';

export function PlaybooksSoarView() {
  const [selectedId, setSelectedId] = useState<string>(SOAR_PLAYBOOKS[0].id);
  const [showJson, setShowJson] = useState<boolean>(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const activePlaybook: SoarPlaybook =
    SOAR_PLAYBOOKS.find((p) => p.id === selectedId) ?? SOAR_PLAYBOOKS[0];

  const handleCopyJson = async (pb: SoarPlaybook) => {
    await navigator.clipboard.writeText(pb.logicAppDefinitionJson);
    setCopiedId(pb.id);
    setTimeout(() => setCopiedId((prev) => (prev === pb.id ? null : prev)), 2000);
  };

  return (
    <div className="space-y-6">
      <section className="flex flex-col gap-2 md:flex-row md:items-end md:justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-50 text-balance">
            03. 3 Playbooks SOAR via Azure Logic Apps
          </h1>
          <p className="mt-1 text-sm text-slate-400 max-w-3xl leading-relaxed">
            Fluxos automatizados de resposta e enriquecimento executados no plano Consumption com System-Assigned Managed Identity, eliminando segredos estáticos no código e garantindo guardrails de produção.
          </p>
        </div>
        <div className="text-xs font-mono tabular-nums text-slate-400 whitespace-nowrap">
          Autenticação: Managed Identity · Custo Trial: $0,00
        </div>
      </section>

      {/* Playbook Selector */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        {SOAR_PLAYBOOKS.map((pb) => {
          const isSelected = pb.id === activePlaybook.id;
          return (
            <button
              key={pb.id}
              type="button"
              onClick={() => {
                setSelectedId(pb.id);
                setShowJson(false);
              }}
              className={`text-left p-5 rounded-lg border transition-colors cursor-pointer ${
                isSelected
                  ? 'bg-slate-900 border-sky-500/70'
                  : 'bg-slate-900/50 border-slate-800 hover:border-slate-700'
              }`}
            >
              <div className="flex items-center justify-between text-xs font-mono text-slate-400 tabular-nums">
                <span>{pb.id}</span>
                <span>~{pb.estimatedLatencySec}s resposta</span>
              </div>
              <div className="mt-1.5 text-sm font-semibold text-slate-100 font-mono">
                {pb.name}
              </div>
              <div className="mt-2 text-xs text-slate-400 leading-relaxed">
                Alvo: {pb.targetEntities.join(', ')}
              </div>
            </button>
          );
        })}
      </div>

      {/* Active Playbook Details */}
      <section className="border border-slate-800 bg-slate-900/60 rounded-lg p-6 space-y-6">
        <div className="flex flex-col gap-3 md:flex-row md:items-start md:justify-between border-b border-slate-800 pb-5">
          <div className="space-y-1.5">
            <div className="text-xs font-mono text-sky-400">
              {activePlaybook.id} · {activePlaybook.costProfile}
            </div>
            <h2 className="text-xl font-semibold text-slate-50 font-mono">
              {activePlaybook.name}
            </h2>
            <p className="text-sm text-slate-300 max-w-3xl leading-relaxed">
              {activePlaybook.objective}
            </p>
          </div>
          <div className="text-xs font-mono text-slate-400 tabular-nums shrink-0">
            Latência média: {activePlaybook.estimatedLatencySec} segundos
          </div>
        </div>

        {/* Metadata Grid */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 text-xs leading-relaxed">
          <div className="space-y-2">
            <h3 className="font-semibold text-slate-200">Trigger & Permissões (Least Privilege)</h3>
            <p className="text-slate-400">
              <strong className="text-slate-300">Gatilho:</strong> {activePlaybook.trigger}
            </p>
            <ul className="space-y-1 text-slate-400 list-disc list-inside font-mono">
              {activePlaybook.permissions.map((perm) => (
                <li key={perm}>{perm}</li>
              ))}
            </ul>
          </div>

          <div className="space-y-2">
            <h3 className="font-semibold text-slate-200">Guardrails de Segurança Operacional</h3>
            <ul className="space-y-1.5 text-slate-300 list-disc list-inside">
              {activePlaybook.guardrails.map((g) => (
                <li key={g}>{g}</li>
              ))}
            </ul>
          </div>
        </div>

        {/* Execution Steps */}
        <div className="space-y-3 pt-2 border-t border-slate-800">
          <h3 className="text-xs font-semibold text-slate-200">
            Fluxo de Execução Passo a Passo (Logic App Designer)
          </h3>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {activePlaybook.steps.map((step) => (
              <div
                key={step.order}
                className="border border-slate-800 bg-slate-950/70 rounded-md p-4 space-y-1.5"
              >
                <div className="flex items-center justify-between text-xs font-mono text-slate-400 tabular-nums">
                  <span>Etapa 0{step.order}</span>
                  <span className="truncate max-w-[160px] text-sky-400">{step.connector}</span>
                </div>
                <div className="text-sm font-medium text-slate-100">{step.action}</div>
                <p className="text-xs text-slate-400 leading-relaxed">{step.detail}</p>
              </div>
            ))}
          </div>
        </div>

        {/* Workflow Definition JSON */}
        <div className="pt-2 border-t border-slate-800 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <button
              type="button"
              onClick={() => setShowJson((prev) => !prev)}
              className="inline-flex items-center gap-2 px-3 py-2 text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-100 rounded-md transition-colors cursor-pointer whitespace-nowrap shrink-0"
            >
              {showJson ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
              <span>{showJson ? 'Ocultar Definição JSON' : 'Ver Definição JSON (ARM Workflow)'}</span>
            </button>

            <button
              type="button"
              onClick={() => handleCopyJson(activePlaybook)}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-md transition-colors cursor-pointer whitespace-nowrap shrink-0"
            >
              {copiedId === activePlaybook.id ? (
                <>
                  <Check className="w-3.5 h-3.5 text-emerald-400" />
                  <span>JSON Copiado</span>
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5" />
                  <span>Copiar JSON do Logic App</span>
                </>
              )}
            </button>
          </div>

          {showJson && (
            <pre className="bg-slate-950 border border-slate-800 rounded-md p-4 overflow-x-auto text-xs font-mono text-slate-200 leading-relaxed">
              <code>{activePlaybook.logicAppDefinitionJson}</code>
            </pre>
          )}
        </div>
      </section>
    </div>
  );
}
