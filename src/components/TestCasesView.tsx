import { useEffect, useState } from 'react';
import { Check, Copy, RotateCcw } from 'lucide-react';
import { TEST_CASES, type TestCase } from '../data/socBlueprint';

const STORAGE_KEY = 'sentinelsoc_test_checklist_v1';

export function TestCasesView() {
  const [checkedItems, setCheckedItems] = useState<Record<string, boolean>>(() => {
    try {
      const saved = localStorage.getItem(STORAGE_KEY);
      return saved ? JSON.parse(saved) : {};
    } catch {
      return {};
    }
  });
  const [copiedId, setCopiedId] = useState<string | null>(null);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(checkedItems));
    } catch {
      // Ignore storage quota errors
    }
  }, [checkedItems]);

  const toggleItem = (key: string) => {
    setCheckedItems((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  const resetChecklist = () => {
    setCheckedItems({});
  };

  const totalCheckpoints = TEST_CASES.reduce((acc, tc) => acc + tc.validationChecklist.length, 0);
  const completedCheckpoints = Object.values(checkedItems).filter(Boolean).length;

  const handleCopyCommand = async (tc: TestCase) => {
    await navigator.clipboard.writeText(tc.safeSimulationCommand);
    setCopiedId(tc.id);
    setTimeout(() => setCopiedId((prev) => (prev === tc.id ? null : prev)), 2000);
  };

  return (
    <div className="space-y-6">
      <section className="flex flex-col gap-3 md:flex-row md:items-end md:justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-50 text-balance">
            04. 5 Casos de Teste Controlados (Validação End-to-End)
          </h1>
          <p className="mt-1 text-sm text-slate-400 max-w-3xl leading-relaxed">
            Procedimentos seguros e não destrutivos de Purple Team para validar toda a cadeia: telemetria na origem, regra KQL no Sentinel, mapeamento de entidades e resposta automática no Logic Apps.
          </p>
        </div>

        <div className="flex items-center gap-4 shrink-0">
          <span className="text-xs font-mono tabular-nums text-slate-300">
            Progresso: {completedCheckpoints}/{totalCheckpoints} verificações
          </span>
          <button
            type="button"
            onClick={resetChecklist}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-slate-900 border border-slate-800 hover:bg-slate-800 text-slate-300 rounded-md transition-colors cursor-pointer whitespace-nowrap shrink-0"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            <span>Resetar Checklist</span>
          </button>
        </div>
      </section>

      <div className="space-y-5">
        {TEST_CASES.map((tc) => {
          const tcDone = tc.validationChecklist.filter(
            (_, idx) => checkedItems[`${tc.id}-${idx}`]
          ).length;

          return (
            <article
              key={tc.id}
              className="border border-slate-800 bg-slate-900/60 rounded-lg p-6 space-y-4"
            >
              <div className="flex flex-col gap-2 md:flex-row md:items-center md:justify-between border-b border-slate-800 pb-4">
                <div>
                  <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400 font-mono">
                    <span className="text-sky-400 font-semibold">{tc.id}</span>
                    <span aria-hidden="true">·</span>
                    <span>Alvo: {tc.targetAsset}</span>
                    <span aria-hidden="true">·</span>
                    <span>Regra: {tc.triggeredRuleId}</span>
                    <span aria-hidden="true">·</span>
                    <span>Playbook: {tc.triggeredPlaybookId}</span>
                  </div>
                  <h2 className="mt-1 text-base font-semibold text-slate-100">{tc.title}</h2>
                </div>

                <div className="text-xs font-mono tabular-nums text-slate-400 whitespace-nowrap">
                  SLA Detecção: {tc.expectedDetectionWindow} · {tcDone}/{tc.validationChecklist.length} OK
                </div>
              </div>

              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-semibold text-slate-300">
                    Comando / Procedimento Seguro de Simulação
                  </span>
                  <button
                    type="button"
                    onClick={() => handleCopyCommand(tc)}
                    className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 rounded transition-colors cursor-pointer whitespace-nowrap shrink-0"
                  >
                    {copiedId === tc.id ? (
                      <>
                        <Check className="w-3.5 h-3.5 text-emerald-400" />
                        <span>Copiado</span>
                      </>
                    ) : (
                      <>
                        <Copy className="w-3.5 h-3.5" />
                        <span>Copiar Comando</span>
                      </>
                    )}
                  </button>
                </div>
                <pre className="bg-slate-950 border border-slate-800 rounded-md p-3.5 overflow-x-auto text-xs font-mono text-sky-200">
                  <code>{tc.safeSimulationCommand}</code>
                </pre>
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 pt-1">
                <div className="lg:col-span-5 space-y-1.5">
                  <h3 className="text-xs font-semibold text-slate-300">Resultado Esperado</h3>
                  <p className="text-xs text-slate-400 leading-relaxed">{tc.expectedOutcome}</p>
                </div>

                <div className="lg:col-span-7 space-y-2">
                  <h3 className="text-xs font-semibold text-slate-300">Critérios de Aceite</h3>
                  <div className="space-y-2">
                    {tc.validationChecklist.map((step, idx) => {
                      const key = `${tc.id}-${idx}`;
                      const checked = Boolean(checkedItems[key]);
                      return (
                        <label
                          key={key}
                          className="flex items-start gap-2.5 text-xs text-slate-300 cursor-pointer select-none"
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() => toggleItem(key)}
                            className="mt-0.5 rounded border-slate-700 bg-slate-950 accent-sky-500"
                          />
                          <span className={checked ? 'line-through text-slate-500' : 'text-slate-300'}>
                            {step}
                          </span>
                        </label>
                      );
                    })}
                  </div>
                </div>
              </div>
            </article>
          );
        })}
      </div>
    </div>
  );
}
