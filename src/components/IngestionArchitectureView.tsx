import { useState } from 'react';
import { LOG_SOURCES } from '../data/socBlueprint';

export function IngestionArchitectureView() {
  const [endpointCount, setEndpointCount] = useState<number>(50);
  const [includeVerboseNonInteractive, setIncludeVerboseNonInteractive] = useState<boolean>(false);
  const [includeVerboseDeviceEvents, setIncludeVerboseDeviceEvents] = useState<boolean>(false);

  const scaleFactor = endpointCount / 50;
  const mdeBaseMB = Math.round(1450 * scaleFactor);
  const verboseDeviceMB = includeVerboseDeviceEvents ? Math.round(1800 * scaleFactor) : 0;
  const entraBaseMB = 240;
  const verboseEntraMB = includeVerboseNonInteractive ? 920 : 0;
  const linuxMB = 110;
  const freeTablesMB = 25;

  const billableDailyMB = mdeBaseMB + verboseDeviceMB + entraBaseMB + verboseEntraMB + linuxMB;
  const totalDailyMB = billableDailyMB + freeTablesMB;
  const totalDailyGB = totalDailyMB / 1024;
  const monthlyGB = (billableDailyMB * 30) / 1024;
  const trialLimitGB = 10;
  const withinTrialLimit = totalDailyGB <= trialLimitGB;
  const postTrialEstimateUSD = Math.round(monthlyGB * 4.3);

  return (
    <div className="space-y-8">
      <section className="space-y-3">
        <div className="flex flex-col gap-2 md:flex-row md:items-end md:justify-between">
          <div>
            <h1 className="text-2xl font-semibold tracking-tight text-slate-50 text-balance">
              01. Arquitetura de Ingestão e Dimensionamento Trial
            </h1>
            <p className="mt-1 text-sm text-slate-400 max-w-3xl leading-relaxed">
              Pipeline unificado conectando 50 estações Windows, Microsoft Entra ID P2 e 1 servidor Linux Ubuntu via Azure Monitor Agent (AMA) ao Microsoft Sentinel sem custo real durante a janela de avaliação.
            </p>
          </div>
          <div className="text-xs font-mono text-slate-400 tabular-nums whitespace-nowrap">
            Cota Sentinel Trial: 10,00 GB/dia · Retenção padrão: 30 dias
          </div>
        </div>
      </section>

      {/* Topology Diagram (Clean Architectural SVG) */}
      <section className="border border-slate-800 bg-slate-900/60 rounded-lg p-6">
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-sm font-semibold text-slate-200">
            Fluxo de Telemetria e Camadas de Filtragem
          </h2>
          <span className="text-xs text-slate-400">
            TLS 1.2 · Azure Monitor Agent (AMA) · Streaming XDR
          </span>
        </div>

        <div className="overflow-x-auto">
          <svg
            viewBox="0 0 960 270"
            className="w-full min-w-[720px] h-auto text-slate-200"
            role="img"
            aria-label="Diagrama de arquitetura de ingestão de logs para Microsoft Sentinel e Defender XDR"
          >
            <defs>
              <marker
                id="arrow"
                viewBox="0 0 10 10"
                refX="9"
                refY="5"
                markerWidth="6"
                markerHeight="6"
                orient="auto-start-reverse"
              >
                <path d="M 0 1 L 10 5 L 0 9 z" fill="#64748b" />
              </marker>
            </defs>

            {/* Column 1: Sources */}
            <rect x="16" y="18" width="230" height="64" rx="6" fill="#0f172a" stroke="#334155" strokeWidth="1" />
            <text x="30" y="42" fill="#f8fafc" fontSize="13" fontWeight="600">50 Endpoints Windows</text>
            <text x="30" y="62" fill="#94a3b8" fontSize="11">Defender for Endpoint P2 Trial</text>

            <rect x="16" y="102" width="230" height="64" rx="6" fill="#0f172a" stroke="#334155" strokeWidth="1" />
            <text x="30" y="126" fill="#f8fafc" fontSize="13" fontWeight="600">Microsoft Entra ID P2</text>
            <text x="30" y="146" fill="#94a3b8" fontSize="11">SigninLogs · AuditLogs · RiskEvents</text>

            <rect x="16" y="186" width="230" height="64" rx="6" fill="#0f172a" stroke="#334155" strokeWidth="1" />
            <text x="30" y="210" fill="#f8fafc" fontSize="13" fontWeight="600">1 Servidor Linux (Ubuntu)</text>
            <text x="30" y="230" fill="#94a3b8" fontSize="11">VM B1s Free Tier · SSH / Sudo / Auth</text>

            {/* Column 2: Connectors / Filtering */}
            <rect x="316" y="18" width="240" height="64" rx="6" fill="#0f172a" stroke="#38bdf8" strokeOpacity="0.4" strokeWidth="1" />
            <text x="330" y="42" fill="#e0f2fe" fontSize="13" fontWeight="600">Defender XDR Connector</text>
            <text x="330" y="62" fill="#94a3b8" fontSize="11">Streaming seletivo (5 tabelas)</text>

            <rect x="316" y="102" width="240" height="64" rx="6" fill="#0f172a" stroke="#38bdf8" strokeOpacity="0.4" strokeWidth="1" />
            <text x="330" y="126" fill="#e0f2fe" fontSize="13" fontWeight="600">Entra Diagnostic Settings</text>
            <text x="330" y="146" fill="#94a3b8" fontSize="11">Filtro sem Non-Interactive verboso</text>

            <rect x="316" y="186" width="240" height="64" rx="6" fill="#0f172a" stroke="#38bdf8" strokeOpacity="0.4" strokeWidth="1" />
            <text x="330" y="210" fill="#e0f2fe" fontSize="13" fontWeight="600">Azure Monitor Agent + DCR</text>
            <text x="330" y="230" fill="#94a3b8" fontSize="11">DCR Syslog (auth, authpriv, daemon)</text>

            {/* Column 3: Sentinel & SOAR */}
            <rect x="630" y="34" width="310" height="94" rx="6" fill="#0f172a" stroke="#0284c7" strokeWidth="1.5" />
            <text x="648" y="60" fill="#f8fafc" fontSize="14" fontWeight="600">Microsoft Sentinel Workspace</text>
            <text x="648" y="82" fill="#cbd5e1" fontSize="11">Log Analytics · 10 Regras KQL Analytics</text>
            <text x="648" y="102" fill="#7dd3fc" fontSize="11">Trial 31 dias: até 10 GB/dia ($0,00)</text>

            <rect x="630" y="152" width="310" height="84" rx="6" fill="#0f172a" stroke="#334155" strokeWidth="1" />
            <text x="648" y="178" fill="#f8fafc" fontSize="14" fontWeight="600">Azure Logic Apps SOAR</text>
            <text x="648" y="198" fill="#cbd5e1" fontSize="11">PB-01 Isolamento · PB-02 Bloqueio · PB-03 IOC</text>
            <text x="648" y="218" fill="#94a3b8" fontSize="11">Managed Identity + VT/AbuseIPDB Free APIs</text>

            {/* Connecting arrows */}
            <line x1="246" y1="50" x2="314" y2="50" stroke="#64748b" strokeWidth="1.5" markerEnd="url(#arrow)" />
            <line x1="246" y1="134" x2="314" y2="134" stroke="#64748b" strokeWidth="1.5" markerEnd="url(#arrow)" />
            <line x1="246" y1="218" x2="314" y2="218" stroke="#64748b" strokeWidth="1.5" markerEnd="url(#arrow)" />

            <line x1="556" y1="50" x2="628" y2="74" stroke="#64748b" strokeWidth="1.5" markerEnd="url(#arrow)" />
            <line x1="556" y1="134" x2="628" y2="85" stroke="#64748b" strokeWidth="1.5" markerEnd="url(#arrow)" />
            <line x1="556" y1="218" x2="628" y2="96" stroke="#64748b" strokeWidth="1.5" markerEnd="url(#arrow)" />

            <line x1="785" y1="128" x2="785" y2="150" stroke="#0284c7" strokeWidth="1.5" markerEnd="url(#arrow)" />
          </svg>
        </div>
      </section>

      {/* Interactive Capacity & Cost Simulator */}
      <section className="border border-slate-800 bg-slate-900/60 rounded-lg p-6 space-y-5">
        <div className="flex flex-col gap-1 md:flex-row md:items-center md:justify-between">
          <div>
            <h2 className="text-sm font-semibold text-slate-200">
              Simulador de Volume de Ingestão e Economia com DCR
            </h2>
            <p className="text-xs text-slate-400">
              Ajuste a quantidade de endpoints e compare o impacto de habilitar tabelas verbosas sem filtragem.
            </p>
          </div>
          <div className="text-xs font-mono tabular-nums text-slate-300">
            Status Cota Trial:{' '}
            <span className={withinTrialLimit ? 'text-emerald-400 font-semibold' : 'text-red-400 font-semibold'}>
              {withinTrialLimit ? 'Dentro dos 10 GB/dia ($0,00)' : 'Acima do limite gratuito'}
            </span>
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          <div className="lg:col-span-5 space-y-4">
            <div>
              <div className="flex justify-between text-xs mb-1.5">
                <label htmlFor="endpoint-slider" className="text-slate-300 font-medium">
                  Endpoints Windows Monitorados
                </label>
                <span className="font-mono tabular-nums text-sky-400 font-semibold">
                  {endpointCount} hosts
                </span>
              </div>
              <input
                id="endpoint-slider"
                type="range"
                min={10}
                max={150}
                step={5}
                value={endpointCount}
                onChange={(e) => setEndpointCount(Number(e.target.value))}
                className="w-full accent-sky-500 cursor-pointer"
              />
              <div className="flex justify-between text-[11px] font-mono text-slate-500 mt-1">
                <span>10</span>
                <span>50 (Lab padrão)</span>
                <span>150</span>
              </div>
            </div>

            <div className="space-y-2.5 pt-2 border-t border-slate-800">
              <label className="flex items-start gap-3 cursor-pointer text-xs text-slate-300">
                <input
                  type="checkbox"
                  checked={includeVerboseNonInteractive}
                  onChange={(e) => setIncludeVerboseNonInteractive(e.target.checked)}
                  className="mt-0.5 rounded border-slate-700 bg-slate-950 accent-sky-500"
                />
                <span>
                  Incluir <code className="text-slate-200">AADNonInteractiveUserSignInLogs</code> sem filtro
                  <span className="block text-slate-500 mt-0.5">+920 MB/dia de tokens automáticos de background</span>
                </span>
              </label>

              <label className="flex items-start gap-3 cursor-pointer text-xs text-slate-300">
                <input
                  type="checkbox"
                  checked={includeVerboseDeviceEvents}
                  onChange={(e) => setIncludeVerboseDeviceEvents(e.target.checked)}
                  className="mt-0.5 rounded border-slate-700 bg-slate-950 accent-sky-500"
                />
                <span>
                  Incluir <code className="text-slate-200">DeviceImageLoadEvents</code> (DLL loads)
                  <span className="block text-slate-500 mt-0.5">+36 MB/endpoint/dia de carregamento de DLLs</span>
                </span>
              </label>
            </div>
          </div>

          <div className="lg:col-span-7 grid grid-cols-2 sm:grid-cols-4 gap-4 border-t lg:border-t-0 lg:border-l border-slate-800 pt-4 lg:pt-0 lg:pl-6">
            <div>
              <div className="text-xs text-slate-400">Ingestão Diária</div>
              <div className="mt-1 text-xl font-semibold font-mono tabular-nums text-slate-50">
                {totalDailyGB.toFixed(2)} GB
              </div>
              <div className="mt-1 text-xs font-mono tabular-nums text-slate-500">
                {totalDailyMB} MB/dia
              </div>
            </div>

            <div>
              <div className="text-xs text-slate-400">Projeção 30 Dias</div>
              <div className="mt-1 text-xl font-semibold font-mono tabular-nums text-slate-50">
                {monthlyGB.toFixed(1)} GB
              </div>
              <div className="mt-1 text-xs text-slate-500">
                Retenção 30d gratuita
              </div>
            </div>

            <div>
              <div className="text-xs text-slate-400">Custo no Trial</div>
              <div className="mt-1 text-xl font-semibold font-mono tabular-nums text-emerald-400">
                $0,00
              </div>
              <div className="mt-1 text-xs text-slate-500">
                Até 10 GB/dia (31d)
              </div>
            </div>

            <div>
              <div className="text-xs text-slate-400">Est. Pós-Trial (PAYG)</div>
              <div className="mt-1 text-xl font-semibold font-mono tabular-nums text-slate-200">
                ${postTrialEstimateUSD}/mês
              </div>
              <div className="mt-1 text-xs text-slate-500">
                Sem Commitment Tier
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Sources, Connectors and Tables Matrix */}
      <section className="border border-slate-800 bg-slate-900/60 rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-800 flex flex-col gap-1 sm:flex-row sm:items-center sm:justify-between">
          <h2 className="text-sm font-semibold text-slate-200">
            Matriz de Fontes, Conectores Oficiais e Tabelas Log Analytics
          </h2>
          <span className="text-xs text-slate-400 font-mono tabular-nums">
            Total base do lab: 1.825 MB/dia (~1,78 GB/dia)
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-sm">
            <thead>
              <tr className="border-b border-slate-800 text-xs text-slate-400 bg-slate-950/50">
                <th className="py-3 px-6 font-medium">Fonte & Escopo</th>
                <th className="py-3 px-4 font-medium">Conector</th>
                <th className="py-3 px-4 font-medium">Tabelas Destino</th>
                <th className="py-3 px-4 font-medium text-right">Volume/Dia</th>
                <th className="py-3 px-6 font-medium">Estratégia de Filtragem</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {LOG_SOURCES.map((src) => (
                <tr key={src.id} className="hover:bg-slate-800/30 transition-colors align-top">
                  <td className="py-4 px-6">
                    <div className="font-medium text-slate-100">{src.source}</div>
                    <div className="text-xs text-slate-400 mt-1">{src.scope}</div>
                  </td>
                  <td className="py-4 px-4 text-xs text-slate-300">{src.connector}</td>
                  <td className="py-4 px-4">
                    <div className="flex flex-col gap-1 font-mono text-xs text-sky-300">
                      {src.tables.map((t) => (
                        <span key={t}>{t}</span>
                      ))}
                    </div>
                  </td>
                  <td className="py-4 px-4 text-right font-mono tabular-nums text-xs text-slate-200 whitespace-nowrap">
                    {src.dailyVolumeMB} MB
                    <div className="text-[11px] text-emerald-400 mt-0.5">$0,00 trial</div>
                  </td>
                  <td className="py-4 px-6 text-xs text-slate-300 leading-relaxed max-w-sm">
                    {src.filteringStrategy}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Trial Provisioning Checklist */}
      <section className="border border-slate-800 bg-slate-900/60 rounded-lg p-6">
        <h2 className="text-sm font-semibold text-slate-200 mb-4">
          Roteiro de Provisionamento 100% Gratuito em Tenant Trial
        </h2>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6 text-xs leading-relaxed text-slate-300">
          <div className="space-y-1.5">
            <div className="font-semibold text-slate-100">1. Assinatura Azure & Workspace</div>
            <p className="text-slate-400">
              Criar conta Azure Free ($200 crédito em 30 dias), provisionar Log Analytics Workspace na região East US e habilitar o Microsoft Sentinel Free Trial (31 dias sem custo até 10 GB/dia).
            </p>
          </div>
          <div className="space-y-1.5">
            <div className="font-semibold text-slate-100">2. Defender XDR & Entra ID P2 Trial</div>
            <p className="text-slate-400">
              Habilitar avaliação gratuita Microsoft 365 E5 / Defender for Endpoint Plan 2 (inclui Evaluation Lab para dispositivos simulados e Entra ID P2 para RiskyUsers e SigninLogs).
            </p>
          </div>
          <div className="space-y-1.5">
            <div className="font-semibold text-slate-100">3. Servidor Linux & APIs Threat Intel</div>
            <p className="text-slate-400">
              Subir VM Ubuntu 24.04 LTS em tamanho Standard_B1s (elegível às 750h/mês gratuitas) com Azure Monitor Agent + DCR. Registrar contas gratuitas no VirusTotal e AbuseIPDB para os playbooks.
            </p>
          </div>
        </div>
      </section>
    </div>
  );
}
