import { useState } from 'react';
import { Download, Menu, Shield, X } from 'lucide-react';
import { IngestionArchitectureView } from './components/IngestionArchitectureView';
import { DetectionRulesView } from './components/DetectionRulesView';
import { PlaybooksSoarView } from './components/PlaybooksSoarView';
import { TestCasesView } from './components/TestCasesView';
import { MetricsDashboardView } from './components/MetricsDashboardView';
import { CaseStudyView } from './components/CaseStudyView';
import { buildFullMarkdownBlueprint } from './data/markdownExport';

type SectionId =
  | 'ingestion'
  | 'detections'
  | 'playbooks'
  | 'tests'
  | 'metrics'
  | 'casestudy';

interface NavItem {
  id: SectionId;
  index: string;
  label: string;
  shortDesc: string;
}

const NAV_ITEMS: NavItem[] = [
  {
    id: 'ingestion',
    index: '01',
    label: 'Arquitetura & Ingestão',
    shortDesc: 'Conectores, tabelas e custo trial',
  },
  {
    id: 'detections',
    index: '02',
    label: '10 Regras KQL',
    shortDesc: 'MITRE ATT&CK e tuning',
  },
  {
    id: 'playbooks',
    index: '03',
    label: '3 Playbooks SOAR',
    shortDesc: 'Logic Apps e JSON ARM',
  },
  {
    id: 'tests',
    index: '04',
    label: '5 Casos de Teste',
    shortDesc: 'Validação Purple Team',
  },
  {
    id: 'metrics',
    index: '05',
    label: 'Métricas SOC',
    shortDesc: 'MTTD, MTTR e Taxa de FP',
  },
  {
    id: 'casestudy',
    index: '06',
    label: 'Case & Markdown',
    shortDesc: 'Storytelling e exportação',
  },
];

export default function App() {
  const [activeSection, setActiveSection] = useState<SectionId>('ingestion');
  const [mobileMenuOpen, setMobileMenuOpen] = useState<boolean>(false);

  const currentNav = NAV_ITEMS.find((n) => n.id === activeSection) ?? NAV_ITEMS[0];

  const handleDownloadMarkdown = () => {
    const content = buildFullMarkdownBlueprint();
    const blob = new Blob([content], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'SOC_LAB_BLUEPRINT.md';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const renderSection = () => {
    switch (activeSection) {
      case 'ingestion':
        return <IngestionArchitectureView />;
      case 'detections':
        return <DetectionRulesView />;
      case 'playbooks':
        return <PlaybooksSoarView />;
      case 'tests':
        return <TestCasesView />;
      case 'metrics':
        return <MetricsDashboardView />;
      case 'casestudy':
        return <CaseStudyView />;
    }
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex">
      {/* Desktop Sidebar (260px) */}
      <aside className="hidden lg:flex lg:w-64 lg:flex-col lg:fixed lg:inset-y-0 border-r border-slate-800 bg-slate-950">
        <div className="h-16 px-5 flex items-center gap-2.5 border-b border-slate-800">
          <Shield className="w-5 h-5 text-sky-400 shrink-0" />
          <span className="text-base font-semibold tracking-tight text-slate-50 whitespace-nowrap">
            SentinelSOC
          </span>
        </div>

        <nav className="flex-1 px-3 py-5 space-y-1 overflow-y-auto" aria-label="Navegação Principal">
          {NAV_ITEMS.map((item) => {
            const active = item.id === activeSection;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveSection(item.id)}
                className={`w-full text-left px-3 py-2.5 rounded-md transition-colors cursor-pointer ${
                  active
                    ? 'bg-slate-900 text-slate-50 border border-slate-800'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900/50 border border-transparent'
                }`}
              >
                <div className="flex items-center gap-2 text-xs font-medium whitespace-nowrap">
                  <span className={`font-mono tabular-nums ${active ? 'text-sky-400' : 'text-slate-500'}`}>
                    {item.index}
                  </span>
                  <span className="truncate">{item.label}</span>
                </div>
                <div className="mt-0.5 pl-6 text-[11px] text-slate-500 truncate">
                  {item.shortDesc}
                </div>
              </button>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-800 text-xs space-y-1.5 text-slate-400">
          <div className="font-medium text-slate-200">Escopo do Laboratório</div>
          <div className="font-mono tabular-nums text-[11px] leading-relaxed text-slate-400">
            50 Endpoints Windows · Entra ID P2 · 1 Servidor Linux · Custo Trial: $0,00
          </div>
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-black/70"
            onClick={() => setMobileMenuOpen(false)}
          />
          <aside className="relative w-72 max-w-[85vw] bg-slate-950 border-r border-slate-800 flex flex-col z-10">
            <div className="h-16 px-5 flex items-center justify-between border-b border-slate-800">
              <div className="flex items-center gap-2">
                <Shield className="w-5 h-5 text-sky-400" />
                <span className="text-base font-semibold text-slate-50">SentinelSOC</span>
              </div>
              <button
                type="button"
                onClick={() => setMobileMenuOpen(false)}
                className="p-2 text-slate-400 hover:text-slate-100 cursor-pointer"
                aria-label="Fechar menu"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
            <nav className="flex-1 p-3 space-y-1 overflow-y-auto">
              {NAV_ITEMS.map((item) => {
                const active = item.id === activeSection;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      setActiveSection(item.id);
                      setMobileMenuOpen(false);
                    }}
                    className={`w-full text-left px-3 py-2.5 rounded-md transition-colors cursor-pointer ${
                      active
                        ? 'bg-slate-900 text-slate-50 border border-slate-800'
                        : 'text-slate-400 hover:text-slate-200 border border-transparent'
                    }`}
                  >
                    <div className="flex items-center gap-2 text-xs font-medium">
                      <span className="font-mono text-sky-400">{item.index}</span>
                      <span>{item.label}</span>
                    </div>
                  </button>
                );
              })}
            </nav>
          </aside>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex-1 lg:pl-64 flex flex-col min-w-0">
        {/* Top Bar Contract: Breadcrumb Left — Primary Action Right */}
        <header className="h-16 px-4 sm:px-8 border-b border-slate-800 bg-slate-950/90 backdrop-blur flex items-center justify-between gap-4 sticky top-0 z-30">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden p-2 -ml-2 text-slate-400 hover:text-slate-100 cursor-pointer"
              aria-label="Abrir navegação"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="flex items-center gap-2 text-xs sm:text-sm text-slate-400 truncate">
              <span className="font-medium text-slate-300 hidden sm:inline">
                Laboratório SIEM &amp; SOAR
              </span>
              <span className="hidden sm:inline text-slate-600" aria-hidden="true">/</span>
              <span className="text-slate-100 font-medium truncate">
                {currentNav.index}. {currentNav.label}
              </span>
            </div>
          </div>

          <button
            type="button"
            onClick={handleDownloadMarkdown}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white rounded-md transition-colors cursor-pointer whitespace-nowrap shrink-0"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Exportar Markdown</span>
          </button>
        </header>

        <main className="flex-1 px-4 sm:px-8 py-8 max-w-6xl w-full mx-auto">
          {renderSection()}
        </main>
      </div>
    </div>
  );
}
