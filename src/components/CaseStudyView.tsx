import { useState } from 'react';
import { Check, Copy, Download } from 'lucide-react';
import { CASE_STUDY_CONTENT } from '../data/socBlueprint';
import { buildFullMarkdownBlueprint } from '../data/markdownExport';

export function CaseStudyView() {
  const [copiedPitch, setCopiedPitch] = useState(false);
  const [copiedMd, setCopiedMd] = useState(false);

  const fullMarkdown = buildFullMarkdownBlueprint();

  const handleCopyPitch = async () => {
    await navigator.clipboard.writeText(CASE_STUDY_CONTENT.pitch90s);
    setCopiedPitch(true);
    setTimeout(() => setCopiedPitch(false), 2000);
  };

  const handleCopyMarkdown = async () => {
    await navigator.clipboard.writeText(fullMarkdown);
    setCopiedMd(true);
    setTimeout(() => setCopiedMd(false), 2000);
  };

  const handleDownloadMarkdown = () => {
    const blob = new Blob([fullMarkdown], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'SOC_LAB_BLUEPRINT.md';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-8">
      <section className="flex flex-col gap-3 md:flex-row md:items-end md:justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-50 text-balance">
            06. Apresentação como Case Técnico & Portfólio
          </h1>
          <p className="mt-1 text-sm text-slate-400 max-w-3xl leading-relaxed">
            Estrutura narrativa executiva (Problema → Solução → Métrica → Lição Aprendida) pronta para entrevistas de Arquiteto de SOC, portfólio GitHub e documentação técnica em Markdown.
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleCopyMarkdown}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-md transition-colors cursor-pointer whitespace-nowrap shrink-0"
          >
            {copiedMd ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
            <span>{copiedMd ? 'Markdown Copiado' : 'Copiar Markdown Completo'}</span>
          </button>

          <button
            type="button"
            onClick={handleDownloadMarkdown}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white rounded-md transition-colors cursor-pointer whitespace-nowrap shrink-0"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Baixar .md</span>
          </button>
        </div>
      </section>

      {/* 90-Second Pitch */}
      <section className="border border-slate-800 bg-slate-900/60 rounded-lg p-6 space-y-3">
        <div className="flex items-center justify-between gap-4">
          <h2 className="text-sm font-semibold text-slate-200">
            Pitch Executivo de 90 Segundos (Para Entrevistas e Recrutadores)
          </h2>
          <button
            type="button"
            onClick={handleCopyPitch}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 rounded transition-colors cursor-pointer whitespace-nowrap shrink-0"
          >
            {copiedPitch ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
            <span>{copiedPitch ? 'Copiado' : 'Copiar Pitch'}</span>
          </button>
        </div>
        <p className="text-sm text-slate-200 leading-relaxed bg-slate-950/70 border border-slate-800 rounded-md p-4">
          {CASE_STUDY_CONTENT.pitch90s}
        </p>
      </section>

      {/* 4-Pillar Storytelling Grid */}
      <section className="grid grid-cols-1 md:grid-cols-2 gap-6">
        {CASE_STUDY_CONTENT.pillars.map((pillar) => (
          <article
            key={pillar.stage}
            className="border border-slate-800 bg-slate-900/60 rounded-lg p-6 space-y-3"
          >
            <h3 className="text-base font-semibold text-sky-400">{pillar.stage}</h3>
            <p className="text-sm text-slate-200 leading-relaxed">{pillar.summary}</p>
            <ul className="space-y-1.5 pt-2 border-t border-slate-800 text-xs text-slate-400 list-disc list-inside leading-relaxed">
              {pillar.details.map((d) => (
                <li key={d}>{d}</li>
              ))}
            </ul>
          </article>
        ))}
      </section>

      {/* Markdown Preview */}
      <section className="border border-slate-800 bg-slate-900/60 rounded-lg p-6 space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-200">
            Pré-visualização do Documento Markdown (SOC_LAB_BLUEPRINT.md)
          </h2>
          <span className="text-xs font-mono tabular-nums text-slate-400">
            {fullMarkdown.split('\n').length} linhas
          </span>
        </div>
        <pre className="bg-slate-950 border border-slate-800 rounded-md p-4 max-h-96 overflow-auto text-xs font-mono text-slate-300 leading-relaxed">
          <code>{fullMarkdown}</code>
        </pre>
      </section>
    </div>
  );
}
