import React from 'react';
import { UploadCloud, Terminal, Sparkles, Shield, Lock, FileCode } from 'lucide-react';

interface EmptyStateViewProps {
  onNavigateToImport: () => void;
  onLoadSyntheticSample: () => void;
}

export function EmptyStateView({ onNavigateToImport, onLoadSyntheticSample }: EmptyStateViewProps) {
  return (
    <div className="max-w-3xl mx-auto py-12 px-4 space-y-8 text-center">
      {/* Icon Badge */}
      <div className="inline-flex items-center justify-center rounded-2xl bg-[#121215] border border-[#27272a] p-4 text-[#34D399] shadow-xl">
        <Terminal className="h-8 w-8" />
      </div>

      {/* Title & Description */}
      <div className="space-y-2">
        <h2 className="text-2xl sm:text-3xl font-bold tracking-tight text-[#f4f4f5] font-sans">
          No Active Scan Session Imported
        </h2>
        <p className="text-xs sm:text-sm text-[#a1a1aa] font-sans max-w-xl mx-auto leading-relaxed">
          Attack Path Visualizer operates exclusively on authentic Nmap scan documents. Import an XML report (<code className="text-[#34D399] font-mono">-oX</code>) to visualize network topology, explore host OS fingerprints, and audit service exposure.
        </p>
      </div>

      {/* Suggested Command Box */}
      <div className="rounded-xl border border-[#27272a] bg-[#121215] p-5 text-left font-mono space-y-2 max-w-xl mx-auto">
        <div className="flex items-center justify-between text-[11px] text-[#71717a] border-b border-[#1f1f23] pb-2">
          <span>Authorized Lab Scan Syntax</span>
          <span className="text-[#34D399]">Nmap XML Output (-oX)</span>
        </div>
        <div className="text-xs text-[#34D399] bg-[#09090b] p-3 rounded-lg border border-[#27272a] select-all overflow-x-auto">
          nmap -sV -O -p- -T4 -oX lab-scan.xml &lt;target-subnet&gt;
        </div>
        <p className="text-[10px] text-[#71717a] pt-1">
          Scans must only be executed against environments you own or have explicit authorization to assess.
        </p>
      </div>

      {/* Action Buttons */}
      <div className="flex flex-wrap items-center justify-center gap-3 pt-2 font-mono text-xs">
        <button
          onClick={onNavigateToImport}
          className="inline-flex items-center gap-2 rounded-lg bg-[#34D399] text-[#09090b] px-5 py-2.5 font-bold hover:bg-emerald-400 transition-colors shadow-lg shadow-emerald-950/20"
        >
          <UploadCloud className="h-4 w-4" />
          <span>Import Nmap XML File</span>
        </button>

        <button
          onClick={onLoadSyntheticSample}
          className="inline-flex items-center gap-2 rounded-lg border border-[#27272a] bg-[#121215] text-[#f4f4f5] px-4 py-2.5 font-medium hover:border-amber-400/50 hover:text-amber-400 transition-colors"
        >
          <Sparkles className="h-4 w-4 text-amber-400" />
          <span>Load Synthetic Lab Sample</span>
        </button>
      </div>

      {/* Privacy & Architecture Guarantee */}
      <div className="pt-6 border-t border-[#1f1f23] flex flex-wrap items-center justify-center gap-6 text-[11px] font-mono text-[#71717a]">
        <div className="flex items-center gap-1.5">
          <Lock className="h-3.5 w-3.5 text-[#34D399]" />
          <span>100% Client-Side Processing</span>
        </div>
        <div className="flex items-center gap-1.5">
          <Shield className="h-3.5 w-3.5 text-[#38bdf8]" />
          <span>No Telemetry Transmitted</span>
        </div>
        <div className="flex items-center gap-1.5">
          <FileCode className="h-3.5 w-3.5 text-amber-400" />
          <span>Pure Nmap XML Parser</span>
        </div>
      </div>
    </div>
  );
}
