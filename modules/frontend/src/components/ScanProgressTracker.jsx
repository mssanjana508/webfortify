import React from 'react';
import { Radar, Loader2, CheckCircle2, XCircle, AlertCircle, StopCircle } from 'lucide-react';

export default function ScanProgressTracker({ scan, onCancel }) {
  if (!scan) return null;

  const stages = [
    { name: 'URL & SSRF Validation', min: 10 },
    { name: 'HTTP Connectivity & Headers', min: 35 },
    { name: 'SSL/TLS Cryptography', min: 50 },
    { name: 'Information Exposure', min: 65 },
    { name: 'Forms, CSRF & Auth', min: 75 },
    { name: 'SQLi & XSS Heuristics', min: 85 },
    { name: 'OWASP ZAP Integration', min: 92 },
    { name: 'Score & Report Generation', min: 98 },
  ];

  const isScanning = scan.status === 'scanning' || scan.status === 'pending';
  const isCompleted = scan.status === 'completed';
  const isFailed = scan.status === 'failed';
  const isStopped = scan.status === 'stopped';

  return (
    <div className="p-6 rounded-2xl bg-slate-900/90 border border-slate-800 backdrop-blur-md space-y-6">
      {/* Header Info */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div>
          <div className="flex items-center gap-2">
            <span className="text-xs font-mono uppercase tracking-widest text-slate-400">
              Live Security Scan
            </span>
            <span className="font-mono text-xs px-2 py-0.5 rounded bg-slate-800 text-cyan-300">
              {scan.id}
            </span>
          </div>
          <h3 className="text-lg font-bold text-white mt-1 break-all font-mono">
            {scan.target_url}
          </h3>
          <div className="flex flex-wrap items-center gap-3 mt-1.5 text-xs text-slate-400 font-mono">
            <span>Mode: <strong className="text-cyan-400 uppercase">{scan.scan_mode}</strong></span>
            <span>Engine: <strong className="text-slate-300">{scan.scanner_engine || 'WEBFORTIFY Core Engine'}</strong></span>
          </div>
        </div>

        <div className="flex items-center gap-3 self-start sm:self-center">
          {isScanning && (
            <button
              onClick={onCancel}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-rose-500/15 border border-rose-500/40 text-rose-300 hover:bg-rose-500/25 text-xs font-semibold transition-all"
            >
              <StopCircle className="w-4 h-4 text-rose-400" />
              <span>Cancel Scan</span>
            </button>
          )}

          <div className="text-right">
            <div className="text-xs font-mono text-slate-400">Findings Detected</div>
            <div className="text-xl font-bold font-mono text-cyan-400">
              {scan.total_findings || scan.findings_count || 0}
            </div>
          </div>
        </div>
      </div>

      {/* Progress Bar & Stage Status */}
      <div className="space-y-2">
        <div className="flex items-center justify-between text-xs font-mono">
          <span className="flex items-center gap-2 text-slate-300 font-medium">
            {isScanning && <Loader2 className="w-4 h-4 text-cyan-400 animate-spin" />}
            {isCompleted && <CheckCircle2 className="w-4 h-4 text-emerald-400" />}
            {isFailed && <XCircle className="w-4 h-4 text-rose-400" />}
            {isStopped && <AlertCircle className="w-4 h-4 text-amber-400" />}
            <span className="text-slate-200">{scan.current_stage || 'Initializing...'}</span>
          </span>
          <span className="font-bold text-cyan-400 text-sm">
            {scan.progress || 0}%
          </span>
        </div>

        <div className="w-full h-3 bg-slate-950 rounded-full overflow-hidden p-0.5 border border-slate-800">
          <div
            className={`h-full rounded-full transition-all duration-500 ease-out ${
              isCompleted
                ? 'bg-emerald-500'
                : isFailed
                ? 'bg-rose-500'
                : isStopped
                ? 'bg-amber-500'
                : 'bg-gradient-to-r from-cyan-500 via-blue-500 to-cyan-400 animate-pulse'
            }`}
            style={{ width: `${Math.max(5, scan.progress || 0)}%` }}
          />
        </div>
      </div>

      {/* Stage Grid */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 pt-2">
        {stages.map((stage, idx) => {
          const reached = (scan.progress || 0) >= stage.min;
          const isCurrent = (scan.progress || 0) >= (stages[idx - 1]?.min || 0) && (scan.progress || 0) < stage.min;

          return (
            <div
              key={idx}
              className={`p-2.5 rounded-lg border text-[11px] font-mono transition-all ${
                reached
                  ? 'bg-cyan-950/20 border-cyan-800/40 text-cyan-300'
                  : isCurrent
                  ? 'bg-slate-900 border-cyan-500/60 text-white shadow-sm shadow-cyan-500/10'
                  : 'bg-slate-950/40 border-slate-900 text-slate-600'
              }`}
            >
              <div className="flex items-center gap-1.5">
                {reached ? (
                  <CheckCircle2 className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                ) : isCurrent ? (
                  <Loader2 className="w-3.5 h-3.5 text-cyan-400 animate-spin shrink-0" />
                ) : (
                  <span className="w-3.5 h-3.5 rounded-full border border-slate-800 inline-block shrink-0" />
                )}
                <span className="truncate">{stage.name}</span>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
