import React from 'react';

export default function SeverityBadge({ severity, findingType }) {
  const sev = String(severity || 'info').toLowerCase();
  
  const severityMap = {
    critical: {
      label: 'Critical',
      className: 'bg-rose-500/15 text-rose-400 border-rose-500/30'
    },
    high: {
      label: 'High',
      className: 'bg-orange-500/15 text-orange-400 border-orange-500/30'
    },
    medium: {
      label: 'Medium',
      className: 'bg-amber-500/15 text-amber-400 border-amber-500/30'
    },
    low: {
      label: 'Low',
      className: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30'
    },
    info: {
      label: 'Info',
      className: 'bg-cyan-500/15 text-cyan-400 border-cyan-500/30'
    },
    informational: {
      label: 'Info',
      className: 'bg-cyan-500/15 text-cyan-400 border-cyan-500/30'
    }
  };

  const style = severityMap[sev] || severityMap.info;

  return (
    <div className="inline-flex items-center gap-1.5">
      <span
        className={`px-2.5 py-0.5 rounded-full text-xs font-semibold border ${style.className}`}
      >
        {style.label}
      </span>
      {findingType && (
        <span
          className={`px-2 py-0.5 rounded text-[10px] font-mono uppercase tracking-wider ${
            findingType === 'confirmed'
              ? 'bg-rose-950/40 text-rose-300 border border-rose-800/40'
              : findingType === 'potential'
              ? 'bg-amber-950/40 text-amber-300 border border-amber-800/40'
              : 'bg-slate-800 text-slate-400 border border-slate-700'
          }`}
        >
          {findingType}
        </span>
      )}
    </div>
  );
}
