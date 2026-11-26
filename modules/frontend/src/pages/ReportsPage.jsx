import React, { useState, useEffect } from 'react';
import {
  FileText,
  Download,
  Calendar,
  ExternalLink,
  Shield,
  FileSpreadsheet,
  FileCode2,
  FileCheck2,
  Search
} from 'lucide-react';
import api from '../services/api';

export default function ReportsPage() {
  const [scans, setScans] = useState([]);
  const [loading, setLoading] = useState(true);
  const [searchQuery, setSearchQuery] = useState('');

  useEffect(() => {
    api.listScans(50)
      .then((res) => {
        if (res.data.success) {
          // Filter to completed scans that have reports
          setScans((res.data.scans || []).filter((s) => s.status === 'completed'));
        }
      })
      .catch((e) => console.warn('Reports load error', e))
      .finally(() => setLoading(false));
  }, []);

  const filtered = scans.filter(
    (s) =>
      !searchQuery.trim() ||
      s.target_url?.toLowerCase().includes(searchQuery.toLowerCase()) ||
      s.id?.toLowerCase().includes(searchQuery.toLowerCase())
  );

  return (
    <div className="space-y-6 max-w-6xl mx-auto">
      {/* Title */}
      <div>
        <div className="flex items-center gap-2">
          <span className="text-xs font-mono uppercase tracking-widest text-cyan-400 font-semibold">
            Audit Documentation & Export Center
          </span>
        </div>
        <h2 className="text-2xl sm:text-3xl font-extrabold text-white mt-1">
          Security Assessment Reports
        </h2>
        <p className="text-xs text-slate-400 mt-1 max-w-2xl leading-relaxed">
          Retrieve publication-grade PDF audit reports compiled with executive summaries, technical evidence matrices, risk assessments, and raw JSON/CSV data exports.
        </p>
      </div>

      {/* Search Bar */}
      <div className="p-4 rounded-xl bg-slate-900/80 border border-slate-800 backdrop-blur-md">
        <div className="relative">
          <Search className="w-4 h-4 text-slate-500 absolute left-3.5 top-3" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search reports by target website or scan ID..."
            className="w-full pl-9 pr-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-slate-100 text-xs font-mono focus:outline-none focus:border-cyan-500/60"
          />
        </div>
      </div>

      {/* Reports Grid */}
      {loading ? (
        <div className="py-20 text-center space-y-3">
          <div className="w-8 h-8 border-2 border-cyan-400 border-t-transparent rounded-full animate-spin mx-auto" />
          <p className="text-xs font-mono text-slate-400">Loading audit documentation...</p>
        </div>
      ) : filtered.length > 0 ? (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {filtered.map((s) => (
            <div
              key={s.id}
              className="p-5 rounded-2xl bg-slate-900/80 border border-slate-800/80 hover:border-slate-700 backdrop-blur-md space-y-4 transition-all"
            >
              <div className="flex items-start justify-between">
                <div className="flex items-start gap-3">
                  <div className="p-2.5 rounded-xl bg-cyan-500/15 text-cyan-400">
                    <FileText className="w-5 h-5" />
                  </div>
                  <div>
                    <h4 className="text-sm font-bold text-white font-mono truncate max-w-[240px]">
                      {s.target_url}
                    </h4>
                    <span className="text-[10px] font-mono text-slate-500">
                      Scan ID: {s.id} &bull; {s.started_at ? s.started_at.slice(0, 10) : ''}
                    </span>
                  </div>
                </div>

                <div className="text-right">
                  <span className="text-sm font-mono font-bold text-white">
                    {s.security_score}/100
                  </span>
                  <div className="text-[10px] font-mono text-slate-400">
                    Grade {s.security_grade}
                  </div>
                </div>
              </div>

              {/* Findings Mini-Pills */}
              <div className="flex items-center gap-2 text-[11px] font-mono">
                <span className="text-slate-400">Findings:</span>
                <span className="text-rose-400 font-semibold">{s.critical_count} Crit</span>
                <span>&bull;</span>
                <span className="text-orange-400 font-semibold">{s.high_count} High</span>
                <span>&bull;</span>
                <span className="text-amber-400 font-semibold">{s.medium_count} Med</span>
                <span>&bull;</span>
                <span className="text-emerald-400 font-semibold">{s.low_count} Low</span>
              </div>

              {/* Download Buttons */}
              <div className="pt-3 border-t border-slate-800/80 flex flex-wrap items-center justify-between gap-2">
                <a
                  href={api.getPdfReportUrl(s.id)}
                  target="_blank"
                  rel="noreferrer"
                  className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 text-slate-950 font-bold text-xs hover:brightness-110 shadow-sm transition-all"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Download PDF</span>
                </a>

                <div className="flex items-center gap-2">
                  <a
                    href={api.getJsonReportUrl(s.id)}
                    className="flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-slate-300 hover:text-white text-xs font-mono"
                    title="Export JSON"
                  >
                    <FileCode2 className="w-3.5 h-3.5 text-cyan-400" />
                    <span>JSON</span>
                  </a>

                  <a
                    href={api.getCsvReportUrl(s.id)}
                    className="flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-slate-300 hover:text-white text-xs font-mono"
                    title="Export CSV"
                  >
                    <FileSpreadsheet className="w-3.5 h-3.5 text-emerald-400" />
                    <span>CSV</span>
                  </a>
                </div>
              </div>
            </div>
          ))}
        </div>
      ) : (
        <div className="p-16 rounded-2xl bg-slate-900/40 border border-slate-800 text-center space-y-3">
          <FileText className="w-12 h-12 text-slate-600 mx-auto" />
          <h4 className="text-sm font-semibold text-slate-300">No completed reports available</h4>
          <p className="text-xs text-slate-500 font-mono">
            Execute a security scan from the Website Scanner module to generate downloadable audit reports.
          </p>
        </div>
      )}
    </div>
  );
}
