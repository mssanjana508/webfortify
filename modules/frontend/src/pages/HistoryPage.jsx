import React, { useState, useEffect } from 'react';
import { Link } from 'react-router-dom';
import {
  History,
  FileText,
  Trash2,
  ExternalLink,
  ShieldAlert,
  Search,
  Filter,
  Download,
  Calendar,
  Clock,
  Radar
} from 'lucide-react';
import api from '../services/api';

export default function HistoryPage() {
  const [scans, setScans] = useState([]);
  const [loading, setLoading] = useState(true);
  const [searchQuery, setSearchQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState('all');

  const loadScans = async () => {
    setLoading(true);
    try {
      const resp = await api.listScans(100);
      if (resp.data.success) {
        setScans(resp.data.scans || []);
      }
    } catch (e) {
      console.warn('Failed to load scan history', e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadScans();
  }, []);

  const handleDelete = async (scanId) => {
    if (!window.confirm(`Permanently delete scan ${scanId} and its associated findings?`)) return;
    try {
      await api.deleteScan(scanId);
      loadScans();
    } catch (e) {
      alert('Delete failed: ' + (e.response?.data?.error || e.message));
    }
  };

  const filteredScans = scans.filter((s) => {
    const matchesStatus = statusFilter === 'all' || s.status === statusFilter;
    const matchesSearch =
      !searchQuery.trim() ||
      s.target_url?.toLowerCase().includes(searchQuery.toLowerCase()) ||
      s.id?.toLowerCase().includes(searchQuery.toLowerCase());
    return matchesStatus && matchesSearch;
  });

  return (
    <div className="space-y-6 max-w-6xl mx-auto">
      {/* Title */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <span className="text-xs font-mono uppercase tracking-widest text-cyan-400 font-semibold">
            Historical Audit Telemetry
          </span>
          <h2 className="text-2xl sm:text-3xl font-extrabold text-white mt-1">
            Scan History
          </h2>
          <p className="text-xs text-slate-400 mt-1">
            Access previous vulnerability assessments, review findings, and retrieve audit-grade PDF reports.
          </p>
        </div>

        <Link
          to="/scan"
          className="flex items-center gap-2 px-4 py-2 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 text-slate-950 font-bold text-xs hover:brightness-110 shadow-sm transition-all self-start sm:self-center"
        >
          <Radar className="w-4 h-4" />
          <span>New Assessment</span>
        </Link>
      </div>

      {/* Filter / Search Bar */}
      <div className="p-4 rounded-xl bg-slate-900/80 border border-slate-800 backdrop-blur-md grid grid-cols-1 sm:grid-cols-3 gap-3">
        <div className="relative sm:col-span-2">
          <Search className="w-4 h-4 text-slate-500 absolute left-3.5 top-3" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search by target website or scan ID..."
            className="w-full pl-9 pr-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-slate-100 text-xs font-mono focus:outline-none focus:border-cyan-500/60"
          />
        </div>

        <div>
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-slate-200 text-xs font-mono focus:outline-none focus:border-cyan-500/60"
          >
            <option value="all">All Statuses</option>
            <option value="completed">Completed</option>
            <option value="scanning">Scanning</option>
            <option value="failed">Failed</option>
            <option value="stopped">Stopped</option>
          </select>
        </div>
      </div>

      {/* Table */}
      <div className="rounded-2xl bg-slate-900/80 border border-slate-800 overflow-hidden backdrop-blur-md shadow-xl">
        {loading ? (
          <div className="py-20 text-center space-y-3">
            <div className="w-8 h-8 border-2 border-cyan-400 border-t-transparent rounded-full animate-spin mx-auto" />
            <p className="text-xs font-mono text-slate-400">Loading audit history...</p>
          </div>
        ) : filteredScans.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead className="bg-slate-950/80 text-slate-400 uppercase tracking-wider border-b border-slate-800">
                <tr>
                  <th className="py-3 px-4">Scan ID</th>
                  <th className="py-3 px-4">Target Website</th>
                  <th className="py-3 px-4">Mode</th>
                  <th className="py-3 px-4">Date & Time</th>
                  <th className="py-3 px-4">Score</th>
                  <th className="py-3 px-4">Findings</th>
                  <th className="py-3 px-4">Status</th>
                  <th className="py-3 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {filteredScans.map((s) => (
                  <tr key={s.id} className="hover:bg-slate-800/40 transition-colors">
                    <td className="py-3.5 px-4 font-bold text-cyan-400">{s.id}</td>
                    <td className="py-3.5 px-4 text-slate-200 max-w-[220px] truncate">
                      {s.target_url}
                    </td>
                    <td className="py-3.5 px-4 uppercase text-slate-400">{s.scan_mode}</td>
                    <td className="py-3.5 px-4 text-slate-400">
                      {s.started_at ? s.started_at.slice(0, 16).replace('T', ' ') : 'N/A'}
                    </td>
                    <td className="py-3.5 px-4">
                      <span className="font-bold text-white text-sm">{s.security_score}</span>
                      <span className="text-[10px] text-slate-400 ml-1">({s.security_grade})</span>
                    </td>
                    <td className="py-3.5 px-4">
                      <span className="text-rose-400 font-semibold">{s.critical_count}C </span>
                      <span className="text-orange-400 font-semibold">{s.high_count}H </span>
                      <span className="text-amber-400 font-semibold">{s.medium_count}M </span>
                      <span className="text-emerald-400 font-semibold">{s.low_count}L</span>
                    </td>
                    <td className="py-3.5 px-4">
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-semibold uppercase ${
                          s.status === 'completed'
                            ? 'bg-emerald-500/15 text-emerald-400 border border-emerald-500/30'
                            : s.status === 'failed'
                            ? 'bg-rose-500/15 text-rose-400 border border-rose-500/30'
                            : 'bg-cyan-500/15 text-cyan-400 border border-cyan-500/30'
                        }`}
                      >
                        {s.status}
                      </span>
                    </td>
                    <td className="py-3.5 px-4 text-right space-x-3">
                      <a
                        href={api.getPdfReportUrl(s.id)}
                        target="_blank"
                        rel="noreferrer"
                        className="inline-flex items-center gap-1 text-slate-300 hover:text-cyan-400 font-semibold"
                        title="Download PDF Security Report"
                      >
                        <FileText className="w-3.5 h-3.5" />
                        <span>PDF</span>
                      </a>

                      <button
                        onClick={() => handleDelete(s.id)}
                        className="text-slate-500 hover:text-rose-400 transition-colors"
                        title="Delete Scan Record"
                      >
                        <Trash2 className="w-3.5 h-3.5 inline" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="py-16 text-center text-xs font-mono text-slate-500 space-y-2">
            <p>No matching scan records found.</p>
            <Link to="/scan" className="text-cyan-400 hover:underline">
              Start an assessment &rarr;
            </Link>
          </div>
        )}
      </div>
    </div>
  );
}
