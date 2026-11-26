import React, { useState, useEffect } from 'react';
import {
  Activity,
  Calendar,
  Clock,
  ArrowRight,
  Plus,
  Trash2,
  Play,
  Pause,
  GitCompare,
  TrendingUp,
  TrendingDown,
  CheckCircle2,
  AlertTriangle,
  ShieldCheck,
  ShieldAlert,
  Loader2
} from 'lucide-react';
import api from '../services/api';

export default function MonitoringPage() {
  const [targets, setTargets] = useState([]);
  const [schedules, setSchedules] = useState([]);
  const [scans, setScans] = useState([]);
  const [loading, setLoading] = useState(true);

  // New Schedule Form State
  const [targetUrl, setTargetUrl] = useState('');
  const [frequency, setFrequency] = useState('weekly');
  const [scanMode, setScanMode] = useState('basic');
  const [scheduleMsg, setScheduleMsg] = useState('');

  // Scan Comparison State
  const [scan1, setScan1] = useState('');
  const [scan2, setScan2] = useState('');
  const [comparisonResult, setComparisonResult] = useState(null);
  const [comparing, setComparing] = useState(false);

  const loadData = async () => {
    try {
      const [tRes, sRes, scRes] = await Promise.all([
        api.getMonitoringTargets(),
        api.listSchedules(),
        api.listScans(50)
      ]);
      if (tRes.data.success) setTargets(tRes.data.targets || []);
      if (sRes.data.success) setSchedules(sRes.data.schedules || []);
      if (scRes.data.success) setScans(scRes.data.scans || []);
    } catch (e) {
      console.error('Monitoring load error', e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  const handleCreateSchedule = async (e) => {
    e.preventDefault();
    if (!targetUrl.trim()) return;
    try {
      const resp = await api.createSchedule(targetUrl.trim(), scanMode, frequency);
      if (resp.data.success) {
        setScheduleMsg('Automated assessment schedule created successfully.');
        setTargetUrl('');
        loadData();
      }
    } catch (err) {
      setScheduleMsg(err.response?.data?.error || 'Failed to create schedule.');
    }
  };

  const handleToggleSchedule = async (schedId, currentStatus) => {
    try {
      await api.toggleSchedule(schedId, !currentStatus);
      loadData();
    } catch (e) {
      console.warn('Toggle error', e);
    }
  };

  const handleDeleteSchedule = async (schedId) => {
    if (!window.confirm('Delete this automated scan schedule?')) return;
    try {
      await api.deleteSchedule(schedId);
      loadData();
    } catch (e) {
      console.warn('Delete error', e);
    }
  };

  const handleCompare = async (e) => {
    e.preventDefault();
    if (!scan1 || !scan2) return;
    setComparing(true);
    setComparisonResult(null);

    try {
      const resp = await api.compareScans(scan1, scan2);
      if (resp.data.success) {
        setComparisonResult(resp.data.comparison);
      }
    } catch (err) {
      alert(err.response?.data?.error || 'Comparison failed.');
    } finally {
      setComparing(false);
    }
  };

  return (
    <div className="space-y-8 max-w-6xl mx-auto">
      {/* Page Title */}
      <div>
        <div className="flex items-center gap-2">
          <span className="text-xs font-mono uppercase tracking-widest text-cyan-400 font-semibold">
            Vulnerability Drift & Recurring Audits
          </span>
        </div>
        <h2 className="text-2xl sm:text-3xl font-extrabold text-white mt-1">
          Security Monitoring & Assessment History
        </h2>
        <p className="text-xs sm:text-sm text-slate-400 mt-1 max-w-2xl leading-relaxed">
          Track security posture drift over recurring assessments, compare two historical scans to identify newly introduced versus resolved vulnerabilities, and automate recurring audit schedules.
        </p>
      </div>

      {/* Monitored Target Domains Summary */}
      <div className="p-6 rounded-2xl bg-slate-900/80 border border-slate-800 backdrop-blur-md space-y-4">
        <h3 className="text-base font-bold text-white tracking-wide flex items-center gap-2">
          <Activity className="w-4 h-4 text-cyan-400" />
          <span>Monitored Target Postures</span>
        </h3>

        {targets.length > 0 ? (
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {targets.map((tgt, idx) => (
              <div
                key={idx}
                className="p-4 rounded-xl bg-slate-950/60 border border-slate-800/80 hover:border-slate-700 space-y-3"
              >
                <div className="flex items-start justify-between">
                  <div>
                    <h4 className="text-sm font-bold text-white font-mono truncate max-w-[200px]">
                      {tgt.target_url}
                    </h4>
                    <span className="text-[10px] text-slate-500 font-mono">
                      {tgt.total_scans} assessments logged
                    </span>
                  </div>
                  <span className="px-2 py-0.5 rounded text-xs font-mono font-bold bg-slate-900 text-cyan-300">
                    {tgt.latest_score}/100 ({tgt.latest_grade})
                  </span>
                </div>

                <div className="pt-2 border-t border-slate-900 flex items-center justify-between text-xs font-mono">
                  <span className="text-slate-400">Score Drift:</span>
                  <span
                    className={`flex items-center gap-1 font-bold ${
                      tgt.score_delta > 0
                        ? 'text-emerald-400'
                        : tgt.score_delta < 0
                        ? 'text-rose-400'
                        : 'text-slate-400'
                    }`}
                  >
                    {tgt.score_delta > 0 ? (
                      <TrendingUp className="w-3.5 h-3.5" />
                    ) : tgt.score_delta < 0 ? (
                      <TrendingDown className="w-3.5 h-3.5" />
                    ) : null}
                    {tgt.score_delta > 0 ? `+${tgt.score_delta}` : tgt.score_delta} pts
                  </span>
                </div>
              </div>
            ))}
          </div>
        ) : (
          <div className="py-6 text-center text-xs font-mono text-slate-500">
            No target assessment history yet. Complete scans to track historical drift.
          </div>
        )}
      </div>

      {/* Differential Scan Comparison Tool */}
      <div className="p-6 rounded-2xl bg-slate-900/80 border border-slate-800 backdrop-blur-md space-y-6">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-4 border-b border-slate-800">
          <div>
            <h3 className="text-base font-bold text-white tracking-wide flex items-center gap-2">
              <GitCompare className="w-4 h-4 text-cyan-400" />
              <span>Differential Scan Comparison</span>
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Select any two scans to compare security score deltas, newly introduced findings, and resolved flaws.
            </p>
          </div>
        </div>

        <form onSubmit={handleCompare} className="grid grid-cols-1 sm:grid-cols-3 gap-4">
          <div>
            <label className="block text-xs font-mono text-slate-400 mb-1.5">
              Baseline (Earlier) Scan
            </label>
            <select
              value={scan1}
              onChange={(e) => setScan1(e.target.value)}
              required
              className="w-full px-3 py-2 rounded-xl bg-slate-950 border border-slate-800 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500/60"
            >
              <option value="">Select Baseline Scan...</option>
              {scans.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.id} - {s.target_url} ({s.security_score} pts)
                </option>
              ))}
            </select>
          </div>

          <div>
            <label className="block text-xs font-mono text-slate-400 mb-1.5">
              Comparison (Newer) Scan
            </label>
            <select
              value={scan2}
              onChange={(e) => setScan2(e.target.value)}
              required
              className="w-full px-3 py-2 rounded-xl bg-slate-950 border border-slate-800 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500/60"
            >
              <option value="">Select Comparison Scan...</option>
              {scans.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.id} - {s.target_url} ({s.security_score} pts)
                </option>
              ))}
            </select>
          </div>

          <div className="flex items-end">
            <button
              type="submit"
              disabled={comparing || !scan1 || !scan2}
              className="w-full py-2.5 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 text-slate-950 font-bold text-xs hover:brightness-110 shadow-sm flex items-center justify-center gap-2 transition-all disabled:opacity-50"
            >
              {comparing ? (
                <>
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  <span>Comparing...</span>
                </>
              ) : (
                <>
                  <GitCompare className="w-3.5 h-3.5" />
                  <span>Execute Comparison</span>
                </>
              )}
            </button>
          </div>
        </form>

        {/* Comparison Result Display */}
        {comparisonResult && (
          <div className="p-5 rounded-xl bg-slate-950 border border-slate-800 space-y-6">
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 text-center">
              <div className="p-3 rounded-lg bg-slate-900 border border-slate-800">
                <span className="text-[11px] font-mono text-slate-400 uppercase">Score Delta</span>
                <div
                  className={`text-2xl font-bold font-mono mt-1 ${
                    comparisonResult.score_diff > 0
                      ? 'text-emerald-400'
                      : comparisonResult.score_diff < 0
                      ? 'text-rose-400'
                      : 'text-slate-300'
                  }`}
                >
                  {comparisonResult.score_diff > 0 ? `+${comparisonResult.score_diff}` : comparisonResult.score_diff} pts
                </div>
              </div>

              <div className="p-3 rounded-lg bg-rose-950/20 border border-rose-900/40">
                <span className="text-[11px] font-mono text-rose-300 uppercase">Newly Introduced</span>
                <div className="text-2xl font-bold font-mono text-rose-400 mt-1">
                  {comparisonResult.new_findings?.length || 0}
                </div>
              </div>

              <div className="p-3 rounded-lg bg-emerald-950/20 border border-emerald-900/40">
                <span className="text-[11px] font-mono text-emerald-300 uppercase">Remediated / Resolved</span>
                <div className="text-2xl font-bold font-mono text-emerald-400 mt-1">
                  {comparisonResult.resolved_findings?.length || 0}
                </div>
              </div>
            </div>

            {/* Resolved Findings List */}
            {comparisonResult.resolved_findings?.length > 0 && (
              <div>
                <h4 className="text-xs font-mono uppercase tracking-wider text-emerald-400 font-semibold mb-2 flex items-center gap-1.5">
                  <CheckCircle2 className="w-3.5 h-3.5" />
                  Resolved Security Flaws
                </h4>
                <div className="space-y-1.5">
                  {comparisonResult.resolved_findings.map((f, i) => (
                    <div
                      key={i}
                      className="p-2 rounded bg-emerald-950/20 border border-emerald-800/30 text-xs font-mono text-emerald-300 flex items-center justify-between"
                    >
                      <span>{f.name}</span>
                      <span className="text-[10px] px-1.5 py-0.5 rounded bg-emerald-900/40">{f.severity}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* New Findings List */}
            {comparisonResult.new_findings?.length > 0 && (
              <div>
                <h4 className="text-xs font-mono uppercase tracking-wider text-rose-400 font-semibold mb-2 flex items-center gap-1.5">
                  <AlertTriangle className="w-3.5 h-3.5" />
                  Newly Detected Vulnerabilities
                </h4>
                <div className="space-y-1.5">
                  {comparisonResult.new_findings.map((f, i) => (
                    <div
                      key={i}
                      className="p-2 rounded bg-rose-950/20 border border-rose-800/30 text-xs font-mono text-rose-300 flex items-center justify-between"
                    >
                      <span>{f.name}</span>
                      <span className="text-[10px] px-1.5 py-0.5 rounded bg-rose-900/40">{f.severity}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </div>

      {/* Automated Recurring Schedules */}
      <div className="p-6 rounded-2xl bg-slate-900/80 border border-slate-800 backdrop-blur-md space-y-6">
        <div>
          <h3 className="text-base font-bold text-white tracking-wide flex items-center gap-2">
            <Calendar className="w-4 h-4 text-cyan-400" />
            <span>Recurring Audit Schedules</span>
          </h3>
          <p className="text-xs text-slate-400 mt-0.5">
            Configure automated daily, weekly, or monthly assessments via background scheduler daemon.
          </p>
        </div>

        {/* Schedule Creation Form */}
        <form onSubmit={handleCreateSchedule} className="p-4 rounded-xl bg-slate-950/60 border border-slate-800 space-y-4">
          {scheduleMsg && (
            <div className="p-2.5 rounded bg-slate-900 border border-cyan-500/30 text-xs font-mono text-cyan-300">
              {scheduleMsg}
            </div>
          )}

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div>
              <label className="block text-xs font-mono text-slate-400 mb-1">Target URL *</label>
              <input
                type="url"
                value={targetUrl}
                onChange={(e) => setTargetUrl(e.target.value)}
                placeholder="https://my-app.com"
                required
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500/60"
              />
            </div>

            <div>
              <label className="block text-xs font-mono text-slate-400 mb-1">Cadence / Frequency</label>
              <select
                value={frequency}
                onChange={(e) => setFrequency(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500/60"
              >
                <option value="daily">Daily Assessment</option>
                <option value="weekly">Weekly Assessment</option>
                <option value="monthly">Monthly Assessment</option>
              </select>
            </div>

            <div>
              <label className="block text-xs font-mono text-slate-400 mb-1">Scan Mode</label>
              <select
                value={scanMode}
                onChange={(e) => setScanMode(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500/60"
              >
                <option value="basic">Basic Security Headers & TLS</option>
                <option value="advanced">Advanced Multi-Vector</option>
              </select>
            </div>
          </div>

          <button
            type="submit"
            className="flex items-center gap-1.5 px-4 py-2 rounded-lg bg-cyan-500/20 border border-cyan-500/40 text-cyan-300 hover:bg-cyan-500/30 text-xs font-semibold transition-all"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>Create Automated Schedule</span>
          </button>
        </form>

        {/* Existing Schedules Table */}
        {schedules.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead className="bg-slate-950 text-slate-400 uppercase tracking-wider border-b border-slate-800">
                <tr>
                  <th className="py-2.5 px-4">Target Website</th>
                  <th className="py-2.5 px-4">Frequency</th>
                  <th className="py-2.5 px-4">Mode</th>
                  <th className="py-2.5 px-4">Status</th>
                  <th className="py-2.5 px-4">Last Run</th>
                  <th className="py-2.5 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {schedules.map((s) => (
                  <tr key={s.id} className="hover:bg-slate-800/30">
                    <td className="py-3 px-4 text-white font-semibold">{s.target_url}</td>
                    <td className="py-3 px-4 uppercase text-slate-300">{s.frequency}</td>
                    <td className="py-3 px-4 uppercase text-slate-400">{s.scan_mode}</td>
                    <td className="py-3 px-4">
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-semibold uppercase ${
                          s.is_active
                            ? 'bg-emerald-500/15 text-emerald-400'
                            : 'bg-slate-800 text-slate-500'
                        }`}
                      >
                        {s.is_active ? 'Active' : 'Paused'}
                      </span>
                    </td>
                    <td className="py-3 px-4 text-slate-400">{s.last_run ? s.last_run.slice(0, 16) : 'Pending first run'}</td>
                    <td className="py-3 px-4 text-right space-x-2">
                      <button
                        onClick={() => handleToggleSchedule(s.id, s.is_active)}
                        className="text-slate-400 hover:text-white"
                        title={s.is_active ? 'Pause Schedule' : 'Resume Schedule'}
                      >
                        {s.is_active ? <Pause className="w-3.5 h-3.5 inline" /> : <Play className="w-3.5 h-3.5 inline" />}
                      </button>
                      <button
                        onClick={() => handleDeleteSchedule(s.id)}
                        className="text-slate-400 hover:text-rose-400"
                        title="Delete Schedule"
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
          <div className="py-6 text-center text-xs font-mono text-slate-500">
            No recurring schedules configured yet.
          </div>
        )}
      </div>
    </div>
  );
}
