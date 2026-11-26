import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Radar,
  ShieldCheck,
  AlertOctagon,
  AlertTriangle,
  Info,
  Clock,
  ArrowRight,
  TrendingUp,
  FileText,
  Activity,
  Bot
} from 'lucide-react';
import {
  Chart as ChartJS,
  ArcElement,
  Tooltip,
  Legend,
  CategoryScale,
  LinearScale,
  PointElement,
  LineElement,
  Title,
  Filler
} from 'chart.js';
import { Doughnut, Line } from 'react-chartjs-2';

import api from '../services/api';
import StatCard from '../components/StatCard';
import ScoreGauge from '../components/ScoreGauge';
import SeverityBadge from '../components/SeverityBadge';

// Register Chart.js components
ChartJS.register(
  ArcElement,
  Tooltip,
  Legend,
  CategoryScale,
  LinearScale,
  PointElement,
  LineElement,
  Title,
  Filler
);

export default function DashboardPage() {
  const [stats, setStats] = useState(null);
  const [analytics, setAnalytics] = useState(null);
  const [loading, setLoading] = useState(true);

  const fetchDashboardData = async () => {
    try {
      const [statsRes, analyticsRes] = await Promise.all([
        api.getStats(),
        api.getAnalytics()
      ]);
      if (statsRes.data.success) {
        setStats(statsRes.data.stats);
      }
      if (analyticsRes.data.success) {
        setAnalytics(analyticsRes.data.data);
      }
    } catch (e) {
      console.error('Failed to load dashboard data:', e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchDashboardData();
  }, []);

  if (loading) {
    return (
      <div className="flex items-center justify-center min-h-[60vh]">
        <div className="text-center space-y-3">
          <div className="w-10 h-10 border-2 border-cyan-400 border-t-transparent rounded-full animate-spin mx-auto" />
          <p className="text-xs font-mono text-slate-400">Loading security telemetry...</p>
        </div>
      </div>
    );
  }

  // Severity Distribution Chart Data
  const severityChartData = {
    labels: ['Critical', 'High', 'Medium', 'Low', 'Informational'],
    datasets: [
      {
        data: [
          stats?.critical_count || 0,
          stats?.high_count || 0,
          stats?.medium_count || 0,
          stats?.low_count || 0,
          stats?.info_count || 0,
        ],
        backgroundColor: ['#EF4444', '#F97316', '#F59E0B', '#10B981', '#06B6D4'],
        borderColor: '#0f172a',
        borderWidth: 2,
        hoverOffset: 4,
      },
    ],
  };

  const severityChartOptions = {
    responsive: true,
    maintainAspectRatio: false,
    plugins: {
      legend: {
        position: 'bottom',
        labels: {
          color: '#94a3b8',
          font: { family: 'Inter', size: 11 },
          boxWidth: 12,
        },
      },
      tooltip: {
        backgroundColor: '#0f172a',
        titleColor: '#f8fafc',
        bodyColor: '#cbd5e1',
        borderColor: '#334155',
        borderWidth: 1,
      },
    },
    cutout: '70%',
  };

  // Timeline Trend Chart Data
  const trendLabels = analytics?.timeline?.labels || ['Previous Scans', 'Latest'];
  const trendScores = analytics?.timeline?.scores || [stats?.average_score || 100];

  const trendChartData = {
    labels: trendLabels,
    datasets: [
      {
        label: 'Security Score Posture',
        data: trendScores,
        borderColor: '#00f2fe',
        backgroundColor: 'rgba(0, 242, 254, 0.08)',
        tension: 0.3,
        fill: true,
        pointBackgroundColor: '#00f2fe',
        pointBorderColor: '#0f172a',
        pointBorderWidth: 2,
        pointRadius: 4,
      },
    ],
  };

  const trendChartOptions = {
    responsive: true,
    maintainAspectRatio: false,
    plugins: {
      legend: { display: false },
      tooltip: {
        backgroundColor: '#0f172a',
        titleColor: '#f8fafc',
        bodyColor: '#cbd5e1',
        borderColor: '#334155',
        borderWidth: 1,
      },
    },
    scales: {
      y: {
        min: 0,
        max: 100,
        grid: { color: 'rgba(51, 65, 85, 0.4)' },
        ticks: { color: '#94a3b8', font: { family: 'JetBrains Mono', size: 10 } },
      },
      x: {
        grid: { display: false },
        ticks: { color: '#94a3b8', font: { family: 'JetBrains Mono', size: 10 } },
      },
    },
  };

  return (
    <div className="space-y-6">
      {/* Top Banner / Welcome */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 p-6 rounded-2xl bg-gradient-to-r from-slate-900 via-slate-900 to-slate-950 border border-slate-800">
        <div>
          <span className="text-xs font-mono text-cyan-400 tracking-wider uppercase font-semibold">
            Security Assessment Command Center
          </span>
          <h2 className="text-2xl font-extrabold text-white mt-1">
            Web Security Overview
          </h2>
          <p className="text-xs text-slate-400 mt-1 max-w-xl">
            Real-time vulnerability telemetry across all authorized websites. Powered by deterministic scoring and OWASP Top 10 analysis.
          </p>
        </div>

        <div className="flex items-center gap-3">
          <Link
            to="/scan"
            className="flex items-center gap-2 px-4 py-2.5 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 text-slate-950 font-bold text-sm hover:brightness-110 shadow-lg shadow-cyan-500/20 transition-all"
          >
            <Radar className="w-4 h-4" />
            <span>Start Quick Scan</span>
          </Link>
        </div>
      </div>

      {/* 4 Primary Stat Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard
          title="Total Scans"
          value={stats?.total_scans || 0}
          icon={Radar}
          color="cyan"
          subtitle={`${stats?.completed_scans || 0} completed &bull; ${stats?.failed_scans || 0} failed`}
        />
        <StatCard
          title="Critical Findings"
          value={stats?.critical_count || 0}
          icon={AlertOctagon}
          color="rose"
          subtitle="Immediate patch required"
        />
        <StatCard
          title="High Vulnerabilities"
          value={stats?.high_count || 0}
          icon={AlertTriangle}
          color="amber"
          subtitle="Severe threat surface"
        />
        <StatCard
          title="Total Vulnerabilities"
          value={stats?.total_findings || 0}
          icon={ShieldCheck}
          color="emerald"
          subtitle={`${stats?.medium_count || 0} Med, ${stats?.low_count || 0} Low, ${stats?.info_count || 0} Info`}
        />
      </div>

      {/* Analytics Row: Score Gauge + Doughnut + Trend Line */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Score Gauge */}
        <div className="p-6 rounded-2xl bg-slate-900/70 border border-slate-800 backdrop-blur-md flex flex-col justify-between">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-semibold text-white tracking-wide">
              Average Security Score
            </h3>
            <span className="text-xs font-mono text-cyan-400">Postural Metric</span>
          </div>

          <ScoreGauge
            score={stats?.average_score || 100}
            grade={stats?.average_grade || 'A+'}
          />

          <div className="mt-4 pt-3 border-t border-slate-800 text-[11px] text-slate-400 text-center font-mono">
            {stats?.total_scans > 0 ? `${stats.total_scans} audits calculated` : 'No scans run yet'}
          </div>
        </div>

        {/* Severity Doughnut */}
        <div className="p-6 rounded-2xl bg-slate-900/70 border border-slate-800 backdrop-blur-md flex flex-col">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-semibold text-white tracking-wide">
              Severity Distribution
            </h3>
            <span className="text-xs font-mono text-slate-400">Verified Findings</span>
          </div>

          <div className="relative flex-1 min-h-[220px]">
            {stats?.total_findings > 0 ? (
              <Doughnut data={severityChartData} options={severityChartOptions} />
            ) : (
              <div className="absolute inset-0 flex items-center justify-center text-xs text-slate-500 font-mono">
                No vulnerabilities detected yet
              </div>
            )}
          </div>
        </div>

        {/* Score Trend Line */}
        <div className="p-6 rounded-2xl bg-slate-900/70 border border-slate-800 backdrop-blur-md flex flex-col">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-semibold text-white tracking-wide">
              Security Score Trend
            </h3>
            <span className="text-xs font-mono text-cyan-400">Historical Drift</span>
          </div>

          <div className="relative flex-1 min-h-[220px]">
            <Line data={trendChartData} options={trendChartOptions} />
          </div>
        </div>
      </div>

      {/* Recent Scans Table */}
      <div className="p-6 rounded-2xl bg-slate-900/70 border border-slate-800 backdrop-blur-md space-y-4">
        <div className="flex items-center justify-between">
          <div>
            <h3 className="text-base font-semibold text-white tracking-wide">
              Recent Website Scans
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Latest security assessments stored in database
            </p>
          </div>
          <Link
            to="/history"
            className="flex items-center gap-1 text-xs font-semibold text-cyan-400 hover:text-cyan-300 transition-colors"
          >
            <span>View All History</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </Link>
        </div>

        {stats?.recent_scans && stats.recent_scans.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead className="bg-slate-950/60 text-slate-400 uppercase tracking-wider border-b border-slate-800">
                <tr>
                  <th className="py-3 px-4">Scan ID</th>
                  <th className="py-3 px-4">Target Website</th>
                  <th className="py-3 px-4">Mode</th>
                  <th className="py-3 px-4">Score</th>
                  <th className="py-3 px-4">Findings</th>
                  <th className="py-3 px-4">Status</th>
                  <th className="py-3 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {stats.recent_scans.map((scan) => (
                  <tr key={scan.id} className="hover:bg-slate-800/30 transition-colors">
                    <td className="py-3 px-4 text-cyan-400 font-semibold">{scan.id}</td>
                    <td className="py-3 px-4 text-slate-200 max-w-[200px] truncate">{scan.target_url}</td>
                    <td className="py-3 px-4 uppercase text-slate-400">{scan.scan_mode}</td>
                    <td className="py-3 px-4">
                      <span className="font-bold text-white">{scan.security_score}</span>
                      <span className="text-[10px] text-slate-400 ml-1">({scan.security_grade})</span>
                    </td>
                    <td className="py-3 px-4">
                      <span className="font-semibold text-rose-400">{scan.critical_count}C </span>
                      <span className="font-semibold text-orange-400">{scan.high_count}H </span>
                      <span className="font-semibold text-amber-400">{scan.medium_count}M</span>
                    </td>
                    <td className="py-3 px-4">
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-semibold uppercase ${
                          scan.status === 'completed'
                            ? 'bg-emerald-500/15 text-emerald-400'
                            : scan.status === 'failed'
                            ? 'bg-rose-500/15 text-rose-400'
                            : 'bg-cyan-500/15 text-cyan-400'
                        }`}
                      >
                        {scan.status}
                      </span>
                    </td>
                    <td className="py-3 px-4 text-right space-x-2">
                      <a
                        href={api.getPdfReportUrl(scan.id)}
                        target="_blank"
                        rel="noreferrer"
                        className="inline-flex items-center gap-1 text-slate-400 hover:text-cyan-400 transition-colors"
                        title="Download PDF Report"
                      >
                        <FileText className="w-3.5 h-3.5" />
                        <span>PDF</span>
                      </a>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="py-12 text-center text-slate-500 text-xs font-mono space-y-2">
            <p>No website scans recorded yet.</p>
            <Link to="/scan" className="text-cyan-400 hover:underline">
              Run your first security scan now &rarr;
            </Link>
          </div>
        )}
      </div>
    </div>
  );
}
