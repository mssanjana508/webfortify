import React, { useEffect, useState } from 'react';
import { useLocation } from 'react-router-dom';
import {
  ShieldAlert,
  Search,
  Filter,
  CheckCircle2,
  AlertOctagon,
  AlertTriangle,
  Bot,
  RefreshCw
} from 'lucide-react';
import api from '../services/api';
import VulnerabilityCard from '../components/VulnerabilityCard';

export default function VulnerabilitiesPage() {
  const [findings, setFindings] = useState([]);
  const [loading, setLoading] = useState(true);
  const [selectedSeverity, setSelectedSeverity] = useState('all');
  const [selectedCategory, setSelectedCategory] = useState('all');
  const [searchQuery, setSearchQuery] = useState('');
  const location = useLocation();

  const loadFindings = async () => {
    setLoading(true);
    try {
      const filters = {};
      if (selectedSeverity !== 'all') filters.severity = selectedSeverity;
      if (selectedCategory !== 'all') filters.category = selectedCategory;

      const resp = await api.listFindings(filters);
      if (resp.data.success) {
        setFindings(resp.data.findings || []);
      }
    } catch (e) {
      console.error('Failed to load findings:', e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadFindings();
  }, [selectedSeverity, selectedCategory]);

  // Client-side search filtering across name, description, evidence, affected_url
  const filteredFindings = findings.filter((f) => {
    if (!searchQuery.trim()) return true;
    const q = searchQuery.toLowerCase();
    return (
      f.name?.toLowerCase().includes(q) ||
      f.affected_url?.toLowerCase().includes(q) ||
      f.description?.toLowerCase().includes(q) ||
      f.category?.toLowerCase().includes(q) ||
      f.evidence?.toLowerCase().includes(q)
    );
  });

  const categories = Array.from(new Set(findings.map((f) => f.category))).filter(Boolean);

  return (
    <div className="space-y-6 max-w-6xl mx-auto">
      {/* Page Title */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <span className="text-xs font-mono uppercase tracking-widest text-cyan-400 font-semibold">
            Vulnerability Assessment & Telemetry
          </span>
          <h2 className="text-2xl sm:text-3xl font-extrabold text-white mt-1">
            Vulnerability Explorer
          </h2>
          <p className="text-xs text-slate-400 mt-1">
            Inspect verified vulnerability findings, technical evidence, impact evaluations, and remediation code.
          </p>
        </div>

        <button
          onClick={loadFindings}
          className="flex items-center gap-2 px-3.5 py-2 rounded-xl bg-slate-900 border border-slate-800 text-slate-300 hover:text-white hover:border-slate-700 text-xs font-semibold self-start sm:self-center transition-all"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>Refresh Findings</span>
        </button>
      </div>

      {/* Filter & Search Bar */}
      <div className="p-4 rounded-xl bg-slate-900/80 border border-slate-800 backdrop-blur-md grid grid-cols-1 sm:grid-cols-3 gap-3">
        {/* Search */}
        <div className="relative">
          <Search className="w-4 h-4 text-slate-500 absolute left-3.5 top-3" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search findings, endpoints, evidence..."
            className="w-full pl-9 pr-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-slate-100 text-xs font-mono focus:outline-none focus:border-cyan-500/60"
          />
        </div>

        {/* Severity Filter */}
        <div>
          <select
            value={selectedSeverity}
            onChange={(e) => setSelectedSeverity(e.target.value)}
            className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-slate-200 text-xs font-mono focus:outline-none focus:border-cyan-500/60"
          >
            <option value="all">All Severities</option>
            <option value="Critical">Critical</option>
            <option value="High">High</option>
            <option value="Medium">Medium</option>
            <option value="Low">Low</option>
            <option value="Info">Informational</option>
          </select>
        </div>

        {/* Category Filter */}
        <div>
          <select
            value={selectedCategory}
            onChange={(e) => setSelectedCategory(e.target.value)}
            className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-slate-200 text-xs font-mono focus:outline-none focus:border-cyan-500/60"
          >
            <option value="all">All Vulnerability Categories</option>
            {categories.map((c) => (
              <option key={c} value={c}>
                {c}
              </option>
            ))}
          </select>
        </div>
      </div>

      {/* Findings Count Badge */}
      <div className="flex items-center justify-between text-xs font-mono text-slate-400">
        <span>
          Showing <strong className="text-white">{filteredFindings.length}</strong> of{' '}
          <strong className="text-white">{findings.length}</strong> vulnerability findings
        </span>
      </div>

      {/* Findings List */}
      {loading ? (
        <div className="py-20 text-center space-y-3">
          <div className="w-8 h-8 border-2 border-cyan-400 border-t-transparent rounded-full animate-spin mx-auto" />
          <p className="text-xs font-mono text-slate-400">Loading vulnerability records...</p>
        </div>
      ) : filteredFindings.length > 0 ? (
        <div className="space-y-3">
          {filteredFindings.map((finding) => (
            <VulnerabilityCard key={finding.id} finding={finding} />
          ))}
        </div>
      ) : (
        <div className="p-12 rounded-2xl bg-slate-900/40 border border-slate-800 text-center space-y-3">
          <ShieldAlert className="w-12 h-12 text-slate-600 mx-auto" />
          <h4 className="text-sm font-semibold text-slate-300">No matching vulnerabilities found</h4>
          <p className="text-xs text-slate-500 font-mono max-w-sm mx-auto">
            Try adjusting your search criteria or running a new security assessment on your targets.
          </p>
        </div>
      )}
    </div>
  );
}
