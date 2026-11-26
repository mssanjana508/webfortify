import React, { useState, useEffect } from 'react';
import {
  Radar,
  Shield,
  ShieldAlert,
  AlertTriangle,
  CheckCircle2,
  Lock,
  Zap,
  Globe,
  Loader2,
  FileText,
  Bot
} from 'lucide-react';
import { Link } from 'react-router-dom';
import api from '../services/api';
import realtimeScanner from '../services/socket';
import ScanProgressTracker from '../components/ScanProgressTracker';
import VulnerabilityCard from '../components/VulnerabilityCard';
import ScoreGauge from '../components/ScoreGauge';

export default function ScannerPage() {
  const [targetUrl, setTargetUrl] = useState('');
  const [scanMode, setScanMode] = useState('basic');
  const [isAuthorized, setIsAuthorized] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [activeScan, setActiveScan] = useState(null);
  const [findings, setFindings] = useState([]);
  const [zapStatus, setZapStatus] = useState({ available: false, version: null });

  // Load ZAP status on mount
  useEffect(() => {
    api.getZapStatus()
      .then((res) => {
        if (res.data.success) {
          setZapStatus({ available: res.data.available, version: res.data.version });
        }
      })
      .catch((e) => console.debug('ZAP status check', e));

    return () => {
      realtimeScanner.cleanup();
    };
  }, []);

  const handleStartScan = async (e) => {
    e.preventDefault();
    if (!targetUrl.trim()) {
      setError('Please enter a target website URL.');
      return;
    }
    if (!isAuthorized) {
      setError('You must confirm that you have explicit authorization to assess this target.');
      return;
    }

    setError('');
    setLoading(true);
    setFindings([]);

    try {
      const resp = await api.startScan(targetUrl.trim(), scanMode, true);
      if (resp.data.success) {
        const initialScan = {
          id: resp.data.scan_id,
          target_url: resp.data.target_url,
          scan_mode: resp.data.scan_mode,
          scanner_engine: resp.data.scanner_engine,
          status: 'scanning',
          progress: 5,
          current_stage: 'Scan initiated. Preparing validator...',
          total_findings: 0
        };
        setActiveScan(initialScan);

        // Subscribe to real-time WebSocket / SSE / Polling progress stream
        realtimeScanner.subscribeScan(
          resp.data.scan_id,
          (updateData) => {
            setActiveScan((prev) => ({
              ...prev,
              progress: updateData.progress,
              current_stage: updateData.stage,
              status: updateData.status,
              total_findings: updateData.findings_count || prev?.total_findings || 0
            }));

            if (updateData.recent_finding) {
              setFindings((prev) => {
                const exists = prev.some((f) => f.name === updateData.recent_finding.name);
                return exists ? prev : [updateData.recent_finding, ...prev];
              });
            }
          },
          async (completedData) => {
            // Finished! Fetch full final results
            try {
              const resResults = await api.getScanResults(resp.data.scan_id);
              if (resResults.data.success) {
                setActiveScan(resResults.data.scan);
                setFindings(resResults.data.findings || []);
              }
            } catch (err) {
              console.error('Failed to load final scan findings', err);
            }
          },
          (err) => {
            console.warn('Real-time connection warning', err);
          }
        );
      } else {
        setError(resp.data.error || 'Failed to start scan.');
      }
    } catch (err) {
      setError(err.response?.data?.error || 'Validation error or target unreachable.');
    } finally {
      setLoading(false);
    }
  };

  const handleCancelScan = async () => {
    if (!activeScan) return;
    try {
      await api.cancelScan(activeScan.id);
      setActiveScan((prev) => ({
        ...prev,
        status: 'stopped',
        current_stage: 'Scan cancelled by user.'
      }));
      realtimeScanner.cleanup();
    } catch (e) {
      console.warn('Cancel error', e);
    }
  };

  return (
    <div className="space-y-8 max-w-6xl mx-auto">
      {/* Page Header */}
      <div>
        <div className="flex items-center gap-2">
          <span className="text-xs font-mono uppercase tracking-widest text-cyan-400 font-semibold">
            Automated Vulnerability Scanner
          </span>
        </div>
        <h2 className="text-2xl sm:text-3xl font-extrabold text-white mt-1">
          Website Security Scanner
        </h2>
        <p className="text-xs sm:text-sm text-slate-400 mt-1 max-w-2xl leading-relaxed">
          Execute real-time security assessments against authorized web domains. Evaluates security headers, SSL/TLS cryptography, cookie protections, sensitive information exposure, CSRF, and OWASP Top 10 vectors.
        </p>
      </div>

      {/* Target Launch Card */}
      <div className="p-6 sm:p-8 rounded-2xl bg-slate-900/80 border border-slate-800 backdrop-blur-md shadow-xl space-y-6">
        {error && (
          <div className="p-4 rounded-xl bg-rose-500/15 border border-rose-500/30 text-rose-300 text-xs sm:text-sm flex items-start gap-3">
            <AlertTriangle className="w-5 h-5 shrink-0 text-rose-400 mt-0.5" />
            <div>
              <strong className="block font-semibold">Validation or Security Guard Alert:</strong>
              <span>{error}</span>
            </div>
          </div>
        )}

        <form onSubmit={handleStartScan} className="space-y-6">
          {/* Target URL Input */}
          <div>
            <label className="block text-xs font-mono uppercase tracking-wider text-slate-300 mb-2">
              Authorized Website URL *
            </label>
            <div className="relative">
              <Globe className="w-5 h-5 text-slate-500 absolute left-4 top-3.5" />
              <input
                type="url"
                value={targetUrl}
                onChange={(e) => setTargetUrl(e.target.value)}
                placeholder="https://example.com or http://testphp.vulnweb.com"
                required
                className="w-full pl-12 pr-4 py-3 rounded-xl bg-slate-950 border border-slate-800 text-slate-100 text-sm font-mono focus:outline-none focus:border-cyan-500/60 focus:ring-1 focus:ring-cyan-500/30 transition-all placeholder:text-slate-600"
              />
            </div>
            <p className="text-[11px] text-slate-500 mt-1.5 font-mono">
              Strict SSRF defense blocks loopback, private RFC-1918 networks, and cloud metadata (169.254.169.254).
            </p>
          </div>

          {/* Mode Selector */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            {/* Basic Mode */}
            <div
              onClick={() => setScanMode('basic')}
              className={`p-4 rounded-xl border cursor-pointer transition-all ${
                scanMode === 'basic'
                  ? 'bg-cyan-950/20 border-cyan-500/60 shadow-sm shadow-cyan-500/10'
                  : 'bg-slate-950/40 border-slate-800 hover:border-slate-700'
              }`}
            >
              <div className="flex items-center justify-between mb-2">
                <span className="font-bold text-sm text-white flex items-center gap-2">
                  <Shield className="w-4 h-4 text-cyan-400" />
                  Basic Security Scan
                </span>
                <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-cyan-500/10 text-cyan-300">
                  Fast &bull; ~10-15s
                </span>
              </div>
              <p className="text-xs text-slate-400 leading-relaxed">
                Audits defensive HTTP headers (HSTS, CSP, XFO), cookie flags (HttpOnly, Secure, SameSite), SSL/TLS certificate cipher suites, and public information exposure.
              </p>
            </div>

            {/* Advanced Mode */}
            <div
              onClick={() => setScanMode('advanced')}
              className={`p-4 rounded-xl border cursor-pointer transition-all ${
                scanMode === 'advanced'
                  ? 'bg-cyan-950/20 border-cyan-500/60 shadow-sm shadow-cyan-500/10'
                  : 'bg-slate-950/40 border-slate-800 hover:border-slate-700'
              }`}
            >
              <div className="flex items-center justify-between mb-2">
                <span className="font-bold text-sm text-white flex items-center gap-2">
                  <Zap className="w-4 h-4 text-amber-400" />
                  Advanced Multi-Vector Scan
                </span>
                <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-amber-500/10 text-amber-300">
                  Full OWASP &bull; ~25-45s
                </span>
              </div>
              <p className="text-xs text-slate-400 leading-relaxed">
                Includes all Basic checks plus Anti-CSRF token audits, SQLi syntax heuristics, benign XSS canary reflection, and OWASP ZAP API daemon integration.
              </p>
              {zapStatus.available && (
                <div className="mt-2 text-[10px] text-emerald-400 font-mono flex items-center gap-1">
                  <CheckCircle2 className="w-3 h-3" />
                  <span>OWASP ZAP API Online (v{zapStatus.version})</span>
                </div>
              )}
            </div>
          </div>

          {/* Authorization Checkbox */}
          <div className="p-4 rounded-xl bg-slate-950/60 border border-slate-800">
            <label className="flex items-start gap-3 cursor-pointer">
              <input
                type="checkbox"
                checked={isAuthorized}
                onChange={(e) => setIsAuthorized(e.target.checked)}
                className="mt-0.5 w-4 h-4 rounded text-cyan-500 bg-slate-900 border-slate-700 focus:ring-0 focus:ring-offset-0"
              />
              <span className="text-xs text-slate-300 leading-relaxed select-none">
                I explicitly confirm and certify that I am the authorized owner or have documented legal permission from the authorized owner to perform vulnerability scanning on this target website.
              </span>
            </label>
          </div>

          {/* Submit Button */}
          <button
            type="submit"
            disabled={loading || (activeScan && (activeScan.status === 'scanning' || activeScan.status === 'pending'))}
            className="w-full py-3.5 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 text-slate-950 font-extrabold text-sm hover:brightness-110 shadow-lg shadow-cyan-500/25 flex items-center justify-center gap-2 transition-all disabled:opacity-50"
          >
            {loading ? (
              <>
                <Loader2 className="w-5 h-5 animate-spin" />
                <span>Initializing Scanner Engine...</span>
              </>
            ) : (
              <>
                <Radar className="w-5 h-5" />
                <span>START SECURITY SCAN</span>
              </>
            )}
          </button>
        </form>
      </div>

      {/* Real-time Stage Progress Tracker */}
      {activeScan && (
        <div className="space-y-6">
          <ScanProgressTracker
            scan={activeScan}
            onCancel={handleCancelScan}
          />

          {/* Scan Results Summary (When completed) */}
          {activeScan.status === 'completed' && (
            <div className="p-6 rounded-2xl bg-slate-900/80 border border-slate-800 backdrop-blur-md space-y-6">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-800">
                <div>
                  <span className="text-xs font-mono uppercase tracking-widest text-emerald-400 font-semibold flex items-center gap-1.5">
                    <CheckCircle2 className="w-4 h-4" />
                    Security Assessment Complete
                  </span>
                  <h3 className="text-xl font-bold text-white mt-1">
                    Overall Security Score: {activeScan.security_score}/100 (Grade {activeScan.security_grade})
                  </h3>
                </div>

                <div className="flex flex-wrap items-center gap-3">
                  <a
                    href={api.getPdfReportUrl(activeScan.id)}
                    target="_blank"
                    rel="noreferrer"
                    className="flex items-center gap-1.5 px-4 py-2 rounded-xl bg-cyan-500/15 border border-cyan-500/30 text-cyan-300 hover:bg-cyan-500/25 text-xs font-semibold transition-all"
                  >
                    <FileText className="w-4 h-4 text-cyan-400" />
                    <span>Download Audit PDF</span>
                  </a>

                  <Link
                    to={`/assistant?scan_id=${activeScan.id}`}
                    className="flex items-center gap-1.5 px-4 py-2 rounded-xl bg-slate-800 text-slate-200 hover:text-white hover:bg-slate-700 text-xs font-semibold transition-all"
                  >
                    <Bot className="w-4 h-4 text-cyan-400" />
                    <span>Ask WEBFORTIFY GPT</span>
                  </Link>
                </div>
              </div>

              {/* Score Gauge & Findings Breakdown */}
              <div className="grid grid-cols-1 md:grid-cols-3 gap-6 items-center">
                <ScoreGauge
                  score={activeScan.security_score}
                  grade={activeScan.security_grade}
                />

                <div className="md:col-span-2 grid grid-cols-2 sm:grid-cols-3 gap-3">
                  <div className="p-4 rounded-xl bg-slate-950 border border-rose-900/30">
                    <div className="text-xs font-mono text-rose-400">Critical</div>
                    <div className="text-2xl font-bold font-mono text-white mt-1">
                      {activeScan.critical_count}
                    </div>
                  </div>
                  <div className="p-4 rounded-xl bg-slate-950 border border-orange-900/30">
                    <div className="text-xs font-mono text-orange-400">High</div>
                    <div className="text-2xl font-bold font-mono text-white mt-1">
                      {activeScan.high_count}
                    </div>
                  </div>
                  <div className="p-4 rounded-xl bg-slate-950 border border-amber-900/30">
                    <div className="text-xs font-mono text-amber-400">Medium</div>
                    <div className="text-2xl font-bold font-mono text-white mt-1">
                      {activeScan.medium_count}
                    </div>
                  </div>
                  <div className="p-4 rounded-xl bg-slate-950 border border-emerald-900/30">
                    <div className="text-xs font-mono text-emerald-400">Low</div>
                    <div className="text-2xl font-bold font-mono text-white mt-1">
                      {activeScan.low_count}
                    </div>
                  </div>
                  <div className="p-4 rounded-xl bg-slate-950 border border-cyan-900/30">
                    <div className="text-xs font-mono text-cyan-400">Informational</div>
                    <div className="text-2xl font-bold font-mono text-white mt-1">
                      {activeScan.info_count}
                    </div>
                  </div>
                  <div className="p-4 rounded-xl bg-slate-950 border border-slate-800">
                    <div className="text-xs font-mono text-slate-400">Duration</div>
                    <div className="text-xl font-bold font-mono text-white mt-1">
                      {Number(activeScan.scan_duration || 0).toFixed(1)}s
                    </div>
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* Genuine Detected Findings Stream */}
          <div className="space-y-4">
            <h3 className="text-lg font-bold text-white tracking-wide flex items-center justify-between">
              <span>Discovered Vulnerabilities ({findings.length})</span>
              <span className="text-xs font-mono text-slate-400 font-normal">
                Evidence-backed findings
              </span>
            </h3>

            {findings.length > 0 ? (
              <div className="space-y-3">
                {findings.map((f, idx) => (
                  <VulnerabilityCard key={idx} finding={f} />
                ))}
              </div>
            ) : (
              <div className="p-8 rounded-xl bg-slate-900/50 border border-slate-800 text-center text-xs font-mono text-slate-500">
                {activeScan.status === 'scanning'
                  ? 'Analyzing web targets across security stages...'
                  : 'No vulnerabilities detected for this assessment.'}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
