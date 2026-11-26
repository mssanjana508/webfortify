import React from 'react';
import { Link } from 'react-router-dom';
import {
  Shield,
  Radar,
  Lock,
  Bot,
  Activity,
  FileCheck2,
  ArrowRight,
  CheckCircle2,
  Cpu
} from 'lucide-react';

export default function LandingPage() {
  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 selection:bg-cyan-500/30 selection:text-cyan-200 relative overflow-hidden">
      {/* Background Cyber Grid */}
      <div className="absolute inset-0 cyber-grid opacity-60 pointer-events-none" />

      {/* Subtle Cyan Glow Orbs */}
      <div className="absolute -top-40 -left-40 w-96 h-96 bg-cyan-500/10 rounded-full blur-3xl pointer-events-none" />
      <div className="absolute top-1/2 -right-40 w-96 h-96 bg-blue-500/10 rounded-full blur-3xl pointer-events-none" />

      {/* Navigation Bar */}
      <nav className="relative z-10 max-w-7xl mx-auto px-6 h-20 flex items-center justify-between border-b border-slate-800/60 backdrop-blur-md">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-xl bg-gradient-to-br from-cyan-400 to-blue-600 flex items-center justify-center text-slate-950 shadow-lg shadow-cyan-500/20">
            <Shield className="w-6 h-6 stroke-[2.2]" />
          </div>
          <div>
            <span className="font-extrabold text-lg tracking-wider text-white">
              WEBFORTIFY <span className="text-cyan-400">GPT</span>
            </span>
          </div>
        </div>

        <div className="flex items-center gap-4">
          <Link
            to="/login"
            className="text-sm font-semibold text-slate-300 hover:text-cyan-400 transition-colors px-3 py-1.5"
          >
            Sign In
          </Link>
          <Link
            to="/register"
            className="flex items-center gap-1.5 px-4 py-2 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 text-slate-950 font-bold text-sm hover:brightness-110 shadow-md shadow-cyan-500/20 transition-all"
          >
            <span>Get Started</span>
            <ArrowRight className="w-4 h-4" />
          </Link>
        </div>
      </nav>

      {/* Hero Section */}
      <section className="relative z-10 max-w-5xl mx-auto px-6 pt-20 pb-24 text-center">
        <div className="inline-flex items-center gap-2 px-3.5 py-1.5 rounded-full bg-cyan-950/40 border border-cyan-800/60 text-cyan-300 text-xs font-mono font-medium mb-8">
          <span className="w-2 h-2 rounded-full bg-cyan-400 animate-pulse" />
          <span>Real-Time Web Application Security Assessment Platform</span>
        </div>

        <h1 className="text-4xl sm:text-6xl lg:text-7xl font-extrabold text-white tracking-tight leading-tight">
          Detect Vulnerabilities. <br />
          <span className="bg-gradient-to-r from-cyan-400 via-sky-300 to-blue-500 bg-clip-text text-transparent">
            Secure Your Digital World.
          </span>
        </h1>

        <p className="mt-6 text-lg sm:text-xl text-slate-400 max-w-3xl mx-auto font-normal leading-relaxed">
          <strong>WEBFORTIFY</strong> is your intelligent partner in web application security testing.
          Perform real-time vulnerability scans, evaluate security postures with verifiable evidence, receive automated remediation code, and consult with the integrated <strong>WEBFORTIFY GPT</strong> assistant.
        </p>

        <div className="mt-10 flex flex-col sm:flex-row items-center justify-center gap-4">
          <Link
            to="/register"
            className="w-full sm:w-auto flex items-center justify-center gap-2 px-8 py-3.5 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 text-slate-950 font-bold text-base hover:brightness-110 shadow-lg shadow-cyan-500/25 transition-all"
          >
            <Radar className="w-5 h-5" />
            <span>Launch Security Console</span>
          </Link>

          <Link
            to="/login"
            className="w-full sm:w-auto flex items-center justify-center gap-2 px-8 py-3.5 rounded-xl bg-slate-900 border border-slate-700 hover:border-cyan-500/50 text-slate-200 hover:text-cyan-300 font-semibold text-base transition-all"
          >
            <span>Sign In to Account</span>
          </Link>
        </div>

        {/* Feature Pills */}
        <div className="mt-12 flex flex-wrap items-center justify-center gap-6 text-xs text-slate-400 font-mono">
          <div className="flex items-center gap-1.5">
            <CheckCircle2 className="w-4 h-4 text-emerald-400" />
            <span>Strict SSRF Defense Guard</span>
          </div>
          <div className="flex items-center gap-1.5">
            <CheckCircle2 className="w-4 h-4 text-cyan-400" />
            <span>OWASP Top 10 Surface Analysis</span>
          </div>
          <div className="flex items-center gap-1.5">
            <CheckCircle2 className="w-4 h-4 text-blue-400" />
            <span>Publication-Grade PDF Reports</span>
          </div>
          <div className="flex items-center gap-1.5">
            <CheckCircle2 className="w-4 h-4 text-purple-400" />
            <span>Integrated WEBFORTIFY GPT</span>
          </div>
        </div>
      </section>

      {/* Core Capability Cards */}
      <section className="relative z-10 max-w-7xl mx-auto px-6 pb-24">
        <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
          <div className="p-6 rounded-2xl bg-slate-900/60 border border-slate-800 hover:border-cyan-500/40 transition-all duration-300 backdrop-blur-md">
            <div className="w-12 h-12 rounded-xl bg-cyan-500/15 text-cyan-400 flex items-center justify-center mb-4">
              <Radar className="w-6 h-6" />
            </div>
            <h3 className="text-lg font-bold text-white mb-2">
              Multi-Vector Web Scanner
            </h3>
            <p className="text-sm text-slate-400 leading-relaxed">
              Assess HTTP security headers, SSL/TLS handshake configurations, cookie flags, information exposures, CSRF protections, parameter reflections, and OWASP ZAP integrations.
            </p>
          </div>

          <div className="p-6 rounded-2xl bg-slate-900/60 border border-slate-800 hover:border-blue-500/40 transition-all duration-300 backdrop-blur-md">
            <div className="w-12 h-12 rounded-xl bg-blue-500/15 text-blue-400 flex items-center justify-center mb-4">
              <Bot className="w-6 h-6" />
            </div>
            <h3 className="text-lg font-bold text-white mb-2">
              Integrated WEBFORTIFY GPT
            </h3>
            <p className="text-sm text-slate-400 leading-relaxed">
              Scan-aware AI cybersecurity assistant that interprets raw scanner telemetry, clarifies vulnerability risks, and provides copy-pasteable configuration fixes.
            </p>
          </div>

          <div className="p-6 rounded-2xl bg-slate-900/60 border border-slate-800 hover:border-purple-500/40 transition-all duration-300 backdrop-blur-md">
            <div className="w-12 h-12 rounded-xl bg-purple-500/15 text-purple-400 flex items-center justify-center mb-4">
              <Activity className="w-6 h-6" />
            </div>
            <h3 className="text-lg font-bold text-white mb-2">
              Security Monitoring & Drift
            </h3>
            <p className="text-sm text-slate-400 leading-relaxed">
              Track security score evolution across time, compare scan differentials to discover newly introduced versus resolved vulnerabilities, and configure automated audit schedules.
            </p>
          </div>
        </div>
      </section>

      {/* Footer */}
      <footer className="relative z-10 border-t border-slate-800/80 py-8 px-6 text-center text-xs text-slate-500 font-mono">
        <div>
          WEBFORTIFY &bull; Intelligent Web Application Security Testing Platform &bull; {new Date().getFullYear()}
        </div>
        <div className="mt-1 text-slate-600">
          Strict authorization and defensive security standards enforced.
        </div>
      </footer>
    </div>
  );
}
