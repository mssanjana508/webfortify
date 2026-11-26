import React, { useState, useEffect } from 'react';
import {
  User,
  Lock,
  Building,
  Key,
  Shield,
  CheckCircle2,
  AlertCircle,
  Clock,
  Save,
  Loader2
} from 'lucide-react';
import api from '../services/api';

export default function ProfilePage({ currentUser, onProfileUpdated }) {
  const [fullName, setFullName] = useState(currentUser?.full_name || '');
  const [company, setCompany] = useState(currentUser?.company || '');
  const [openaiKey, setOpenaiKey] = useState('');
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');

  const [auditLogs, setAuditLogs] = useState([]);
  const [statusMsg, setStatusMsg] = useState({ text: '', type: '' });
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    api.listAuditLogs(20)
      .then((res) => {
        if (res.data.success) {
          setAuditLogs(res.data.audit_logs || []);
        }
      })
      .catch((e) => console.debug('Audit log error', e));
  }, []);

  const handleUpdateProfile = async (e) => {
    e.preventDefault();
    setLoading(true);
    setStatusMsg({ text: '', type: '' });

    try {
      // In WEBFORTIFY, settings and profile keys are updated securely
      if (openaiKey.trim()) {
        await api.updateSettings({ custom_openai_api_key: openaiKey.trim() });
      }
      setStatusMsg({ text: 'Profile configuration updated successfully.', type: 'success' });
      setOpenaiKey('');
    } catch (err) {
      setStatusMsg({
        text: err.response?.data?.error || 'Failed to update profile settings.',
        type: 'error'
      });
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-8 max-w-4xl mx-auto">
      {/* Title */}
      <div>
        <div className="flex items-center gap-2">
          <span className="text-xs font-mono uppercase tracking-widest text-cyan-400 font-semibold">
            Account Management & Security Controls
          </span>
        </div>
        <h2 className="text-2xl sm:text-3xl font-extrabold text-white mt-1">
          Analyst Profile & Credentials
        </h2>
        <p className="text-xs text-slate-400 mt-1">
          Manage your security officer profile, configure custom OpenAI API integration, and audit session compliance.
        </p>
      </div>

      {statusMsg.text && (
        <div
          className={`p-4 rounded-xl border text-xs sm:text-sm flex items-center gap-2 ${
            statusMsg.type === 'success'
              ? 'bg-emerald-500/15 border-emerald-500/30 text-emerald-300'
              : 'bg-rose-500/15 border-rose-500/30 text-rose-300'
          }`}
        >
          {statusMsg.type === 'success' ? (
            <CheckCircle2 className="w-4 h-4 shrink-0 text-emerald-400" />
          ) : (
            <AlertCircle className="w-4 h-4 shrink-0 text-rose-400" />
          )}
          <span>{statusMsg.text}</span>
        </div>
      )}

      {/* Account Info Card */}
      <div className="p-6 rounded-2xl bg-slate-900/80 border border-slate-800 backdrop-blur-md space-y-6">
        <div className="flex items-center gap-4 pb-4 border-b border-slate-800">
          <div className="w-16 h-16 rounded-2xl bg-cyan-500/20 border border-cyan-500/40 text-cyan-400 flex items-center justify-center font-bold text-2xl uppercase">
            {currentUser?.username ? currentUser.username[0] : 'U'}
          </div>
          <div>
            <h3 className="text-lg font-bold text-white">
              {currentUser?.full_name || currentUser?.username}
            </h3>
            <div className="flex items-center gap-2 text-xs font-mono text-slate-400 mt-0.5">
              <span>{currentUser?.email}</span>
              <span>&bull;</span>
              <span className="capitalize text-cyan-400">{currentUser?.role?.replace('_', ' ')}</span>
            </div>
          </div>
        </div>

        <form onSubmit={handleUpdateProfile} className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-mono uppercase text-slate-300 mb-1.5">
                Full Name
              </label>
              <input
                type="text"
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                className="w-full px-3 py-2 rounded-xl bg-slate-950 border border-slate-800 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500/60"
              />
            </div>

            <div>
              <label className="block text-xs font-mono uppercase text-slate-300 mb-1.5">
                Organization / Company
              </label>
              <input
                type="text"
                value={company}
                onChange={(e) => setCompany(e.target.value)}
                className="w-full px-3 py-2 rounded-xl bg-slate-950 border border-slate-800 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500/60"
              />
            </div>
          </div>

          {/* OpenAI API Key */}
          <div className="pt-2">
            <label className="block text-xs font-mono uppercase text-slate-300 mb-1.5 flex items-center gap-1.5">
              <Key className="w-3.5 h-3.5 text-cyan-400" />
              <span>Custom OpenAI API Key (Optional)</span>
            </label>
            <input
              type="password"
              value={openaiKey}
              onChange={(e) => setOpenaiKey(e.target.value)}
              placeholder="sk-••••••••••••••••••••••••••••••••"
              className="w-full px-3 py-2 rounded-xl bg-slate-950 border border-slate-800 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500/60"
            />
            <p className="text-[11px] text-slate-500 font-mono mt-1">
              Stored securely on the backend server; never exposed to frontend code. Leave blank to use system default or built-in offline knowledge engine.
            </p>
          </div>

          <button
            type="submit"
            disabled={loading}
            className="flex items-center gap-2 px-5 py-2.5 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 text-slate-950 font-bold text-xs hover:brightness-110 shadow-sm transition-all disabled:opacity-50"
          >
            {loading ? <Loader2 className="w-4 h-4 animate-spin" /> : <Save className="w-4 h-4" />}
            <span>Save Settings</span>
          </button>
        </form>
      </div>

      {/* Security Audit Compliance Log */}
      <div className="p-6 rounded-2xl bg-slate-900/80 border border-slate-800 backdrop-blur-md space-y-4">
        <h3 className="text-base font-bold text-white tracking-wide flex items-center gap-2">
          <Clock className="w-4 h-4 text-cyan-400" />
          <span>Security Audit Trail & Compliance Log</span>
        </h3>

        {auditLogs.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead className="bg-slate-950 text-slate-400 uppercase tracking-wider border-b border-slate-800">
                <tr>
                  <th className="py-2.5 px-3">Timestamp</th>
                  <th className="py-2.5 px-3">Action</th>
                  <th className="py-2.5 px-3">Resource</th>
                  <th className="py-2.5 px-3">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {auditLogs.map((log) => (
                  <tr key={log.id} className="hover:bg-slate-800/30">
                    <td className="py-2.5 px-3 text-slate-400">
                      {log.created_at ? log.created_at.slice(0, 19).replace('T', ' ') : ''}
                    </td>
                    <td className="py-2.5 px-3 font-semibold text-cyan-400">{log.action}</td>
                    <td className="py-2.5 px-3 text-slate-300">{log.resource}</td>
                    <td className="py-2.5 px-3 text-slate-400">{log.details}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="py-6 text-center text-xs font-mono text-slate-500">
            No audit events logged yet.
          </div>
        )}
      </div>
    </div>
  );
}
