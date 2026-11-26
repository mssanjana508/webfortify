import React from 'react';
import { NavLink, useNavigate } from 'react-router-dom';
import {
  LayoutDashboard,
  Radar,
  ShieldAlert,
  Activity,
  Bot,
  History,
  FileText,
  UserCheck,
  LogOut,
  Shield,
  Radio
} from 'lucide-react';
import api from '../services/api';

export default function Sidebar({ unreadAlerts = 0, isMobileOpen, closeMobile }) {
  const navigate = useNavigate();

  const handleLogout = async () => {
    try {
      await api.logout();
    } catch (e) {
      console.warn('Logout error', e);
    }
    navigate('/login');
  };

  const navItems = [
    { name: 'Dashboard', path: '/dashboard', icon: LayoutDashboard },
    { name: 'Website Scanner', path: '/scan', icon: Radar },
    { name: 'Vulnerability Analysis', path: '/vulnerabilities', icon: ShieldAlert },
    { name: 'Security Monitoring', path: '/monitoring', icon: Activity, badge: unreadAlerts > 0 ? unreadAlerts : null, badgeColor: 'bg-red-500' },
    { name: 'WEBFORTIFY GPT', path: '/assistant', icon: Bot, badge: 'AI', badgeColor: 'bg-cyan-500' },
    { name: 'Scan History', path: '/history', icon: History },
    { name: 'Reports', path: '/reports', icon: FileText },
    { name: 'Profile', path: '/profile', icon: UserCheck },
  ];

  return (
    <>
      {/* Mobile Backdrop */}
      {isMobileOpen && (
        <div
          className="fixed inset-0 bg-black/60 z-40 lg:hidden backdrop-blur-sm"
          onClick={closeMobile}
        />
      )}

      <aside
        className={`fixed top-0 bottom-0 left-0 z-50 w-64 bg-slate-950/95 border-r border-slate-800/80 flex flex-col transition-transform duration-300 ease-in-out lg:translate-x-0 ${
          isMobileOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        {/* Brand Header */}
        <div className="p-5 border-b border-slate-800/80 flex items-center gap-3">
          <div className="w-10 h-10 rounded-xl bg-gradient-to-br from-cyan-400 to-blue-600 flex items-center justify-center shadow-lg shadow-cyan-500/20 text-slate-950">
            <Shield className="w-6 h-6 stroke-[2.2]" />
          </div>
          <div>
            <h1 className="font-extrabold text-base tracking-wider text-white">
              WEBFORTIFY <span className="text-cyan-400">GPT</span>
            </h1>
            <p className="text-[10px] font-mono tracking-widest text-slate-400 uppercase">
              Intelligent Web Security
            </p>
          </div>
        </div>

        {/* 9-Item Core Navigation Menu */}
        <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto">
          {navItems.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.path}
                to={item.path}
                onClick={closeMobile}
                className={({ isActive }) =>
                  `flex items-center gap-3 px-3.5 py-2.5 rounded-lg text-sm font-medium transition-all duration-200 group ${
                    isActive
                      ? 'bg-cyan-500/10 text-cyan-400 border border-cyan-500/30 shadow-sm shadow-cyan-500/10'
                      : 'text-slate-400 hover:text-slate-100 hover:bg-slate-900/60'
                  }`
                }
              >
                <Icon className="w-4 h-4 transition-transform group-hover:scale-110" />
                <span className="flex-1">{item.name}</span>
                {item.badge && (
                  <span
                    className={`text-[10px] font-bold px-2 py-0.5 rounded-full text-slate-950 ${item.badgeColor}`}
                  >
                    {item.badge}
                  </span>
                )}
              </NavLink>
            );
          })}
        </nav>

        {/* Status Pill & Logout Footer */}
        <div className="p-4 border-t border-slate-800/80 space-y-3">
          <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-2.5 text-xs text-slate-400 space-y-1 font-mono">
            <div className="flex items-center gap-2 text-cyan-400 font-semibold">
              <span className="w-2 h-2 rounded-full bg-cyan-400 animate-ping" />
              <span>SSRF Guard: Strict Enforced</span>
            </div>
            <div className="text-[10px] text-slate-500">
              OWASP Top 10 &bull; ZAP API Ready
            </div>
          </div>

          <button
            onClick={handleLogout}
            className="w-full flex items-center gap-3 px-3.5 py-2 rounded-lg text-sm font-medium text-slate-400 hover:text-rose-400 hover:bg-rose-500/10 transition-colors"
          >
            <LogOut className="w-4 h-4" />
            <span>Logout</span>
          </button>
        </div>
      </aside>
    </>
  );
}
