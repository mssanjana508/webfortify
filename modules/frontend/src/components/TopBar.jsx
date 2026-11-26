import React from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { Menu, Radar, Bot, Bell, Shield, User } from 'lucide-react';

export default function TopBar({ title, onOpenMobile, unreadAlerts = 0, currentUser }) {
  const navigate = useNavigate();

  return (
    <header className="sticky top-0 z-30 h-16 bg-slate-950/80 backdrop-blur-md border-b border-slate-800/80 px-4 lg:px-8 flex items-center justify-between">
      {/* Title & Mobile Toggle */}
      <div className="flex items-center gap-3">
        <button
          onClick={onOpenMobile}
          className="p-2 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 lg:hidden"
        >
          <Menu className="w-5 h-5" />
        </button>

        <div className="flex items-center gap-2">
          <Shield className="w-5 h-5 text-cyan-400 hidden sm:block" />
          <h2 className="text-base font-semibold text-white tracking-wide">
            {title || 'WEBFORTIFY Security Console'}
          </h2>
        </div>
      </div>

      {/* Action Buttons & Profile */}
      <div className="flex items-center gap-2.5 sm:gap-4">
        {/* Quick Scan CTA */}
        <Link
          to="/scan"
          className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 text-slate-950 font-semibold text-xs sm:text-sm hover:brightness-110 shadow-sm shadow-cyan-500/20 transition-all"
        >
          <Radar className="w-4 h-4" />
          <span className="hidden sm:inline">Quick Scan</span>
        </Link>

        {/* Ask GPT CTA */}
        <Link
          to="/assistant"
          className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700/80 text-cyan-400 font-medium text-xs sm:text-sm hover:border-cyan-500/50 hover:bg-cyan-500/10 transition-all"
        >
          <Bot className="w-4 h-4" />
          <span className="hidden sm:inline">Ask GPT</span>
        </Link>

        {/* Notifications */}
        <Link
          to="/monitoring"
          className="relative p-2 rounded-lg text-slate-400 hover:text-white hover:bg-slate-900 transition-colors"
          title="Security Alerts"
        >
          <Bell className="w-4 h-4" />
          {unreadAlerts > 0 && (
            <span className="absolute top-1.5 right-1.5 w-2 h-2 rounded-full bg-rose-500 ring-2 ring-slate-950" />
          )}
        </Link>

        {/* User Profile Pill */}
        {currentUser && (
          <Link
            to="/profile"
            className="flex items-center gap-2 pl-2 pr-3 py-1 rounded-full bg-slate-900 border border-slate-800 hover:border-slate-700 transition-colors"
          >
            <div className="w-7 h-7 rounded-full bg-cyan-500/20 border border-cyan-500/40 text-cyan-300 flex items-center justify-center font-bold text-xs uppercase">
              {currentUser.username ? currentUser.username[0] : 'U'}
            </div>
            <div className="hidden md:block text-left">
              <div className="text-xs font-medium text-slate-200 leading-tight">
                {currentUser.full_name || currentUser.username}
              </div>
              <div className="text-[10px] text-slate-400 font-mono capitalize">
                {currentUser.role?.replace('_', ' ')}
              </div>
            </div>
          </Link>
        )}
      </div>
    </header>
  );
}
