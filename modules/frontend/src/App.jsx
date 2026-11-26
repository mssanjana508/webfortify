import React, { useState, useEffect } from 'react';
import { Routes, Route, Navigate, useLocation } from 'react-router-dom';
import Sidebar from './components/Sidebar';
import TopBar from './components/TopBar';

import LandingPage from './pages/LandingPage';
import LoginPage from './pages/LoginPage';
import RegisterPage from './pages/RegisterPage';
import DashboardPage from './pages/DashboardPage';
import ScannerPage from './pages/ScannerPage';
import VulnerabilitiesPage from './pages/VulnerabilitiesPage';
import MonitoringPage from './pages/MonitoringPage';
import AssistantPage from './pages/AssistantPage';
import HistoryPage from './pages/HistoryPage';
import ReportsPage from './pages/ReportsPage';
import ProfilePage from './pages/ProfilePage';

import api from './services/api';

export default function App() {
  const [currentUser, setCurrentUser] = useState(null);
  const [unreadAlerts, setUnreadAlerts] = useState(0);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [loadingUser, setLoadingUser] = useState(true);

  const location = useLocation();

  const checkAuth = async () => {
    try {
      const resp = await api.getStats();
      if (resp.data.success) {
        // User session is active
        setCurrentUser({
          username: 'Analyst',
          role: 'security_analyst',
        });
      }
    } catch (e) {
      setCurrentUser(null);
    } finally {
      setLoadingUser(false);
    }
  };

  useEffect(() => {
    checkAuth();
  }, [location.pathname]);

  // Load unread alerts count
  useEffect(() => {
    api.listAlerts(true)
      .then((res) => {
        if (res.data.success) {
          setUnreadAlerts(res.data.alerts?.length || 0);
        }
      })
      .catch((e) => console.debug('Alerts fetch', e));
  }, [location.pathname]);

  const publicRoutes = ['/', '/login', '/register'];
  const isPublicRoute = publicRoutes.includes(location.pathname);

  const getPageTitle = (pathname) => {
    switch (pathname) {
      case '/dashboard':
        return 'Operational Security Dashboard';
      case '/scan':
        return 'Website Security Scanner';
      case '/vulnerabilities':
        return 'Vulnerability Assessment & Telemetry';
      case '/monitoring':
        return 'Security Monitoring & Assessment History';
      case '/assistant':
        return 'Integrated WEBFORTIFY GPT Assistant';
      case '/history':
        return 'Security Scan History & Audit Logs';
      case '/reports':
        return 'Audit-Grade PDF Security Reports';
      case '/profile':
        return 'User Account & Security Controls';
      default:
        return 'WEBFORTIFY Security Console';
    }
  };

  if (isPublicRoute) {
    return (
      <Routes>
        <Route path="/" element={<LandingPage />} />
        <Route path="/login" element={<LoginPage onLoginSuccess={setCurrentUser} />} />
        <Route path="/register" element={<RegisterPage onLoginSuccess={setCurrentUser} />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    );
  }

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col selection:bg-cyan-500/30 selection:text-cyan-200">
      {/* 9-Item Navigation Sidebar */}
      <Sidebar
        unreadAlerts={unreadAlerts}
        isMobileOpen={mobileMenuOpen}
        closeMobile={() => setMobileMenuOpen(false)}
      />

      {/* Main Content Area */}
      <div className="flex-1 lg:pl-64 flex flex-col min-h-screen">
        <TopBar
          title={getPageTitle(location.pathname)}
          onOpenMobile={() => setMobileMenuOpen(true)}
          unreadAlerts={unreadAlerts}
          currentUser={currentUser}
        />

        <main className="flex-1 p-4 sm:p-6 lg:p-8 overflow-y-auto">
          <Routes>
            <Route path="/dashboard" element={<DashboardPage />} />
            <Route path="/scan" element={<ScannerPage />} />
            <Route path="/vulnerabilities" element={<VulnerabilitiesPage />} />
            <Route path="/monitoring" element={<MonitoringPage />} />
            <Route path="/assistant" element={<AssistantPage />} />
            <Route path="/history" element={<HistoryPage />} />
            <Route path="/reports" element={<ReportsPage />} />
            <Route
              path="/profile"
              element={
                <ProfilePage
                  currentUser={currentUser}
                  onProfileUpdated={checkAuth}
                />
              }
            />
            <Route path="*" element={<Navigate to="/dashboard" replace />} />
          </Routes>
        </main>
      </div>
    </div>
  );
}
