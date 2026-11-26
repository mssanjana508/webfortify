/**
 * WEBFORTIFY - Frontend API Service Client
 * Connects React SPA components to Flask backend REST API endpoints.
 * Handles authentication, cookies, scan lifecycles, reports, AI chat, and security monitoring.
 */

import axios from 'axios';

const API_BASE = '/api';

const apiClient = axios.create({
  baseURL: API_BASE,
  withCredentials: true,
  headers: {
    'Content-Type': 'application/json',
  },
  timeout: 45000,
});

// Response interceptor for session expiration
apiClient.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response && error.response.status === 401) {
      // Unauthenticated, check if already on login/register/landing
      const publicPaths = ['/', '/login', '/register'];
      if (!publicPaths.includes(window.location.pathname)) {
        window.location.href = '/login?expired=1';
      }
    }
    return Promise.reject(error);
  }
);

export const api = {
  // Authentication
  login: (identifier, password) => apiClient.post('/auth/login', { identifier, password }),
  register: (userData) => apiClient.post('/auth/register', userData),
  logout: () => apiClient.post('/auth/logout'),

  // Dashboard & Metrics
  getStats: () => apiClient.get('/stats'),
  getAnalytics: () => apiClient.get('/analytics'),

  // Website Scanner Lifecycle
  startScan: (target_url, scan_mode = 'basic', is_authorized = true) =>
    apiClient.post('/scan/start', { target_url, scan_mode, is_authorized }),
  getScanStatus: (scanId) => apiClient.get(`/scan/${scanId}/status`),
  getScanResults: (scanId) => apiClient.get(`/scan/${scanId}/results`),
  cancelScan: (scanId) => apiClient.post(`/scan/${scanId}/cancel`),
  deleteScan: (scanId) => apiClient.delete(`/scan/${scanId}`),
  listScans: (limit = 50, offset = 0) => apiClient.get(`/scans?limit=${limit}&offset=${offset}`),

  // Vulnerability Findings
  listFindings: (filters = {}) => {
    const params = new URLSearchParams(filters).toString();
    return apiClient.get(`/findings?${params}`);
  },
  getFinding: (findingId) => apiClient.get(`/finding/${findingId}`),

  // Security Monitoring & Scan Comparison
  getMonitoringTargets: () => apiClient.get('/monitoring/targets'),
  compareScans: (scan1Id, scan2Id) => apiClient.get(`/monitoring/compare?scan1=${scan1Id}&scan2=${scan2Id}`),
  listSchedules: () => apiClient.get('/schedules'),
  createSchedule: (target_url, scan_mode, frequency) =>
    apiClient.post('/schedules', { target_url, scan_mode, frequency }),
  toggleSchedule: (scheduleId, is_active) =>
    apiClient.post(`/schedule/${scheduleId}/toggle`, { is_active }),
  deleteSchedule: (scheduleId) => apiClient.delete(`/schedule/${scheduleId}`),

  // Security Alerts
  listAlerts: (unreadOnly = false) => apiClient.get(`/alerts?unread=${unreadOnly}`),
  markAlertRead: (alertId) => apiClient.post(`/alert/${alertId}/read`),
  markAllAlertsRead: () => apiClient.post('/alerts/read-all'),

  // Integrated WEBFORTIFY GPT Assistant
  listConversations: () => apiClient.get('/assistant/conversations'),
  createConversation: (title, scan_id = null) =>
    apiClient.post('/assistant/conversations', { title, scan_id }),
  getConversation: (conversationId) => apiClient.get(`/assistant/conversation/${conversationId}`),
  deleteConversation: (conversationId) => apiClient.delete(`/assistant/conversation/${conversationId}`),
  sendChatMessage: (payload) => apiClient.post('/assistant/chat', payload),

  // Report Downloads & Exports
  getPdfReportUrl: (scanId) => `${API_BASE}/report/${scanId}/pdf`,
  getJsonReportUrl: (scanId) => `${API_BASE}/report/${scanId}/json`,
  getCsvReportUrl: (scanId) => `${API_BASE}/report/${scanId}/csv`,

  // OWASP ZAP & System
  getZapStatus: () => apiClient.get('/zap/status'),
  getSettings: () => apiClient.get('/settings'),
  updateSettings: (settings) => apiClient.post('/settings', settings),

  // Authorized Website Targets
  listTargets: () => apiClient.get('/targets'),
  createTarget: (target_url, authorization_contact) =>
    apiClient.post('/targets', { target_url, authorization_contact }),
  deleteTarget: (targetId) => apiClient.delete(`/target/${targetId}`),

  // Audit Logs
  listAuditLogs: (limit = 100) => apiClient.get(`/audit-logs?limit=${limit}`),
};

export default api;
