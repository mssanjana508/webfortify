/**
 * WEBFORTIFY - Real-time Progress Streaming Service
 * Connects to Flask-SocketIO WebSockets or Server-Sent Events (SSE) /api/scan/:id/stream
 * for streaming real-time stage progress updates and findings.
 */

import { io } from 'socket.io-client';

class RealtimeScannerService {
  constructor() {
    this.socket = null;
    this.sseSource = null;
    this.pollingInterval = null;
    this.listeners = new Set();
  }

  /**
   * Subscribes to real-time updates for a running scan.
   * Uses WebSockets / SSE / Polling cascade.
   */
  subscribeScan(scanId, onUpdate, onComplete, onError) {
    this.cleanup();

    // 1. Try Server-Sent Events (SSE) which has native browser support
    if (typeof EventSource !== 'undefined') {
      try {
        const url = `/api/scan/${scanId}/stream`;
        this.sseSource = new EventSource(url, { withCredentials: true });

        this.sseSource.onmessage = (event) => {
          try {
            const data = JSON.parse(event.data);
            if (data.scan_id === scanId) {
              onUpdate(data);
              if (data.status === 'completed' || data.status === 'failed' || data.status === 'stopped' || data.progress >= 100) {
                if (onComplete) onComplete(data);
                this.cleanup();
              }
            }
          } catch (e) {
            console.debug('SSE parse message:', event.data);
          }
        };

        this.sseSource.onerror = (err) => {
          console.warn('SSE stream interrupted, transitioning to live polling fallback.', err);
          this.cleanup();
          this._startPollingFallback(scanId, onUpdate, onComplete, onError);
        };

        return () => this.cleanup();
      } catch (e) {
        console.warn('SSE initialization failed, using polling fallback.', e);
      }
    }

    // 2. High-Frequency Stage Polling Fallback (every 1000ms)
    this._startPollingFallback(scanId, onUpdate, onComplete, onError);
    return () => this.cleanup();
  }

  _startPollingFallback(scanId, onUpdate, onComplete, onError) {
    if (this.pollingInterval) clearInterval(this.pollingInterval);

    const checkStatus = async () => {
      try {
        const resp = await fetch(`/api/scan/${scanId}/status`, { credentials: 'include' });
        if (resp.ok) {
          const body = await resp.json();
          if (body.success && body.scan) {
            const scan = body.scan;
            onUpdate({
              scan_id: scan.id,
              progress: scan.progress,
              stage: scan.current_stage,
              status: scan.status,
              findings_count: body.findings_count || scan.total_findings,
              recent_findings: body.recent_findings || []
            });

            if (['completed', 'failed', 'stopped'].includes(scan.status) || scan.progress >= 100) {
              if (onComplete) onComplete(scan);
              this.cleanup();
            }
          }
        }
      } catch (err) {
        if (onError) onError(err);
      }
    };

    // Immediate first check
    checkStatus();
    this.pollingInterval = setInterval(checkStatus, 1000);
  }

  cleanup() {
    if (this.sseSource) {
      this.sseSource.close();
      this.sseSource = null;
    }
    if (this.pollingInterval) {
      clearInterval(this.pollingInterval);
      this.pollingInterval = null;
    }
    if (this.socket) {
      this.socket.disconnect();
      this.socket = null;
    }
  }
}

export const realtimeScanner = new RealtimeScannerService();
export default realtimeScanner;
