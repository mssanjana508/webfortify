"""
WEBFORTIFY - Celery Background Tasks
Implements distributed worker tasks for live scans and recurring schedule execution.
"""

import logging
from typing import Dict, Any, Optional

logger = logging.getLogger("webfortify.celery_tasks")

try:
    from workers.celery_app import celery_app
except ImportError:
    celery_app = None


def execute_scan_pipeline(scan_id: str, target_url: str, scan_mode: str, user_id: Optional[str], allow_private: bool = False):
    """Executes the complete multi-stage vulnerability scanning pipeline."""
    from scanner.engine import active_scanner
    return active_scanner._run_scan_pipeline(
        scan_id=scan_id,
        target_url=target_url,
        scan_mode=scan_mode,
        user_id=user_id,
        allow_private=allow_private
    )


if celery_app:
    @celery_app.task(bind=True, name="workers.tasks.run_scan_task")
    def run_scan_task(self, scan_id: str, target_url: str, scan_mode: str = "basic", user_id: Optional[str] = None, allow_private: bool = False):
        """Celery task for executing a website security scan."""
        logger.info(f"[Celery Worker] Starting scan task {scan_id} for target {target_url}")
        try:
            return execute_scan_pipeline(scan_id, target_url, scan_mode, user_id, allow_private)
        except Exception as e:
            logger.error(f"[Celery Worker] Scan task {scan_id} failed: {e}", exc_info=True)
            raise


    @celery_app.task(name="workers.tasks.scheduled_monitor_task")
    def scheduled_monitor_task():
        """Celery beat task executing due recurring security monitoring assessments."""
        from modules.scheduler import scheduler_manager
        logger.info("[Celery Beat] Checking due recurring schedules...")
        scheduler_manager._check_and_execute_due_schedules()
else:
    def run_scan_task(scan_id: str, target_url: str, scan_mode: str = "basic", user_id: Optional[str] = None, allow_private: bool = False):
        return execute_scan_pipeline(scan_id, target_url, scan_mode, user_id, allow_private)

    def scheduled_monitor_task():
        from modules.scheduler import scheduler_manager
        scheduler_manager._check_and_execute_due_schedules()
