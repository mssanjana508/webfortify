"""
WEBFORTIFY - Background Automated Scan Scheduler
Executes recurring vulnerability assessments on registered monitoring targets
and generates security alert telemetry upon completion.
"""

import time
import threading
import logging
from typing import Optional
from database import (
    get_all_active_schedules,
    update_schedule_run,
    create_scan,
    create_alert
)
from scanner.validator import validate_target_url
from scanner.engine import active_scanner

logger = logging.getLogger("webfortify.scheduler")


class ScheduleManager:
    """Background daemon thread checking for due scheduled scans."""

    def __init__(self, check_interval_seconds: int = 60):
        self.check_interval = check_interval_seconds
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()

    def start(self):
        """Starts background scheduling daemon."""
        if self._thread and self._thread.is_alive():
            return

        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run_loop,
            daemon=True,
            name="ScheduleManagerDaemon"
        )
        self._thread.start()
        logger.info("WEBFORTIFY Security Scheduler Daemon started.")

    def stop(self):
        """Stops background scheduler."""
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3)
        logger.info("WEBFORTIFY Security Scheduler Daemon stopped.")

    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def _run_loop(self):
        while not self._stop_event.is_set():
            try:
                self._check_and_execute_due_schedules()
            except Exception as e:
                logger.error(f"Error in scheduler execution loop: {e}", exc_info=True)

            self._stop_event.wait(timeout=self.check_interval)

    def _check_and_execute_due_schedules(self):
        due_schedules = get_all_active_schedules()
        if not due_schedules:
            return

        logger.info(f"Found {len(due_schedules)} due automated scanning schedule(s).")
        for sched in due_schedules:
            sched_id = sched["id"]
            user_id = sched["user_id"]
            target_url = sched["target_url"]
            scan_mode = sched.get("scan_mode", "basic")
            frequency = sched.get("frequency", "weekly")

            # Update schedule run time
            update_schedule_run(sched_id, frequency)

            # Validate target URL syntax & SSRF
            is_valid, norm_url, err = validate_target_url(target_url, allow_private=False)
            if not is_valid:
                logger.warning(f"Scheduled target {target_url} failed security validation: {err}")
                create_alert(
                    user_id=user_id,
                    scan_id=None,
                    alert_type="Schedule Failure",
                    title=f"Scheduled Scan Skipped for {target_url}",
                    message=f"SSRF or validation error: {err}",
                    severity="High"
                )
                continue

            # Queue scan
            try:
                scan_id = create_scan(
                    target_url=norm_url,
                    scan_mode=scan_mode,
                    user_id=user_id,
                    scanner_engine="WEBFORTIFY Scheduled Monitor Engine"
                )
                active_scanner.start_scan_async(
                    scan_id=scan_id,
                    target_url=norm_url,
                    scan_mode=scan_mode,
                    user_id=user_id,
                    allow_private=False
                )
                create_alert(
                    user_id=user_id,
                    scan_id=scan_id,
                    alert_type="Scheduled Scan Started",
                    title=f"Scheduled Assessment Triggered for {norm_url}",
                    message=f"Recurring {frequency} {scan_mode} scan initiated under scan ID {scan_id}.",
                    severity="Info"
                )
                logger.info(f"Successfully launched scheduled scan {scan_id} for target {norm_url}")
            except Exception as ex:
                logger.error(f"Failed to trigger scheduled scan for {target_url}: {ex}")


# Singleton scheduler instance
scheduler_manager = ScheduleManager()
