"""
WEBFORTIFY - Celery & Redis Distributed Task Queue Configuration
Enables asynchronous vulnerability assessments and automated recurring scan schedules
across background worker nodes.
"""

import os

CELERY_BROKER_URL = os.environ.get("CELERY_BROKER_URL", "redis://localhost:6379/0")
CELERY_RESULT_BACKEND = os.environ.get("CELERY_RESULT_BACKEND", "redis://localhost:6379/1")

try:
    from celery import Celery
    celery_app = Celery(
        "webfortify",
        broker=CELERY_BROKER_URL,
        backend=CELERY_RESULT_BACKEND,
        include=["workers.tasks"]
    )

    celery_app.conf.update(
        task_serializer="json",
        accept_content=["json"],
        result_serializer="json",
        timezone="UTC",
        enable_utc=True,
        task_track_started=True,
        task_time_limit=900,  # 15 minutes max per scan
        worker_prefetch_multiplier=1,
        beat_schedule={
            "run-scheduled-security-audits": {
                "task": "workers.tasks.scheduled_monitor_task",
                "schedule": 60.0,  # Check every 60 seconds
            }
        }
    )
except ImportError:
    # Celery not installed; native threading scanner engine handles tasks directly
    celery_app = None
