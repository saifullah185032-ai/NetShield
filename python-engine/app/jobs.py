"""
In-memory job registry and runner (kept free of FastAPI so it is unit-testable).

Progress is 5% when started and 100% when done. Between those, jobs that run Nmap
report Nmap's own "About N% done; ETC" lines (see app/common/nmap_runner.py): the
figure is Nmap's, never an estimate made here. Other jobs stay coarse.
"""
import threading
import time
import uuid
from typing import Any, Callable

from app.common.nmap_runner import JobCancelledError

JOBS: dict[str, dict[str, Any]] = {}
_LOCK = threading.Lock()

# Finished jobs are kept briefly so the C# host can fetch results, then evicted
# (the previous version kept every job, and its full result, forever).
JOB_TTL_SECONDS = 60 * 60
MAX_RETAINED_JOBS = 200


def create_job(job_type: str) -> str:
    job_id = str(uuid.uuid4())
    with _LOCK:
        JOBS[job_id] = {
            "status": "pending",
            "progress": 0,
            "detail": "",
            "eta_seconds": None,
            "job_type": job_type,
            "result": None,
            "error": None,
            "cancel": threading.Event(),
            "finished": None,
        }
    return job_id


def update_progress(job: dict, percent: float | None, eta_seconds: int | None, detail: str | None) -> None:
    """Records REAL progress reported by the tool (never an invented figure). 5 and 99 keep 'started' and 'done' distinct from 'in progress'."""
    if percent is not None:
        job["progress"] = max(5, min(99, int(percent)))
        job["eta_seconds"] = eta_seconds
    if detail:
        job["detail"] = detail


def evict_old_jobs(now: float | None = None) -> None:
    now = time.time() if now is None else now
    with _LOCK:
        for job_id in [j for j, v in JOBS.items() if v["finished"] is not None and now - v["finished"] > JOB_TTL_SECONDS]:
            del JOBS[job_id]
        excess = len(JOBS) - MAX_RETAINED_JOBS
        if excess > 0:
            oldest_finished = sorted(((j, v["finished"]) for j, v in JOBS.items() if v["finished"] is not None),
                                     key=lambda item: item[1])
            for job_id, _ in oldest_finished[:excess]:
                del JOBS[job_id]


def execute(job_id: str, work: Callable[[dict], Any]) -> None:
    """Runs one job to completion and records its outcome; never raises."""
    job = JOBS[job_id]
    cancel: threading.Event = job["cancel"]
    try:
        if cancel.is_set():
            raise JobCancelledError("Job cancelled")
        job["status"] = "running"
        job["progress"] = 5
        result = work(job)
        if cancel.is_set():
            raise JobCancelledError("Job cancelled")
        job["result"] = result
        job["progress"] = 100
        job["status"] = "completed"
    except JobCancelledError:
        job["status"] = "cancelled"
        job["error"] = "Job cancelled"
    except Exception as exc:  # noqa: BLE001 - a failing job must surface to C#, never crash the engine
        job["status"] = "cancelled" if cancel.is_set() else "failed"
        job["error"] = str(exc)
    finally:
        job["finished"] = time.time()
