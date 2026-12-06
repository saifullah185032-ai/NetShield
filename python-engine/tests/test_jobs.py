import time

from app import jobs
from app.common.nmap_runner import JobCancelledError


def _new():
    return jobs.create_job("Discovery")


def test_successful_job_completes_with_result():
    job_id = _new()
    jobs.execute(job_id, lambda job: {"devices": []})
    job = jobs.JOBS[job_id]
    assert job["status"] == "completed" and job["progress"] == 100 and job["result"] == {"devices": []}
    assert job["finished"] is not None


def test_failure_is_recorded_not_raised():
    job_id = _new()
    jobs.execute(job_id, lambda job: 1 / 0)
    assert jobs.JOBS[job_id]["status"] == "failed" and "division" in jobs.JOBS[job_id]["error"]


def test_cancel_before_start_never_runs_the_work():
    job_id = _new()
    jobs.JOBS[job_id]["cancel"].set()
    ran = []
    jobs.execute(job_id, lambda job: ran.append(1))
    assert jobs.JOBS[job_id]["status"] == "cancelled" and not ran


def test_cancel_raised_by_the_work_is_cancelled_not_failed():
    job_id = _new()

    def work(job):
        raise JobCancelledError("Job cancelled")

    jobs.execute(job_id, work)
    assert jobs.JOBS[job_id]["status"] == "cancelled"


def test_cancel_requested_during_the_work_wins_over_its_result():
    job_id = _new()

    def work(job):
        job["cancel"].set()
        return {"devices": ["ignored"]}

    jobs.execute(job_id, work)
    assert jobs.JOBS[job_id]["status"] == "cancelled" and jobs.JOBS[job_id]["result"] is None


def test_finished_jobs_are_evicted_after_the_ttl_but_running_ones_are_kept():
    old, running = _new(), _new()
    jobs.execute(old, lambda job: 1)
    jobs.JOBS[old]["finished"] -= jobs.JOB_TTL_SECONDS + 5
    jobs.evict_old_jobs()
    assert old not in jobs.JOBS and running in jobs.JOBS


def test_registry_is_capped():
    for _ in range(jobs.MAX_RETAINED_JOBS + 20):
        job_id = _new()
        jobs.execute(job_id, lambda job: 1)
        time.sleep(0.0005)
    jobs.evict_old_jobs()
    assert len(jobs.JOBS) <= jobs.MAX_RETAINED_JOBS
