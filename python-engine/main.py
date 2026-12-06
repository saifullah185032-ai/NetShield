"""
NetShield Python Security Engine - entry point.

Exposes a small, fixed REST contract to the C# host:
  GET  /health
  GET  /interfaces
  POST /jobs                 (submit a job of a known JobType with validated parameters)
  GET  /jobs/{job_id}         (status/progress)
  GET  /jobs/{job_id}/result  (structured JSON result)
  POST /jobs/{job_id}/cancel

No endpoint accepts a raw command string. Every job type maps to a specific,
reviewed Python function; parameters are validated before anything (e.g.
nmap) is invoked.

Security model: loopback only (run uvicorn with --host 127.0.0.1, the
default), a per-user random token shared via a file (see app/security.py),
and a Host-header check against DNS rebinding.
"""
from enum import Enum
from typing import Any

from fastapi import BackgroundTasks, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from app import jobs
from app.discovery.port_scanner import InvalidPortRangeError, run_port_scan, validate_port_range
from app.discovery.scanner import (TargetNotAuthorizedError, run_discovery, validate_exclusions, validate_intensity,
                                   validate_target_host, validate_target_range)
from app.security import host_header_allowed, load_or_create_token, tokens_match
from app.traffic.capture import TSharkNotFoundError, list_interfaces, run_traffic_capture

app = FastAPI(title="NetShield Python Engine")

_LOCAL_TOKEN = load_or_create_token()

class JobType(str, Enum):
    discovery = "Discovery"
    wifi_scan = "WifiScan"
    password_analysis = "PasswordAnalysis"
    vulnerability_check = "VulnerabilityCheck"
    traffic_summary = "TrafficSummary"
    port_scan = "PortScan"


class JobRequest(BaseModel):
    # The C# client serializes camelCase on the wire ("jobType"), matching
    # every other field name in this API (jobId, progressPercent, ...).
    model_config = ConfigDict(populate_by_name=True)

    job_type: JobType = Field(alias="jobType")
    parameters: dict[str, Any] = {}


@app.middleware("http")
async def _reject_foreign_hosts(request: Request, call_next):
    if not host_header_allowed(request.headers.get("host")):
        return JSONResponse(status_code=403, content={"detail": "Invalid Host header"})
    return await call_next(request)


def _require_auth(x_netshield_token: str | None):
    if not tokens_match(x_netshield_token, _LOCAL_TOKEN):
        raise HTTPException(status_code=401, detail="Invalid local token")


def _param(parameters: dict[str, Any], camel: str, snake: str):
    return parameters.get(camel) or parameters.get(snake)


# ---------------------------------------------------------------- job work factories

def _discovery_work(parameters: dict[str, Any]):
    target_range = _param(parameters, "targetRange", "target_range")
    if not target_range:
        raise ValueError("parameters.targetRange is required for a Discovery job")
    intensity = _param(parameters, "intensity", "intensity")
    exclude = _param(parameters, "exclude", "exclude")
    return lambda job: run_discovery(str(target_range), cancel_event=job["cancel"], intensity=intensity, exclude=exclude,
                                     on_progress=lambda pct, eta, detail: jobs.update_progress(job, pct, eta, detail))


def _port_scan_work(parameters: dict[str, Any]):
    target_ip = _param(parameters, "targetIp", "target_ip")
    port_range = _param(parameters, "portRange", "port_range") or "1-1000"
    if not target_ip:
        raise ValueError("parameters.targetIp is required for a PortScan job")
    return lambda job: run_port_scan(str(target_ip), str(port_range), cancel_event=job["cancel"],
                                     on_progress=lambda pct, eta, detail: jobs.update_progress(job, pct, eta, detail))


def _traffic_work(parameters: dict[str, Any]):
    interface_index = _param(parameters, "interfaceIndex", "interface_index")
    duration = int(_param(parameters, "durationSeconds", "duration_seconds") or 20)
    if not interface_index:
        raise ValueError("parameters.interfaceIndex is required for a TrafficSummary job")
    # TShark's own bounded duration (max 120s) is the stop mechanism here; a
    # cancel request takes effect once the capture window ends.
    return lambda job: run_traffic_capture(str(interface_index), duration)


def _validate_at_submit(job_type: JobType, parameters: dict[str, Any]) -> None:
    """Reject bad input immediately with a 400 instead of accepting a job that
    is certain to fail."""
    if job_type == JobType.discovery:
        target = _param(parameters, "targetRange", "target_range")
        if not target:
            raise ValueError("parameters.targetRange is required for a Discovery job")
        validate_target_range(str(target))
        validate_intensity(_param(parameters, "intensity", "intensity"))
        validate_exclusions(_param(parameters, "exclude", "exclude"))
    elif job_type == JobType.port_scan:
        target = _param(parameters, "targetIp", "target_ip")
        if not target:
            raise ValueError("parameters.targetIp is required for a PortScan job")
        validate_target_host(str(target))
        validate_port_range(str(_param(parameters, "portRange", "port_range") or "1-1000"))


_WORK_FACTORIES = {
    JobType.discovery: _discovery_work,
    JobType.traffic_summary: _traffic_work,
    JobType.port_scan: _port_scan_work,
}


# ----------------------------------------------------------------- endpoints

@app.get("/health")
def health():
    return {"status": "healthy"}


@app.get("/interfaces")
def interfaces(x_netshield_token: str | None = Header(default=None)):
    """Synchronous (not a job): listing interfaces is instant. The C# UI uses
    the identifiers TShark itself reports, since .NET adapter names don't
    reliably match Npcap device strings on Windows."""
    _require_auth(x_netshield_token)
    try:
        return {"interfaces": list_interfaces()}
    except TSharkNotFoundError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@app.post("/jobs")
def submit_job(req: JobRequest, background_tasks: BackgroundTasks,
               x_netshield_token: str | None = Header(default=None)):
    _require_auth(x_netshield_token)

    factory = _WORK_FACTORIES.get(req.job_type)
    if factory is None:
        raise HTTPException(
            status_code=501,
            detail=f"Job type '{req.job_type.value}' has no engine implementation yet (planned for a later phase).",
        )

    try:
        _validate_at_submit(req.job_type, req.parameters)
        work = factory(req.parameters)
    except (TargetNotAuthorizedError, InvalidPortRangeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    jobs.evict_old_jobs()
    job_id = jobs.create_job(req.job_type.value)
    background_tasks.add_task(jobs.execute, job_id, work)
    return {"jobId": job_id}


@app.get("/jobs/{job_id}")
def job_status(job_id: str, x_netshield_token: str | None = Header(default=None)):
    _require_auth(x_netshield_token)
    job = jobs.JOBS.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    return {
        "jobId": job_id,
        "status": job["status"],
        "progressPercent": job["progress"],
        "error": job.get("error"),
        "detail": job.get("detail") or None,
        "etaSeconds": job.get("eta_seconds"),
    }


@app.get("/jobs/{job_id}/result")
def job_result(job_id: str, x_netshield_token: str | None = Header(default=None)):
    _require_auth(x_netshield_token)
    job = jobs.JOBS.get(job_id)
    if not job or job["status"] != "completed":
        raise HTTPException(status_code=404, detail="Result not available")
    return job["result"]


@app.post("/jobs/{job_id}/cancel")
def cancel_job(job_id: str, x_netshield_token: str | None = Header(default=None)):
    _require_auth(x_netshield_token)
    job = jobs.JOBS.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    if job["status"] in ("pending", "running"):
        job["cancel"].set()
    return {"jobId": job_id, "status": "cancel_requested"}
