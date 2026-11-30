"""Bearer-authenticated API for one explicitly paired local installation."""

import re

from fastapi import APIRouter, Depends, Query, Request, Response

from .monitor_models import MonitorJobRequest, MonitorSettings, MonitorSetupRequest
from .monitor_store import StoreUnavailable
from .monitoring import MonitorService, _error


def create_monitor_router(service: MonitorService) -> APIRouter:
    router = APIRouter(prefix="/v2/monitor", tags=["monitor"])

    def authorize(request: Request) -> None:
        service.authenticate(request.headers.get("authorization"), request.headers.get("origin"))

    def storage_call(function, *args):
        try:
            return function(*args)
        except StoreUnavailable as exc:
            raise _error(503, "MONITOR_UNAVAILABLE") from exc

    @router.get("/status")
    async def status(request: Request):
        authorization = request.headers.get("authorization")
        if authorization is None:
            # Validate browser origin even on this intentionally non-sensitive
            # readiness endpoint, but never reveal settings, sites or history.
            if request.headers.get("origin") is not None:
                try:
                    service.authenticate(None, request.headers.get("origin"))
                except Exception as exc:
                    if getattr(exc, "status_code", None) == 403:
                        raise
            return service.readiness()
        authorize(request)
        return storage_call(service.status)

    @router.post("/setup")
    async def setup(payload: MonitorSetupRequest, request: Request):
        origin = request.headers.get("origin")
        if origin is not None and (
            re.fullmatch(r"chrome-extension://[a-p]{32}", origin) is None
            or (service._extension and origin != f"chrome-extension://{service._extension}")
        ):
            raise _error(403, "ORIGIN_DENIED")
        await service.configure_token(payload.token)
        return {
            "ok": True,
            "configured": service.configured,
            "available": service.available,
            "message": "Token configured successfully in local service."
        }

    @router.get("/jobs", dependencies=[Depends(authorize)])
    async def history(before: str | None = Query(default=None, max_length=128), limit: int = Query(default=50, ge=1, le=50)):
        return storage_call(service.history, before, limit)

    @router.get("/jobs/{job_id}", dependencies=[Depends(authorize)])
    async def get_job(job_id: str):
        return storage_call(service.get_job, job_id)

    @router.post("/jobs", dependencies=[Depends(authorize)])
    async def submit(payload: MonitorJobRequest, response: Response):
        try:
            result = await service.submit(payload)
        except StoreUnavailable as exc:
            raise _error(503, "MONITOR_UNAVAILABLE") from exc
        response.status_code = 202 if result["job"]["state"] in {"queued", "running"} else 200
        return result

    @router.post("/settings", dependencies=[Depends(authorize)])
    async def settings(payload: MonitorSettings):
        return storage_call(service.settings, payload)

    @router.post("/jobs/{job_id}/cancel", dependencies=[Depends(authorize)])
    async def cancel(job_id: str):
        return storage_call(service.cancel, job_id)

    @router.post("/check-now", dependencies=[Depends(authorize)])
    async def check_now(response: Response):
        try:
            result = await service.check_now()
        except StoreUnavailable as exc:
            raise _error(503, "MONITOR_UNAVAILABLE") from exc
        response.status_code = 202
        return result

    return router
