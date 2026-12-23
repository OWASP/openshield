"""Record request metadata while an administrator has traffic capture turned on.

Only the method, path, status and duration are kept: never a query string,
header or body.
"""

import logging
import threading
import time

from flask import Flask, g, request

from api.models.finding import DatabaseManager
from api.models.workspace import WorkspaceStore

logger = logging.getLogger(__name__)
_CHECK_SECONDS = 15


def register_traffic(app: Flask) -> None:
    lock = threading.Lock()
    kept = {"until": 0.0, "on": False}

    def enabled() -> bool:
        with lock:
            if time.monotonic() < kept["until"]:
                return kept["on"]
            kept["until"] = time.monotonic() + _CHECK_SECONDS
        kept["on"] = WorkspaceStore(g.db).settings()["capture"]
        return kept["on"]

    @app.before_request
    def start_timer() -> None:
        g.traffic_started = time.perf_counter()

    @app.after_request
    def record(response):
        # A request that never opened the database, or has no verified caller, is not recorded.
        principal = getattr(g, "user", None)
        if principal is None or not isinstance(getattr(g, "db", None), DatabaseManager):
            return response
        try:
            if request.path.startswith("/api/") and enabled():
                duration = round((time.perf_counter() - g.traffic_started) * 1000)
                failed = response.status_code >= 400
                body = {"method": request.method, "path": request.path[:300], "code": response.status_code}
                body |= {"duration": duration, "status": "Failed" if failed else "Success"}
                WorkspaceStore(g.db).record("traffic", principal["sub"], body)
        except Exception:
            logger.warning("Traffic metadata was not recorded", exc_info=True)
        return response
