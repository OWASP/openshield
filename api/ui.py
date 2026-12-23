"""Serve the built console from the API's own address.

A customer install then needs one image, one hostname and no CORS setup. It is
active only when ``OPENSHIELD_UI_DIR`` names a built console, which the release
image sets. Hosting the console elsewhere keeps working without it.
"""

import os
from pathlib import Path
from typing import Optional

from flask import Flask, abort, send_from_directory
from werkzeug.utils import safe_join

UI_DIR_ENV = "OPENSHIELD_UI_DIR"

_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; connect-src 'self'; img-src 'self' data: blob:; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; "
        "object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}


def ui_directory() -> Optional[Path]:
    value = os.environ.get(UI_DIR_ENV, "").strip()
    if not value:
        return None
    directory = Path(value).resolve()
    if not (directory / "index.html").is_file():
        raise RuntimeError(f"{UI_DIR_ENV} does not contain a built console: {directory}")
    return directory


def _exists(directory: Path, path: str) -> bool:
    inside = safe_join(str(directory), path)
    return inside is not None and Path(inside).is_file()


def is_ui_request(method: str, path: str) -> bool:
    """Console files hold no customer data. Everything under /api needs a token."""
    return method in ("GET", "HEAD") and path != "/api" and not path.startswith("/api/")


def register_ui(app: Flask, directory: Path) -> None:
    def serve(path: str = "index.html"):
        if not is_ui_request("GET", f"/{path}"):
            abort(404)
        asset = path.startswith("assets/")
        # Unknown paths are console routes. A missing asset stays a 404, so an
        # old tab does not run HTML as a script after an upgrade.
        name = path if asset or _exists(directory, path) else "index.html"
        response = send_from_directory(directory, name)
        for header, value in _HEADERS.items():
            response.headers[header] = value
        response.headers["Cache-Control"] = "public, max-age=31536000, immutable" if asset else "no-cache"
        return response

    app.add_url_rule("/", "ui_index", serve)
    app.add_url_rule("/<path:path>", "ui", serve)
