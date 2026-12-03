"""FastAPI app serving the drift timeline UI and a small read-only JSON API."""

from pathlib import Path
from typing import Optional

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse

from .. import __version__
from ..storage import Store

STATIC = Path(__file__).parent / "static"


def create_app(db_path: str) -> FastAPI:
    store = Store(db_path)
    app = FastAPI(title="netdrift", version=__version__, docs_url="/api/docs", redoc_url=None)

    @app.get("/", include_in_schema=False)
    def index() -> FileResponse:
        return FileResponse(STATIC / "index.html", headers={"Cache-Control": "no-store"})

    @app.get("/api/devices")
    def devices() -> list[dict]:
        """Current state of every device."""
        return store.device_states()

    @app.get("/api/events")
    def events(
        device: Optional[str] = None,
        min_severity: Optional[str] = Query(None, pattern="^(none|low|medium|high|critical)$"),
        limit: int = Query(300, ge=1, le=2000),
    ) -> list[dict]:
        """Timeline events, newest first."""
        return store.events(device=device, min_severity=min_severity, limit=limit)

    @app.get("/api/events/{event_id}")
    def event(event_id: int) -> dict:
        """One event, with its redacted diff and classified changes."""
        found = store.event(event_id)
        if found is None:
            raise HTTPException(status_code=404, detail="event not found")
        return found

    return app
