from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import cast

import redis.asyncio as aioredis
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse

from sentinel import __version__
from sentinel.config import get_settings
from sentinel.stream import STREAM

DASHBOARD = Path(__file__).parent / "static" / "index.html"


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    app.state.redis = aioredis.Redis.from_url(get_settings().redis_url)
    yield
    await app.state.redis.aclose()


app = FastAPI(title="SentinelAI", version=__version__, lifespan=lifespan)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "version": __version__, "env": get_settings().env}


@app.get("/", include_in_schema=False)
def dashboard() -> FileResponse:
    return FileResponse(DASHBOARD)


@app.websocket("/ws/logs")
async def ws_logs(ws: WebSocket, last_id: str = "$") -> None:
    """Push new stream entries to the client. `last_id=0` replays from the start."""
    await ws.accept()
    r: aioredis.Redis = ws.app.state.redis
    last: str | bytes = last_id
    try:
        while True:
            # redis-py types xread loosely; shape is [(stream, [(id, {field: value})])]
            resp = cast(
                list[tuple[bytes, list[tuple[bytes, dict[bytes, bytes]]]]],
                await r.xread({STREAM: last}, block=1000, count=200),
            )
            for _stream, entries in resp:
                for entry_id, fields in entries:
                    await ws.send_text(fields[b"data"].decode())
                    last = entry_id
    except WebSocketDisconnect:
        pass
