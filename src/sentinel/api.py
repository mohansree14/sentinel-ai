from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import cast

import redis.asyncio as aioredis
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse
from prometheus_client import make_asgi_app

from sentinel import __version__
from sentinel.config import get_settings
from sentinel.stream import BLOCK_MS, STREAMS

DASHBOARD = Path(__file__).parent / "static" / "index.html"


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    app.state.redis = aioredis.Redis.from_url(get_settings().redis_url)
    yield
    await app.state.redis.aclose()


app = FastAPI(title="SentinelAI", version=__version__, lifespan=lifespan)
app.mount("/metrics", make_asgi_app())


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "version": __version__, "env": get_settings().env}


@app.get("/", include_in_schema=False)
def dashboard() -> FileResponse:
    return FileResponse(DASHBOARD)


@app.websocket("/ws")
async def ws_streams(ws: WebSocket, streams: str = ",".join(STREAMS), replay: bool = False) -> None:
    """Push entries from the requested streams as {"stream": name, "data": {...}}.

    `replay=true` starts from the beginning of each stream instead of only new entries.
    """
    names = streams.split(",")
    await ws.accept()
    if not set(names) <= set(STREAMS):
        await ws.close(code=1008, reason=f"streams must be a subset of {STREAMS}")
        return
    r: aioredis.Redis = ws.app.state.redis
    last: dict[str, str | bytes] = dict.fromkeys(names, "0" if replay else "$")
    try:
        while True:
            # redis-py types xread loosely; shape is [(stream, [(id, {field: value})])]
            resp = cast(
                list[tuple[bytes, list[tuple[bytes, dict[bytes, bytes]]]]],
                await r.xread(last, block=BLOCK_MS, count=200),  # type: ignore[arg-type]
            )
            for stream, entries in resp:
                name = stream.decode()
                for entry_id, fields in entries:
                    await ws.send_text(f'{{"stream":"{name}","data":{fields[b"data"].decode()}}}')
                    last[name] = entry_id
    except WebSocketDisconnect:
        pass
