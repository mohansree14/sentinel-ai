import json

import fakeredis
import pytest
import redis
from fastapi import WebSocketDisconnect
from fastapi.testclient import TestClient

from sentinel import api
from sentinel.models import LogEvent
from sentinel.stream import BLOCK_MS, LOGS


@pytest.fixture
def server(monkeypatch: pytest.MonkeyPatch) -> fakeredis.FakeServer:
    server = fakeredis.FakeServer()
    monkeypatch.setattr(
        api.aioredis.Redis, "from_url", lambda _url: fakeredis.FakeAsyncRedis(server=server)
    )
    return server


def test_health(server: fakeredis.FakeServer) -> None:
    with TestClient(api.app) as client:
        resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


def test_metrics_exposed(server: fakeredis.FakeServer) -> None:
    with TestClient(api.app) as client:
        resp = client.get("/metrics/")
    assert resp.status_code == 200
    assert "python_info" in resp.text  # process metrics; pipeline metrics live on workers


def test_dashboard_served(server: fakeredis.FakeServer) -> None:
    with TestClient(api.app) as client:
        resp = client.get("/")
    assert resp.status_code == 200
    assert "SentinelAI" in resp.text


def test_ws_streams_events(server: fakeredis.FakeServer) -> None:
    sync = fakeredis.FakeRedis(server=server)
    sent = [
        LogEvent(
            source_ip=f"10.0.0.{i}",
            method="GET",
            path="/",
            status=200,
            user_agent="t",
            latency_ms=1,
        )
        for i in range(3)
    ]
    for e in sent:
        sync.xadd(LOGS, {"data": e.model_dump_json()})

    with TestClient(api.app) as client, client.websocket_connect("/ws?replay=true") as ws:
        msgs = [json.loads(ws.receive_text()) for _ in sent]

    assert {m["stream"] for m in msgs} == {"logs"}
    got = [LogEvent.model_validate(m["data"]) for m in msgs]

    assert [e.source_ip for e in got] == [e.source_ip for e in sent]


def test_ws_rejects_unknown_stream(server: fakeredis.FakeServer) -> None:
    with (
        TestClient(api.app) as client,
        client.websocket_connect("/ws?streams=secrets") as ws,
        pytest.raises(WebSocketDisconnect) as exc,
    ):
        ws.receive_text()
    assert exc.value.code == 1008


def test_blocking_reads_return_before_the_client_socket_timeout() -> None:
    for client in (redis.Redis(), api.aioredis.Redis()):  # constructing does not connect
        timeout = client.connection_pool.connection_kwargs.get("socket_timeout")
        assert timeout is None or timeout * 1000 > BLOCK_MS
