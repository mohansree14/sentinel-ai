import fakeredis
import pytest
from fastapi.testclient import TestClient

from sentinel import api
from sentinel.models import LogEvent
from sentinel.stream import STREAM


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
        sync.xadd(STREAM, {"data": e.model_dump_json()})

    with TestClient(api.app) as client, client.websocket_connect("/ws/logs?last_id=0") as ws:
        got = [LogEvent.model_validate_json(ws.receive_text()) for _ in sent]

    assert [e.source_ip for e in got] == [e.source_ip for e in sent]
