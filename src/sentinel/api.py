from fastapi import FastAPI

from sentinel import __version__
from sentinel.config import get_settings

app = FastAPI(title="SentinelAI", version=__version__)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "version": __version__, "env": get_settings().env}
