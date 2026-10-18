from typing import Any, cast

from langchain_core.language_models import BaseChatModel
from langchain_core.runnables import RunnableLambda
from pydantic import BaseModel

from sentinel.agent import build_graph, render
from sentinel.models import Alert, LogEvent, Recommendation, Triage


class StubLLM:
    """Returns a canned object per output schema and records the prompts it saw."""

    def __init__(self, *responses: BaseModel) -> None:
        self.responses = {type(r): r for r in responses}
        self.prompts: list[Any] = []

    def with_structured_output(self, schema: type[BaseModel]) -> RunnableLambda[Any, BaseModel]:
        def call(msgs: Any) -> BaseModel:
            self.prompts.append(msgs)
            return self.responses[schema]

        return RunnableLambda(call)


ALERT = Alert(
    score=0.7,
    event=LogEvent(
        source_ip="6.6.6.6",
        method="POST",
        path="/login",
        status=401,
        user="admin",
        user_agent="python-requests/2.32",
        latency_ms=30,
        label="brute_force",
    ),
    features={"ip_requests_60s": 15.0},
)
ACTION = Recommendation(action="block_ip", rationale="Credential stuffing from one IP.")


def run(triage: Triage) -> tuple[dict[str, Any], StubLLM]:
    llm = StubLLM(triage, ACTION)
    return build_graph(cast(BaseChatModel, llm)).invoke({"alert": ALERT}), llm


def test_attack_gets_recommendation() -> None:
    out, llm = run(Triage(attack_type="brute_force", severity="high", explanation="x"))
    assert out["recommendation"] == ACTION
    assert len(llm.prompts) == 2


def test_benign_skips_recommendation() -> None:
    out, llm = run(Triage(attack_type="benign", severity="low", explanation="x"))
    assert "recommendation" not in out
    assert len(llm.prompts) == 1  # saved an LLM call


def test_prompt_hides_ground_truth_and_fences_untrusted_data() -> None:
    rendered = render(ALERT)
    assert "brute_force" not in rendered  # label must never leak to the model
    assert rendered.startswith("<alert>") and rendered.endswith("</alert>")
