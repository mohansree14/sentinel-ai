"""Run the eval harness and write evals/report.md.

uv run python -m evals                          # all suites (agent needs an LLM API key)
uv run python -m evals --suites detector,rag,guard --check   # CI regression gate
uv run python -m evals --update-baseline        # accept current scores as the new baseline
"""

import argparse
import json
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

from dotenv import load_dotenv

from evals import suites

HERE = Path(__file__).parent
BASELINE = HERE / "baseline.json"
TOLERANCE = 0.02  # absolute drop allowed before the gate fails
GATED_PREFIXES = ("detector.precision", "detector.ip_recall", "rag.", "guard.", "agent.")
# Informational, or lower-is-better.
UNGATED = ("latency", "tokens", "alerts", "queries", "runs", "unstable", "error", "_sd")


def gated(name: str) -> bool:
    return name.startswith(GATED_PREFIXES) and not any(u in name for u in UNGATED)


def regressions(current: dict[str, float], baseline: dict[str, float]) -> list[str]:
    return [
        f"{k}: {current[k]:.3f} < baseline {v:.3f} - {TOLERANCE}"
        for k, v in baseline.items()
        if gated(k) and k in current and current[k] < v - TOLERANCE
    ]


def report(results: dict[str, dict[str, float] | None], failures: list[str]) -> str:
    sha = (
        subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],  # noqa: S607
            capture_output=True,
            text=True,
            check=False,
        ).stdout.strip()
        or "unknown"
    )
    baseline = json.loads(BASELINE.read_text(encoding="utf-8")) if BASELINE.exists() else {}
    lines = [
        "# Eval report",
        "",
        f"Generated {datetime.now(UTC):%Y-%m-%d %H:%M} UTC at commit `{sha}`. "
        f"Gate: no gated metric may drop more than {TOLERANCE} below `baseline.json`.",
        "",
    ]
    for suite, metrics in results.items():
        lines += [f"## {suite}", ""]
        if metrics is None:
            lines += ["_Skipped: set the LLM provider's API key to run the agent suite._", ""]
            continue
        lines += ["| metric | value | baseline | gated |", "|---|---|---|---|"]
        for name, value in metrics.items():
            key = f"{suite}.{name}"
            base = f"{baseline[key]:.3f}" if key in baseline else "-"
            lines.append(f"| {name} | {value:.3f} | {base} | {'yes' if gated(key) else ''} |")
        lines.append("")
    lines += (
        ["## Gate", "", *(f"- FAIL {f}" for f in failures)] if failures else ["## Gate", "", "PASS"]
    )
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suites", default="detector,rag,guard,agent")
    parser.add_argument("--agent-samples", type=int, default=30)
    parser.add_argument("--agent-repeats", type=int, default=3, help="runs per alert")
    parser.add_argument("--check", action="store_true", help="exit 1 on regression")
    parser.add_argument("--update-baseline", action="store_true")
    args = parser.parse_args()
    load_dotenv()

    results: dict[str, dict[str, float] | None] = {}
    for name in args.suites.split(","):
        print(f"running {name}...", flush=True)
        results[name] = (
            suites.agent(args.agent_samples, args.agent_repeats)
            if name == "agent"
            else getattr(suites, name)()
        )
        print(json.dumps(results[name], indent=2))

    flat = {f"{s}.{k}": v for s, m in results.items() if m for k, v in m.items()}
    baseline = json.loads(BASELINE.read_text(encoding="utf-8")) if BASELINE.exists() else {}
    if args.update_baseline:
        baseline |= {k: round(v, 4) for k, v in flat.items() if gated(k)}
        text = json.dumps(dict(sorted(baseline.items())), indent=2) + "\n"
        BASELINE.write_text(text, encoding="utf-8", newline="\n")
        print(f"baseline updated: {BASELINE}")
    failures = regressions(flat, baseline)
    (HERE / "report.md").write_text(report(results, failures), encoding="utf-8", newline="\n")
    print("\n".join(failures) or "gate: PASS")
    if args.check and failures:
        sys.exit(1)


if __name__ == "__main__":
    main()
