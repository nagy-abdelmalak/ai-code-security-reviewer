"""
Analyzer Benchmark — AI Code Security Reviewer
Tesi di Laurea — Sapienza Università di Roma

Runs all configured SAST and LLM analyzers against a curated set of
vulnerability scenarios and produces:
  - Console output: per-scenario findings + summary comparison table
  - JSON report:    full structured data for thesis statistical analysis
  - Metrics:        TP, FP, FN, Precision, Recall, F1 per analyzer,
                    counted per vulnerability: a finding counts only if it
                    has the right line AND the right CWE
                    (see scripts/benchmark_scoring.py)

Usage:
    # Run all configured analyzers
    uv run python -m scripts.benchmark_analyzers

    # Run selected analyzers
    uv run python -m scripts.benchmark_analyzers --analyzers semgrep
    uv run python -m scripts.benchmark_analyzers --analyzers semgrep bandit
    uv run python -m scripts.benchmark_analyzers --analyzers azure_openai:gpt-4.1-mini

    # Accept findings up to N lines away from the expected line (default 0)
    uv run python -m scripts.benchmark_analyzers --line-tolerance 1

LLMs report a CWE only with prompt v2.1 or later (LLM_PROMPT_VERSION=v2.1).
With older prompts every LLM finding is scored "no CWE" (a false positive).

Benchmark scenarios: data/benchmarks/analyzer_scenarios.json

Requirements:
    - semgrep installed  (uv add semgrep)
    - bandit installed   (uv add bandit)
    - API keys in .env   (GROQ_API_KEY, OPENAI_API_KEY, etc.)

"""

import argparse
import asyncio
import json
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

# Project root on path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.core.config import LLM_AVAILABLE_MODELS, settings
from app.core.logging import configure_logging, get_logger
from app.analyzers.port import AnalysisResult, AnalysisStatus
from scripts.benchmark_scoring import (
    FALSE_POSITIVE_VERDICTS,
    Counts,
    ScenarioScore,
    Verdict,
    parse_expected,
    score_scenario,
)

configure_logging()
logger = get_logger(__name__)

REPORTS_DIR = Path("reports")
REPORTS_DIR.mkdir(exist_ok=True)


SCENARIO_FIELDS = ("name", "owasp", "cwe", "expected_severity", "code")
EXPECTED_SEVERITIES = {"none", "low", "medium", "high", "critical"}


def load_scenarios(path: Path | None = None) -> dict[str, dict]:
    scenario_path = path if path is not None else (
        Path(__file__).resolve().parents[1]
        / "data"
        / "benchmarks"
        / "analyzer_scenarios.json"
    )
    raw_scenarios = json.loads(scenario_path.read_text(encoding="utf-8"))
    if not isinstance(raw_scenarios, dict) or not raw_scenarios:
        raise ValueError(
            f"Scenario file must contain a non-empty object: {scenario_path}"
        )

    scenarios: dict[str, dict] = {}
    for scenario_id, scenario in raw_scenarios.items():
        if not isinstance(scenario_id, str) or not scenario_id.strip():
            raise ValueError(
                f"Scenario IDs must be non-empty strings: {scenario_path}"
            )
        if not isinstance(scenario, dict):
            raise ValueError(
                f"Scenario '{scenario_id}' must be an object: {scenario_path}"
            )

        missing_fields = set(SCENARIO_FIELDS) - scenario.keys()
        if missing_fields:
            missing = ", ".join(sorted(missing_fields))
            raise ValueError(
                f"Scenario '{scenario_id}' is missing required fields: {missing}"
            )

        for field_name in SCENARIO_FIELDS:
            value = scenario[field_name]
            if not isinstance(value, str) or not value.strip():
                raise ValueError(
                    f"Scenario '{scenario_id}' field '{field_name}' must be a non-empty string"
                )

        if scenario["expected_severity"] not in EXPECTED_SEVERITIES:
            raise ValueError(
                f"Scenario '{scenario_id}' has invalid expected_severity "
                f"{scenario['expected_severity']!r}"
            )

        # Ground truth: one entry per real vulnerability in the sample.
        if not isinstance(scenario.get("expected"), list):
            raise TypeError(
                f"Scenario '{scenario_id}' needs an 'expected' list (ground truth)"
            )
        expected = parse_expected(scenario["expected"])
        is_clean = scenario["expected_severity"] == "none"
        if is_clean and expected:
            raise ValueError(
                f"Clean scenario '{scenario_id}' must have an empty 'expected' list"
            )
        if not is_clean and not expected:
            raise ValueError(
                f"Vulnerable scenario '{scenario_id}' needs at least one expected vulnerability"
            )
        code_lines = len(scenario["code"].splitlines())
        for vuln in expected:
            if max(vuln.lines) > code_lines:
                raise ValueError(
                    f"Scenario '{scenario_id}': '{vuln.id}' points past the last line "
                    f"({code_lines})"
                )

        scenarios[scenario_id] = {
            field_name: scenario[field_name]
            for field_name in SCENARIO_FIELDS
        }
        scenarios[scenario_id]["expected"] = expected

    if not any(s["expected_severity"] == "none" for s in scenarios.values()):
        raise ValueError("Scenario file must include at least one clean control scenario.")
    if not any(s["expected_severity"] != "none" for s in scenarios.values()):
        raise ValueError("Scenario file must include at least one vulnerable scenario.")

    return scenarios


SCENARIOS = load_scenarios()
VULNERABILITY_SCENARIO_COUNT = sum(
    scenario["expected_severity"] != "none" for scenario in SCENARIOS.values()
)
CLEAN_SCENARIO_COUNT = len(SCENARIOS) - VULNERABILITY_SCENARIO_COUNT
EXPECTED_VULN_COUNT = sum(len(s["expected"]) for s in SCENARIOS.values())


# ── Data classes ────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class FindingRecord:
    severity: str
    line_number: int
    rule_id: str
    message: str
    explanation: str | None = None
    cwe: str | None = None
    verdict: str | None = None        # set by scoring, see Verdict
    matched_vuln: str | None = None   # expected vuln id, for TP / duplicate


@dataclass
class ScenarioResult:
    scenario_id: str
    analyzer_name: str
    status: str
    duration_ms: int
    findings: list[FindingRecord] = field(default_factory=list)
    error_message: str | None = None
    score: ScenarioScore | None = None  # None when the run failed

    @property
    def failed(self) -> bool:
        return self.score is None


@dataclass
class AnalyzerMetrics:
    analyzer_name: str
    counts: Counts = field(default_factory=Counts)
    clean_fp: int = 0          # false positives on clean-code controls
    vulnerable_runs: int = 0
    errors: int = 0            # failed runs, excluded from the counts above
    total_findings: int = 0
    total_duration_ms: int = 0
    scenarios_run: int = 0

    @property
    def avg_duration_ms(self) -> float:
        return round(self.total_duration_ms / self.scenarios_run, 0) if self.scenarios_run else 0.0


# ── Analyzer builder ────────────────────────────────────────────────────────────

SAST_ANALYZERS = {"semgrep", "bandit"}


def parse_analyzers(values: list[str]) -> list[str]:
    names = [
        name.strip()
        for value in values
        for name in value.split(",")
        if name.strip()
    ]
    if not names:
        raise ValueError("Select at least one analyzer.")

    invalid = []
    for name in names:
        if name in SAST_ANALYZERS:
            continue
        provider, separator, model = name.partition(":")
        if not separator or not provider.strip() or not model.strip():
            invalid.append(name)
    if invalid:
        raise ValueError(
            "Unknown analyzer(s): "
            f"{', '.join(invalid)}. Use semgrep, bandit, or provider:model."
        )

    return list(dict.fromkeys(names))


def build_analyzers(selected_analyzers: list[str] | None = None) -> list:
    analyzers = []

    if selected_analyzers is None:
        sast_names = settings.get_sast_analyzers()
        llm_models = LLM_AVAILABLE_MODELS
    else:
        sast_names = [name for name in selected_analyzers if name in SAST_ANALYZERS]
        llm_models = [
            name for name in selected_analyzers if name not in SAST_ANALYZERS
        ]

    for name in sast_names:
        if name == "semgrep":
            try:
                from app.analyzers.semgrep import SemgrepAnalyzer
                analyzers.append(SemgrepAnalyzer())
                print(f"  ✅ Semgrep  (rulesets: {settings.SEMGREP_RULESET})")
            except Exception as e:
                print(f"  ⚠️  Semgrep failed: {e}")

        elif name == "bandit":
            try:
                from app.analyzers.bandit import BanditAnalyzer
                analyzers.append(BanditAnalyzer())
                print(f"  ✅ Bandit   (severity≥{settings.BANDIT_SEVERITY}, confidence≥{settings.BANDIT_CONFIDENCE})")
            except Exception as e:
                print(f"  ⚠️  Bandit failed: {e}")

    for model_str in llm_models:
        config = settings.get_llm_config(model_str)
        if config is None:
            print(f"  ⚠️  {model_str} skipped (no API key)")
            continue
        try:
            from app.analyzers.llm import LLMAnalyzer
            analyzers.append(LLMAnalyzer(llm_config=config))
            print(f"  ✅ LLM      ({config.provider}:{config.model}, prompt={config.prompt_version})")
        except Exception as e:
            print(f"  ⚠️  LLM {model_str} failed: {e}")

    return analyzers


# ── Label helper ────────────────────────────────────────────────────────────────

def _label(analyzer) -> str:
    from app.models.analysis import AnalyzerType
    if analyzer.type == AnalyzerType.LLM:
        return f"LLM:{analyzer.provider}:{analyzer.model}"
    return f"SAST:{analyzer.name}"


# ── Classification ──────────────────────────────────────────────────────────────

def _score(
    scenario_id: str,
    label: str,
    result: AnalysisResult,
    scenario: dict,
    line_tolerance: int,
) -> ScenarioResult:

    status = result.status.value if hasattr(result.status, "value") else str(result.status)

    # Score first, on the analyzer's own findings. A failed run is an error,
    # not a miss: it is reported, never scored.
    score = (
        score_scenario(scenario["expected"], result.findings, line_tolerance)
        if status == AnalysisStatus.COMPLETED.value
        else None
    )
    verdicts = score.verdicts if score else (None,) * len(result.findings)

    # Then build each record once, complete, with its verdict.
    findings = [
        FindingRecord(
            severity=f.severity.value,
            line_number=f.line_number,
            rule_id=f.rule_id,
            message=f.message,
            explanation=f.explanation,
            cwe=f.cwe,
            verdict=v.verdict.value if v else None,
            matched_vuln=v.matched_vuln if v else None,
        )
        for f, v in zip(result.findings, verdicts, strict=True)
    ]

    return ScenarioResult(
        scenario_id=scenario_id,
        analyzer_name=label,
        status=status,
        duration_ms=result.duration_ms,
        findings=findings,
        error_message=result.error_message,
        score=score,
    )


def _metrics(all_results: list[ScenarioResult], label: str) -> AnalyzerMetrics:
    m = AnalyzerMetrics(analyzer_name=label)
    for r in all_results:
        if r.analyzer_name != label:
            continue
        m.scenarios_run += 1
        m.total_duration_ms += r.duration_ms
        if r.failed:
            m.errors += 1
            continue
        m.total_findings += len(r.findings)
        m.counts.add(r.score)
        if r.score.expected == 0:
            m.clean_fp += r.score.fp
        else:
            m.vulnerable_runs += 1
    return m


def _found_by(
    all_results: list[ScenarioResult], scenario_id: str, vuln_id: str, labels: list[str]
) -> bool:
    """True if any analyzer in `labels` matched this expected vulnerability."""
    return any(
        r.score is not None and vuln_id not in r.score.missed
        for r in all_results
        if r.scenario_id == scenario_id and r.analyzer_name in labels
    )


# ── Print helpers ───────────────────────────────────────────────────────────────

W = 88

def div(title: str = "") -> None:
    if title:
        pad = (W - len(title) - 2) // 2
        print(f"\n{'═' * pad} {title} {'═' * (W - pad - len(title) - 2)}")
    else:
        print("─" * W)


def pct(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.1%}"


_VERDICT_TAGS = {
    Verdict.TP: "✅ TP",
    Verdict.DUPLICATE: "♻️  duplicate",
    Verdict.WRONG_CWE: "❌ FP: right line, wrong CWE",
    Verdict.NO_CWE: "❌ FP: no CWE given",
    Verdict.WRONG_LINE: "❌ FP: wrong line",
    Verdict.UNEXPECTED: "❌ FP: unexpected",
}


def verdict_tag(f: FindingRecord) -> str:
    tag = _VERDICT_TAGS[Verdict(f.verdict)]
    return f"{tag} {f.matched_vuln}" if f.matched_vuln else tag


def short_label(label: str) -> str:
    """Compact display label: SAST:semgrep → semgrep, LLM:groq:qwen... → qwen..."""
    parts = label.split(":")
    return parts[-1][:16] if len(parts) > 1 else label[:16]


# ── Main ────────────────────────────────────────────────────────────────────────

async def run_benchmark(
    selected_analyzers: list[str] | None = None,
    line_tolerance: int = 0,
) -> None:
    div("ANALYZER BENCHMARK — AI Code Security Reviewer")
    print(f"  Date:      {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}")
    print(
        f"  Scenarios: {len(SCENARIOS)} "
        f"({VULNERABILITY_SCENARIO_COUNT} vulnerable + "
        f"{CLEAN_SCENARIO_COUNT} clean control(s)), "
        f"{EXPECTED_VULN_COUNT} expected vulnerabilities"
    )
    print(f"  Scoring:   per vulnerability, right line (±{line_tolerance}) AND right CWE")
    print(f"\n  Loading analyzers...")

    analyzers = build_analyzers(selected_analyzers)
    if not analyzers:
        print("\n  ❌ No analyzers loaded. Check .env and installed tools.")
        return

    labels = [_label(a) for a in analyzers]
    print(f"\n  Running: {len(SCENARIOS)} scenarios × {len(analyzers)} analyzers "
          f"= {len(SCENARIOS) * len(analyzers)} total calls\n")

    all_results: list[ScenarioResult] = []
    raw_data: list[dict] = []

    # ── Per-scenario execution ──────────────────────────────────────────────────
    for scenario_id, scenario in SCENARIOS.items():
        div(scenario["name"])
        print(f"  CWE: {scenario['cwe']}  |  OWASP: {scenario['owasp']}  |  Expected: {scenario['expected_severity'].upper()}")
        print()

        # Run all analyzers concurrently — safe because analyze() is pure I/O
        results: list[AnalysisResult] = await asyncio.gather(*[
            analyzer.analyze(
                code=scenario["code"],
                language="python",
                explanation_enabled=True,
            )
            for analyzer in analyzers
        ], return_exceptions=True)

        scenario_raw: dict = {
            "id": scenario_id,
            "name": scenario["name"],
            "owasp": scenario["owasp"],
            "cwe": scenario["cwe"],
            "expected_severity": scenario["expected_severity"],
            "code_lines": len(scenario["code"].strip().splitlines()),
            "expected": [
                {"id": v.id, "cwes": sorted(v.cwes), "lines": sorted(v.lines)}
                for v in scenario["expected"]
            ],
            "analyzers": {},
        }

        for analyzer, result, label in zip(analyzers, results, labels):
            sl = short_label(label)

            # Handle exceptions from gather
            if isinstance(result, Exception):
                print(f"  [{sl}] ❌ Exception: {result}")
                sr = ScenarioResult(
                    scenario_id=scenario_id,
                    analyzer_name=label,
                    status="error",
                    duration_ms=0,
                    error_message=str(result),
                )
                all_results.append(sr)
                scenario_raw["analyzers"][label] = {"status": "error", "error": str(result)}
                continue

            # Score, then print each finding with its verdict
            sr = _score(scenario_id, label, result, scenario, line_tolerance)
            all_results.append(sr)

            if sr.failed:
                print(f"  [{sl}] ⚠️  FAILED: {sr.error_message} ({sr.duration_ms}ms) "
                      "— excluded from metrics")
            else:
                print(f"  [{sl}] {len(sr.findings)} finding(s) ({sr.duration_ms}ms)")
                for f in sr.findings:
                    exp = f" | 💡 {f.explanation[:70]}..." if f.explanation else ""
                    print(f"    [{f.severity.upper():6}] L{f.line_number!s:>3} "
                          f"{f.cwe or 'no-CWE':<8} {f.rule_id}  → {verdict_tag(f)}")
                    print(f"           {f.message[:80]}{exp}")
                score = sr.score
                if score.expected:
                    missed = f" | missed: {', '.join(score.missed)}" if score.missed else ""
                    print(f"           = found {score.tp}/{score.expected}, "
                          f"{score.fp} FP{missed}")
                else:
                    print(f"           = clean control: {score.fp} FP")

            scenario_raw["analyzers"][label] = {
                "status": sr.status,
                "findings_count": len(sr.findings),
                "duration_ms": sr.duration_ms,
                "error_message": sr.error_message,
                "score": None if sr.failed else {
                    "tp": sr.score.tp,
                    "fp": sr.score.fp,
                    "fn": sr.score.fn,
                    "duplicates": sr.score.duplicates,
                    "location_hits": sr.score.location_hits,
                    "missed": list(sr.score.missed),
                },
                "findings": [asdict(f) for f in sr.findings],
            }

        raw_data.append(scenario_raw)

    # ── Summary table ───────────────────────────────────────────────────────────
    div("SUMMARY — Detection Comparison")
    print("  Cells: found/expected (+FP).  Match: analyzers that found every vulnerability.\n")

    col = 12
    header = f"  {'Scenario':<36}  {'Expected':>8}"
    for label in labels:
        header += f"  {short_label(label):>{col}}"
    header += f"  {'Match'}"
    print(header)
    div()

    for scenario_id, scenario in SCENARIOS.items():
        name = scenario["name"][:36]
        expected = scenario["expected_severity"]
        row = f"  {name:<36}  {expected:>8}"

        detected = []
        for label in labels:
            sr = next((r for r in all_results
                       if r.scenario_id == scenario_id and r.analyzer_name == label), None)
            if sr is None or sr.failed:
                row += f"  {'ERROR':>{col}}"
                detected.append(False)
                continue
            score = sr.score
            if expected == "none":
                cell = "clean ✅" if score.fp == 0 else f"FP:{score.fp} ⚠️"
                detected.append(score.fp > 0)
            else:
                cell = f"{score.tp}/{score.expected}" + (f" +{score.fp}FP" if score.fp else "")
                detected.append(score.fn == 0)  # found every expected vulnerability
            row += f"  {cell:>{col}}"

        if expected == "none":
            match = "✅ clean" if not any(detected) else "⚠️ FP"
        else:
            n = sum(detected)
            if n == len(labels):
                match = "✅ all"
            elif n == 0:
                match = "❌ none"
            else:
                who = [short_label(labels[i]) for i, d in enumerate(detected) if d]
                match = f"partial({','.join(who)})"

        print(f"{row}  {match}")

    # ── Metrics ─────────────────────────────────────────────────────────────────
    div("METRICS — per vulnerability, strict (right line AND right CWE)")
    print(
        f"  {EXPECTED_VULN_COUNT} expected vulnerabilities in {VULNERABILITY_SCENARIO_COUNT} "
        f"samples + {CLEAN_SCENARIO_COUNT} clean control(s); line tolerance ±{line_tolerance}.\n"
        "  FP includes wrong-reason findings on vulnerable samples and any finding on clean code.\n"
        "  Loc.R = right line, any CWE.  Old R = previous metric (any finding = hit).\n"
        "  Failed runs are excluded and counted under Err.\n"
    )

    metrics_list: list[AnalyzerMetrics] = []
    for label in labels:
        m = _metrics(all_results, label)
        metrics_list.append(m)

    # Table
    mw = 18
    print(f"  {'Analyzer':<{mw}}  {'TP':>3}  {'FP':>3}  {'FN':>3}  {'Dup':>3}"
          f"  {'Prec':>6}  {'Recall':>6}  {'F1':>5}  {'Loc.R':>6}  {'Old R':>6}"
          f"  {'Err':>3}  {'Avg ms':>8}")
    div()
    for m in metrics_list:
        c = m.counts
        f1 = "n/a" if c.f1 is None else f"{c.f1:.3f}"
        print(f"  {short_label(m.analyzer_name):<{mw}}  {c.tp:>3}  {c.fp:>3}  {c.fn:>3}"
              f"  {c.duplicates:>3}  {pct(c.precision):>6}  {pct(c.recall):>6}  {f1:>5}"
              f"  {m.errors:>3}  {m.avg_duration_ms:>6.0f}ms")

    div("WHY FINDINGS WERE COUNTED AS FALSE POSITIVES")
    print(f"  {'Analyzer':<{mw}}  {'wrong CWE':>9}  {'no CWE':>6}  {'wrong line':>10}"
          f"  {'unexpected':>10}  {'on clean code':>13}")
    div()
    for m in metrics_list:
        v = m.counts.by_verdict
        print(f"  {short_label(m.analyzer_name):<{mw}}  {v['wrong_cwe']:>9}  {v['no_cwe']:>6}"
              f"  {v['wrong_line']:>10}  {v['unexpected']:>10}  {m.clean_fp:>13}")

    sast_labels = [l for l in labels if l.startswith("SAST")]
    llm_labels  = [l for l in labels if l.startswith("LLM")]

    llm_advantage, sast_advantage, both_detected, neither_detected = [], [], [], []

    if sast_labels and llm_labels:
        div("THESIS OBSERVATIONS (per vulnerability)")

        for scenario_id, scenario in SCENARIOS.items():
            for vuln in scenario["expected"]:
                name = f"{scenario['name']} › {vuln.id}"
                sast_ok = _found_by(all_results, scenario_id, vuln.id, sast_labels)
                llm_ok = _found_by(all_results, scenario_id, vuln.id, llm_labels)

                if llm_ok and not sast_ok:
                    llm_advantage.append(name)
                elif sast_ok and not llm_ok:
                    sast_advantage.append(name)
                elif sast_ok and llm_ok:
                    both_detected.append(name)
                else:
                    neither_detected.append(name)
    else:
        print(
            "\n  SAST-vs-LLM comparison skipped; select at least one analyzer "
            "from each group to compare them."
        )

    fp_instances = [
        (scenario["name"], short_label(label))
        for scenario_id, scenario in SCENARIOS.items()
        if scenario["expected_severity"] == "none"
        for label in labels
        for r in all_results
        if r.scenario_id == scenario_id and r.analyzer_name == label
        and r.score is not None and r.score.fp > 0
    ]

    if sast_labels and llm_labels and both_detected:
        print(f"\n  ✅ Found by both SAST and LLM ({len(both_detected)} vulnerabilities):")
        for s in both_detected:
            print(f"     • {s}")

    if sast_labels and llm_labels and llm_advantage:
        print(f"\n  🤖 LLM-only — {len(llm_advantage)} vulnerability(ies) [semantic understanding]:")
        for s in llm_advantage:
            print(f"     • {s}")

    if sast_labels and llm_labels and sast_advantage:
        print(f"\n  🔍 SAST-only — {len(sast_advantage)} vulnerability(ies) [explicit pattern matching]:")
        for s in sast_advantage:
            print(f"     • {s}")

    if sast_labels and llm_labels and neither_detected:
        print(f"\n  ❌ Missed by all ({len(neither_detected)} vulnerabilities) — coverage gap:")
        for s in neither_detected:
            print(f"     • {s}")

    if fp_instances:
        print("\n  ⚠️  False positives on clean code:")
        for name, analyzer in fp_instances:
            print(f"     • [{analyzer}] {name}")
    else:
        print(f"\n  ✅ Zero false positives on clean code across all analyzers.")

    if sast_labels and llm_labels:
        def group_fp(group: list[str]) -> tuple[int, int]:
            ms = [m for m in metrics_list if m.analyzer_name in group]
            return sum(m.counts.fp for m in ms), sum(m.clean_fp for m in ms)

        covered = len(both_detected) + len(llm_advantage) + len(sast_advantage)
        sast_fp, sast_clean_fp = group_fp(sast_labels)
        llm_fp, llm_clean_fp = group_fp(llm_labels)
        print(f"""
  ─── Key findings for Chapter 5 ─────────────────────────────────────────────
  Complementarity: {len(llm_advantage)} vulnerabilities where LLM caught what SAST missed
                   {len(sast_advantage)} vulnerabilities where SAST caught what LLM missed
  Coverage:        {covered} / {EXPECTED_VULN_COUNT} vulnerabilities caught by at least one approach
  Reliability:     SAST = {sast_fp} FP ({sast_clean_fp} on clean code) | LLM = {llm_fp} FP ({llm_clean_fp} on clean code), summed over analyzers
  Recommendation:  Run SAST first (fast, deterministic), add LLM for semantic gaps
""")

    # ── JSON export ─────────────────────────────────────────────────────────────
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    output_file = REPORTS_DIR / f"benchmark_{timestamp}.json"

    export = {
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "scenarios_count": len(SCENARIOS),
            "vulnerability_scenarios": VULNERABILITY_SCENARIO_COUNT,
            "expected_vulnerabilities": EXPECTED_VULN_COUNT,
            "analyzers": labels,
            "scoring": {
                "unit": "vulnerability",
                "true_positive": "finding on an expected line AND with an accepted CWE",
                "line_tolerance": line_tolerance,
                "failed_runs": "excluded from counts, reported as errors",
            },
            "config": {
                "semgrep_rulesets": settings.SEMGREP_RULESET,
                "bandit_severity": settings.BANDIT_SEVERITY,
                "bandit_confidence": settings.BANDIT_CONFIDENCE,
                "llm_prompt_version": settings.LLM_PROMPT_VERSION,
            },
        },
        "metrics": {
            m.analyzer_name: {
                "true_positives": m.counts.tp,
                "false_positives": m.counts.fp,
                "false_negatives": m.counts.fn,
                "duplicates": m.counts.duplicates,
                "precision": m.counts.precision,
                "recall": m.counts.recall,
                "f1_score": m.counts.f1,
                "location_recall": m.counts.location_recall,
                "false_positives_by_reason": {
                    v.value: m.counts.by_verdict[v.value]
                    for v in sorted(FALSE_POSITIVE_VERDICTS)
                },
                "false_positives_on_clean_code": m.clean_fp,
                "errors": m.errors,
                "total_findings": m.total_findings,
                "avg_duration_ms": m.avg_duration_ms,
            }
            for m in metrics_list
        },
        "thesis_observations": {
            "both_detected": both_detected,
            "llm_advantage": llm_advantage,
            "sast_advantage": sast_advantage,
            "neither_detected": neither_detected,
            "false_positives_on_clean_code": [
                {"scenario": n, "analyzer": a} for n, a in fp_instances
            ],
        },
        "scenarios": raw_data,
    }

    output_file.write_text(json.dumps(export, indent=2, default=str))

    div("BENCHMARK COMPLETE")
    print(f"  Report: {output_file}")
    print(f"  Use metrics[] and thesis_observations[] for Chapter 5 tables.\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Benchmark configured code analyzers.")
    parser.add_argument(
        "--analyzers",
        nargs="+",
        metavar="ANALYZER",
        help=(
            "Analyzers to run: semgrep, bandit, or provider:model. "
            "Separate multiple names with spaces or commas."
        ),
    )
    parser.add_argument(
        "--line-tolerance",
        type=int,
        default=0,
        metavar="N",
        help="Accept a finding up to N lines from an expected line (default 0).",
    )
    args = parser.parse_args()
    if args.line_tolerance < 0:
        parser.error("--line-tolerance must be >= 0")

    try:
        selected_analyzers = (
            parse_analyzers(args.analyzers) if args.analyzers is not None else None
        )
    except ValueError as exc:
        parser.error(str(exc))

    asyncio.run(run_benchmark(selected_analyzers, args.line_tolerance))


if __name__ == "__main__":
    main()