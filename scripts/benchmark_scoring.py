"""
Benchmark scoring: did the analyzer find the right vulnerability, for the right reason?

The old benchmark counted a scenario as a true positive if the analyzer
returned *any* finding. A "missing timeout" warning on the SSRF sample, or a
hallucinated line number, still scored as a hit. This module scores at the
level of each vulnerability instead, the way SAST benchmarks such as the
OWASP Benchmark do:

    A finding is a true positive only if
      1. its line is one of the vulnerability's lines (± line_tolerance), AND
      2. its CWE is one of the CWEs accepted for that vulnerability.

Every finding gets exactly one verdict:

    TP          right line, right CWE: it matches an expected vulnerability
    DUPLICATE   right line, right CWE, but that vulnerability was already
                matched by another finding (reported, not penalized)
    WRONG_CWE   right line, wrong CWE: "right place, wrong reason"  -> FP
    NO_CWE      right line, but the analyzer gave no CWE at all     -> FP
    WRONG_LINE  a CWE we expected, but not where the bug is         -> FP
    UNEXPECTED  neither line nor CWE matches anything expected      -> FP

Every expected vulnerability that no finding matched is a false negative.

Matching is one-to-one (one finding can match at most one vulnerability, and
vice versa). Candidate pairs are assigned greedily, closest line first.

Pure functions only for easy to unit test.
"""

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Protocol

from app.analyzers.cwe import normalize_cwe


class Verdict(StrEnum):
    TP = "tp"
    DUPLICATE = "duplicate"
    WRONG_CWE = "wrong_cwe"
    NO_CWE = "no_cwe"
    WRONG_LINE = "wrong_line"
    UNEXPECTED = "unexpected"


FALSE_POSITIVE_VERDICTS = frozenset({
    Verdict.WRONG_CWE, Verdict.NO_CWE, Verdict.WRONG_LINE, Verdict.UNEXPECTED,
})


@dataclass(frozen=True)
class ExpectedVuln:
    """One ground-truth vulnerability in a benchmark sample."""
    id: str
    cwes: frozenset[str]    # accepted CWEs, canonical "CWE-<n>"
    lines: frozenset[int]   # accepted lines (source and/or sink)


class ScorableFinding(Protocol):
    """Anything with a line and a CWE: AnalyzerFinding, FindingRecord, ..."""
    line_number: int
    cwe: str | None


@dataclass(frozen=True)
class FindingVerdict:
    verdict: Verdict
    matched_vuln: str | None = None   # set for TP and DUPLICATE


@dataclass(frozen=True)
class ScenarioScore:
    verdicts: tuple[FindingVerdict, ...]  # same order as the findings passed in
    missed: tuple[str, ...]               # ids of expected vulns not found
    expected: int
    location_hits: int                    # expected vulns hit on the right line, any CWE

    @property
    def tp(self) -> int:
        return sum(v.verdict is Verdict.TP for v in self.verdicts)

    @property
    def fp(self) -> int:
        return sum(v.verdict in FALSE_POSITIVE_VERDICTS for v in self.verdicts)

    @property
    def fn(self) -> int:
        return len(self.missed)

    @property
    def duplicates(self) -> int:
        return sum(v.verdict is Verdict.DUPLICATE for v in self.verdicts)


def parse_expected(raw: Iterable[dict]) -> tuple[ExpectedVuln, ...]:
    """Build ExpectedVuln objects from the scenario JSON, validating as we go."""
    vulns = []
    for item in raw:
        cwes = frozenset(normalize_cwe(c) for c in item["cwes"])
        if not cwes or None in cwes:
            raise ValueError(f"Expected vuln {item.get('id')!r} has an invalid CWE list")
        lines = frozenset(int(n) for n in item["lines"])
        if not lines or min(lines) < 1:
            raise ValueError(f"Expected vuln {item.get('id')!r} needs line numbers >= 1")
        vulns.append(ExpectedVuln(id=item["id"], cwes=cwes, lines=lines))
    ids = [v.id for v in vulns]
    if len(ids) != len(set(ids)):
        raise ValueError(f"Duplicate expected vuln ids: {ids}")
    return tuple(vulns)


def _line(finding: ScorableFinding) -> int | None:
    """LLMs sometimes return "6" or null; treat anything non-integer as no line."""
    try:
        return int(finding.line_number)
    except (TypeError, ValueError):
        return None


def _distance(line: int | None, vuln: ExpectedVuln) -> int | None:
    if line is None:
        return None
    return min(abs(line - n) for n in vuln.lines)


def score_scenario(
    expected: Sequence[ExpectedVuln],
    findings: Sequence[ScorableFinding],
    line_tolerance: int = 0,
) -> ScenarioScore:
    lines = [_line(f) for f in findings]
    cwes = [normalize_cwe(f.cwe) for f in findings]

    def near(i: int, vuln: ExpectedVuln) -> bool:
        d = _distance(lines[i], vuln)
        return d is not None and d <= line_tolerance

    def right_reason(i: int, vuln: ExpectedVuln) -> bool:
        return cwes[i] is not None and cwes[i] in vuln.cwes

    # 1. One-to-one assignment of (finding, vuln) pairs that match on both
    #    line and CWE, closest line first, then by finding order.
    candidates = sorted(
        (_distance(lines[i], v), i, v.id)
        for i in range(len(findings))
        for v in expected
        if near(i, v) and right_reason(i, v)
    )
    match_of_finding: dict[int, str] = {}
    matched_vulns: set[str] = set()
    for _, i, vuln_id in candidates:
        if i not in match_of_finding and vuln_id not in matched_vulns:
            match_of_finding[i] = vuln_id
            matched_vulns.add(vuln_id)

    # 2. A verdict for every finding.
    verdicts = []
    for i in range(len(findings)):
        if i in match_of_finding:
            verdicts.append(FindingVerdict(Verdict.TP, match_of_finding[i]))
            continue
        same_bug = next((v for v in expected if near(i, v) and right_reason(i, v)), None)
        if same_bug is not None:
            verdicts.append(FindingVerdict(Verdict.DUPLICATE, same_bug.id))
        elif any(near(i, v) for v in expected):
            verdicts.append(FindingVerdict(
                Verdict.NO_CWE if cwes[i] is None else Verdict.WRONG_CWE
            ))
        elif any(right_reason(i, v) for v in expected):
            verdicts.append(FindingVerdict(Verdict.WRONG_LINE))
        else:
            verdicts.append(FindingVerdict(Verdict.UNEXPECTED))

    location_hits = sum(
        any(near(i, v) for i in range(len(findings))) for v in expected
    )
    return ScenarioScore(
        verdicts=tuple(verdicts),
        missed=tuple(v.id for v in expected if v.id not in matched_vulns),
        expected=len(expected),
        location_hits=location_hits,
    )


@dataclass
class Counts:
    """Micro-averaged counts across scenarios (sum first, then divide)."""
    tp: int = 0
    fp: int = 0
    fn: int = 0
    duplicates: int = 0
    expected: int = 0
    location_hits: int = 0
    by_verdict: dict[str, int] = field(default_factory=lambda: {v.value: 0 for v in Verdict})

    def add(self, score: ScenarioScore) -> None:
        self.tp += score.tp
        self.fp += score.fp
        self.fn += score.fn
        self.duplicates += score.duplicates
        self.expected += score.expected
        self.location_hits += score.location_hits
        for v in score.verdicts:
            self.by_verdict[v.verdict.value] += 1

    @property
    def precision(self) -> float | None:
        return _ratio(self.tp, self.tp + self.fp)

    @property
    def recall(self) -> float | None:
        return _ratio(self.tp, self.tp + self.fn)

    @property
    def f1(self) -> float | None:
        p, r = self.precision, self.recall
        if p is None or r is None:
            return None
        return round(2 * p * r / (p + r), 3) if (p + r) else 0.0

    @property
    def location_recall(self) -> float | None:
        """Lenient recall: right line, any CWE. The gap to `recall` is the
        share of vulnerabilities found in the right place for the wrong reason."""
        return _ratio(self.location_hits, self.expected)


def _ratio(num: int, den: int) -> float | None:
    """None, not 0.0, when undefined: "no data" is not "zero"."""
    return round(num / den, 3) if den else None
