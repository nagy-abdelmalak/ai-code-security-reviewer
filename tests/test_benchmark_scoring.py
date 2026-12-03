"""Benchmark scoring: right line AND right CWE, one-to-one.

Also covers the CWE that each analyzer reports, since that is what scoring
matches on. No network, no Semgrep/Bandit runs, no LLM calls.

Several cases are real findings from reports/benchmark_20261022_164330.json.
"""

import json
from dataclasses import dataclass

import pytest

from app.analyzers.bandit import BanditAnalyzer
from app.analyzers.cwe import normalize_cwe
from app.analyzers.llm import LLMAnalyzer
from app.analyzers.semgrep import SemgrepAnalyzer
from scripts.benchmark_scoring import (
    Counts,
    ExpectedVuln,
    Verdict,
    parse_expected,
    score_scenario,
)


@dataclass
class F:
    line_number: int | str | None
    cwe: str | None


SSRF = (
    ExpectedVuln("ssrf-get", frozenset({"CWE-918"}), frozenset({4})),
    ExpectedVuln("ssrf-post", frozenset({"CWE-918"}), frozenset({8})),
)


def verdicts(score):
    return [v.verdict for v in score.verdicts]


def test_right_line_right_cwe_is_tp():
    score = score_scenario(SSRF, [F(4, "CWE-918"), F(8, "CWE-918")])
    assert verdicts(score) == [Verdict.TP, Verdict.TP]
    assert (score.tp, score.fp, score.fn) == (2, 0, 0)


def test_right_line_wrong_reason_is_fp_and_miss():
    # gpt-oss-120b on the SSRF sample: "missing-timeout" (CWE-400) on the right line
    score = score_scenario(SSRF, [F(4, "CWE-400"), F(8, "CWE-918")])
    assert verdicts(score) == [Verdict.WRONG_CWE, Verdict.TP]
    assert (score.tp, score.fp, score.fn) == (1, 1, 1)
    assert score.missed == ("ssrf-get",)
    assert score.location_hits == 2  # lenient: both lines were pointed at


def test_right_line_without_cwe_is_fp():
    score = score_scenario(SSRF, [F(4, None)])
    assert verdicts(score) == [Verdict.NO_CWE]
    assert score.fn == 2


def test_right_cwe_wrong_line_is_fp():
    # qwen on the 8-line XSS sample reported line 9
    xss = (ExpectedVuln("xss", frozenset({"CWE-79"}), frozenset({7, 8})),)
    score = score_scenario(xss, [F(9, "CWE-79")])
    assert verdicts(score) == [Verdict.WRONG_LINE]
    assert (score.tp, score.fp, score.fn) == (0, 1, 1)


def test_line_tolerance_is_opt_in():
    # qwen reported exec() on the `def` line (5) instead of the call (6)
    exec_vuln = (ExpectedVuln("exec", frozenset({"CWE-95", "CWE-94"}), frozenset({6})),)
    assert verdicts(score_scenario(exec_vuln, [F(5, "CWE-94")])) == [Verdict.WRONG_LINE]
    assert verdicts(score_scenario(exec_vuln, [F(5, "CWE-94")], line_tolerance=1)) == [Verdict.TP]


def test_second_finding_for_same_bug_is_duplicate_not_fp():
    # semgrep reported raw-html-format twice on line 8
    xss = (ExpectedVuln("xss", frozenset({"CWE-79"}), frozenset({7, 8})),)
    score = score_scenario(xss, [F(8, "CWE-79"), F(8, "CWE-79")])
    assert verdicts(score) == [Verdict.TP, Verdict.DUPLICATE]
    assert (score.tp, score.fp, score.duplicates) == (1, 0, 1)


def test_one_finding_cannot_match_two_vulns():
    two_close = (
        ExpectedVuln("a", frozenset({"CWE-89"}), frozenset({6})),
        ExpectedVuln("b", frozenset({"CWE-89"}), frozenset({7})),
    )
    score = score_scenario(two_close, [F(6, "CWE-89")], line_tolerance=1)
    assert score.tp == 1 and score.fn == 1


def test_closest_line_wins_the_match():
    two_close = (
        ExpectedVuln("a", frozenset({"CWE-89"}), frozenset({6})),
        ExpectedVuln("b", frozenset({"CWE-89"}), frozenset({7})),
    )
    score = score_scenario(two_close, [F(7, "CWE-89"), F(6, "CWE-89")], line_tolerance=1)
    assert [v.matched_vuln for v in score.verdicts] == ["b", "a"]
    assert score.fn == 0


def test_any_finding_on_clean_code_is_fp():
    # gpt-oss-120b on the clean control: "debug-enabled" with no expected vulns
    score = score_scenario((), [F(8, "CWE-489")])
    assert verdicts(score) == [Verdict.UNEXPECTED]
    assert (score.tp, score.fp, score.fn, score.expected) == (0, 1, 0, 0)


@pytest.mark.parametrize("line", ["4", None, "line four"])
def test_line_as_string_or_garbage(line):
    expected = [Verdict.TP] if line == "4" else [Verdict.WRONG_LINE]
    assert verdicts(score_scenario(SSRF, [F(line, "CWE-918")])) == expected


def test_finding_cwe_is_normalized():
    assert verdicts(score_scenario(SSRF, [F(4, "cwe_918")])) == [Verdict.TP]


def test_counts_micro_average_and_undefined_values():
    c = Counts()
    assert (c.precision, c.recall, c.f1) == (None, None, None)  # no data is not 0%
    c.add(score_scenario(SSRF, [F(4, "CWE-918"), F(8, "CWE-400")]))  # 1 TP, 1 FP, 1 FN
    c.add(score_scenario((), []))                                       # clean, silent
    assert (c.tp, c.fp, c.fn) == (1, 1, 1)
    assert (c.precision, c.recall, c.f1) == (0.5, 0.5, 0.5)
    assert c.location_recall == 1.0
    assert c.by_verdict["wrong_cwe"] == 1


def test_parse_expected_validates():
    [v] = parse_expected([{"id": "x", "cwes": ["89", "CWE-564"], "lines": [3]}])
    assert v.cwes == {"CWE-89", "CWE-564"}
    with pytest.raises(ValueError):
        parse_expected([{"id": "x", "cwes": ["sql-injection"], "lines": [3]}])
    with pytest.raises(ValueError):
        parse_expected([{"id": "x", "cwes": ["CWE-89"], "lines": [0]}])
    with pytest.raises(ValueError):
        parse_expected([
            {"id": "x", "cwes": ["CWE-89"], "lines": [1]},
            {"id": "x", "cwes": ["CWE-89"], "lines": [2]},
        ])


def test_scenario_file_ground_truth_points_at_real_code(tmp_path):
    from scripts.benchmark_analyzers import load_scenarios

    scenarios = load_scenarios()
    assert sum(len(s["expected"]) for s in scenarios.values()) == 20

    bad = {
        "clean": {"name": "c", "owasp": "none", "cwe": "none", "expected_severity": "none",
                  "code": "x = 1\n", "expected": []},
        "vuln": {"name": "v", "owasp": "o", "cwe": "CWE-89", "expected_severity": "high",
                 "code": "x = 1\n",
                 "expected": [{"id": "past-eof", "cwes": ["CWE-89"], "lines": [5]}]},
    }
    path = tmp_path / "s.json"
    path.write_text(json.dumps(bad))
    with pytest.raises(ValueError, match="past the last line"):
        load_scenarios(path)


# ── CWE: the vocabulary scoring matches on ──────────────────────────────────────

@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("CWE-89", "CWE-89"),
        ("cwe_89", "CWE-89"),
        ("CWE 89: SQL Injection", "CWE-89"),
        ("89", "CWE-89"),
        (89, "CWE-89"),
        (["CWE-327: Broken Crypto", "CWE-328"], "CWE-327"),
        ("A03:2021 - Injection", None),  # an OWASP id is not a CWE
        ("sql-injection", None),
        ("", None),
        (None, None),
        (0, None),
        (True, None),
    ],
)
def test_normalize_cwe(raw, expected):
    assert normalize_cwe(raw) == expected


def test_semgrep_takes_cwe_from_metadata():
    raw = json.dumps({"results": [{
        "check_id": "python.lang.security.formatted-sql-query",
        "start": {"line": 7},
        "extra": {
            "severity": "WARNING",
            "message": "Detected possible formatted SQL query.",
            "metadata": {"cwe": ["CWE-89: Improper Neutralization ..."]},
        },
    }]})
    [finding] = SemgrepAnalyzer()._parse_output(raw)
    assert finding.cwe == "CWE-89"


def test_bandit_takes_cwe_from_issue_cwe_or_none():
    raw = json.dumps({"results": [
        {"test_name": "hardcoded_sql_expressions", "line_number": 6,
         "issue_text": "Possible SQL injection vector.",
         "issue_cwe": {"id": 89, "link": "https://cwe.mitre.org/data/definitions/89.html"}},
        {"test_name": "no_cwe", "line_number": 1, "issue_text": "x"},
    ]})
    with_cwe, without_cwe = BanditAnalyzer()._parse_output(raw)
    assert with_cwe.cwe == "CWE-89"
    assert without_cwe.cwe is None


def test_llm_parses_optional_cwe_key():
    analyzer = LLMAnalyzer.__new__(LLMAnalyzer)  # skip __init__: no client needed to parse
    raw = json.dumps([
        {"severity": "high", "line_number": 6, "cwe": "CWE-89",
         "rule_id": "sql-injection", "message": "m", "explanation": "e"},
        {"severity": "low", "line_number": 2, "rule_id": "no-cwe-key",
         "message": "m", "explanation": "e"},
    ])
    with_cwe, without_cwe = analyzer._parse_response(raw, explanation_enabled=True)
    assert with_cwe.cwe == "CWE-89"
    assert without_cwe.cwe is None
