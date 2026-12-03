"""
CWE identifiers as a shared vocabulary between analyzers.

Every analyzer reports its "reason" for a finding in its own format:
  - Semgrep: metadata.cwe = ["CWE-89: Improper Neutralization of ..."]
  - Bandit:  issue_cwe = {"id": 89, "link": "..."}
  - LLM:     whatever the model writes ("CWE-89", "89", "cwe_89", ...)

normalize_cwe() turns all of them into one canonical form, "CWE-89", so that
findings from different analyzers can be compared with each other and with
the benchmark ground truth.
"""

import re

# "CWE-89", "cwe_89", "CWE 89: SQL Injection" ...
_CWE_PREFIXED = re.compile(r"cwe[\s_:-]*(\d{1,4})\b", re.IGNORECASE)
# a bare number, "89" (but not "A03:2021", which is an OWASP id)
_BARE_NUMBER = re.compile(r"\d{1,4}")


def normalize_cwe(value: object) -> str | None:
    """Return "CWE-<n>" for any common CWE spelling, or None if there is none.

    Accepts an int, a string, or a list (first usable entry wins).
    """
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return f"CWE-{value}" if value > 0 else None
    if isinstance(value, (list, tuple)):
        for item in value:
            cwe = normalize_cwe(item)
            if cwe is not None:
                return cwe
        return None
    if isinstance(value, str):
        text = value.strip()
        match = _CWE_PREFIXED.search(text)
        number = match.group(1) if match else (
            text if _BARE_NUMBER.fullmatch(text) else None
        )
        if number is not None and int(number) > 0:
            return f"CWE-{int(number)}"
    return None
