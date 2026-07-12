"""Rule-authoring assistance.

Given a set of malicious samples (and optionally known-clean samples), extract
printable strings that are *common in malicious samples but rare in clean ones*
and propose them as candidate signature strings. This turns "I have a cluster of
related samples" into a first-draft YARA-style rule you can refine.

Output is YAML compatible with the Rust engine's rule loader; validate it with
`heuricore validate-rules`.
"""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

# Printable ASCII runs of at least N characters — the classic `strings(1)` idea.
_STRING_RE = re.compile(rb"[\x20-\x7e]{6,}")


def extract_strings(data: bytes, min_len: int = 6) -> set[str]:
    """Distinct printable-ASCII strings of length >= ``min_len``."""
    out: set[str] = set()
    for m in _STRING_RE.findall(data):
        s = m.decode("ascii", "ignore")
        if len(s) >= min_len:
            out.add(s)
    return out


def _dir_strings(directory: str | Path, min_len: int) -> tuple[Counter, int]:
    """Count, per string, how many files in ``directory`` contain it."""
    counts: Counter = Counter()
    files = [p for p in Path(directory).rglob("*") if p.is_file()]
    for p in files:
        try:
            data = p.read_bytes()
        except OSError:
            continue
        for s in extract_strings(data, min_len):
            counts[s] += 1
    return counts, len(files)


def suggest_strings(
    malicious_dir: str | Path,
    clean_dir: str | Path | None = None,
    min_len: int = 6,
    min_prevalence: float = 0.6,
    max_clean_prevalence: float = 0.1,
    top: int = 20,
) -> list[tuple[str, float, float]]:
    """Rank candidate signature strings.

    Returns ``(string, malicious_prevalence, clean_prevalence)`` tuples for strings
    present in at least ``min_prevalence`` of malicious files and at most
    ``max_clean_prevalence`` of clean files, most-discriminative first.
    """
    mal_counts, mal_n = _dir_strings(malicious_dir, min_len)
    if mal_n == 0:
        return []
    clean_counts, clean_n = (
        _dir_strings(clean_dir, min_len) if clean_dir else (Counter(), 0)
    )

    ranked: list[tuple[str, float, float]] = []
    for s, c in mal_counts.items():
        mal_prev = c / mal_n
        clean_prev = (clean_counts.get(s, 0) / clean_n) if clean_n else 0.0
        if mal_prev >= min_prevalence and clean_prev <= max_clean_prevalence:
            ranked.append((s, mal_prev, clean_prev))

    # Most discriminative = high in malicious, low in clean, and longer (more
    # specific) strings preferred as a tiebreak.
    ranked.sort(key=lambda t: (t[1] - t[2], len(t[0])), reverse=True)
    return ranked[:top]


def _yaml_escape(s: str) -> str:
    return s.replace("\\", "\\\\").replace("'", "''")


def draft_rule(
    name: str,
    strings: list[str],
    severity: str = "medium",
    min_match: int | None = None,
) -> str:
    """Render a candidate rule as engine-compatible YAML.

    ``min_match`` defaults to a majority of the supplied strings, which is a safer
    starting condition than "any one string" for reducing false positives.
    """
    if min_match is None:
        min_match = max(1, len(strings) // 2 + 1)
    lines = [
        "rules:",
        f"  - name: {name}",
        f"    severity: {severity}",
        "    description: Auto-suggested; review before deploying",
        "    strings:",
    ]
    for i, s in enumerate(strings, 1):
        lines.append(f"      - id: s{i}")
        lines.append(f"        literal: '{_yaml_escape(s)}'")
    lines.append(f'    condition: "{min_match} of them"')
    return "\n".join(lines) + "\n"
