"""Feature extraction for the ML/tuning pipeline.

The Rust engine is the source of truth for features: we invoke the `heuricore`
CLI with `--json` and read back each analyzer's per-file score. That keeps the
research features identical to what the production engine actually computes, so a
model trained here transfers cleanly.

A small pure-Python fallback (`native_features`) covers entropy/size when the Rust
binary isn't built yet.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from .entropy import shannon_entropy

# The analyzer names the Rust engine emits, in a stable order for feature vectors.
ANALYZERS = ["entropy", "pe_structure", "signatures", "behavior"]


@dataclass
class Sample:
    path: str
    sha256: str
    size: int
    scores: dict[str, float] = field(default_factory=dict)
    total_score: float = 0.0
    verdict: str = "clean"
    label: int | None = None  # 1 = malicious, 0 = clean, None = unlabeled

    def vector(self) -> list[float]:
        """Per-analyzer scores as an ordered feature vector."""
        return [self.scores.get(name, 0.0) for name in ANALYZERS]


def find_rust_cli() -> str | None:
    """Locate the `heuricore` binary (PATH, or the workspace target dirs)."""
    on_path = shutil.which("heuricore")
    if on_path:
        return on_path
    root = Path(__file__).resolve().parents[2]  # repo root
    for profile in ("release", "debug"):
        cand = root / "target" / profile / "heuricore"
        if cand.exists():
            return str(cand)
    return None


def extract_features(
    target: str | Path,
    rules: str | Path,
    cli: str | None = None,
    strict: bool = True,
) -> list[Sample]:
    """Scan ``target`` (file or dir) with the Rust engine and return samples."""
    cli = cli or find_rust_cli()
    if cli is None:
        raise RuntimeError(
            "heuricore CLI not found; build it with `cargo build --release` "
            "or pass cli=..."
        )
    cmd = [
        cli,
        "scan",
        str(target),
        "--rules",
        str(rules),
        "--json",
        "--min-verdict",
        "clean",
    ]
    if strict:
        cmd.append("--strict")
    # Exit code 1 just means "something malicious was found" — not an error.
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode not in (0, 1):
        raise RuntimeError(f"heuricore failed: {proc.stderr.strip()}")

    samples: list[Sample] = []
    for row in json.loads(proc.stdout or "[]"):
        scores = {s["analyzer"]: s["score"] for s in row.get("scores", [])}
        samples.append(
            Sample(
                path=row["path"],
                sha256=row["sha256"],
                size=row["size"],
                scores=scores,
                total_score=row["total_score"],
                verdict=row["verdict"],
            )
        )
    return samples


def native_features(path: str | Path) -> dict[str, float]:
    """Pure-Python feature fallback (no Rust required): size + entropy."""
    data = Path(path).read_bytes()
    return {"size": float(len(data)), "entropy": shannon_entropy(data)}
