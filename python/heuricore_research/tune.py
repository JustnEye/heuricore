"""Turn labeled samples into tuned engine weights.

Instead of guessing the analyzer weights, we fit a logistic regression on labeled
clean/malicious samples and derive weights from the learned coefficients. The
model tells us how much each analyzer's score actually predicts maliciousness in
your data; we normalize the (non-negative) coefficients into weights that sum to
1.0 and drop them straight into `EngineConfig`.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from .features import ANALYZERS, Sample, extract_features
from .logreg import LogisticRegression, accuracy, confusion


@dataclass
class TuningResult:
    weights: dict[str, float]
    coefficients: dict[str, float]
    bias: float
    train_accuracy: float
    confusion: dict[str, int]
    n_clean: int
    n_malicious: int

    def to_toml_snippet(self) -> str:
        """Render the tuned weights as an `EngineConfig` `[weights]` TOML block."""
        lines = ["# Tuned weights — paste into your engine config", "[weights]"]
        for name in ANALYZERS:
            lines.append(f'{name} = {self.weights.get(name, 0.0):.3f}')
        return "\n".join(lines)


def label_samples(samples: list[Sample], label: int) -> list[Sample]:
    for s in samples:
        s.label = label
    return samples


def tune(
    clean_dir: str | Path,
    malicious_dir: str | Path,
    rules: str | Path,
    epochs: int = 3000,
    lr: float = 0.3,
    l2: float = 0.001,
) -> TuningResult:
    """Fit a model over clean/malicious dirs and return tuned weights."""
    clean = label_samples(extract_features(clean_dir, rules), 0)
    malicious = label_samples(extract_features(malicious_dir, rules), 1)
    samples = clean + malicious
    if not samples:
        raise RuntimeError("no samples found in either directory")

    x = [s.vector() for s in samples]
    y = [s.label for s in samples]

    model = LogisticRegression(lr=lr, epochs=epochs, l2=l2).fit(x, y)
    preds = model.predict(x)

    coeffs = dict(zip(ANALYZERS, model.weights))
    # Negative coefficients mean "this analyzer, on this data, doesn't indicate
    # malice"; clamp to zero so weights stay meaningful as suspicion contributions.
    positive = {k: max(v, 0.0) for k, v in coeffs.items()}
    total = sum(positive.values())
    if total > 0:
        weights = {k: v / total for k, v in positive.items()}
    else:
        # Degenerate case (no signal): fall back to uniform weights.
        weights = {k: 1.0 / len(ANALYZERS) for k in ANALYZERS}

    return TuningResult(
        weights=weights,
        coefficients=coeffs,
        bias=model.bias,
        train_accuracy=accuracy(preds, y),
        confusion=confusion(preds, y),
        n_clean=len(clean),
        n_malicious=len(malicious),
    )
