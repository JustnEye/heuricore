"""A tiny logistic-regression classifier in pure Python.

The design doc's "ML angle": once you have labeled samples, replace the
hand-tuned weighted sum with a learned model. This implements batch gradient
descent with L2 regularization — no numpy/sklearn needed — which is plenty for
the handful of analyzer features we have, and keeps the tooling dependency-free.

For larger feature sets or production use, swap in scikit-learn's
``LogisticRegression`` or a gradient-boosting model; the interface here
(``fit`` / ``predict_proba``) intentionally mirrors it.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field


def _sigmoid(z: float) -> float:
    # Numerically stable logistic function.
    if z >= 0:
        return 1.0 / (1.0 + math.exp(-z))
    ez = math.exp(z)
    return ez / (1.0 + ez)


@dataclass
class LogisticRegression:
    lr: float = 0.1
    epochs: int = 2000
    l2: float = 0.0
    weights: list[float] = field(default_factory=list)
    bias: float = 0.0

    def fit(self, x: list[list[float]], y: list[int]) -> "LogisticRegression":
        if not x:
            raise ValueError("no training rows")
        n_features = len(x[0])
        self.weights = [0.0] * n_features
        self.bias = 0.0
        n = len(x)

        for _ in range(self.epochs):
            grad_w = [0.0] * n_features
            grad_b = 0.0
            for xi, yi in zip(x, y):
                pred = self._raw_predict(xi)
                err = pred - yi
                for j in range(n_features):
                    grad_w[j] += err * xi[j]
                grad_b += err
            for j in range(n_features):
                # Average gradient + L2 penalty (bias is not regularized).
                grad = grad_w[j] / n + self.l2 * self.weights[j]
                self.weights[j] -= self.lr * grad
            self.bias -= self.lr * (grad_b / n)
        return self

    def _raw_predict(self, xi: list[float]) -> float:
        z = self.bias + sum(w * v for w, v in zip(self.weights, xi))
        return _sigmoid(z)

    def predict_proba(self, x: list[list[float]]) -> list[float]:
        return [self._raw_predict(xi) for xi in x]

    def predict(self, x: list[list[float]], threshold: float = 0.5) -> list[int]:
        return [1 if p >= threshold else 0 for p in self.predict_proba(x)]


def accuracy(pred: list[int], y: list[int]) -> float:
    if not y:
        return 0.0
    correct = sum(1 for p, t in zip(pred, y) if p == t)
    return correct / len(y)


def confusion(pred: list[int], y: list[int]) -> dict[str, int]:
    """Return TP/FP/TN/FN counts (positive class = malicious = 1)."""
    tp = fp = tn = fn = 0
    for p, t in zip(pred, y):
        if p == 1 and t == 1:
            tp += 1
        elif p == 1 and t == 0:
            fp += 1
        elif p == 0 and t == 0:
            tn += 1
        else:
            fn += 1
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn}
