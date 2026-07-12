"""heuricore research & tooling: offline analysis, weight tuning, rule authoring.

Companion to the Rust `heuricore` engine. The Rust side is the always-on scanner;
this Python side is for research — extracting features, learning analyzer weights
from labeled data, exploring entropy, and drafting new signature rules.
"""

from . import authoring, entropy, features, logreg, tune

__all__ = ["authoring", "entropy", "features", "logreg", "tune"]
__version__ = "0.1.0"
